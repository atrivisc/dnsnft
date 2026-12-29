package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/nftables"
	mcast "golang.org/x/net/ipv4"
)

const (
	shareMagic    = "dnsnft\x00\x01"
	shareMinKey   = 32
	shareMaxBody  = 1300
	shareMaxSkew  = 30 * time.Second
	shareInterval = time.Minute
	shareFullGap  = 2 * time.Second
	shareAsks     = 3

	msgAdd = "add"
	msgAsk = "ask"
)

type shareConfig struct {
	group netip.Addr
	iface string
	peers []netip.Addr
	port  uint16
	key   []byte
}

func (c shareConfig) enabled() bool { return c.group.IsValid() || len(c.peers) > 0 }

func (c shareConfig) describe() string {
	var s []string
	if c.group.IsValid() {
		s = append(s, fmt.Sprintf("%s on %s", c.group, c.iface))
	}
	if len(c.peers) > 0 {
		l := addrList(c.peers)
		s = append(s, l.String())
	}
	return strings.Join(s, " and ")
}

// addrList is a repeatable flag holding IPv4 addresses.
type addrList []netip.Addr

func (l *addrList) String() string {
	s := make([]string, len(*l))
	for i, a := range *l {
		s[i] = a.String()
	}
	return strings.Join(s, ",")
}

func (l *addrList) Set(v string) error {
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return err
		}
		if !a.Is4() || a.IsMulticast() || a.IsUnspecified() {
			return fmt.Errorf("%s: need a unicast IPv4 address", f)
		}
		*l = append(*l, a)
	}
	return nil
}

func newShareConfig(group, iface string, peers []netip.Addr, port uint, keyFile string) (shareConfig, error) {
	if group == "" && len(peers) == 0 {
		if iface != "" || keyFile != "" {
			return shareConfig{}, errors.New("-I and -K need -G or -P")
		}
		return shareConfig{}, nil
	}
	c := shareConfig{iface: iface, peers: peers}
	if port == 0 || port > 65535 {
		return c, fmt.Errorf("-p %d: not a port", port)
	}
	c.port = uint16(port)
	if group != "" {
		var err error
		if c.group, err = netip.ParseAddr(group); err != nil {
			return c, fmt.Errorf("-G: %w", err)
		}
		if !c.group.Is4() || !c.group.IsMulticast() {
			return c, fmt.Errorf("-G %s: not an IPv4 multicast address", group)
		}
		if iface == "" {
			return c, errors.New("-G needs -I")
		}
	} else if iface != "" {
		return c, errors.New("-I needs -G")
	}
	if keyFile == "" {
		return c, errors.New("-G and -P need -K")
	}
	// A bare name is a systemd credential, if the unit passes any.
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" && !strings.Contains(keyFile, "/") {
		keyFile = filepath.Join(dir, keyFile)
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return c, fmt.Errorf("-K: %w", err)
	}
	if c.key = bytes.TrimSpace(key); len(c.key) < shareMinKey {
		return c, fmt.Errorf("-K %s: the key has to be at least %d characters long", keyFile, shareMinKey)
	}
	return c, nil
}

type shareEntry struct {
	Name  string       `json:"n"`
	Addrs []netip.Addr `json:"a"`
	// Seconds the addresses have left. Clocks only have to agree for the
	// replay check, not for this.
	Left int64 `json:"x"`
}

type shareMsg struct {
	ID      string       `json:"id"`
	Time    int64        `json:"t"`
	Kind    string       `json:"k"`
	Entries []shareEntry `json:"e,omitempty"`
}

func seal(key, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(shareMagic))
	m.Write(body)
	out := append([]byte(shareMagic), m.Sum(nil)...)
	return append(out, body...)
}

func unseal(key, pkt []byte) ([]byte, error) {
	head := len(shareMagic) + sha256.Size
	if len(pkt) < head || string(pkt[:len(shareMagic)]) != shareMagic {
		return nil, errors.New("not a dnsnft message")
	}
	if want := seal(key, pkt[head:]); !hmac.Equal(want[:head], pkt[:head]) {
		return nil, errors.New("wrong key")
	}
	return pkt[head:], nil
}

type elemKey struct{ set, ip string }

// known is an address in a set: what is in the kernel, and what the peers were
// told about it.
type known struct {
	name    string
	addr    netip.Addr
	expires time.Time
	shared  time.Time
	local   bool // seen in a DNS reply here, not only received from a peer
}

// sharing is the state of a daemon that has peers. It is guarded by daemon.mu.
type sharing struct {
	cfg  shareConfig
	id   string
	send func(pkt []byte) error
	// after runs f later, on another goroutine
	after func(wait time.Duration, f func())

	known    map[elemKey]*known
	lastFull time.Time
	lastSync time.Time
	askedFor bool
	asks     int
	warned   map[string]time.Time
}

func newSharing(cfg shareConfig) *sharing {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return &sharing{
		cfg:    cfg,
		id:     hex.EncodeToString(id),
		send:   func([]byte) error { return nil },
		after:  func(wait time.Duration, f func()) { time.AfterFunc(wait, f) },
		known:  map[elemKey]*known{},
		asks:   shareAsks,
		warned: map[string]time.Time{},
	}
}

// warn logs at most one message of a kind per minute: anyone who can reach the
// port can cause these.
func (d *daemon) warn(kind, format string, args ...any) {
	now := d.now()
	if t, ok := d.share.warned[kind]; ok && now.Sub(t) < time.Minute {
		return
	}
	d.share.warned[kind] = now
	d.logf("sharing: "+format, args...)
}

// longer tells whether moving an expiry from old to next is worth a message or
// a write to the set. Without it every reply for a busy name would cause both.
func longer(old, next, now time.Time) bool {
	return next.After(old) && (!old.After(now) || next.Sub(old) > next.Sub(now)/10)
}

func (d *daemon) encode(kind string, entries []shareEntry) [][]byte {
	var out [][]byte
	pack := func(e []shareEntry) {
		body, err := json.Marshal(shareMsg{ID: d.share.id, Time: d.now().UnixNano(), Kind: kind, Entries: e})
		if err != nil {
			d.logf("sharing: %v", err)
			return
		}
		out = append(out, seal(d.share.cfg.key, body))
	}
	if len(entries) == 0 {
		pack(nil)
		return out
	}
	var batch []shareEntry
	size := 0
	for _, e := range entries {
		for len(e.Addrs) > 0 {
			// name and overhead, then up to 42 bytes per address
			base := len(e.Name) + 40
			fit := min((shareMaxBody-100-base)/42, len(e.Addrs))
			part := shareEntry{Name: e.Name, Addrs: e.Addrs[:fit], Left: e.Left}
			e.Addrs = e.Addrs[fit:]
			n := base + 42*fit
			if size+n > shareMaxBody-100 {
				pack(batch)
				batch, size = nil, 0
			}
			batch = append(batch, part)
			size += n
		}
	}
	if len(batch) > 0 {
		pack(batch)
	}
	return out
}

func (d *daemon) transmit(pkts [][]byte) {
	for _, p := range pkts {
		if err := d.share.send(p); err != nil {
			d.warn("send", "sending: %v", err)
			return
		}
	}
}

// announce records addresses from a DNS reply and tells the peers about the
// ones that are new to them. It runs before the reply is released.
func (d *daemon) announce(qname string, sets []*nftables.Set, elems [][]nftables.SetElement) {
	now := d.now()
	var entries []shareEntry
	for i, set := range sets {
		for _, e := range elems[i] {
			addr, ok := netip.AddrFromSlice(e.Key)
			if !ok {
				continue
			}
			k := elemKey{set.Name, string(e.Key)}
			old := d.share.known[k]
			if old == nil {
				old = &known{}
				d.share.known[k] = old
			}
			old.name, old.addr, old.local = qname, addr, true
			old.expires = now.Add(e.Timeout)
			if !longer(old.shared, old.expires, now) {
				continue
			}
			old.shared = old.expires
			left := int64(e.Timeout / time.Second)
			if n := len(entries); n > 0 && entries[n-1].Left == left {
				entries[n-1].Addrs = append(entries[n-1].Addrs, addr)
			} else {
				entries = append(entries, shareEntry{Name: qname, Addrs: []netip.Addr{addr}, Left: left})
			}
		}
	}
	if len(entries) > 0 {
		d.transmit(d.encode(msgAdd, entries))
	}
}

// snapshot packs the known addresses, all of them or only those seen here.
func (d *daemon) snapshot(all bool) [][]byte {
	now := d.now()
	type group struct {
		name string
		left int64
	}
	byName := map[group][]netip.Addr{}
	for _, k := range d.share.known {
		left := int64(k.expires.Sub(now) / time.Second)
		if left < 1 || k.name == "" || !all && !k.local {
			continue
		}
		g := group{k.name, left}
		byName[g] = append(byName[g], k.addr)
		if k.expires.After(k.shared) {
			k.shared = k.expires
		}
	}
	if len(byName) == 0 {
		return nil
	}
	entries := make([]shareEntry, 0, len(byName))
	for g, addrs := range byName {
		entries = append(entries, shareEntry{Name: g.name, Addrs: addrs, Left: g.left})
	}
	return d.encode(msgAdd, entries)
}

// receive handles one datagram from the sharing socket.
func (d *daemon) receive(pkt []byte, from string) {
	body, err := unseal(d.share.cfg.key, pkt)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		d.warn("auth", "ignoring a message from %s: %v", from, err)
		return
	}
	var m shareMsg
	if err := json.Unmarshal(body, &m); err != nil {
		d.warn("decode", "ignoring a message from %s: %v", from, err)
		return
	}
	if m.ID == d.share.id {
		return
	}
	if skew := d.now().Sub(time.Unix(0, m.Time)); skew > shareMaxSkew || skew < -shareMaxSkew {
		d.warn("time", "ignoring a message from %s: its clock differs by %s, or it is a replay", from, skew.Round(time.Second))
		return
	}

	switch m.Kind {
	case msgAsk:
		if wait := shareFullGap - d.now().Sub(d.share.lastFull); wait > 0 {
			if !d.share.askedFor {
				d.share.askedFor = true
				d.share.after(wait, func() {
					d.mu.Lock()
					defer d.mu.Unlock()
					d.sendFull()
				})
			}
			return
		}
		d.sendFull()
	case msgAdd:
		d.accept(m.Entries, from)
	}
}

func (d *daemon) sendFull() {
	d.share.askedFor = false
	d.share.lastFull = d.now()
	d.transmit(d.snapshot(true))
}

// accept adds addresses learned by a peer. The name has to match the domain
// list here, and refused addresses stay refused: a peer decides neither which
// set is filled nor what may go into it. Nothing accepted is announced again.
func (d *daemon) accept(entries []shareEntry, from string) {
	now := d.now()
	limit := d.cfg.maxTTL + d.cfg.extra
	add := map[*nftables.Set][]nftables.SetElement{}
	extend := map[*nftables.Set][]nftables.SetElement{}
	fresh := map[elemKey]known{}

	for _, e := range entries {
		name := strings.ToLower(e.Name)
		dom, _ := d.match(name)
		if dom == nil {
			d.vlog("sharing: %q from %s: no matching domain in %s", name, from, d.cfg.domFile)
			continue
		}
		if e.Left < 1 {
			continue
		}
		timeout := max(limit, time.Second)
		if e.Left < int64(timeout/time.Second) {
			timeout = time.Duration(e.Left) * time.Second
		}
		for _, addr := range e.Addrs {
			set := dom.set4
			if addr.Is6() {
				set = dom.set6
			}
			if set == nil || !addr.IsValid() {
				continue
			}
			key := addr.AsSlice()
			if p, bad := d.blocked(key); bad {
				d.warn("refused", "%q: refusing %s from %s (%s)", name, addr, from, p)
				continue
			}
			k := elemKey{set.Name, string(key)}
			if _, dup := fresh[k]; dup {
				continue
			}
			next := known{name: name, addr: addr, expires: now.Add(timeout)}
			next.shared = next.expires
			elem := nftables.SetElement{Key: key, Timeout: timeout}
			old := d.share.known[k]
			switch {
			case old != nil && !longer(old.expires, next.expires, now):
				if next.shared.After(old.shared) {
					old.shared = next.shared
				}
				if old.name == "" {
					old.name, old.addr = name, addr
				}
				next = *old
				// Newer kernels take the timeout of an element that is
				// added again, so it must not be shorter than it was.
				elem.Timeout = max(old.expires.Sub(now).Truncate(time.Second), time.Second)
			default:
				if old != nil {
					next.local = old.local
				}
				extend[set] = append(extend[set], elem)
				d.vlog("%s -> %s (set %s, %s) shared by %s", name, addr, set.Name, timeout, from)
			}
			// Known elements are added too, which repairs a set that lost
			// some behind our back.
			add[set] = append(add[set], elem)
			fresh[k] = next
		}
	}
	if len(add) == 0 || d.cfg.dryRun {
		return
	}

	write := func(replace bool, sets map[*nftables.Set][]nftables.SetElement) error {
		if len(sets) == 0 {
			return nil
		}
		for set, elems := range sets {
			if err := d.queueElems(set, elems, replace); err != nil {
				return err
			}
		}
		return d.nft.Flush()
	}
	err := write(false, add)
	if err == nil {
		err = write(true, extend)
	}
	if err != nil {
		d.logf("sharing: updating sets: %v", err)
		d.reconnect()
		return
	}
	for k, v := range fresh {
		d.share.known[k] = &v
	}
}

// seed reads how long the elements already in the sets have left, so that a
// restarted daemon does not shorten them.
func (d *daemon) seed() {
	seen := map[string]bool{}
	sets := func(dom *domain) {
		for _, set := range []*nftables.Set{dom.set4, dom.set6} {
			if set == nil || seen[set.Name] {
				continue
			}
			seen[set.Name] = true
			elems, err := d.nft.GetSetElements(set)
			if err != nil {
				d.logf("sharing: reading set %s: %v", set.Name, err)
				continue
			}
			for _, e := range elems {
				k := elemKey{set.Name, string(e.Key)}
				if d.share.known[k] == nil && e.Expires > 0 {
					d.share.known[k] = &known{expires: d.now().Add(e.Expires)}
				}
			}
		}
	}
	for _, dom := range d.domains.names {
		sets(dom)
	}
	for _, dom := range d.domains.globs {
		sets(dom)
	}
}

// shareTick does the periodic work: forget what expired, ask for the peers'
// addresses after a start, and repeat our own in case a message was lost.
func (d *daemon) shareTick() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for k, v := range d.share.known {
		if !v.expires.After(now) {
			delete(d.share.known, k)
		}
	}
	if d.cfg.dryRun {
		return
	}
	if d.share.asks > 0 {
		d.share.asks--
		d.transmit(d.encode(msgAsk, nil))
	}
	if now.Sub(d.share.lastSync) >= shareInterval {
		d.share.lastSync = now
		d.transmit(d.snapshot(false))
	}
}

// startSharing opens the socket and returns the work to do on every tick.
func (d *daemon) startSharing(cfg shareConfig) func() {
	sock := &shareSocket{cfg: cfg, receive: d.receive}
	d.mu.Lock()
	d.share = newSharing(cfg)
	d.share.send = sock.send
	d.seed()
	d.mu.Unlock()

	tick := func() {
		opened, err := sock.check()
		d.mu.Lock()
		if err != nil {
			d.warn("socket", "%v, trying again", err)
		}
		if opened {
			d.share.asks = shareAsks
			d.logf("sharing addresses on UDP port %d with %s", cfg.port, cfg.describe())
		}
		d.mu.Unlock()
		if err == nil {
			d.shareTick()
		}
	}
	tick()
	return tick
}

// shareSocket keeps the UDP socket open. The interface may appear after the
// daemon has started, or be replaced while it runs; neither may stop the
// daemon from serving the DNS replies it sees itself.
type shareSocket struct {
	cfg     shareConfig
	receive func(pkt []byte, from string)

	mu    sync.Mutex
	conn  *net.UDPConn
	index int
}

// check opens the socket if needed and reports whether it did.
func (s *shareSocket) check() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var ifi *net.Interface
	index := 0
	if s.cfg.group.IsValid() {
		var err error
		if ifi, err = net.InterfaceByName(s.cfg.iface); err != nil {
			s.close()
			return false, fmt.Errorf("interface %s: %w", s.cfg.iface, err)
		}
		index = ifi.Index
	}
	if s.conn != nil && s.index == index {
		return false, nil
	}
	s.close()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(s.cfg.port)})
	if err != nil {
		return false, err
	}
	if ifi != nil {
		pc := mcast.NewPacketConn(conn)
		err = errors.Join(
			pc.JoinGroup(ifi, &net.UDPAddr{IP: s.cfg.group.AsSlice()}),
			pc.SetMulticastInterface(ifi),
			pc.SetMulticastLoopback(false),
			pc.SetMulticastTTL(1),
		)
		if err != nil {
			_ = conn.Close()
			return false, fmt.Errorf("joining %s on %s: %w", s.cfg.group, s.cfg.iface, err)
		}
	}
	_ = conn.SetReadBuffer(4 << 20)
	s.conn, s.index = conn, index
	go s.read(conn)
	return true, nil
}

func (s *shareSocket) close() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

func (s *shareSocket) read(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.receive(buf[:n], from.Addr().Unmap().String())
	}
}

// send writes to the group and to every peer. One failing peer does not keep
// the message from the others.
func (s *shareSocket) send(pkt []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return errors.New("the socket is not open")
	}
	// A DNS reply waits for this, so never block on a full send buffer.
	_ = s.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	var errs []error
	to := s.cfg.peers
	if s.cfg.group.IsValid() {
		to = append([]netip.Addr{s.cfg.group}, to...)
	}
	for _, a := range to {
		if _, err := s.conn.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(a, s.cfg.port)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
