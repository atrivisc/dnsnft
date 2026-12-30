package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
)

var testKey = []byte(strings.Repeat("k", shareMinKey))

// link gives the daemons a sharing state each and connects them to one another.
// Delivery is delayed until deliver is called, as receive takes the same lock.
type link struct {
	envs  []*testEnv
	queue []func()
	sent  int
}

func newLink(envs ...*testEnv) *link {
	l := &link{envs: envs}
	for _, e := range envs {
		e.share = newSharing(shareConfig{key: testKey})
		e.share.send = func(pkt []byte) error {
			l.sent++
			for _, to := range envs {
				l.queue = append(l.queue, func() { to.receive(pkt, "peer") })
			}
			return nil
		}
	}
	return l
}

func (l *link) deliver() {
	for len(l.queue) > 0 {
		f := l.queue[0]
		l.queue = l.queue[1:]
		f()
	}
}

func (e *testEnv) at(t time.Time) { e.now = func() time.Time { return t } }

func body(t *testing.T, m shareMsg) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entry(name string, left int64, ips ...string) shareEntry {
	e := shareEntry{Name: name, Left: left}
	for _, ip := range ips {
		e.Addrs = append(e.Addrs, netip.MustParseAddr(ip))
	}
	return e
}

func TestShareReachesPeers(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t), newTestDaemon(t)
	l := newLink(one, two)

	one.handleDNS(reply("www.example.com",
		rr{"@q", typeA, classIN, 300, a("93.184.216.34")},
		rr{"@q", typeAAAA, classIN, 300, a6("2606:2800::1")}))
	if len(l.queue) == 0 {
		t.Fatal("nothing was sent before the reply was released")
	}
	l.deliver()

	var adds []string
	for _, op := range two.conn.ops() {
		if strings.HasPrefix(op, "add") {
			adds = append(adds, op)
		}
	}
	for _, want := range []string{"add v4 93.184.216.34=48h5m0s", "add v6 2606:2800::1=48h5m0s"} {
		if !strings.Contains(strings.Join(adds, "\n"), want) {
			t.Errorf("peer did %q, want %q in it", adds, want)
		}
	}
	if l.sent != 1 {
		t.Errorf("%d messages, want 1: a received address must not be announced again", l.sent)
	}
}

func TestShareOff(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	env.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")}))
	want := []string{"add v4 93.184.216.34=48h5m0s", "flush", "del v4 93.184.216.34", "add v4 93.184.216.34=48h5m0s", "flush"}
	if got := env.conn.ops(); !reflect.DeepEqual(got, want) {
		t.Errorf("ops = %q, want %q", got, want)
	}
}

func TestShareRefreshesAreLimited(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t), newTestDaemon(t)
	l := newLink(one, two)
	msg := reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")})
	start := one.now()

	one.handleDNS(msg)
	one.at(start.Add(time.Hour))
	one.handleDNS(msg)
	if l.sent != 1 {
		t.Errorf("%d messages after an hour, want 1", l.sent)
	}
	one.at(start.Add(6 * time.Hour))
	one.handleDNS(msg)
	if l.sent != 2 {
		t.Errorf("%d messages after six hours, want 2", l.sent)
	}
}

func TestShareRejects(t *testing.T) {
	t.Parallel()
	now := newTestDaemon(t).now().UnixNano()
	good := shareMsg{ID: "other", Time: now, Kind: msgAdd, Entries: []shareEntry{entry("www.example.com", 60, "93.184.216.34")}}
	with := func(f func(*shareMsg)) shareMsg { m := good; f(&m); return m }
	tampered := seal(testKey, body(t, good))
	tampered[len(tampered)-5] ^= 1

	cases := map[string]struct {
		pkt []byte
		log string
	}{
		"other key":      {seal([]byte(strings.Repeat("x", shareMinKey)), body(t, good)), "wrong key"},
		"tampered":       {tampered, "wrong key"},
		"garbage":        {[]byte("hello"), "not a dnsnft message"},
		"empty":          {nil, "not a dnsnft message"},
		"not json":       {seal(testKey, []byte("{")), "ignoring a message"},
		"old":            {seal(testKey, body(t, with(func(m *shareMsg) { m.Time -= int64(time.Minute) }))), "replay"},
		"future":         {seal(testKey, body(t, with(func(m *shareMsg) { m.Time += int64(time.Minute) }))), "replay"},
		"unknown name":   {seal(testKey, body(t, with(func(m *shareMsg) { m.Entries = []shareEntry{entry("www.evil.test", 60, "93.184.216.34")} }))), "no matching domain"},
		"refused range":  {seal(testKey, body(t, with(func(m *shareMsg) { m.Entries = []shareEntry{entry("www.example.com", 60, "10.0.0.1")} }))), "refusing 10.0.0.1"},
		"mapped address": {seal(testKey, body(t, with(func(m *shareMsg) { m.Entries = []shareEntry{entry("www.example.com", 60, "::ffff:1.2.3.4")} }))), "refusing"},
		"no set for v6":  {seal(testKey, body(t, with(func(m *shareMsg) { m.Entries = []shareEntry{entry("v4only.test", 60, "2606:2800::1")} }))), ""},
		"no time left":   {seal(testKey, body(t, with(func(m *shareMsg) { m.Entries = []shareEntry{entry("www.example.com", -5, "93.184.216.34")} }))), ""},
		"unknown kind":   {seal(testKey, body(t, with(func(m *shareMsg) { m.Kind = "del" }))), ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newTestDaemon(t, func(c *config) { c.block = bogons })
			newLink(env)
			env.receive(c.pkt, "10.5.0.9")
			if ops := env.conn.ops(); len(ops) != 0 {
				t.Errorf("sets were changed: %q", ops)
			}
			if !strings.Contains(env.logged(), c.log) {
				t.Errorf("log = %q, want %q", env.logged(), c.log)
			}
		})
	}

	env := newTestDaemon(t, func(c *config) { c.block = bogons })
	newLink(env)
	env.receive(seal(testKey, body(t, good)), "10.5.0.9")
	if len(env.conn.ops()) == 0 {
		t.Error("the message all cases are made from is refused too")
	}
}

func TestShareCapsTimeout(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	newLink(env)
	env.receive(seal(testKey, body(t, shareMsg{ID: "o", Time: env.now().UnixNano(), Kind: msgAdd,
		Entries: []shareEntry{entry("www.example.com", 1<<62, "93.184.216.34")}})), "peer")
	if got := env.conn.ops()[0]; got != "add v4 93.184.216.34=72h0m0s" {
		t.Errorf("got %q, want the longest timeout configured here", got)
	}
}

func TestShareNeverShortens(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	env.conn.elems = map[string][]nftables.SetElement{"v4": {{Key: a("93.184.216.34"), Expires: 40 * time.Hour}}}
	newLink(env)
	env.seed()
	get := func(left int64) []string {
		env.conn.calls = nil
		env.receive(seal(testKey, body(t, shareMsg{ID: "o", Time: env.now().UnixNano(), Kind: msgAdd,
			Entries: []shareEntry{entry("www.example.com", left, "93.184.216.34")}})), "peer")
		return env.conn.ops()
	}
	if got, want := get(3600), []string{"add v4 93.184.216.34=40h0m0s", "flush"}; !reflect.DeepEqual(got, want) {
		t.Errorf("shorter: %q, want an add that keeps the 40 hours", got)
	}
	if got := get(48 * 3600); len(got) != 5 || !strings.HasPrefix(got[2], "del") {
		t.Errorf("longer: %q, want the element replaced", got)
	}
}

func TestShareCatchUp(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t), newTestDaemon(t)
	l := newLink(one, two)
	one.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")}))
	l.deliver()

	// one is replaced by a fresh instance; two only knows the address from it
	fresh := newTestDaemon(t)
	l = newLink(fresh)
	two.share.send = func(pkt []byte) error {
		l.queue = append(l.queue, func() { fresh.receive(pkt, "two") })
		return nil
	}
	fresh.share.send = func(pkt []byte) error {
		l.queue = append(l.queue, func() { two.receive(pkt, "fresh") })
		return nil
	}
	fresh.shareTick()
	l.deliver()
	if ops := strings.Join(fresh.conn.ops(), "\n"); !strings.Contains(ops, "add v4 93.184.216.34") {
		t.Errorf("a restarted instance got %q", ops)
	}

	var later []func()
	two.share.after = func(_ time.Duration, f func()) { later = append(later, f) }
	// asking again right away is put off, not forgotten
	for range 2 {
		fresh.share.asks = 1
		fresh.shareTick()
		l.deliver()
	}
	if len(later) != 1 {
		t.Fatalf("%d answers put off, want 1", len(later))
	}
	later[0]()
	if len(l.queue) == 0 || two.share.askedFor {
		t.Error("the postponed answer was not sent")
	}
}

func TestShareRepeatsOnlyOwn(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t), newTestDaemon(t)
	l := newLink(one, two)
	one.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")}))
	l.deliver()
	one.share.asks, two.share.asks = 0, 0
	one.logs.Reset()
	two.logs.Reset()
	two.shareTick()
	if !strings.Contains(two.logged(), `sent "add" with 0 addresses`) {
		t.Errorf("log = %q, want a sign of life without the address from the peer", two.logged())
	}
	one.shareTick()
	if !strings.Contains(one.logged(), `sent "add" with 1 addresses`) {
		t.Errorf("log = %q, want the own address repeated", one.logged())
	}
	one.at(one.now().Add(50 * time.Hour))
	one.flush()
	if len(one.known) != 0 {
		t.Error("an expired address is remembered")
	}
}

func TestShareDryRun(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t, func(c *config) { c.dryRun = true }), newTestDaemon(t)
	l := newLink(one, two)
	msg := reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")})
	one.handleDNS(msg)
	one.shareTick()
	if l.sent != 0 {
		t.Error("a dry run sent something")
	}
	two.handleDNS(msg)
	l.deliver()
	if ops := one.conn.ops(); len(ops) != 0 {
		t.Errorf("a dry run changed sets: %q", ops)
	}
}

func TestShareSplitsMessages(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	newLink(env)
	var want int
	var entries []shareEntry
	for i := range 50 {
		e := entry(fmt.Sprintf("%s%d.example.com", strings.Repeat("x", i), i), 172800)
		for j := range i * 2 {
			e.Addrs = append(e.Addrs, netip.MustParseAddr(fmt.Sprintf("2606:2800:1111:2222:3333:4444:%x:%x", 0x1000+i, 0x1000+j)))
			want++
		}
		entries = append(entries, e)
	}
	got := 0
	for _, p := range env.encode(msgAdd, entries) {
		if len(p.data) > shareMaxBody+len(shareMagic)+32 {
			t.Errorf("a message of %d bytes", len(p.data))
		}
		b, err := unseal(testKey, p.data)
		if err != nil {
			t.Fatal(err)
		}
		var m shareMsg
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		for _, e := range m.Entries {
			got += len(e.Addrs)
		}
	}
	if got != want {
		t.Errorf("%d addresses sent, want %d", got, want)
	}
}

func TestShareConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, short := write("key", string(testKey)+"\n"), write("short", "abc\n")
	peers := []netip.Addr{netip.MustParseAddr("10.5.0.1")}
	cases := []struct {
		name, group, iface string
		peers              []netip.Addr
		port               uint
		key                string
		ok, on             bool
	}{
		{"off", "", "", nil, 3790, "", true, false},
		{"group", "239.1.2.3", "eth0", nil, 3790, key, true, true},
		{"peers", "", "", peers, 3790, key, true, true},
		{"both", "239.1.2.3", "eth0", peers, 3790, key, true, true},
		{"no key", "239.1.2.3", "eth0", nil, 3790, "", false, false},
		{"short key", "239.1.2.3", "eth0", nil, 3790, short, false, false},
		{"missing key", "", "", peers, 3790, "/does/not/exist", false, false},
		{"no interface", "239.1.2.3", "", nil, 3790, key, false, false},
		{"unicast group", "10.1.2.3", "eth0", nil, 3790, key, false, false},
		{"v6 group", "ff02::1", "eth0", nil, 3790, key, false, false},
		{"port", "", "", peers, 70000, key, false, false},
		{"key alone", "", "", nil, 3790, key, false, false},
	}
	for _, c := range cases {
		got, err := newShareConfig(c.group, c.iface, c.peers, c.port, c.key)
		if (err == nil) != c.ok || err == nil && got.enabled() != c.on {
			t.Errorf("%s: enabled=%v err=%v", c.name, got.enabled(), err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if got, err := newShareConfig("", "", peers, 3790, "key"); err != nil || string(got.key) != string(testKey) {
		t.Errorf("credential: key %q, err %v", got.key, err)
	}
	var l addrList
	for _, bad := range []string{"239.1.1.1", "::1", "host", "0.0.0.0"} {
		if l.Set(bad) == nil {
			t.Errorf("-P %s was accepted", bad)
		}
	}
}

func TestShareDeaf(t *testing.T) {
	t.Parallel()
	one, two := newTestDaemon(t), newTestDaemon(t)
	l := newLink(one, two)
	start := one.now()
	one.share.lastRecv = start
	one.at(start.Add(2 * shareSilence))
	if one.deaf() {
		t.Error("deaf without a group")
	}
	one.share.cfg.group = netip.MustParseAddr("239.1.2.3")
	if !one.deaf() || !strings.Contains(one.logged(), "no other instance heard yet") {
		t.Errorf("not deaf after a long silence, log = %q", one.logged())
	}
	one.at(start.Add(time.Second))
	two.shareTick() // has nothing to share
	l.deliver()
	one.at(start.Add(shareSilence))
	if one.deaf() {
		t.Error("a sign of life from a peer does not count")
	}
	one.at(start.Add(shareSilence + time.Second))
	if !one.deaf() || !strings.Contains(one.logged(), "nothing received for 3m0s") {
		t.Errorf("not deaf after a peer went silent, log = %q", one.logged())
	}
}

func TestShareLogs(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	newLink(env)
	get := func(left int64, name string, ips ...string) string {
		env.logs.Reset()
		env.receive(seal(testKey, body(t, shareMsg{ID: "o", Time: env.now().UnixNano(), Kind: msgAdd,
			Entries: []shareEntry{entry(name, left, ips...)}})), "10.5.0.9")
		return env.logged()
	}
	const ip, www = "93.184.216.34", "www.example.com"
	check := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("log = %q, want %q", got, w)
			}
		}
	}
	check(get(3600, www, ip), "first message from 10.5.0.9", `received "add" with 1 addresses`,
		"(set v4, 1h0m0s) shared by 10.5.0.9: new")
	check(get(3600, www, ip), "was missing from the set, put back")
	env.conn.elems = map[string][]nftables.SetElement{"v4": {{Key: a(ip)}}}
	got := get(3600, www, ip)
	check(got, "shared by 10.5.0.9: already known")
	if strings.Contains(got, "first message") {
		t.Errorf("a known instance is logged as new: %q", got)
	}
	check(get(7200, www, ip), "(set v4, 2h0m0s) shared by 10.5.0.9: extended")
	check(get(3600, "v4only.test", "2606:2800::1"), "no set for this kind of address")

	env.logs.Reset()
	env.share.lastSync = env.now()
	env.shareTick()
	check(env.logged(), `sent "ask" with 0 addresses`)
}

func FuzzReceive(f *testing.F) {
	f.Add([]byte(`{"id":"o","t":1789646400000000000,"k":"add","e":[{"n":"www.example.com","a":["1.2.3.4"],"x":60}]}`))
	f.Add([]byte(`{"k":"ask"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		env := newTestDaemon(t)
		newLink(env)
		env.receive(seal(testKey, b), "peer")
		env.receive(b, "peer")
	})
}
