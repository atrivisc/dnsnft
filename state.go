package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/nftables"
)

const (
	// A crash or a power cut loses at most what was learned in this time.
	stateInterval = time.Minute
	// Elements this close to their end are not put back into a set.
	stateMinLeft = 30 * time.Second
)

// state keeps what is known in a file, so that it outlives the sets. It is
// guarded by daemon.mu.
type state struct {
	path     string
	restored bool // until then the file must not be overwritten
	lastSave time.Time
}

type stateEntry struct {
	Name    string     `json:"name"`
	Addr    netip.Addr `json:"addr"`
	Expires int64      `json:"expires"`
	Local   bool       `json:"local,omitempty"`
}

type stateData struct {
	Saved   int64        `json:"saved"`
	Entries []stateEntry `json:"entries"`
}

// statePath resolves a bare name in the unit's StateDirectory=, if it has one.
func statePath(name string) string {
	dir, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":")
	if dir == "" || strings.Contains(name, "/") {
		return name
	}
	return filepath.Join(dir, name)
}

// entries returns the addresses that still have time left at now, those seen
// here and those from peers. The time that passed since the file was written
// counts, but a clock that is behind must not give an address more time than it
// had then.
func (s stateData) entries(now time.Time) (local, peers []shareEntry) {
	for _, e := range s.Entries {
		left := min(e.Expires-s.Saved, e.Expires-now.Unix())
		if left < 1 {
			continue
		}
		se := shareEntry{Name: e.Name, Addrs: []netip.Addr{e.Addr}, Left: left}
		if e.Local {
			local = append(local, se)
		} else {
			peers = append(peers, se)
		}
	}
	return local, peers
}

// restore puts the addresses from the file into the sets. They pass the same
// checks as those from a peer, so a changed domain list or -X applies.
func (d *daemon) restore() {
	b, err := os.ReadFile(d.state.path)
	if errors.Is(err, fs.ErrNotExist) {
		d.state.restored = true
		return
	}
	if err != nil {
		d.warn("restore", "state: %v", err)
		return
	}
	var data stateData
	if err := json.Unmarshal(b, &data); err != nil {
		d.logf("state: ignoring %s: %v", d.state.path, err)
		d.state.restored = true
		return
	}
	local, peers := data.entries(d.now())
	if !d.accept(local, "from the state file", true) || !d.accept(peers, "from the state file", false) {
		return
	}
	d.state.restored = true
	d.logf("state: %d of %d addresses in %s have time left", len(local)+len(peers), len(data.Entries), d.state.path)
}

// repair puts back what is missing from the sets, after someone flushed a set or
// loaded the table anew.
func (d *daemon) repair() {
	now := d.now()
	missing := map[*nftables.Set][]nftables.SetElement{}
	for _, set := range d.domains.sets() {
		in, err := d.present(set)
		if err != nil {
			d.warn("repair", "state: reading set %s: %v", set.Name, err)
			return
		}
		for k, v := range d.known {
			left := v.expires.Sub(now).Truncate(time.Second)
			if k.set != set.Name || in[k.ip] || left < stateMinLeft {
				continue
			}
			// The domain list may have changed since. Without a name there
			// is no telling whether the address still belongs there.
			dom, _ := d.match(v.name)
			if dom == nil || dom.set4 != set && dom.set6 != set {
				continue
			}
			missing[set] = append(missing[set], nftables.SetElement{Key: []byte(k.ip), Timeout: left})
			d.vlog("%s -> %s (set %s, %s) was missing from the set, put back", v.name, v.addr, set.Name, left)
		}
	}
	if len(missing) == 0 {
		return
	}
	if err := d.writeSets(missing, false); err != nil {
		d.logf("state: updating sets: %v", err)
		d.reconnect()
		return
	}
	for set, elems := range missing {
		d.logf("state: put %d missing addresses back into set %s", len(elems), set.Name)
	}
}

// encodeState returns the contents of the file, or nil if nothing worth writing
// changed since the last time.
func (d *daemon) encodeState(force bool) []byte {
	now := d.now()
	data := stateData{Saved: now.Unix(), Entries: []stateEntry{}}
	changed := force
	for _, v := range d.known {
		if v.name == "" || !v.expires.After(now) {
			continue
		}
		changed = changed || longer(v.saved, v.expires, now)
		data.Entries = append(data.Entries, stateEntry{v.name, v.addr, v.expires.Unix(), v.local})
	}
	if !changed {
		return nil
	}
	b, err := json.MarshalIndent(data, "", " ")
	if err != nil {
		d.logf("state: %v", err)
		return nil
	}
	for _, v := range d.known {
		v.saved = v.expires
	}
	return b
}

// writeState replaces the file in one step: after a crash there is either the
// old or the new one.
func writeState(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// save writes the file. DNS replies are only held up while it is put together,
// not for the disk.
func (d *daemon) save(force bool) {
	d.mu.Lock()
	var b []byte
	now := d.now()
	if d.state.restored && (force || now.Sub(d.state.lastSave) >= stateInterval) {
		if b = d.encodeState(force); b != nil {
			d.state.lastSave = now
		}
	}
	path := d.state.path
	d.mu.Unlock()
	if b == nil {
		return
	}
	if err := writeState(path, b); err != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.warn("save", "state: %v", err)
		for _, v := range d.known {
			v.saved = time.Time{}
		}
	}
}

// startState restores the addresses and returns the work to do on every tick
// and before the daemon stops.
func (d *daemon) startState(name string) (tick, stop func()) {
	if d.cfg.dryRun {
		return func() {}, func() {}
	}
	d.mu.Lock()
	d.state = &state{path: statePath(name)}
	d.restore()
	d.mu.Unlock()
	// A directory that cannot be written should show now, not at a reboot
	d.save(true)

	return func() {
		d.mu.Lock()
		if !d.state.restored {
			d.restore()
		} else {
			d.repair()
		}
		d.mu.Unlock()
		d.save(false)
	}, func() { d.save(true) }
}
