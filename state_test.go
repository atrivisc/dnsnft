package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
)

func readState(t *testing.T, path string) stateData {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s stateData
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func writeEntries(t *testing.T, path string, saved time.Time, entries ...stateEntry) {
	t.Helper()
	b, err := json.Marshal(stateData{Saved: saved.Unix(), Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stateAddr(name, ip string, expires time.Time) stateEntry {
	return stateEntry{Name: name, Addr: netip.MustParseAddr(ip), Expires: expires.Unix()}
}

func (e *testEnv) adds() []string {
	var out []string
	for _, op := range e.conn.ops() {
		if strings.HasPrefix(op, "add") {
			out = append(out, op)
		}
	}
	return out
}

func TestStateSurvivesReboot(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	one := newTestDaemon(t)
	start := one.now()
	_, stop := one.startState(path)
	one.handleDNS(reply("www.example.com",
		rr{"@q", typeA, classIN, 300, a("93.184.216.34")},
		rr{"@q", typeAAAA, classIN, 300, a6("2606:2800::1")}))
	stop()

	// everything is gone but the file, and an hour has passed
	two := newTestDaemon(t)
	two.at(start.Add(time.Hour))
	two.startState(path)
	got := strings.Join(two.adds(), "\n")
	for _, want := range []string{"add v4 93.184.216.34=47h5m0s", "add v6 2606:2800::1=47h5m0s"} {
		if !strings.Contains(got, want) {
			t.Errorf("restored %q, want %q in it", got, want)
		}
	}
	for _, v := range two.known {
		if !v.local {
			t.Errorf("%s is no longer repeated to the peers", v.addr)
		}
	}
	// restoring again and again must not give more time
	if s := readState(t, path); len(s.Entries) != 2 || s.Entries[0].Expires != start.Add(48*time.Hour+5*time.Minute).Unix() {
		t.Errorf("the file has %+v after a restore", s.Entries)
	}
}

func TestStateChecksWhatItRestores(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t, func(c *config) { c.block = bogons })
	now := env.now()
	later := now.Add(time.Hour)
	writeEntries(t, path, now.Add(-time.Hour),
		stateAddr("www.example.com", "93.184.216.34", later),
		stateAddr("www.example.com", "93.184.216.35", now.Add(1000*time.Hour)),
		stateAddr("www.example.com", "93.184.216.36", now.Add(-time.Second)),
		stateAddr("www.example.com", "10.0.0.1", later),
		stateAddr("www.gone.test", "93.184.216.37", later),
		stateAddr("v4only.test", "2606:2800::1", later),
		stateEntry{Name: "www.example.com", Expires: later.Unix()})
	env.startState(path)
	want := []string{"add v4 93.184.216.34=1h0m0s,93.184.216.35=72h0m0s"}
	if got := env.adds(); len(got) == 0 || got[0] != want[0] {
		t.Errorf("restored %q, want %q", got, want)
	}
	if len(env.known) != 2 {
		t.Errorf("%d addresses known, want 2", len(env.known))
	}
}

func TestStateClockBehind(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t)
	saved := env.now().Add(24 * time.Hour)
	writeEntries(t, path, saved, stateAddr("www.example.com", "93.184.216.34", saved.Add(time.Hour)))
	env.startState(path)
	if got := env.adds(); len(got) == 0 || got[0] != "add v4 93.184.216.34=1h0m0s" {
		t.Errorf("restored %q, want the hour that was left when it was saved", got)
	}
}

func TestStateKeepsFileUntilRestored(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t)
	writeEntries(t, path, env.now(), stateAddr("www.example.com", "93.184.216.34", env.now().Add(time.Hour)))
	env.conn.flushErr = errors.New("no")
	tick, stop := env.startState(path)
	stop()
	if s := readState(t, path); len(s.Entries) != 1 {
		t.Fatal("the file was overwritten before its addresses were in the sets")
	}
	good := newFakeConn()
	env.nft = good
	tick()
	if !slices.ContainsFunc(good.ops(), func(s string) bool { return strings.HasPrefix(s, "add v4 93.184.216.34") }) {
		t.Errorf("not tried again: %q", good.ops())
	}
}

func TestStateBadFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte("{half"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := newTestDaemon(t)
	env.startState(path)
	if !strings.Contains(env.logged(), "ignoring "+path) {
		t.Errorf("log = %q", env.logged())
	}
	readState(t, path) // replaced by a good one

	env = newTestDaemon(t)
	env.startState(filepath.Join(path, "x", "state"))
	if !strings.Contains(env.logged(), "state: ") {
		t.Error("nothing logged when the file cannot be written")
	}
	env.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")}))
	if len(env.adds()) == 0 {
		t.Error("replies are not served without a state file")
	}
}

func TestStateRepairs(t *testing.T) {
	t.Parallel()
	env := newTestDaemon(t)
	env.conn.elems = map[string][]nftables.SetElement{"v4": {{Key: a("93.184.216.99"), Expires: time.Hour}}}
	env.seed()
	tick, _ := env.startState(filepath.Join(t.TempDir(), "state"))
	env.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")}))
	env.handleDNS(reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.35")}))
	env.handleDNS(reply("v4only.test", rr{"@q", typeA, classIN, 300, a("93.184.216.36")}))

	env.conn.elems["v4"] = []nftables.SetElement{{Key: a("93.184.216.35")}}
	delete(env.domains.names, "v4only.test")
	env.at(env.now().Add(time.Hour))
	env.conn.calls = nil
	tick()
	// not .35, which is there, nor .36, whose name was removed from the list,
	// nor .99, whose name is not known
	if got, want := env.conn.ops(), []string{"add v4 93.184.216.34=47h5m0s", "flush"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ops = %q, want %q", got, want)
	}
}

func TestStateWritesOnlyChanges(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t)
	tick, _ := env.startState(path)
	msg := reply("www.example.com", rr{"@q", typeA, classIN, 300, a("93.184.216.34")})
	start := env.now()
	writes := func(after time.Duration) bool {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		env.at(start.Add(after))
		tick()
		_, err := os.Stat(path)
		return err == nil
	}
	env.handleDNS(msg)
	if writes(10 * time.Second) {
		t.Error("written again within a minute")
	}
	if !writes(time.Minute) {
		t.Error("a new address was not written")
	}
	env.handleDNS(msg)
	if writes(5 * time.Minute) {
		t.Error("written although little changed")
	}
	env.at(start.Add(6 * time.Hour))
	env.handleDNS(msg)
	if !writes(6 * time.Hour) {
		t.Error("a refreshed address was not written")
	}
}

func TestStateLargeSets(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t)
	var entries []stateEntry
	for i := range 1201 {
		entries = append(entries, stateEntry{"www.example.com",
			netip.AddrFrom4([4]byte{93, 1, byte(i >> 8), byte(i)}), env.now().Add(time.Hour).Unix(), true})
	}
	writeEntries(t, path, env.now(), entries...)
	env.startState(path)
	got := 0
	for _, c := range env.conn.calls {
		if len(c.elems) > maxBatch {
			t.Errorf("%d elements in one batch", len(c.elems))
		}
		if c.op == "del" {
			got += len(c.elems)
		}
	}
	if got != len(entries) {
		t.Errorf("%d addresses restored, want %d", got, len(entries))
	}
}

func TestStateDryRun(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "state")
	env := newTestDaemon(t, func(c *config) { c.dryRun = true })
	tick, stop := env.startState(path)
	tick()
	stop()
	if _, err := os.Stat(path); err == nil || len(env.conn.ops()) != 0 {
		t.Error("a dry run wrote something")
	}
}

func TestStatePath(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", "/var/lib/dnsnft:/var/lib/other")
	if got := statePath("state"); got != "/var/lib/dnsnft/state" {
		t.Errorf("bare name: %s", got)
	}
	if got := statePath("/config/x"); got != "/config/x" {
		t.Errorf("path: %s", got)
	}
}
