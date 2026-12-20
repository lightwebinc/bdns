package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/homelock"
	"github.com/lightwebinc/bcommon/testchain"
)

// fundIn builds a home's pool as fund does for the rig's home, with depth
// flags for this run.
func (r *rig) fundIn(home string, depths ...string) {
	r.t.Helper()
	out, errw, code := r.runIn(home, "fund", "-no-split")
	m := regexp.MustCompile(`fund address ([mn][1-9A-HJ-NP-Za-km-z]{25,34})`).FindStringSubmatch(out)
	if code != 0 || m == nil {
		r.t.Fatalf("fund: %d %s%s", code, out, errw)
	}
	if _, err := r.chain.Generate(2, m[1]); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.chain.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
		r.t.Fatal(err)
	}
	if out, errw, code = r.runIn(home, append([]string{"fund", "-from", "700", "-wait", "10s"}, depths...)...); code != 0 || !strings.Contains(out, "split ") {
		r.t.Fatalf("fund: %d %s%s", code, out, errw)
	}
}

// in runs a command in another home that must succeed.
func (r *rig) in(home string, args ...string) string {
	r.t.Helper()
	out, errw, code := r.runIn(home, args...)
	if code != 0 {
		r.t.Fatalf("bdns %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errw)
	}
	return out + errw
}

// A command waits for a home another process holds, up to
// lock_wait_seconds, and then says it is in use.
func TestLockWait(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	unlock, err := (&cli{}).lock(context.Background(), r.home, 0)
	if err != nil {
		t.Fatal(err)
	}
	go func(unlock func()) {
		time.Sleep(300 * time.Millisecond)
		unlock()
	}(unlock)
	r.ok("pool")
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["lock_wait_seconds"] = 1
	raw, _ = json.Marshal(cfg)
	if err := os.WriteFile(configPath(r.home), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err = (&cli{}).lock(context.Background(), r.home, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if got := r.exits(exitFailed, "pool"); !strings.Contains(got, "in use") || !strings.Contains(got, "waited 1s") {
		t.Fatalf("a held home: %s", got)
	}
}

// From grant to answer, by the commands alone: the publisher grants a
// writer's key and binds a site; the web host's home, with that key,
// writes its host record, its member and a challenge; the renderer answers
// its address with the records that follow it, and bdns keep renews the
// member and the challenge past their first expiry. A protected change of
// a chain with a guard is refused without the guard, naming the name, and
// signed and rendered with it.
func TestGrantToAnswer(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	set := r.setID(com.origin)
	zone := hex.EncodeToString(set[:])

	// The web host's home: its publisher key is the writer.
	hostHome := filepath.Join(t.TempDir(), "host")
	r.init(hostHome)
	r.fundIn(hostHome, "-attach", "16", "-host", "4")
	out := r.in(hostHome, "host", "-addr", "127.0.0.2", "-port", "8443", "-alpn", "h2,http/1.1", "-ca", "ca.example.org", "-methods", "dns-01",
		"-tls", strings.Repeat("ab", 32))
	m := regexp.MustCompile(`writer   (0[23][0-9a-f]{64})`).FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, "no member of this home names this host yet") {
		t.Fatalf("host: %s", out)
	}
	writer := m[1]

	// The publisher grants the writer and binds the site; an advert name
	// says what it is.
	siteID := [32]byte{0xb3, 0x0d}
	site := hex.EncodeToString(siteID[:])
	if out := r.ok("grant", "www", writer); !strings.Contains(out, "www.example.com: grant to 1 key(s)") {
		t.Fatalf("grant: %s", out)
	}
	r.ok("bind", "www", site)
	if out := r.ok("advert", "shop"); !strings.Contains(out, "the unprotected mode") || !strings.Contains(out, "_bweb.shop.example.com") {
		t.Fatalf("advert printed no warning:\n%s", out)
	}
	r.exits(exitUsage, "grant", "www", "02zz")

	// A grant through a borg organization [hall, origin]: with no key, then
	// with one; the organization is taken off by its origin, and the rule
	// goes with the last. A version 1 organization key is not an origin.
	orgKey, hall := strings.Repeat("5a", 36), "example_hall_vkqzmtrwxp"
	if out := r.ok("grant", "-org", orgKey, "-hall", hall, "team"); !strings.Contains(out, "team.example.com: grant to 0 key(s) and to the writers the organization ["+hall+", "+orgKey+"] grants") {
		t.Fatalf("grant -org: %s", out)
	}
	if out := r.ok("grant", "team", writer); !strings.Contains(out, "grant to 1 key(s) and to the writers the organization") {
		t.Fatalf("grant a key beside the organization: %s", out)
	}
	r.exits(exitUsage, "grant", "-org", orgKey, "team")
	r.exits(exitUsage, "grant", "-org", orgKey, "-hall", "Example_hall", "team")
	r.exits(exitUsage, "grant", "-org", writer, "-hall", hall, "team")
	r.exits(exitFailed, "grant", "-drop", "-org", strings.Repeat("6b", 36), "team")
	if out := r.ok("grant", "-drop", "-org", orgKey, "team"); !strings.Contains(out, "team.example.com: grant to 1 key(s)") || strings.Contains(out, "organization") {
		t.Fatalf("grant -drop -org: %s", out)
	}
	if out := r.ok("grant", "-drop", "team", writer); !strings.Contains(out, "no key or organization is left") {
		t.Fatalf("grant -drop the last key: %s", out)
	}

	// The guard: a key file of its own, named on the record set.
	guardFile := filepath.Join(t.TempDir(), "guard.key")
	gm := regexp.MustCompile(`guard (0[23][0-9a-f]{64})`).FindStringSubmatch(r.ok("guard", "new", guardFile))
	if gm == nil {
		t.Fatal("guard new printed no key")
	}
	r.exits(exitUsage, "guard", "new", guardFile)
	// A guard is named only from a key that signs: never a bare public
	// key, never through a symbolic link.
	if got := r.exits(exitUsage, "guard", "set", gm[1]); !strings.Contains(got, "not a bare public key") {
		t.Fatalf("a bare key: %s", got)
	}
	link := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(guardFile, link); err != nil {
		t.Fatal(err)
	}
	if got := r.exits(exitUsage, "guard", "set", link); !strings.Contains(got, "not a regular file") {
		t.Fatalf("a symbolic link: %s", got)
	}
	r.ok("guard", "set", guardFile)
	var shown struct{ Guard string }
	if err := json.Unmarshal([]byte(r.ok("show", "-zone", zone, "-json")), &shown); err != nil || shown.Guard != gm[1] {
		t.Fatalf("show names guard %q, want %s (%v)", shown.Guard, gm[1], err)
	}
	// Without the guard each protected change is refused, by name, and
	// nothing is signed; a change of an unprotected name needs none.
	for _, c := range []struct {
		args []string
		name string
	}{
		{[]string{"bind", "www", strings.Repeat("ab", 32)}, "_bweb.www.example.com TXT"},
		{[]string{"grant", "-drop", "www"}, "www.example.com member rule"},
		{[]string{"set", "@", "300", "CAA", `0 issue "ca.example.org"`}, "example.com CAA"},
		{[]string{"guard", "drop"}, "the guard itself"},
	} {
		got := r.exits(exitCheck, c.args...)
		if !strings.Contains(got, c.name) || !strings.Contains(got, "nothing was signed") {
			t.Fatalf("bdns %s: the refusal does not name %q:\n%s", strings.Join(c.args, " "), c.name, got)
		}
	}
	r.ok("set", "api", "300", "A", "192.0.2.9")
	// A member rule beside fixed addresses is refused, naming them.
	if got := r.exits(exitUsage, "grant", "-guard", guardFile, "api", writer); !strings.Contains(got, "api.example.com has A records") {
		t.Fatalf("a grant beside A: %s", got)
	}
	// A key file that is not the guard is refused too.
	other := filepath.Join(t.TempDir(), "other.key")
	r.ok("guard", "new", other)
	if got := r.exits(exitCheck, "set", "-guard", other, "@", "300", "CAA", `0 issue "ca.example.org"`); !strings.Contains(got, "the guard of record set") {
		t.Fatalf("another key: %s", got)
	}
	// With it, the change is signed by both, and every node renders it.
	if out := r.ok("set", "-guard", guardFile, "@", "300", "CAA", `0 issue "ca.example.org"`); !strings.Contains(out, "token") {
		t.Fatalf("set -guard: %s", out)
	}
	// The state after it carries no signature of its own: none is needed.
	r.ok("set", "mail", "300", "A", "192.0.2.25")

	// The web host's member, then its host record, then a challenge.
	out = r.in(hostHome, "member", zone, "www")
	if !strings.Contains(out, "member www on "+zone[:12]) || !strings.Contains(out, "host record on "+zone[:12]) {
		t.Fatalf("member: %s", out)
	}
	// Run again, a live member that is not due is not written again.
	if out := r.in(hostHome, "member", zone, "www"); !strings.Contains(out, "not written again") || strings.Contains(out, "admitted") {
		t.Fatalf("member again: %s", out)
	}
	r.in(hostHome, "challenge", zone, "www", "tok-1")
	// A finding no host took is kept, and keep sends it; once taken it is
	// forgotten.
	r.eng.setDown(true)
	if _, _, code := r.runIn(hostHome, "finding", zone, "www", writer); code != exitHosts {
		t.Fatalf("a finding with the host down: exit %d", code)
	}
	if st, _ := os.ReadFile(filepath.Join(hostHome, "state.json")); !strings.Contains(string(st), `"kind": "finding"`) {
		t.Fatal("a finding no host took is not kept")
	}
	r.eng.setDown(false)
	if out := r.in(hostHome, "keep", "-once"); !strings.Contains(out, "finding www on "+zone[:12]) {
		t.Fatalf("keep did not send the finding: %s", out)
	}
	if st, _ := os.ReadFile(filepath.Join(hostHome, "state.json")); strings.Contains(string(st), `"kind": "finding"`) {
		t.Fatal("a finding a host took is still kept")
	}
	if _, errw, code := r.runIn(hostHome, "challenge", zone, "api", "tok-2"); code != exitUsage || !strings.Contains(errw, "no member api") {
		t.Fatalf("a challenge with no member: %d %s", code, errw)
	}

	_, checkerURL := newFakeChecker(t, siteID, 8080)
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["members"] = map[string]any{"allow_ranges": []string{"127.0.0.0/8"}, "last_good_seconds": 0,
			"checker": checkerURL, "challenge_port": 8080}
	})
	check := func(when string) {
		t.Helper()
		if not := n.pass(); len(not) != 0 {
			t.Fatalf("%s: not rendered: %v\n%v", when, not, n.logs.lines())
		}
		file := n.zone("example.com")
		for _, want := range []string{
			"www 60 IN A 127.0.0.2\n",
			`www 60 IN CAA 0 issue "ca.example.org; validationmethods=dns-01"` + "\n",
			`www 60 IN HTTPS 1 . alpn="h2,http/1.1" port="8443" ipv4hint="127.0.0.2"` + "\n",
			`_acme-challenge.www 60 IN TXT "tok-1"` + "\n",
			`_bweb.www 300 IN TXT "v=bweb1 site=` + site + `"` + "\n",
			`@ 300 IN CAA 0 issue "ca.example.org"` + "\n",
			"api 300 IN A 192.0.2.9\n",
			"mail 300 IN A 192.0.2.25\n",
		} {
			if !strings.Contains(file, want) {
				t.Fatalf("%s: the zone file lacks %q:\n%s\n%v", when, want, file, n.logs.lines())
			}
		}
	}
	check("written")

	// bdns keep writes the member and the challenge again before they
	// lapse, and leaves the host record, which has a day.
	r.now = r.now.Add(35 * time.Minute)
	// An ACME hook's challenge, run while keep sends, takes the home: keep
	// holds no lock over its sends.
	var during string
	testSend = func() {
		if during != "" {
			return
		}
		during = "running"
		during = r.in(hostHome, "challenge", zone, "www", "tok-1", "tok-2")
	}
	out = r.in(hostHome, "keep", "-once")
	testSend = nil
	if !strings.Contains(during, "challenge www on "+zone[:12]) {
		t.Fatalf("a challenge during a keep pass: %q", during)
	}
	if !strings.Contains(out, "member www on "+zone[:12]+": written again") || !strings.Contains(out, "challenge www on "+zone[:12]+": written again") ||
		strings.Contains(out, "host record on "+zone[:12]+": written again") {
		t.Fatalf("keep: %s", out)
	}
	if out := r.in(hostHome, "keep", "-once"); strings.Contains(out, "written again") {
		t.Fatalf("keep wrote again what is not due: %s", out)
	}
	r.now = r.now.Add(30 * time.Minute)
	r.in(hostHome, "keep", "-once")
	check("past the first member's expiry")

	// A member that is no longer renewed lapses, and the name answers no
	// member and forbids issuance.
	r.in(hostHome, "member", "-drop", zone, "www")
	r.now = r.now.Add(61 * time.Minute)
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v", not)
	}
	if file := n.zone("example.com"); strings.Contains(file, "www 60 IN A") || !strings.Contains(file, `www 60 IN CAA 0 issue ";"`+"\n") {
		t.Fatalf("a lapsed member is answered:\n%s", file)
	}
	st, err := os.ReadFile(filepath.Join(hostHome, "state.json"))
	if err != nil || strings.Contains(string(st), `"kind": "member"`) {
		t.Fatalf("the dropped member is still kept: %v", err)
	}
}

// A home leased to another host is refused, naming that host and
// -take-lease; -take-lease moves the lease here; a lease taken under
// -host-id is that identity's alone, and BDNS_HOST_ID gives the default.
func TestHomeLease(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	other := `{"v":1,"host":"other.example","since":"2026-01-01T00:00:00Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(r.home, homelock.LeaseFile), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := r.exits(exitUsage, "pool"); !strings.Contains(got, `leased to the host "other.example"`) || !strings.Contains(got, "-take-lease") {
		t.Fatalf("another host's lease: %s", got)
	}
	if got := r.exits(exitUsage, "keep", "-interval", "1ms"); !strings.Contains(got, "-take-lease") {
		t.Fatalf("keep on another host's lease: %s", got)
	}
	r.ok("pool", "-take-lease")
	if l, err := homelock.ReadLease(r.home); err != nil || l.Host == "other.example" {
		t.Fatalf("lease after -take-lease: %+v %v", l, err)
	}
	r.ok("pool")

	r.ok("pool", "-take-lease", "-host-id", "instance-a")
	r.ok("pool", "-host-id", "instance-a")
	if got := r.exits(exitUsage, "pool"); !strings.Contains(got, "-take-lease") {
		t.Fatalf("no host id on a host-id lease: %s", got)
	}
	if got := r.exits(exitUsage, "pool", "-host-id", "instance-b"); !strings.Contains(got, "-take-lease") {
		t.Fatalf("another host id: %s", got)
	}
	t.Setenv("BDNS_HOST_ID", "instance-a")
	r.ok("pool")
}

// A command waiting for a home another process holds stops waiting when
// its context ends (a shutdown), well before lock_wait_seconds.
func TestLockWaitEndsWithContext(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	unlock, err := (&cli{}).lock(context.Background(), r.home, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var out, errw bytes.Buffer
	c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
	start := time.Now()
	code := c.run(ctx, []string{"pool", "-home", r.home})
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the wait ran %s after the context ended", took)
	}
	if code == 0 || !strings.Contains(errw.String(), "context canceled") {
		t.Fatalf("exit %d: %s%s", code, out.String(), errw.String())
	}
}
