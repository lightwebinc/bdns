package main

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/testchain"

	"github.com/lightwebinc/bweb/siterec"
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
	out := r.in(hostHome, "host", "-addr", "127.0.0.2", "-port", "8443", "-alpn", "h2,http/1.1", "-ca", "ca.example.org", "-methods", "dns-01")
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

	// The guard: a key file of its own, named on the record set.
	guardFile := filepath.Join(t.TempDir(), "guard.key")
	gm := regexp.MustCompile(`guard (0[23][0-9a-f]{64})`).FindStringSubmatch(r.ok("guard", "new", guardFile))
	if gm == nil {
		t.Fatal("guard new printed no key")
	}
	r.exits(exitUsage, "guard", "new", guardFile)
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
	r.in(hostHome, "challenge", zone, "www", "tok-1")
	if _, errw, code := r.runIn(hostHome, "challenge", zone, "api", "tok-2"); code != exitUsage || !strings.Contains(errw, "no member api") {
		t.Fatalf("a challenge with no member: %d %s", code, errw)
	}

	port := webPort(t)
	srv := &webServer{t: t, addr: net.JoinHostPort("127.0.0.2", strconv.Itoa(port))}
	srv.start()
	s3 := fakeS3(t, "site-bucket")
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["members"] = map[string]any{"allow_ranges": []string{"127.0.0.0/8"}, "last_good_seconds": 0,
			"store":     map[string]any{"endpoint": s3.URL, "access_key": "key", "secret": "secret"},
			"challenge": map[string]any{"port": port, "samples": 3, "first_byte_ms": 5000, "budget_seconds": 10}}
	})
	n.r.Sites = &sites{site: &siterec.Site{Site: siteID, Bucket: "site-bucket", Hosts: []string{"www.example.com"}, Index: "index.html", Public: true}}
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
	out = r.in(hostHome, "keep", "-once")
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
