package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bdns/internal/profile"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// bare runs a command line as it is, with no -home put in.
func (r *rig) bare(args ...string) (string, string, int) {
	r.t.Helper()
	var out, errw bytes.Buffer
	c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
	code := c.run(context.Background(), args)
	return out.String(), errw.String(), code
}

// profile, explain, probe and plan over a zone with a granted name: the
// profile holds the members the records admit (no challenge), their TLS
// keys and authorities, the checker's observe answer and the manifest the
// bindings call for; it is the same document twice; explain names the
// record behind each thing; a probe of a nameserver that answers nothing
// reports each record set; plan shows a change and signs nothing, and asks
// the checker about a new binding.
func TestProfileCommands(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	f := newFaucet(t, r)
	r.fund()
	f.split()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	siteID := [32]byte{0xb3, 0x0c}
	site := hex.EncodeToString(siteID[:])
	r.ok("set", "_bweb.www", "300", "TXT", `"v=bweb1 site=`+site+`"`)
	r.ok("set", "_overlay.www", "300", "TXT", `"v=overlay1 service=ls_example url=https://api.example.com"`)
	set := r.setID(com.origin)

	wA, wB, wC := zonetest.NewParty(t, 0x41), zonetest.NewParty(t, 0x42), zonetest.NewParty(t, 0x43)
	hA, hB, hC := zonetest.NewParty(t, 0x51), zonetest.NewParty(t, 0x52), zonetest.NewParty(t, 0x53)
	keys := [][]byte{wA.ID, wB.ID}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	www := zonerec.Name{"www"}
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		l, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: keys}).Leaf(www, nil)
		if err != nil {
			t.Fatal(err)
		}
		return append(leaves, l)
	}, nil)
	now := uint64(r.now.Unix()) //nolint:gosec // a test clock
	for _, m := range []struct{ w, h zonetest.Party }{{wA, hA}, {wB, hB}, {wC, hC}} {
		f.record(set, memberRec(set, m.w, m.h, www, now+3000), m.w)
	}
	keyA := [32]byte{0xaa, 1}
	f.record(set, &zonerec.Host{Host: hA.ID, Addresses: addrs("127.0.0.2"), Port: 443, Protocols: []string{"h2"}, CA: "ca.example.org",
		Account: "https://ca.example.org/acct/1", Expiry: now + 80000, TLS: [][32]byte{keyA}}, hA)
	f.record(set, &zonerec.Host{Host: hB.ID, Addresses: addrs("127.0.0.3"), Port: 443, Expiry: now + 80000}, hB)
	f.record(set, &zonerec.Host{Host: hC.ID, Addresses: addrs("127.0.0.4"), Port: 443, Expiry: now + 80000}, hC)

	manifest := []byte(`{"metanet":{"overlays":{"ls_example":"https://api.example.com"}}}`)
	fc, checkerURL := newFakeChecker(t, siteID, 8080)
	fc.observe = &render.Observed{State: "ab.0", Manifest: base64.StdEncoding.EncodeToString(manifest), URLs: []render.ObservedURL{
		{Path: "/", Status: 200, ETag: `"e1"`, Headers: map[string]string{"cache-control": "no-cache", "content-type": "text/html"}},
		{Path: "/manifest.json", Status: 200, ETag: `"e2"`, Headers: map[string]string{"content-type": "application/json"}},
	}}
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["members"] = map[string]any{"allow_ranges": []string{"127.0.0.0/8"}, "checker": checkerURL, "challenge_port": 8080}
	})
	asked := len(fc.asked())

	out, errw, code := r.bare("profile", "-config", n.cfg, "-json", "www.example.com")
	if code != 0 {
		t.Fatalf("profile: %d %s%s", code, out, errw)
	}
	var p profile.Profile
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	again, _, _ := r.bare("profile", "-config", n.cfg, "-json", "www.example.com")
	if again != out {
		t.Fatalf("two profiles differ:\n%s\n%s", out, again)
	}
	for _, q := range fc.asked()[asked:] {
		if !strings.HasPrefix(q, render.ObservePath) {
			t.Fatalf("a profile challenged: %s", q)
		}
	}
	dns := map[string]string{}
	for _, s := range p.DNS {
		dns[s.Name+" "+s.Type] = strings.Join(s.Data, " | ")
	}
	if dns["www.example.com A"] != "127.0.0.2 | 127.0.0.3" || !strings.Contains(dns["_bweb.www.example.com TXT"], site) ||
		!strings.Contains(dns["www.example.com CAA"], "ca.example.org") {
		t.Fatalf("dns part %v", dns)
	}
	if p.TLS == nil || len(p.TLS.Servers) != 2 || p.TLS.Servers[0].Address != "127.0.0.2" || len(p.TLS.Servers[0].SHA256) != 1 ||
		p.TLS.Servers[0].SHA256[0] != hex.EncodeToString(keyA[:]) || len(p.TLS.Issuers) != 1 {
		t.Fatalf("tls part %+v", p.TLS)
	}
	if p.HTTP == nil || len(p.HTTP.URLs) != 2 || p.HTTP.ManifestSHA256 == "" || p.Manifest == nil || p.Manifest.Overlays["ls_example"] != "https://api.example.com" {
		t.Fatalf("http %+v manifest %+v", p.HTTP, p.Manifest)
	}
	if text, _, code := r.bare("profile", "-config", n.cfg, "www.example.com"); code != 0 || !strings.Contains(text, "digest   ") {
		t.Fatalf("profile text: %s", text)
	}

	ex, errw, code := r.bare("explain", "-config", n.cfg, "https://www.example.com/")
	if code != 0 {
		t.Fatalf("explain: %s%s", ex, errw)
	}
	for _, want := range []string{"binding", "site " + site, "member    127.0.0.2", "member record ", "tls key   sha256 " + hex.EncodeToString(keyA[:]),
		"authority ca.example.org", "header    cache-control: no-cache", "redirect  none", "refused   1 not-granted"} {
		if !strings.Contains(ex, want) {
			t.Fatalf("explain lacks %q:\n%s", want, ex)
		}
	}

	// A nameserver that is not there: every record set is reported.
	pr, _, code := r.bare("probe", "-config", n.cfg, "-ns", "127.0.0.1:1", "www.example.com")
	if code != exitFailed || !strings.Contains(pr, "dns 127.0.0.1:1 www.example.com A") {
		t.Fatalf("probe: %d\n%s", code, pr)
	}

	// plan: a change is shown, nothing signed; the bound site is asked.
	before := r.ok("show")
	pl, errw, code := r.bare("plan", "-config", n.cfg, "set", "-home", r.home, "www2", "300", "A", "192.0.2.9")
	if code != 0 || !strings.Contains(pl, "+ dns www2.example.com A: ttl 300: 192.0.2.9") || !strings.Contains(pl, "nothing signed") {
		t.Fatalf("plan: %d %s%s", code, pl, errw)
	}
	if !strings.Contains(pl, "check    site www.example.com: ok: site "+site) || !strings.Contains(pl, "check    manifest www.example.com: ok") {
		t.Fatalf("plan checks:\n%s", pl)
	}
	if r.ok("show") != before {
		t.Fatal("plan signed a state")
	}
	if _, _, code := r.bare("plan", "create", "-home", r.home, "-domain", "example.net"); code != exitUsage {
		t.Fatalf("plan create: %d", code)
	}
	pl, _, code = r.bare("plan", "-config", n.cfg, "-json", "bind", "-home", r.home, "shop", hex.EncodeToString(make([]byte, 32)))
	var rep PlanReport
	if code != 0 || json.Unmarshal([]byte(pl), &rep) != nil || len(rep.Protected) != 1 {
		t.Fatalf("plan bind: %d %s", code, pl)
	}
	found := false
	for _, ck := range rep.Checks {
		if ck.Value == "shop.example.com" && strings.Contains(ck.Record, "not known to the checker") {
			found = true
		}
	}
	if !found {
		t.Fatalf("plan bind checks %+v", rep.Checks)
	}

	// A binding that does not parse is a check line, not silence.
	pl, errw, code = r.bare("plan", "-config", n.cfg, "set", "-home", r.home, "_bweb.bad", "300", "TXT", `"v=bweb1 site=zz"`)
	if code != 0 || !strings.Contains(pl, "check    binding bad.example.com: does not parse") {
		t.Fatalf("plan bad binding: %d %s%s", code, pl, errw)
	}

	// explain asks for a path only.
	if _, _, code := r.bare("explain", "-config", n.cfg, "https://www.example.com/a%01b"); code != exitUsage {
		t.Fatalf("explain control character: %d", code)
	}
	if _, _, code := r.bare("probe", "-config", n.cfg, "-path", `/a\b`, "www.example.com"); code != exitUsage {
		t.Fatalf("probe backslash path: %d", code)
	}
}
