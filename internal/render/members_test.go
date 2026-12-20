package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// The public-address rule itself: every refused range, in both families, and an
// allowed range that lets one through.
func TestPublic(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1": true, "10.1.2.3": true,
		"127.0.0.1": false, "::1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.0.1": false, "fc00::1": false,
		"169.254.1.1": false, "fe80::1": false, "224.0.0.1": false, "ff02::1": false, "0.0.0.0": false, "::": false,
		"192.0.2.1": false, "198.51.100.1": false, "203.0.113.1": false, "2001:db8::1": false, "3fff::1": false,
		"100.64.0.1": false, "192.0.0.1": false, "198.18.0.1": false, "240.0.0.1": false, "255.255.255.255": false,
		"64:ff9b::808:808": false, "0.1.2.3": false,
	} {
		ok, allowed := Public(netip.MustParseAddr(addr), allow)
		if ok != want || allowed != (addr == "10.1.2.3") {
			t.Errorf("%s: %v %v, want %v", addr, ok, allowed, want)
		}
	}
}

func txtLeaf(t *testing.T, name string, texts ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, "300", "TXT", texts, "")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The binding is read from _bweb.<name>; none, a malformed one, or two
// sites are no binding.
func TestBinding(t *testing.T) {
	site := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	www := zonerec.Name{"www"}
	if id, ok := siteBinding([]*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+site+`"`)}, www); !ok || id[0] != 0xab {
		t.Fatalf("a binding: %x %v", id, ok)
	}
	if _, ok := siteBinding([]*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 " "site=`+site+`"`)}, www); !ok {
		t.Fatal("a binding in two strings")
	}
	for _, leaves := range [][]*zonerec.Leaf{
		nil,
		{txtLeaf(t, "_bweb.api", `"v=bweb1 site=`+site+`"`)},
		{txtLeaf(t, "_bweb.www", `"v=bweb2 site=`+site+`"`)},
		{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+site+`"`, `"v=bweb1 site=`+other+`"`)},
	} {
		if _, ok := siteBinding(leaves, www); ok {
			t.Fatalf("a binding from %v", leaves)
		}
	}
}

// The checker client: the question it sends, its token, and what each
// status means.
func TestChecker(t *testing.T) {
	site := [32]byte{0xab}
	status := http.StatusOK
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Path+"?"+r.URL.RawQuery+" "+r.Header.Get("Authorization"))
		if status != http.StatusOK {
			http.Error(w, "busy", status)
			return
		}
		_ = json.NewEncoder(w).Encode(CheckAnswer{Site: r.URL.Query().Get("site"), Servers: []Verdict{{Address: "192.0.2.10", Port: 80, URL: "http://192.0.2.10:80", Pass: true, Samples: 3, Passed: 3}}})
	}))
	defer srv.Close()
	c := &checker{base: srv.URL, token: "tok", client: srv.Client()}
	a, err := c.check(context.Background(), site, "www.example.com", []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::1")}, 80, true, nil)
	if err != nil || len(a.Servers) != 1 || !a.Servers[0].Pass {
		t.Fatalf("%v %+v", err, a)
	}
	hexSite := "ab" + strings.Repeat("00", 31)
	if want := "/v1/check?addr=192.0.2.10&addr=2001%3Adb8%3A%3A1&fresh=1&name=www.example.com&port=80&site=" + hexSite + " Bearer tok"; got[0] != want {
		t.Fatalf("asked %s\nwant  %s", got[0], want)
	}
	if _, err := c.advertised(context.Background(), site, false); err != nil || got[1] != "/v1/advertised?site="+hexSite+" Bearer tok" {
		t.Fatalf("%v %s", err, got[1])
	}
	for st, want := range map[int]error{http.StatusServiceUnavailable: ErrUnjudged, http.StatusNotFound: ErrUnknownSite} {
		status = st
		if _, err := c.check(context.Background(), site, "www.example.com", nil, 80, false, nil); !errors.Is(err, want) {
			t.Fatalf("%d: %v", st, err)
		}
	}
	status = http.StatusBadRequest
	if _, err := c.check(context.Background(), site, "www.example.com", nil, 80, false, nil); err == nil || errors.Is(err, ErrUnjudged) {
		t.Fatalf("400: %v", err)
	}
	srv.Close()
	if _, err := c.check(context.Background(), site, "www.example.com", nil, 80, false, nil); !errors.Is(err, ErrUnjudged) {
		t.Fatalf("no checker: %v", err)
	}
}

// The members block docs/render.md shows is a configuration this version
// reads, its token file aside.
func TestDocumentedMembers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "render.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```json\n(\\{\n  \"members\".*?)```").FindSubmatch(raw)
	if m == nil {
		t.Fatal("docs/render.md has no members block")
	}
	var c struct {
		Members MembersConfig `json:"members"`
	}
	dec := json.NewDecoder(bytes.NewReader(m[1]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	c.Members.CheckerTokenFile = ""
	if err := c.Members.check(); err != nil || c.Members.TTLSeconds != 60 || c.Members.FreshRecheck == nil || !*c.Members.FreshRecheck || c.Members.ChallengePort != 80 || c.Members.Checker == "" {
		t.Fatalf("%v %+v", err, c.Members)
	}
}

// The members block's defaults and bounds.
func TestMembersConfig(t *testing.T) {
	var m MembersConfig
	if err := m.check(); err != nil || m.TTLSeconds != 60 || *m.LastGoodSeconds != 600 || m.ChallengePort != 80 || m.CheckerTimeoutSeconds != 30 {
		t.Fatalf("defaults: %v %+v", err, m)
	}
	zero := 0
	for _, bad := range []MembersConfig{
		{TTLSeconds: 61}, {AllowRanges: []string{"10.0.0.1"}}, {ChallengePort: 70000},
		{Checker: "http://192.0.2.1:9180"}, {Checker: "http://127.0.0.1"}, {Checker: "http://localhost:9180"},
		{Checker: "http://127.0.0.1:9180/x"}, {CheckerTokenFile: "/nonexistent"}, {Checker: "http://127.0.0.1:9180", CheckerTokenFile: "/nonexistent"},
	} {
		if err := bad.check(); err == nil {
			t.Fatalf("%+v passed", bad)
		}
	}
	ok := MembersConfig{LastGoodSeconds: &zero, AllowRanges: []string{"10.0.0.0/8"}, Checker: "http://[::1]:9180"}
	if err := ok.check(); err != nil || *ok.LastGoodSeconds != 0 || len(ok.allow) != 1 {
		t.Fatalf("%v %+v", err, ok)
	}
	// A checker URL carries no userinfo, query or fragment.
	for _, u := range []string{"http://user:pw@127.0.0.1:9180", "http://user@127.0.0.1:9180", "http://127.0.0.1:9180?t=1",
		"http://127.0.0.1:9180/?", "http://127.0.0.1:9180#x", "http://127.0.0.1:9180/#"} {
		if err := (&MembersConfig{Checker: u}).check(); err == nil {
			t.Fatalf("%s passed", u)
		}
	}
	// A token file only its owner can read.
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mc := MembersConfig{Checker: "http://127.0.0.1:9180", CheckerTokenFile: tok}
	if err := mc.check(); err != nil || mc.token != "tok" {
		t.Fatalf("0600: %v %q", err, mc.token)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		if err := os.Chmod(tok, mode); err != nil {
			t.Fatal(err)
		}
		if err := (&MembersConfig{Checker: "http://127.0.0.1:9180", CheckerTokenFile: tok}).check(); err == nil {
			t.Fatalf("%04o passed", mode)
		}
	}
}

// A question of more than 16 addresses is asked in requests of at most 16
// and the answers merged, each verdict stamped when its answer arrived; a
// request the checker cannot judge leaves its addresses without a verdict.
func TestCheckerSplits(t *testing.T) {
	site := [32]byte{0xab}
	var asked [][]string
	busy := -1 // the request answered 503
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addrs := r.URL.Query()["addr"]
		asked = append(asked, addrs)
		if len(asked)-1 == busy {
			http.Error(w, `{"error": "busy"}`, http.StatusServiceUnavailable)
			return
		}
		a := CheckAnswer{Site: r.URL.Query().Get("site")}
		for _, s := range addrs {
			a.Servers = append(a.Servers, Verdict{Address: s, Port: 80, Pass: true})
		}
		_ = json.NewEncoder(w).Encode(a)
	}))
	defer srv.Close()
	clock := time.Unix(1000, 0)
	c := &checker{base: srv.URL, client: srv.Client(), now: func() time.Time { clock = clock.Add(time.Second); return clock }}
	var addrs []netip.Addr
	for i := range 20 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	a, err := c.check(context.Background(), site, "www.example.com", addrs, 80, false, nil)
	if err != nil || len(asked) != 2 || len(asked[0]) != 16 || len(asked[1]) != 4 || len(a.Servers) != 20 {
		t.Fatalf("%v: asked %v, %d verdicts", err, asked, len(a.Servers))
	}
	if !a.Servers[0].received.Equal(time.Unix(1001, 0)) || !a.Servers[19].received.Equal(time.Unix(1002, 0)) {
		t.Fatalf("stamped %v and %v", a.Servers[0].received, a.Servers[19].received)
	}
	asked, busy = nil, 1
	a, err = c.check(context.Background(), site, "www.example.com", addrs, 80, false, nil)
	if !errors.Is(err, ErrUnjudged) || a == nil || len(a.Servers) != 16 {
		t.Fatalf("one request busy: %v %+v", err, a)
	}
	asked, busy = nil, 0
	if a, err = c.check(context.Background(), site, "www.example.com", addrs[:3], 80, false, nil); !errors.Is(err, ErrUnjudged) || a != nil {
		t.Fatalf("all busy: %v %+v", err, a)
	}
}

// A grant name of 20 members asks the checker in two requests and answers
// every member that passed; a host record's IPv4-mapped address is its IPv4
// address, asked about once; an entry marked unjudged is not a failure,
// and keeps the last verdict. An advert name's servers are one for each
// URL and unmapped address.
func TestMemberNameChecker(t *testing.T) {
	site := [32]byte{0xef}
	hexSite := fmt.Sprintf("%x", site)
	var asked [][]string
	unjudged := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := CheckAnswer{Site: r.URL.Query().Get("site")}
		if r.URL.Path == AdvertisedPath {
			for _, s := range []string{"198.51.100.200", "::ffff:198.51.100.200", "198.51.100.200", "198.51.100.201"} {
				a.Servers = append(a.Servers, Verdict{Address: s, Port: 443, URL: "https://www.example.com", Pass: true})
			}
			a.Servers = append(a.Servers, Verdict{Address: "198.51.100.200", Port: 443, URL: "https://b.example.com", Pass: true})
			_ = json.NewEncoder(w).Encode(a)
			return
		}
		addrs := r.URL.Query()["addr"]
		asked = append(asked, addrs)
		for _, s := range addrs {
			// The checker answers addresses normalized: an IPv6 one in a
			// spelling of its own, to be matched parsed.
			out := s
			if s == "2001:db8::1" {
				out = "2001:0db8::0001"
			}
			a.Servers = append(a.Servers, Verdict{Address: out, Port: 80, Pass: !unjudged[s], Unjudged: unjudged[s], Reason: map[bool]string{true: "store busy"}[unjudged[s]]})
		}
		_ = json.NewEncoder(w).Encode(a)
	}))
	defer srv.Close()
	clock := time.Unix(10000, 0)
	cfg := &Config{Members: MembersConfig{Checker: srv.URL, AllowRanges: []string{"198.51.100.0/24", "2001:db8::/32"}}}
	if err := cfg.Members.check(); err != nil {
		t.Fatal(err)
	}
	r := &Renderer{cfg: cfg, health: map[string]health{}, logged: map[string]string{}, Now: func() time.Time { return clock }}
	r.checker = newChecker(&cfg.Members, func() time.Time { return r.Now() })
	www := zonerec.Name{"www"}
	answer := []*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+hexSite+`"`)}
	recs := &records{hosts: map[string]*zonerec.Host{}}
	mr := &zonerec.MemberRule{Rule: zonerec.RuleGrant}
	for i := range 20 {
		writer, host := []byte{0x02, byte(i)}, []byte{0x03, byte(i)}
		mr.Keys = append(mr.Keys, writer)
		recs.members = append(recs.members, &zonerec.Kept{Names: host,
			Attached: &zonerec.Attached{Kind: zonerec.KindMember, Writer: writer, Name: www, Expiry: 1 << 40}})
		addrs := [][]byte{{198, 51, 100, byte(i + 1)}}
		if i == 0 {
			// IPv4-mapped twice over, and an IPv6 address.
			addrs = append(addrs, netip.MustParseAddr("::ffff:198.51.100.1").AsSlice(), netip.MustParseAddr("2001:db8::1").AsSlice())
		}
		recs.hosts[string(host)] = &zonerec.Host{Host: host, Addresses: addrs, Port: 443}
	}
	st := &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}}
	grant := func() *nameOutcome {
		return r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: www, mr: mr}, false, map[string]bool{}, map[string]bool{}, clock)
	}
	o := grant()
	if len(asked) != 2 || len(asked[0]) != 16 || len(asked[1]) != 5 {
		t.Fatalf("asked %d requests: %v", len(asked), asked)
	}
	if o.admitted != 20 || len(o.answered) != 21 || len(o.refused) != 0 {
		t.Fatalf("admitted %d, answered %d, refused %v", o.admitted, len(o.answered), o.refused)
	}
	for _, sv := range o.answered {
		if h, _ := r.healthOf(sv.healthKey(site)); !h.at.Equal(clock) {
			t.Fatalf("%s stamped %v", sv.addr, h.at)
		}
	}
	// A lifetime on, one address cannot be judged: it keeps its pass.
	asked, unjudged["198.51.100.5"] = nil, true
	clock = clock.Add(61 * time.Second)
	if o = grant(); len(asked) != 2 || len(o.answered) != 21 || o.refused[RefusedChallenge] != 0 {
		t.Fatalf("unjudged: asked %d, answered %d, refused %v", len(asked), len(o.answered), o.refused)
	}
	// Three lifetimes on, unjudged throughout, it is no longer answered,
	// and not as a failure.
	for range 3 {
		clock = clock.Add(61 * time.Second)
		o = grant()
	}
	if len(o.answered) != 20 || o.refused[RefusedUnjudged] != 1 || o.refused[RefusedChallenge] != 0 {
		t.Fatalf("past the bound: answered %d, refused %v", len(o.answered), o.refused)
	}

	// An advert name: www's URL at one address listed three times, two of
	// them mapped, and at a second address; another URL at the first.
	adv := &zonerec.MemberRule{Rule: zonerec.RuleAdvert}
	o = r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: www, mr: adv}, false, map[string]bool{}, map[string]bool{}, clock)
	if len(o.answered) != 3 || o.admitted != 2 {
		t.Fatalf("advert: answered %d, admitted %d", len(o.answered), o.admitted)
	}

	// The operator's refusal list (the web node's format): a site: entry
	// for the bound site, its h: form, or a host: entry for the name, and
	// the name answers no member, under either rule, and asks no checker.
	for _, line := range []string{"site:" + hexSite, Hashed("site", hexSite), "host:WWW.example.com.", Hashed("host", "www.example.com")} {
		path := filepath.Join(t.TempDir(), "deny.txt")
		if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		if r.refuse, err = OpenRefusals(path); err != nil {
			t.Fatal(err)
		}
		asked = nil
		for _, ru := range []rule{{name: www, mr: mr}, {name: www, mr: adv}} {
			o = r.memberName(context.Background(), "example.com", st, recs, answer, ru, false, map[string]bool{}, map[string]bool{}, clock)
			if len(o.answered) != 0 || o.refused[RefusedDenied] == 0 || len(asked) != 0 {
				t.Fatalf("%s: answered %d, refused %v, asked %d", line, len(o.answered), o.refused, len(asked))
			}
		}
	}
	// Another site, or another name, refuses nothing here.
	path := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(path, []byte("site:"+strings.Repeat("00", 32)+"\nhost:shop.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.refuse, err = OpenRefusals(path); err != nil {
		t.Fatal(err)
	}
	if o = grant(); o.refused[RefusedDenied] != 0 || len(o.answered) == 0 {
		t.Fatalf("an unrelated entry refused: %v", o.refused)
	}
}

// fresh_recheck: a server whose verdict is half a lifetime old is asked
// fresh, once a half lifetime at most however long the checker leaves it
// unjudged; freshness is each address's own, so a new server asked in the
// same pass is asked plain, in a request of its own.
func TestFreshRecheck(t *testing.T) {
	site := [32]byte{0xf1}
	hexSite := fmt.Sprintf("%x", site)
	type ask struct {
		addrs string
		fresh bool
	}
	var asks []ask
	unjudged := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asks = append(asks, ask{strings.Join(q["addr"], " "), q.Get("fresh") == "1"})
		a := CheckAnswer{Site: q.Get("site")}
		for _, s := range q["addr"] {
			a.Servers = append(a.Servers, Verdict{Address: s, Port: 80, Pass: !unjudged[s], Unjudged: unjudged[s]})
		}
		_ = json.NewEncoder(w).Encode(a)
	}))
	defer srv.Close()
	clock := time.Unix(10000, 0)
	cfg := &Config{Members: MembersConfig{Checker: srv.URL, AllowRanges: []string{"198.51.100.0/24"}}}
	if err := cfg.Members.check(); err != nil {
		t.Fatal(err)
	}
	r := &Renderer{cfg: cfg, health: map[string]health{}, logged: map[string]string{}, Now: func() time.Time { return clock }}
	r.checker = newChecker(&cfg.Members, func() time.Time { return r.Now() })
	www := zonerec.Name{"www"}
	answer := []*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+hexSite+`"`)}
	recs := &records{hosts: map[string]*zonerec.Host{}}
	mr := &zonerec.MemberRule{Rule: zonerec.RuleGrant}
	add := func(i byte) {
		writer, host := []byte{0x02, i}, []byte{0x03, i}
		mr.Keys = append(mr.Keys, writer)
		recs.members = append(recs.members, &zonerec.Kept{Names: host,
			Attached: &zonerec.Attached{Kind: zonerec.KindMember, Writer: writer, Name: www, Expiry: 1 << 40}})
		recs.hosts[string(host)] = &zonerec.Host{Host: host, Addresses: [][]byte{{198, 51, 100, i}}, Port: 443}
	}
	add(1)
	add(2)
	st := &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}}
	pass := func(at time.Duration) []ask {
		clock = time.Unix(10000, 0).Add(at)
		asks = nil
		r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: www, mr: mr}, false, map[string]bool{}, map[string]bool{}, clock)
		return asks
	}
	if got := pass(0); len(got) != 1 || got[0] != (ask{"198.51.100.1 198.51.100.2", false}) {
		t.Fatalf("first pass: %v", got)
	}
	// .1 is left unjudged from now on; .3 is a new server.
	unjudged["198.51.100.1"] = true
	add(3)
	got := pass(31 * time.Second)
	if len(got) != 2 || got[0] != (ask{"198.51.100.3", false}) || got[1] != (ask{"198.51.100.1 198.51.100.2", true}) {
		t.Fatalf("half a lifetime on, a stale pair and a new server: %v", got)
	}
	// .1 stays stale at every pass; it is asked, and not fresh, until a
	// half lifetime after its fresh ask.
	for _, at := range []time.Duration{33, 45, 60} {
		if got := pass(at * time.Second); len(got) != 1 || got[0] != (ask{"198.51.100.1", false}) {
			t.Fatalf("at %d s: %v", at, got)
		}
	}
	if got := pass(61 * time.Second); len(got) != 1 || got[0] != (ask{"198.51.100.1 198.51.100.2 198.51.100.3", true}) {
		t.Fatalf("a half lifetime after the fresh ask: %v", got)
	}
}

// judged: an entry marked unjudged keeps the last verdict; verdicts on one
// address that disagree fail; ones that agree count once; an address is
// matched parsed, an IPv4-mapped or uncanonical spelling included; and a
// verdict counts from when its answer arrived.
func TestJudged(t *testing.T) {
	r := &Renderer{health: map[string]health{}, logged: map[string]string{}, Now: func() time.Time { return time.Unix(5000, 0) }}
	var lines []string
	r.Logf = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	site := [32]byte{0xcd}
	sv := func(s string) *server {
		a := netip.MustParseAddr(s)
		return &server{member: []byte(s), addr: a, url: "http://" + netip.AddrPortFrom(a, 80).String()}
	}
	keep, bad, dup, mapped, v6, fresh := sv("198.51.100.1"), sv("198.51.100.2"), sv("198.51.100.3"), sv("198.51.100.4"), sv("2001:db8::5"), sv("198.51.100.6")
	servers := []*server{keep, bad, dup, mapped, v6, fresh}
	old := time.Unix(100, 0)
	r.setHealth(keep.healthKey(site), health{ok: true, at: old})
	at := time.Unix(4000, 0)
	v := func(addr string, pass, unjudged bool) Verdict {
		return Verdict{Address: addr, Port: 80, Pass: pass, Unjudged: unjudged, Reason: "a \"quoted\"\nreason", received: at}
	}
	a := &CheckAnswer{Servers: []Verdict{
		v("198.51.100.1", false, true),
		v("198.51.100.2", true, false), v("198.51.100.2", false, false),
		v("198.51.100.3", true, false), v("198.51.100.3", true, false),
		v("::ffff:198.51.100.4", true, false),
		v("2001:0db8:0:0::5", true, false),
		v("198.51.100.6", true, false),
		v("198.51.100.99", true, false), // not asked about
	}}
	got := r.judged("example.com", site, a, nil, 0, servers, func(v Verdict) (verdictKey, bool) {
		addr, err := netip.ParseAddr(v.Address)
		return verdictKey{addr: addr.Unmap()}, err == nil && v.Port == 80
	}, func(s *server) verdictKey { return verdictKey{addr: s.addr} })
	for s, want := range map[*server]health{
		keep: {ok: true, at: old}, bad: {ok: false, at: at}, dup: {ok: true, at: at},
		mapped: {ok: true, at: at}, v6: {ok: true, at: at}, fresh: {ok: true, at: at},
	} {
		h, _ := r.healthOf(s.healthKey(site))
		if h != want {
			t.Errorf("%s: %+v, want %+v", s.addr, h, want)
		}
		if got[s] == (s == keep) {
			t.Errorf("%s: judged %v", s.addr, got[s])
		}
	}
	for _, l := range lines {
		if strings.Contains(l, "\n") {
			t.Errorf("a line not quoted: %q", l)
		}
	}
	// A whole 503 judges nothing.
	if got := r.judged("example.com", site, nil, ErrUnjudged, 0, servers, nil, nil); len(got) != 0 {
		t.Fatalf("503 judged %v", got)
	}
}

// A host record's texts cannot add fields or records: an ALPN identifier
// or an account that the codec would refuse, built around it, is written
// as data of its own field, and a grant name always keeps a CAA record.
func TestMemberLeavesNoInjection(t *testing.T) {
	h := &zonerec.Host{Addresses: [][]byte{{198, 51, 100, 7}}, Port: 8443, Protocols: []string{"h2 ipv4hint=203.0.113.9"},
		CA: "ca.example.org", Account: `https://ca.example.org/a" 0 issue "rogue.example.com`, Methods: []string{"dns-01"}}
	o := &nameOutcome{name: zonerec.Name{"www"}, grant: true, refused: map[string]int{},
		answered: []*server{{member: []byte{1}, host: []byte{2}, addr: netip.MustParseAddr("198.51.100.7"), hostRec: h}}}
	leaves := (&Renderer{}).memberLeaves(o, &records{}, 60, time.Unix(0, 0))
	kept, skipped := Fit(leaves, "example.com")
	if len(skipped) != 0 {
		t.Fatalf("left out: %+v", skipped)
	}
	byType := map[uint16]*zonerec.Leaf{}
	for _, l := range kept {
		byType[l.Type] = l
	}
	caa, https := byType[zonerec.TypeCAA], byType[zonerec.TypeHTTPS]
	if caa == nil || len(caa.Data) != 1 || https == nil || len(https.Data) != 1 {
		t.Fatalf("CAA %v, HTTPS %v", caa, https)
	}
	// Each as the zone file writes it, read back as a server reads it.
	line := func(l *zonerec.Leaf) dns.RR {
		typ, text, ok := present.Master(l.Type, l.Data[0], []string{"example.com"})
		if !ok {
			t.Fatalf("type %d: no master line", l.Type)
		}
		rr, err := dns.NewRR("www.example.com. 60 IN " + typ + " " + text)
		if err != nil {
			t.Fatalf("%s %s: %v", typ, text, err)
		}
		return rr
	}
	c, ok := line(caa).(*dns.CAA)
	// The library keeps a value's escapes as written: one record, the quote
	// escaped inside its value.
	if !ok || c.Tag != "issue" || strings.ReplaceAll(c.Value, `\"`, `"`) != "ca.example.org; accounturi="+h.Account+"; validationmethods=dns-01" {
		t.Fatalf("CAA: %v", line(caa))
	}
	hs, ok := line(https).(*dns.HTTPS)
	if !ok {
		t.Fatalf("HTTPS: %v", line(https))
	}
	var keys []string
	for _, kv := range hs.Value {
		keys = append(keys, kv.Key().String()+"="+kv.String())
	}
	if len(hs.Value) != 3 || hs.Value[0].(*dns.SVCBAlpn).Alpn[0] != h.Protocols[0] || hs.Value[2].(*dns.SVCBIPv4Hint).Hint[0].String() != "198.51.100.7" {
		t.Fatalf("HTTPS keys: %v", keys)
	}
}
