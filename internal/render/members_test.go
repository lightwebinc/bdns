package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// V4 at the rule itself: every refused range, in both families, and an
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
	if id, ok := binding([]*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+site+`"`)}, www); !ok || id[0] != 0xab {
		t.Fatalf("a binding: %x %v", id, ok)
	}
	if _, ok := binding([]*zonerec.Leaf{txtLeaf(t, "_bweb.www", `"v=bweb1 " "site=`+site+`"`)}, www); !ok {
		t.Fatal("a binding in two strings")
	}
	for _, leaves := range [][]*zonerec.Leaf{
		nil,
		{txtLeaf(t, "_bweb.api", `"v=bweb1 site=`+site+`"`)},
		{txtLeaf(t, "_bweb.www", `"v=bweb2 site=`+site+`"`)},
		{txtLeaf(t, "_bweb.www", `"v=bweb1 site=`+site+`"`, `"v=bweb1 site=`+other+`"`)},
	} {
		if _, ok := binding(leaves, www); ok {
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
	a, err := c.check(context.Background(), site, []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::1")}, 80, true)
	if err != nil || len(a.Servers) != 1 || !a.Servers[0].Pass {
		t.Fatalf("%v %+v", err, a)
	}
	hexSite := "ab" + strings.Repeat("00", 31)
	if want := "/v1/check?addr=192.0.2.10&addr=2001%3Adb8%3A%3A1&fresh=1&port=80&site=" + hexSite + " Bearer tok"; got[0] != want {
		t.Fatalf("asked %s\nwant  %s", got[0], want)
	}
	if _, err := c.advertised(context.Background(), site, false); err != nil || got[1] != "/v1/advertised?site="+hexSite+" Bearer tok" {
		t.Fatalf("%v %s", err, got[1])
	}
	for st, want := range map[int]error{http.StatusServiceUnavailable: ErrUnjudged, http.StatusNotFound: ErrUnknownSite} {
		status = st
		if _, err := c.check(context.Background(), site, nil, 80, false); !errors.Is(err, want) {
			t.Fatalf("%d: %v", st, err)
		}
	}
	status = http.StatusBadRequest
	if _, err := c.check(context.Background(), site, nil, 80, false); err == nil || errors.Is(err, ErrUnjudged) {
		t.Fatalf("400: %v", err)
	}
	srv.Close()
	if _, err := c.check(context.Background(), site, nil, 80, false); !errors.Is(err, ErrUnjudged) {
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
	if err := c.Members.check(); err != nil || c.Members.TTLSeconds != 60 || c.Members.ChallengePort != 80 || c.Members.Checker == "" {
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
