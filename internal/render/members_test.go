package render

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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

// The reference signs every request and reads a listing and an object.
func TestS3Ref(t *testing.T) {
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		switch {
		case r.URL.Path == "/site-bucket" && r.URL.RawQuery == "list-type=2&start-after=a%2Fb":
			_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a/c</Key><ETag>"e1"</ETag><Size>3</Size></Contents></ListBucketResult>`)
		case r.URL.Path == "/site-bucket/a/c":
			w.Header().Set("ETag", `"e1"`)
			_, _ = io.WriteString(w, "abc")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ref, err := NewS3Ref(StoreConfig{Endpoint: srv.URL, Region: "us-east-1", AccessKey: "key", Secret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	objs, more, err := ref.List(context.Background(), "site-bucket", "a/b")
	if err != nil || !more || len(objs) != 1 || objs[0].Key != "a/c" || objs[0].ETag != `"e1"` || objs[0].Size != 3 {
		t.Fatalf("list: %v %v %+v", err, more, objs)
	}
	a, err := ref.Read(context.Background(), "site-bucket", "a/c", false, http.Header{})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(a.Body)
	a.Body.Close()
	if a.Status != http.StatusOK || string(body) != "abc" || a.Header.Get("ETag") != `"e1"` {
		t.Fatalf("read: %d %q %v", a.Status, body, a.Header)
	}
	if a, err := ref.Read(context.Background(), "site-bucket", "absent", true, http.Header{}); err != nil || a.Status != http.StatusNotFound {
		t.Fatalf("absent: %v %v", err, a)
	}
	for _, h := range auth {
		if !strings.HasPrefix(h, "AWS4-HMAC-SHA256 Credential=key/") || !strings.Contains(h, "/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
			t.Fatalf("unsigned: %q", h)
		}
	}
}

// The members block docs/render.md shows is a configuration this version
// reads, its secret file aside.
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
	c.Members.Store.SecretFile, c.Members.Store.Secret = "", "secret"
	if err := c.Members.check(); err != nil || c.Members.TTLSeconds != 60 || c.Members.Challenge.Samples != 5 {
		t.Fatalf("%v %+v", err, c.Members)
	}
}

// The members block's defaults and bounds.
func TestMembersConfig(t *testing.T) {
	var m MembersConfig
	if err := m.check(); err != nil || m.TTLSeconds != 60 || *m.LastGoodSeconds != 600 || m.Challenge.Port != 80 || m.Challenge.Samples != 5 {
		t.Fatalf("defaults: %v %+v", err, m)
	}
	zero := 0
	for _, bad := range []MembersConfig{
		{TTLSeconds: 61}, {AllowRanges: []string{"10.0.0.1"}}, {Challenge: ChallengeConfig{Port: 70000}},
		{Store: StoreConfig{Endpoint: "http://127.0.0.1:9000"}}, {Store: StoreConfig{AccessKey: "k"}},
	} {
		if err := bad.check(); err == nil {
			t.Fatalf("%+v passed", bad)
		}
	}
	ok := MembersConfig{LastGoodSeconds: &zero, AllowRanges: []string{"10.0.0.0/8"}}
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
