package profile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

func leaf(t *testing.T, name, ttl, typ string, recs ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, ttl, typ, recs, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The profile takes the record sets at the name and its _ names and no
// other, sorted; its encoding is canonical and its digests stable; the
// bindings make the manifest part.
func TestCompute(t *testing.T) {
	z := &render.Zone{Domain: "example.com", Leaves: []*zonerec.Leaf{
		leaf(t, "www", "300", "A", "192.0.2.2", "192.0.2.1"),
		leaf(t, "_bweb.www", "300", "TXT", `"v=bweb1 site=`+strings.Repeat("ab", 32)+`"`),
		leaf(t, "_overlay.www", "300", "TXT", `"v=overlay1 service=tm_x url=https://api.example.com"`, `"v=overlay1 service=ls_x url=https://api.example.com"`),
		leaf(t, "_trust.www", "300", "TXT", `"v=trust1 key=02`+strings.Repeat("11", 32)+` name=Example%20Co note=Signs%20releases"`),
		leaf(t, "mail", "300", "A", "192.0.2.9"),
		leaf(t, "x._bweb.www", "300", "TXT", `"not at the name"`),
	}}
	run := &render.Profiled{Zones: map[string]*render.Zone{"example.com": z}, Facts: map[string]*render.MemberFacts{},
		States: map[string]string{"example.com": "aa:0 bb:0"}}
	p, err := Compute(run, "WWW.example.com.", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "www.example.com" || p.State != "aa:0 bb:0" || len(p.DNS) != 4 || p.DNS[0].Name != "_bweb.www.example.com" ||
		p.DNS[3].Name != "www.example.com" || strings.Join(p.DNS[3].Data, ",") != "192.0.2.1,192.0.2.2" {
		t.Fatalf("%+v", p.DNS)
	}
	if p.Manifest == nil || len(p.Manifest.Overlays) != 2 || p.Manifest.Trust == nil || p.Manifest.Trust.Name != "Example Co" {
		t.Fatalf("manifest %+v", p.Manifest)
	}
	a, _ := p.Encode()
	q, _ := Compute(run, "www.example.com", nil)
	b, _ := q.Encode()
	if string(a) != string(b) || strings.Contains(string(a), "\n") || !strings.HasPrefix(string(a), `{"v":1,"name":"www.example.com"`) {
		t.Fatalf("not canonical: %s", a)
	}
	d1, _ := p.Digest()
	sum := sha256.Sum256(a)
	if d1 != hex.EncodeToString(sum[:]) {
		t.Fatal("digest")
	}
	if _, err := Compute(run, "www.example.org", nil); err != ErrNotProfiled {
		t.Fatal(err)
	}
	// One record more is one change.
	z.Leaves[0] = leaf(t, "www", "300", "A", "192.0.2.1")
	q, _ = Compute(run, "www.example.com", nil)
	if ch := Diff(p, q); len(ch) != 1 || ch[0].Where != "www.example.com A" || !strings.HasPrefix(ch[0].String(), "~ dns") {
		t.Fatalf("%v", ch)
	}
}

func TestCheckManifest(t *testing.T) {
	want := &Manifest{Overlays: map[string]string{"ls_x": "https://a.example.com"}}
	if d := CheckManifest(want, []byte(`{"name":"kept","metanet":{"overlays":{"ls_x":"https://a.example.com"}}}`)); len(d) != 0 {
		t.Fatal(d)
	}
	if d := CheckManifest(want, []byte(`{"metanet":{"overlays":{"ls_x":"https://b.example.com","tm_y":"https://c"}}}`)); len(d) != 2 {
		t.Fatal(d)
	}
	if d := CheckManifest(want, nil); len(d) != 1 {
		t.Fatal(d)
	}
	if d := CheckManifest(want, []byte(`{"metanet":{"overlays":{"ls_x":"https://a.example.com"},"trust":{"name":"x","note":"y","publicKey":"02"}}}`)); len(d) != 1 {
		t.Fatal(d)
	}
}

// fakeDNS answers A for the name with addrs, and every other question
// with nothing.
func fakeDNS(t *testing.T, name string, addrs ...string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		out := new(dns.Msg)
		out.SetReply(m)
		out.Authoritative = true
		q := m.Question[0]
		if strings.EqualFold(q.Name, name+".") && q.Qtype == dns.TypeA {
			for _, a := range addrs {
				out.Answer = append(out.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(a)})
			}
		}
		_ = w.WriteMsg(out)
	})}
	var wg sync.WaitGroup
	wg.Add(1)
	srv.NotifyStartedFunc = wg.Done
	go func() { _ = srv.ActivateAndServe() }()
	wg.Wait()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// An honest server passes; one that adds a header, serves another ETag,
// sets a cookie or presents an unlisted key is reported, from outside.
func TestProbe(t *testing.T) {
	var mu sync.Mutex
	extra := map[string]string{}
	etag := `"e1"`
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "no-cache")
		for k, v := range extra {
			w.Header().Set(k, v)
		}
		_, _ = w.Write([]byte("hi"))
	}))
	srv.StartTLS()
	defer srv.Close()
	pin := SPKIHash(srv.Certificate())
	_, portText, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	ns := fakeDNS(t, "www.example.com", "127.0.0.1")
	p := &Profile{V: 1, Name: "www.example.com",
		DNS: []RRSet{{Name: "www.example.com", Type: "A", TTL: 300, Data: []string{"127.0.0.1", "127.0.0.9"}}},
		TLS: &TLS{Servers: []Server{{Address: "127.0.0.1", Port: 443, SHA256: []string{pin}}}},
		HTTP: &HTTP{URLs: []URL{{Path: "/", Status: 200, ETag: `"e1"`,
			Headers: map[string]string{"content-type": "text/html", "cache-control": "no-cache"}}}}}
	// By default a loopback address is skipped, never asked.
	pr := &Prober{Nameservers: []string{ns}, HTTPSPort: port}
	if f, skipped := pr.Probe(context.Background(), p); len(f) != 0 || len(skipped) != 1 || skipped[0].String() != "127.0.0.1" {
		t.Fatalf("a private address: %v, skipped %v", f, skipped)
	}
	pr.AllowPrivate = true
	if f, skipped := pr.Probe(context.Background(), p); len(f) != 0 || len(skipped) != 0 {
		t.Fatalf("an honest server: %v", f)
	}
	mu.Lock()
	extra["Cache-Control"], extra["Set-Cookie"], etag = "max-age=9", "session=secret-value", `"stale"`
	mu.Unlock()
	f, _ := pr.Probe(context.Background(), p)
	got := map[string]bool{}
	for _, x := range f {
		if strings.Contains(x.String(), "secret-value") {
			t.Fatalf("a cookie value printed: %v", x)
		}
		got[x.Where[strings.LastIndex(x.Where, " ")+1:]] = true
	}
	if len(f) != 3 || !got["etag"] || !got["cache-control"] || !got["set-cookie"] {
		t.Fatalf("a dishonest server: %v", f)
	}
	// An unlisted key: the handshake is refused here.
	p.TLS.Servers[0].SHA256 = []string{strings.Repeat("00", 32)}
	f, _ = pr.Probe(context.Background(), p)
	if len(f) != 1 || f[0].Part != "tls" {
		t.Fatalf("an unlisted key: %v", f)
	}
	// A nameserver answering an address the records do not admit.
	p.DNS[0].Data = []string{"127.0.0.9"}
	p.TLS.Servers[0].SHA256 = []string{pin}
	mu.Lock()
	extra, etag = map[string]string{}, `"e1"`
	mu.Unlock()
	f, _ = pr.Probe(context.Background(), p)
	if len(f) != 1 || f[0].Part != "dns" {
		t.Fatalf("an address not admitted: %v", f)
	}
	// A path from the checker that is not a path is never asked.
	p.DNS[0].Data = []string{"127.0.0.1"}
	p.HTTP.URLs[0].Path = "@evil.example/"
	f, _ = pr.Probe(context.Background(), p)
	if len(f) != 1 || !strings.Contains(f[0].Now, "not asked") {
		t.Fatalf("a bad path: %v", f)
	}
}

func TestValidPath(t *testing.T) {
	for _, s := range []string{"/", "/docs/", "/a%20b"} {
		if err := ValidPath(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "docs", "@x/", "/a\\b", "/a\nb", "/a\x7fb", "/a?b", "/a#b"} {
		if ValidPath(s) == nil {
			t.Errorf("%q passed", s)
		}
	}
}

func TestGlobal(t *testing.T) {
	for s, want := range map[string]bool{"192.0.2.1": true, "2001:db8::1": true, "127.0.0.1": false,
		"10.1.2.3": false, "169.254.1.1": false, "100.64.0.1": false, "::1": false, "fe80::1": false,
		"::ffff:10.0.0.1": false, "0.0.0.0": false} {
		if got := Global(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func TestAskType(t *testing.T) {
	pr := &Prober{Timeout: time.Second}
	for _, typ := range []string{"TYPE65536", "TYPE99999999", "65", "TYPEx"} {
		if _, err := pr.ask(context.Background(), "127.0.0.1:1", RRSet{Name: "a.example", Type: typ}); err == nil || !strings.HasPrefix(err.Error(), "type ") {
			t.Errorf("%s: %v", typ, err)
		}
	}
}
