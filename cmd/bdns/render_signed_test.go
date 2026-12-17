package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
)

// validates parses a zone file the renderer wrote and validates it as a
// resolver would from the DS, by a path apart from the renderer's.
func validates(t *testing.T, r *rig, file string, ds []*dns.DS) error {
	t.Helper()
	zp := dns.NewZoneParser(strings.NewReader(file), "example.com.", "")
	var rrs []dns.RR
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrs = append(rrs, rr)
	}
	if err := zp.Err(); err != nil {
		t.Fatal(err)
	}
	return dnssectest.Validate(rrs, rrs, "example.com", ds, r.now)
}

// noSigs is a host in front of the rig's that answers every sigs question
// with nothing: one that does not hold the signatures object whole.
func noSigs(t *testing.T, to string) string {
	t.Helper()
	u, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		if bytes.Contains(body, []byte(`"kind":"sigs"`)) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"type":"output-list","outputs":[]}`)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		proxy.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A signed origin end to end: the renderer verifies the publisher's
// signatures itself and writes them as signed; a record set state the
// origin does not cover is not rendered until a signed state covers it;
// a host that lacks the signatures object renders nothing of the state.
func TestRenderSigned(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1.example.net.", "ns2.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	r.ok("set", "*.wild", "300", "TXT", `"any"`)
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file, "-rname", "hostmaster.example.com", "-expire", "2419200")
	ds := []*dns.DS{derived(t, cold, dnskey.KSK, 1).ToDS(dns.SHA256)}

	// The operator's SOA is set and ignored: the object's is written.
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["zones"].([]map[string]any)[0]["soa"] = map[string]any{"mname": "ns.example.org", "expire": 86400}
		cfg["backends"] = cfg["backends"].([]map[string]any)[:1] // knot alone: see the dnsmasq case below
	})
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%s", not, n.logs.lines())
	}
	first := n.zone("example.com")
	for _, want := range []string{" IN SOA ns1.example.net. hostmaster.example.com. ", " 2419200 300\n", "\tRRSIG\tA 14 ", "\tNSEC\t", "\tDNSKEY\t257 3 14 ", "www 300 IN A 192.0.2.1\n"} {
		if !strings.Contains(first, want) {
			t.Fatalf("the zone file lacks %q:\n%s", want, first)
		}
	}
	if err := validates(t, r, first, ds); err != nil {
		t.Fatalf("%v\n%s", err, first)
	}
	if m := n.metrics(); !strings.Contains(m, `bdns_render_zone_signatures_expire_timestamp_seconds{zone="example.com"} `) {
		t.Fatal("no signatures metric")
	}

	// The record set moves on, unsigned: the zone answers the covered
	// state whole, never the new one unsigned.
	r.ok("set", "www", "300", "A", "192.0.2.2")
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v", not)
	}
	if got := n.zone("example.com"); got != first {
		t.Fatalf("a record set state no signed state covers was rendered:\n%s", got)
	}

	// Signed again: the new state is rendered, and validates.
	r.ok("keep", "-sign", "-once")
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%s", not, n.logs.lines())
	}
	second := n.zone("example.com")
	if !strings.Contains(second, "www 300 IN A 192.0.2.2\n") || strings.Contains(second, "192.0.2.1") {
		t.Fatalf("the newly signed state is not rendered:\n%s", second)
	}
	if err := validates(t, r, second, ds); err != nil {
		t.Fatalf("%v\n%s", err, second)
	}

	// A dnsmasq back end refuses a signed zone: a hosts file would serve it
	// unsigned under its DS. The knot back end beside it writes it.
	d := r.node(filepath.Join(t.TempDir(), "d"), []zoneArg{com}, nil)
	if not := d.pass(); not["example.com"] != "backend" {
		t.Fatalf("got %v", not)
	}
	if logs := strings.Join(d.logs.lines(), "\n"); !strings.Contains(logs, "dnsmasq back end: a signed zone is not written to a hosts file") || d.hostsFile("example.com") != "" || d.zone("example.com") == "" {
		t.Fatal(logs)
	}

	// A host that does not hold the signatures object: nothing rendered,
	// and said.
	m := r.node(filepath.Join(t.TempDir(), "b"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["hosts"] = []string{noSigs(t, r.engURL)}
		cfg["backends"] = cfg["backends"].([]map[string]any)[:1]
	})
	if not := m.pass(); not["example.com"] != "no-sigs" {
		t.Fatalf("got %v\n%s", not, m.logs.lines())
	}
	if m.zone("example.com") != "" {
		t.Fatal("a signed state was rendered without its signatures object")
	}
	if logs := strings.Join(m.logs.lines(), "\n"); !strings.Contains(logs, "NOT RENDERED (no-sigs)") {
		t.Fatal(logs)
	}
}
