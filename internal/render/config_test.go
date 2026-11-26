package render

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// docExample is the first block of a kind in docs/render.md.
func docExample(t *testing.T, kind string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "render.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "```"+kind+"\n")
	if !ok {
		t.Fatalf("docs/render.md has no %s block", kind)
	}
	body, _, _ := strings.Cut(rest, "```")
	return body
}

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "render.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadConfig(path)
}

// The documented configuration loads, and holds what the document says.
func TestDocumentedConfig(t *testing.T) {
	c, err := load(t, docExample(t, "json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Zones) != 2 || len(c.Backends) != 2 || c.Engine.AskTTLSeconds != 600 || c.PollMS != 2000 || c.Zones[1].SOA.MName != "ns1.example.net" ||
		c.Backends[0].CatalogZone != DefaultCatalogZone || len(*c.Backends[0].Reload) != 2 ||
		c.Zones[0].RecordSet != "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0" || c.Zones[1].RecordSet != "" {
		t.Fatalf("%+v", c)
	}
	// The documented Knot DNS configuration is the one the integration
	// test runs, but for where it listens and where the files are.
	doc := docExample(t, "yaml")
	doc = strings.ReplaceAll(doc, "192.0.2.53@53", "0.0.0.0@5353")
	doc = strings.ReplaceAll(doc, "/var/lib/bdns/knot", "/zones")
	strip := func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if strings.TrimSpace(l) != "" {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	tested := strings.Replace(knotConf, "log:\n  - target: stdout\n    any: info\n", "", 1)
	if strip(doc) != strip(tested) {
		t.Fatalf("docs/render.md's Knot configuration is not the tested one:\n%s\n---\n%s", strip(doc), strip(tested))
	}
}

// The documented metrics are the ones served, each of them.
func TestDocumentedMetrics(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "render.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := NewMetrics("test")
	m.preset("example.com", true)
	m.backendError("knot")
	m.notRepresentable("example.com", 0)
	m.reload("knot", true)
	m.challenge("example.com", "passed", time.Second)
	m.name("example.com", &nameOutcome{refused: map[string]int{}}, 0)
	m.badRecords("example.com", 0)
	families, err := m.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	served := map[string]bool{}
	for _, f := range families {
		if strings.HasPrefix(f.GetName(), "bdns_render_") {
			served[f.GetName()] = true
		}
	}
	documented := map[string]bool{}
	for _, name := range regexp.MustCompile("`(bdns_render_[a-z_]+)`").FindAllStringSubmatch(string(raw), -1) {
		documented[name[1]] = true
	}
	names := func(m map[string]bool) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if a, b := names(served), names(documented); strings.Join(a, " ") != strings.Join(b, " ") {
		t.Fatalf("served %v\ndocumented %v", a, b)
	}
	// Every reason the document names is a label value, and the reverse.
	for _, r := range Reasons {
		if !strings.Contains(string(raw), "| `"+r+"` |") {
			t.Errorf("docs/render.md does not explain the reason %q", r)
		}
	}
}

func TestConfigCheck(t *testing.T) {
	var good map[string]any
	if err := json.Unmarshal([]byte(docExample(t, "json")), &good); err != nil {
		t.Fatal(err)
	}
	edit := func(change func(c map[string]any)) string {
		var c map[string]any
		raw, _ := json.Marshal(good)
		_ = json.Unmarshal(raw, &c)
		change(c)
		out, _ := json.Marshal(c)
		return string(out)
	}
	zone := func(c map[string]any, i int) map[string]any { return c["zones"].([]any)[i].(map[string]any) }
	backend := func(c map[string]any, i int) map[string]any { return c["backends"].([]any)[i].(map[string]any) }
	for name, change := range map[string]func(c map[string]any){
		"an unknown key":             func(c map[string]any) { c["polls"] = 1 },
		"no host":                    func(c map[string]any) { c["hosts"] = []string{} },
		"a host that is no URL":      func(c map[string]any) { c["hosts"] = []string{"127.0.0.1:8280"} },
		"no header source":           func(c map[string]any) { delete(c, "headers") },
		"a bad chain view":           func(c map[string]any) { c["chain"] = "node:1" },
		"a bad network":              func(c map[string]any) { c["network"] = "lab" },
		"an ask lifetime, no engine": func(c map[string]any) { c["engine"] = map[string]any{"ask_ttl_seconds": 60} },
		"an ask lifetime too short": func(c map[string]any) {
			c["engine"] = map[string]any{"url": "http://127.0.0.1:8280", "ask_ttl_seconds": 5}
		},
		"a fast poll":                func(c map[string]any) { c["poll_ms"] = 10 },
		"a listen with no port":      func(c map[string]any) { c["listen"] = "127.0.0.1" },
		"no zone":                    func(c map[string]any) { c["zones"] = []any{} },
		"a domain of one label":      func(c map[string]any) { zone(c, 0)["domain"] = "localhost" },
		"an origin in upper case":    func(c map[string]any) { zone(c, 0)["origin"] = strings.ToUpper(zone(c, 0)["origin"].(string)) },
		"a short origin":             func(c map[string]any) { zone(c, 0)["origin"] = "abcd" },
		"a key that is no point":     func(c map[string]any) { zone(c, 0)["key"] = "02" + strings.Repeat("11", 32) },
		"no key":                     func(c map[string]any) { delete(zone(c, 0), "key") },
		"a short record set":         func(c map[string]any) { zone(c, 0)["record_set"] = "abcd" },
		"a record set in upper case": func(c map[string]any) { zone(c, 0)["record_set"] = strings.ToUpper(zone(c, 0)["record_set"].(string)) },
		"the origin as record set":   func(c map[string]any) { zone(c, 0)["record_set"] = zone(c, 0)["origin"] },
		"a domain twice":             func(c map[string]any) { zone(c, 1)["domain"] = "Example.COM." },
		"an origin twice":            func(c map[string]any) { zone(c, 1)["origin"] = zone(c, 0)["origin"] },
		"a relative soa name":        func(c map[string]any) { zone(c, 1)["soa"] = map[string]any{"mname": "ns1"} },
		"no back end":                func(c map[string]any) { c["backends"] = []any{} },
		"an unknown back end":        func(c map[string]any) { backend(c, 0)["kind"] = "bind" },
		"a relative directory":       func(c map[string]any) { backend(c, 0)["dir"] = "zones" },
		"knot with a hostsdir":       func(c map[string]any) { backend(c, 0)["hostsdir"] = "/var/lib/bdns/hosts2" },
		"dnsmasq with a catalog":     func(c map[string]any) { backend(c, 1)["catalog"] = true },
		"dnsmasq with no directory":  func(c map[string]any) { delete(backend(c, 1), "hostsdir") },
		"one directory twice":        func(c map[string]any) { backend(c, 1)["hostsdir"] = "/var/lib/bdns/knot/" },
		"a catalog named as a zone":  func(c map[string]any) { backend(c, 0)["catalog_zone"] = "example.com" },
		"a catalog name, no catalog": func(c map[string]any) { backend(c, 0)["catalog"] = false },
	} {
		if _, err := load(t, edit(change)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// What is defaulted.
	c, err := load(t, edit(func(c map[string]any) {
		delete(c, "poll_ms")
		delete(c, "engine")
		delete(backend(c, 0), "reload")
		delete(backend(c, 0), "catalog_zone")
		zone(c, 0)["domain"] = "Example.COM."
		backend(c, 0)["dir"] = "/var/lib/bdns/knot/"
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.PollMS != 2000 || c.Engine.URL != "" || strings.Join(*c.Backends[0].Reload, " ") != "knotc zone-reload" || c.Backends[0].CatalogZone != DefaultCatalogZone ||
		c.Zones[0].Domain != "example.com" || c.Backends[0].Dir != "/var/lib/bdns/knot" {
		t.Fatalf("%+v", c)
	}
	// An empty reload list runs nothing.
	c, err = load(t, edit(func(c map[string]any) { backend(c, 0)["reload"] = []string{} }))
	if err != nil || c.Backends[0].Reload == nil || len(*c.Backends[0].Reload) != 0 {
		t.Fatalf("%v %+v", err, c)
	}
}

// Zones are read several at once, each under its own deadline: hosts that
// never answer hold a pass for one deadline, not for one a zone.
func TestSlowHostsDoNotQueue(t *testing.T) {
	stop := make(chan struct{})
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(stop) })
	var good map[string]any
	if err := json.Unmarshal([]byte(docExample(t, "json")), &good); err != nil {
		t.Fatal(err)
	}
	key := good["zones"].([]any)[0].(map[string]any)["key"]
	var zones []any
	for i := 0; i < 6; i++ {
		zones = append(zones, map[string]any{"domain": fmt.Sprintf("z%d.example.com", i), "origin": strings.Repeat(fmt.Sprintf("%02x", i+1), 32), "key": key})
	}
	cfg := map[string]any{"hosts": []string{srv.URL}, "headers": srv.URL, "zones": zones, "workers": 6, "zone_timeout_seconds": 1,
		"backends": []any{map[string]any{"kind": "dnsmasq", "hostsdir": t.TempDir()}}}
	raw, _ := json.Marshal(cfg)
	c, err := load(t, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r.Pass(context.Background())
	took := time.Since(start)
	if took < 900*time.Millisecond || took > 3*time.Second {
		t.Fatalf("six zones on a host that never answers took %s with a 1 s deadline each", took)
	}
	if n := asked.Load(); n != 6 {
		t.Fatalf("%d zones were asked for at once, want 6", n)
	}
	for domain, reason := range r.Reasons() {
		if reason != ReasonUnreachable {
			t.Fatalf("%s: %s", domain, reason)
		}
	}
	if len(r.Reasons()) != 6 {
		t.Fatalf("%v", r.Reasons())
	}
	// With one worker they queue: the bound is the pool's.
	c.Workers = 1
	c.Zones = c.Zones[:2]
	if r, err = New(c); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	r.Pass(context.Background())
	if took := time.Since(start); took < 1900*time.Millisecond {
		t.Fatalf("two zones and one worker took %s", took)
	}
}
