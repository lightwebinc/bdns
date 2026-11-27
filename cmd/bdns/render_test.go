package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// node is one renderer over the rig's host, writing a knot directory with
// a catalog and a dnsmasq directory.
type node struct {
	t     *testing.T
	r     *render.Renderer
	m     *render.Metrics
	knot  string
	hosts string
	cfg   string
	now   func() time.Time
	logs  *lockedBuffer
}

type zoneArg struct{ domain, origin, key, entry string }

// node starts a renderer whose files are under dir: a new one, or one
// started again over what the last left. change edits the configuration.
func (r *rig) node(dir string, zones []zoneArg, change func(cfg map[string]any)) *node {
	r.t.Helper()
	n := &node{t: r.t, knot: filepath.Join(dir, "knot"), hosts: filepath.Join(dir, "hosts"), cfg: filepath.Join(dir, "render.json"), logs: &lockedBuffer{}}
	n.now = func() time.Time { return r.now }
	zs := []map[string]any{}
	for _, z := range zones {
		zs = append(zs, map[string]any{"domain": z.domain, "origin": z.origin, "key": z.key})
	}
	cfg := map[string]any{"hosts": []string{r.engURL}, "headers": r.url, "zones": zs, "poll_ms": 100,
		"backends": []map[string]any{{"kind": "knot", "dir": n.knot, "catalog": true, "reload": []string{}}, {"kind": "dnsmasq", "hostsdir": n.hosts}}}
	if change != nil {
		change(cfg)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(n.cfg, raw, 0o600); err != nil {
		r.t.Fatal(err)
	}
	c, err := render.LoadConfig(n.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	if n.r, err = render.New(c); err != nil {
		r.t.Fatal(err)
	}
	n.m = render.NewMetrics("test")
	n.r.Metrics = n.m
	n.r.Now = func() time.Time { return n.now() }
	n.r.Logf = func(format string, args ...any) { fmt.Fprintf(n.logs, format+"\n", args...) }
	if err := n.r.Start(); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// pass runs one pass and returns the zones not rendered, by reason.
func (n *node) pass() map[string]string {
	n.t.Helper()
	n.r.Pass(context.Background())
	return n.r.Reasons()
}

func (n *node) zone(domain string) string {
	raw, err := os.ReadFile(filepath.Join(n.knot, domain+".zone"))
	if err != nil {
		return ""
	}
	return string(raw)
}

func (n *node) hostsFile(domain string) string {
	raw, err := os.ReadFile(filepath.Join(n.hosts, domain+".hosts"))
	if err != nil {
		return ""
	}
	return string(raw)
}

func (n *node) catalog() string { return n.zone(render.DefaultCatalogZone) }

func (n *node) metrics() string {
	rec := httptest.NewRecorder()
	n.r.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

var soaSerial = regexp.MustCompile(`(?m)^@ \d+ IN SOA \S+ \S+ (\d+) `)

func serialOf(t *testing.T, file string) uint32 {
	t.Helper()
	m := soaSerial.FindStringSubmatch(file)
	if m == nil {
		t.Fatalf("no SOA in:\n%s", file)
	}
	n, _ := strconv.ParseUint(m[1], 10, 32)
	return uint32(n)
}

// originSerial is the serial a renderer writes for the origin: the
// origin's serial plus its record set's seq, each as bdns show reads it.
func (r *rig) originSerial(origin string) uint32 {
	r.t.Helper()
	var o struct {
		Serial uint32
		Base   string
	}
	if err := json.Unmarshal([]byte(r.ok("show", "-origin", origin, "-json")), &o); err != nil {
		r.t.Fatal(err)
	}
	var set struct{ Seq uint64 }
	if err := json.Unmarshal([]byte(r.ok("show", "-zone", o.Base, "-json")), &set); err != nil {
		r.t.Fatal(err)
	}
	return o.Serial + uint32(set.Seq) //nolint:gosec // a short chain
}

var createLine = regexp.MustCompile(`origin     ([0-9a-f]{64})\n(?s:.*)key=(0[23][0-9a-f]{64})`)

// created reads the origin and its genesis key from what create or origin
// add printed.
func created(t *testing.T, domain, out string) zoneArg {
	t.Helper()
	m := createLine.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("create printed:\n%s", out)
	}
	e := regexp.MustCompile(`\nrenderer   (\{.*\})\n`).FindStringSubmatch(out)
	if e == nil {
		t.Fatalf("create printed no zone entry:\n%s", out)
	}
	return zoneArg{domain: domain, origin: m[1], key: m[2], entry: e[1]}
}

// both runs a pass on each node and holds them to the same files: the
// same zone files, catalogs and hosts files, byte for byte.
func both(t *testing.T, a, b *node, domains ...string) (map[string]string, map[string]string) {
	t.Helper()
	ra, rb := a.pass(), b.pass()
	if !reflect.DeepEqual(ra, rb) {
		t.Fatalf("two renderers, two outcomes: %v and %v", ra, rb)
	}
	for _, d := range domains {
		if a.zone(d) != b.zone(d) || a.hostsFile(d) != b.hostsFile(d) {
			t.Fatalf("two renderers, two files for %s:\n%s\n%s", d, a.zone(d), b.zone(d))
		}
	}
	// The catalogs name the same members; each counts its own changes.
	members := func(n *node) string { return soaSerial.ReplaceAllString(n.catalog(), "") }
	if members(a) != members(b) {
		t.Fatalf("two renderers, two catalogs:\n%s\n%s", a.catalog(), b.catalog())
	}
	return ra, rb
}

// hand publishes the next state of a chain with this home's key and
// around the command's checks: the leaves edit returns and the record set
// change makes are committed and signed as they are, as another tool
// would. The host's admission still applies.
func (r *rig) hand(zone, origin string, edit func(leaves []*zonerec.Leaf) []*zonerec.Leaf, change func(*zonerec.RecordSet)) {
	r.t.Helper()
	ctx := context.Background()
	var out, errw bytes.Buffer
	c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
	h, err := c.open(ctx, r.home)
	if err != nil {
		r.t.Fatal(err)
	}
	defer h.close()
	h.ready(ctx)
	p, err := h.place(zone, origin, "")
	if err != nil {
		r.t.Fatal(err)
	}
	if err := h.settled(ctx, p.id, p.c, 0); err != nil {
		r.t.Fatal(err)
	}
	p.c = h.st.Chains[p.id]
	leaves, err := h.leavesOf(p.c)
	if err != nil {
		r.t.Fatal(err)
	}
	if edit != nil {
		leaves = edit(leaves)
	}
	d, err := h.next(p.id, p.c, leaves, change)
	if err != nil {
		r.t.Fatal(err)
	}
	zonerec.SortLeaves(d.leaves)
	if d.set != nil {
		d.object, err = d.set.Commit(d.leaves)
	} else {
		d.object, err = d.origin.Commit(d.leaves)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	if d.origin != nil && r.handSerial != 0 {
		d.origin.Serial = r.handSerial
	}
	if d.state, err = zonerec.NewState(d.set, d.origin); err != nil {
		r.t.Fatal(err)
	}
	sum := sha256.Sum256(d.object)
	d.data = hex.EncodeToString(sum[:])
	if !contains(d.chain.Objects, d.data) {
		d.pieces = int(zonerec.Pieces(uint64(len(d.object)))) //nolint:gosec // at most 128
	}
	if err := h.publish(ctx, []*draft{d}); err != nil {
		r.t.Fatalf("a hand-built state: %v\n%s%s", err, out.String(), errw.String())
	}
}

func mustLeaf(t *testing.T, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, ttl, typ, records, "")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The renderer end to end against the module: two renderers write the
// same files (P1); a change is rendered before its block, and the serial
// rises with the origin's serial and with the record set's seq (P3); an unmined state past its lapse is passed over;
// two origins over one record set render two zones, each with its scoped
// record (P5); a refused zone is withdrawn (P8); a record set that stops
// listing an origin's commitment stops that zone; a restart keeps what
// was rendered.
func TestRender(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1", "ns2.example.net.")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	r.ok("set", "www", "300", "A", "192.0.2.1", "192.0.2.2")
	r.ok("set", "@", "300", "TXT", `"v=spf1 -all"`)
	r.ok("set", "-origin", "example.com", "api", "60", "A", "192.0.2.9")

	base := t.TempDir()
	dirA, dirB := filepath.Join(base, "a"), filepath.Join(base, "b")
	a, b := r.node(dirA, []zoneArg{com}, nil), r.node(dirB, []zoneArg{com}, nil)
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%v", not, a.logs.lines())
	}
	first := a.zone("example.com")
	for _, want := range []string{"$ORIGIN example.com.\n", "@ 3600 IN NS ns1\n", "@ 3600 IN NS ns2.example.net.\n", "www 300 IN A 192.0.2.1\n", "www 300 IN A 192.0.2.2\n",
		"api 60 IN A 192.0.2.9\n", `@ 300 IN TXT "v=spf1 -all"` + "\n", " IN SOA ns1.example.com. hostmaster.example.com. "} {
		if !strings.Contains(first, want) {
			t.Fatalf("the zone file lacks %q:\n%s", want, first)
		}
	}
	if got, want := serialOf(t, first), r.originSerial(com.origin); got != want {
		t.Fatalf("serial %d, the origin's is %d", got, want)
	}
	if h := a.hostsFile("example.com"); !strings.Contains(h, "192.0.2.1 www.example.com\n") || !strings.Contains(h, "192.0.2.9 api.example.com\n") || strings.Contains(h, "ns2") {
		t.Fatalf("hosts file:\n%s", h)
	}
	if c := a.catalog(); !strings.Contains(c, ".zones 0 IN PTR example.com.\n") {
		t.Fatalf("catalog:\n%s", c)
	}
	// A pass with nothing new writes nothing.
	stat := func(n *node) time.Time {
		st, err := os.Stat(filepath.Join(n.knot, "example.com.zone"))
		if err != nil {
			t.Fatal(err)
		}
		return st.ModTime()
	}
	at := stat(a)
	both(t, a, b, "example.com")
	if !stat(a).Equal(at) {
		t.Fatal("a pass with nothing new wrote the file again")
	}

	// P3: a change, with mining stopped, is in both files after one pass,
	// and the serial follows the origin's.
	r.chain.SetHold(true)
	r.ok("set", "-origin", "example.com", "api", "60", "A", "192.0.2.10")
	both(t, a, b, "example.com")
	second := a.zone("example.com")
	if second == first || !strings.Contains(second, "api 60 IN A 192.0.2.10\n") || strings.Contains(second, "192.0.2.9") {
		t.Fatalf("the unmined origin state:\n%s", second)
	}
	if got, want := serialOf(t, second), r.originSerial(com.origin); got != want || got != serialOf(t, first)+1 {
		t.Fatalf("serial %d, the origin's is %d, was %d", got, want, serialOf(t, first))
	}
	if m := a.metrics(); !strings.Contains(m, `bdns_render_zone_unmined{zone="example.com"} 1`) ||
		!strings.Contains(m, fmt.Sprintf(`bdns_render_zone_serial{zone="example.com"} %d`, serialOf(t, second))) {
		t.Fatalf("metrics:\n%s", m)
	}
	// A change of the record set alone raises the serial too, in both
	// renderers' files: the serial rises with either chain.
	r.ok("set", "www", "300", "A", "192.0.2.7")
	both(t, a, b, "example.com")
	third := a.zone("example.com")
	if !strings.Contains(third, "www 300 IN A 192.0.2.7\n") || serialOf(t, third) != serialOf(t, second)+1 ||
		serialOf(t, b.zone("example.com")) != serialOf(t, second)+1 || serialOf(t, third) != r.originSerial(com.origin) {
		t.Fatalf("the unmined record set state: serial %d, was %d\n%s", serialOf(t, third), serialOf(t, second), third)
	}
	// Past their lapse and still unmined, both states are passed over:
	// the files are the ones of the states before them, to the byte. A
	// renderer started then writes the same.
	late := r.now.Add(7 * time.Hour)
	a.now, b.now = func() time.Time { return late }, func() time.Time { return late }
	both(t, a, b, "example.com")
	if a.zone("example.com") != first {
		t.Fatalf("past the lapse:\n%s\nwant:\n%s", a.zone("example.com"), first)
	}
	fresh := r.node(filepath.Join(base, "fresh"), []zoneArg{com}, nil)
	fresh.now = func() time.Time { return late }
	if not := fresh.pass(); len(not) != 0 || fresh.zone("example.com") != first {
		t.Fatalf("a renderer started past the lapse: %v\n%s", not, fresh.zone("example.com"))
	}
	if m := a.metrics(); !strings.Contains(m, `bdns_render_zone_lapsed_passed_over{zone="example.com"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
	a.now, b.now = func() time.Time { return r.now }, func() time.Time { return r.now }
	both(t, a, b, "example.com")
	if a.zone("example.com") != third {
		t.Fatal("back before the lapse, the unmined states are not rendered again")
	}
	r.chain.Mine()
	r.chain.SetHold(false)
	r.ok("confirm")
	r.ok("confirm", "-origin", "example.com")

	// P5: a second origin over the record set, a record scoped to each,
	// and a record of the second origin's own. The renderers are started
	// again with both zones, over the files they wrote.
	org := created(t, "example.org", r.ok("origin", "add", "-domain", "example.org"))
	r.ok("set", "-scope", "example.com", "shop", "60", "A", "192.0.2.80")
	r.ok("set", "-scope", org.origin, "shop", "60", "A", "192.0.2.81")
	r.ok("set", "-origin", "example.org", "own", "60", "TXT", `"second"`)
	zones := []zoneArg{com, org}
	a, b = r.node(dirA, zones, nil), r.node(dirB, zones, nil)
	if a.zone("example.com") != third {
		t.Fatal("a restart did not keep the zone file")
	}
	if not, _ := both(t, a, b, "example.com", "example.org"); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%v", not, a.logs.lines())
	}
	zc, zo := a.zone("example.com"), a.zone("example.org")
	if !strings.Contains(zc, "shop 60 IN A 192.0.2.80\n") || strings.Contains(zc, "192.0.2.81") || strings.Contains(zc, "second") {
		t.Fatalf("example.com:\n%s", zc)
	}
	if !strings.Contains(zo, "shop 60 IN A 192.0.2.81\n") || strings.Contains(zo, "192.0.2.80") || !strings.Contains(zo, `own 60 IN TXT "second"`) ||
		!strings.Contains(zo, "$ORIGIN example.org.\n") || !strings.Contains(zo, "www 300 IN A 192.0.2.7\n") || !strings.Contains(zo, " IN SOA ns1.example.org. hostmaster.example.org. ") {
		t.Fatalf("example.org:\n%s", zo)
	}
	if serialOf(t, zo) != r.originSerial(org.origin) || serialOf(t, zc) != r.originSerial(com.origin) || serialOf(t, zo) == serialOf(t, zc) {
		t.Fatal("each zone's serial is its own origin's serial plus the record set's seq")
	}
	if c := a.catalog(); strings.Count(c, " IN PTR ") != 2 || !strings.Contains(c, "PTR example.org.\n") {
		t.Fatalf("catalog:\n%s", c)
	}

	// P8: a refused zone is withdrawn from every back end, and the other
	// stays. The list is read again when it changes.
	refuse := filepath.Join(base, "refuse")
	if err := os.WriteFile(refuse, []byte("# nothing yet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listed := func(cfg map[string]any) { cfg["refuse_file"] = refuse }
	a, b = r.node(dirA, zones, listed), r.node(dirB, zones, listed)
	both(t, a, b, "example.com", "example.org")
	for i, entry := range []string{"domain:example.org", "origin:" + org.origin, "key:" + org.key} {
		if err := os.WriteFile(refuse, []byte(entry+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Now().Add(time.Duration(i+1) * time.Minute)
		_ = os.Chtimes(refuse, stamp, stamp)
		not, _ := both(t, a, b, "example.com", "example.org")
		wantNot := map[string]string{"example.org": render.ReasonRefused}
		if entry == "key:"+org.key {
			// Both origins are under the one key.
			wantNot["example.com"] = render.ReasonRefused
		}
		if !reflect.DeepEqual(not, wantNot) {
			t.Fatalf("%s: not rendered %v", entry, not)
		}
		if a.zone("example.org") != "" || a.hostsFile("example.org") != "" || strings.Contains(a.catalog(), "example.org") {
			t.Fatalf("%s: the refused zone is still there:\n%s", entry, a.catalog())
		}
		if entry != "key:"+org.key && (a.zone("example.com") != zc || !strings.Contains(a.catalog(), "PTR example.com.\n")) {
			t.Fatalf("%s: the other zone changed", entry)
		}
		if m := a.metrics(); !strings.Contains(m, `bdns_render_zone_not_rendered{reason="refused",zone="example.org"} 1`) {
			t.Fatalf("metrics:\n%s", m)
		}
	}
	if n := strings.Count(strings.Join(a.logs.lines(), "\n"), "zone example.org: REFUSED"); n != 1 {
		t.Fatalf("%d refusal lines for one refusal: %v", n, a.logs.lines())
	}
	if err := os.WriteFile(refuse, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(time.Hour)
	_ = os.Chtimes(refuse, stamp, stamp)
	if not, _ := both(t, a, b, "example.com", "example.org"); len(not) != 0 || a.zone("example.org") != zo || a.zone("example.com") != zc {
		t.Fatalf("after the list was emptied: %v", not)
	}

	// A record set that stops listing an origin's commitment stops that
	// zone where it was last rendered; the other follows the record set on.
	set := regexp.MustCompile(`"base": "([0-9a-f]{64})"`).FindStringSubmatch(r.ok("show", "-origin", org.origin, "-json"))[1]
	r.hand(set, "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		return append(leaves, mustLeaf(t, "late", "60", "A", "192.0.2.90"))
	}, func(s *zonerec.RecordSet) {
		// The commitment that is not example.com's is example.org's.
		cid, _ := parseID(com.origin)
		keep := s.Accepts[:0:0]
		for _, c := range s.Accepts {
			if r.commits(cid, c) {
				keep = append(keep, c)
			}
		}
		if len(keep) != 1 || len(s.Accepts) != 2 {
			t.Fatalf("accepts %d, kept %d", len(s.Accepts), len(keep))
		}
		s.Accepts = keep
	})
	not, _ := both(t, a, b, "example.com", "example.org")
	if !reflect.DeepEqual(not, map[string]string{"example.org": render.ReasonNotAccepted}) {
		t.Fatalf("after the record set dropped the commitment: %v", not)
	}
	if a.zone("example.org") != zo || !strings.Contains(a.zone("example.com"), "late 60 IN A 192.0.2.90\n") || !strings.Contains(a.catalog(), "PTR example.org.\n") {
		t.Fatalf("example.org changed, or example.com did not:\n%s", a.zone("example.org"))
	}
	if logs := strings.Join(a.logs.lines(), "\n"); !strings.Contains(logs, "zone example.org: NOT RENDERED (not-accepted)") {
		t.Fatalf("logs:\n%s", logs)
	}
	// One line for the reason, however many passes.
	both(t, a, b, "example.com", "example.org")
	both(t, a, b, "example.com", "example.org")
	if n := strings.Count(strings.Join(a.logs.lines(), "\n"), "NOT RENDERED (not-accepted)"); n != 1 {
		t.Fatalf("%d lines for one reason", n)
	}

	// bdns render -once: 1 when a zone was not rendered, 0 when all were.
	once := func(cfg string) (string, int) {
		var out, errw bytes.Buffer
		c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
		code := c.run(context.Background(), []string{"render", "-config", cfg, "-once"})
		return out.String() + errw.String(), code
	}
	if out, code := once(a.cfg); code != exitFailed || !strings.Contains(out, "1 zone(s) not rendered: example.org (not-accepted)") {
		t.Fatalf("render -once: %d %s", code, out)
	}
	one := r.node(filepath.Join(base, "once"), []zoneArg{com}, nil)
	if out, code := once(one.cfg); code != 0 || one.zone("example.com") != a.zone("example.com") {
		t.Fatalf("render -once: %d %s", code, out)
	}
	if out, code := once(filepath.Join(base, "missing.json")); code != exitUsage {
		t.Fatalf("render with no configuration: %d %s", code, out)
	}
}

// commits reports whether c is the commitment of the origin id, read from
// the home's origin state.
func (r *rig) commits(id [32]byte, c [32]byte) bool {
	r.t.Helper()
	st := r.state()
	ch := st.Chains[hex.EncodeToString(id[:])]
	if ch == nil {
		r.t.Fatal("the home does not hold the origin")
	}
	tx, err := ch.Tip.tx()
	if err != nil {
		r.t.Fatal(err)
	}
	s, _, err := zonerec.ReadState(tx)
	if err != nil {
		r.t.Fatal(err)
	}
	return s.Origin.Commitment() == c
}

// P4: a state that fails a check over what the origin answers, written
// around the command, is admitted by the host and rendered by no
// renderer: the last good files stay. A state with a critical extension
// this version does not know stops the zone the same way.
func TestRenderRefusesBadState(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "www", "300", "A", "192.0.2.1")
	r.ok("set", "-origin", "example.com", "api", "60", "A", "192.0.2.9")
	base := t.TempDir()
	a, b := r.node(filepath.Join(base, "a"), []zoneArg{com}, nil), r.node(filepath.Join(base, "b"), []zoneArg{com}, nil)
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 {
		t.Fatalf("not rendered: %v", not)
	}
	good, hosts := a.zone("example.com"), a.hostsFile("example.com")

	// The command refuses it: a CNAME at a name the record set holds an
	// address for.
	if out := r.exits(exitCheck, "set", "-origin", "example.com", "www", "300", "CNAME", "api"); !strings.Contains(out, "check C4 (cname)") {
		t.Fatalf("the command: %s", out)
	}
	// Another tool writes it. The origin's own state passes every check a
	// host applies, so the host admits it.
	admitted := r.eng.admitted
	r.hand("", "example.com", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		return append(leaves, mustLeaf(t, "www", "300", "CNAME", "api"))
	}, nil)
	if r.eng.admitted == admitted {
		t.Fatal("the host did not admit the hand-built state")
	}
	bad := r.originSerial(com.origin)
	for i := 0; i < 2; i++ {
		not, _ := both(t, a, b, "example.com")
		if !reflect.DeepEqual(not, map[string]string{"example.com": render.ReasonCheck}) {
			t.Fatalf("not rendered: %v", not)
		}
		if a.zone("example.com") != good || b.zone("example.com") != good || a.hostsFile("example.com") != hosts {
			t.Fatalf("a state that fails a check changed the files:\n%s", a.zone("example.com"))
		}
	}
	logs := strings.Join(a.logs.lines(), "\n")
	if strings.Count(logs, "NOT RENDERED (check)") != 1 || !strings.Contains(logs, "check C4 (cname)") || !strings.Contains(logs, "it stays as it was last rendered") {
		t.Fatalf("logs:\n%s", logs)
	}
	if m := a.metrics(); !strings.Contains(m, `bdns_render_zone_not_rendered{reason="check",zone="example.com"} 1`) ||
		!strings.Contains(m, fmt.Sprintf(`bdns_render_zone_serial{zone="example.com"} %d`, serialOf(t, good))) || serialOf(t, good) >= bad {
		t.Fatalf("metrics:\n%s", m)
	}
	// A renderer with nothing rendered before renders nothing of it.
	fresh := r.node(filepath.Join(base, "fresh"), []zoneArg{com}, nil)
	if not := fresh.pass(); not["example.com"] != render.ReasonCheck || fresh.zone("example.com") != "" || fresh.catalog() == "" || strings.Contains(fresh.catalog(), "PTR") {
		t.Fatalf("a fresh renderer: %v\n%s", not, fresh.catalog())
	}
	// The next state mends it, and every renderer is on it.
	r.ok("delete", "-origin", "example.com", "www", "CNAME")
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 || serialOf(t, a.zone("example.com")) != bad+1 || !strings.Contains(a.zone("example.com"), "www 300 IN A 192.0.2.1\n") {
		t.Fatalf("after the mending state: %v\n%s", not, a.zone("example.com"))
	}
	if not := fresh.pass(); len(not) != 0 || fresh.zone("example.com") != a.zone("example.com") {
		t.Fatalf("the fresh renderer after the mending state: %v", not)
	}
	if !strings.Contains(strings.Join(a.logs.lines(), "\n"), "zone example.com: rendered again") {
		t.Fatalf("logs: %v", a.logs.lines())
	}

	// A pinned key that is not the origin's: never rendered.
	other := com
	_, another := ec.PrivateKeyFromBytes([]byte{7})
	other.key = hex.EncodeToString(another.Compressed())
	wrong := r.node(filepath.Join(base, "wrong"), []zoneArg{other}, nil)
	if not := wrong.pass(); not["example.com"] != render.ReasonKey || wrong.zone("example.com") != "" {
		t.Fatalf("another key pinned: %v", not)
	}
	// An origin no host holds.
	none := zoneArg{domain: "example.net", origin: strings.Repeat("ab", 32), key: com.key}
	absent := r.node(filepath.Join(base, "absent"), []zoneArg{none}, nil)
	if not := absent.pass(); not["example.net"] != render.ReasonNoChain {
		t.Fatalf("an origin nobody holds: %v", not)
	}
	// A host that is down: the zone stays, and the poll is counted.
	good = a.zone("example.com")
	r.eng.mu.Lock()
	r.eng.down = true
	r.eng.mu.Unlock()
	if not := a.pass(); not["example.com"] != render.ReasonUnreachable || a.zone("example.com") != good {
		t.Fatalf("a host that is down: %v", not)
	}
	if m := a.metrics(); !strings.Contains(m, `bdns_render_polls_total{result="error",zone="example.com"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
	r.eng.mu.Lock()
	r.eng.down = false
	r.eng.mu.Unlock()

	// An origin serial so great that, with the record set's seq, it
	// passes what an SOA holds: not rendered, and the files stay.
	r.handSerial = zonerec.MaxSerial
	r.hand("", "example.com", nil, nil)
	r.handSerial = 0
	if not, _ := both(t, a, b, "example.com"); not["example.com"] != render.ReasonSerial || a.zone("example.com") != good {
		t.Fatalf("a serial past the bound: %v", not)
	}

	// A critical extension this version does not know, in the record set:
	// the host keeps the state and the zone stops where it was.
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		return append(leaves, mustLeaf(t, "later", "60", "A", "192.0.2.77"))
	}, func(s *zonerec.RecordSet) {
		s.Extensions = []zonerec.Extension{{Kind: 9, Critical: true, Body: []byte{1}}}
	})
	if not, _ := both(t, a, b, "example.com"); not["example.com"] != render.ReasonCritical || a.zone("example.com") != good {
		t.Fatalf("a critical extension: %v\n%s", not, a.zone("example.com"))
	}
	if logs := strings.Join(a.logs.lines(), "\n"); !strings.Contains(logs, "critical extension of kind 9") {
		t.Fatalf("logs:\n%s", logs)
	}
	// A later state without the extension does not start the zone again,
	// and the host says the same of it.
	r.hand("", "", nil, func(s *zonerec.RecordSet) { s.Extensions = nil })
	if not, _ := both(t, a, b, "example.com"); not["example.com"] != render.ReasonCritical || a.zone("example.com") != good {
		t.Fatalf("after a state without the extension: %v", not)
	}
	// show says the same: the state is not rendered, and the state that
	// renders is before the extension.
	if out := r.ok("show"); !regexp.MustCompile(`(?m)^status   not rendered: the state at seq (\d+) has a critical extension of kind 9 that this version does not know$`).MatchString(out) ||
		!strings.Contains(out, "renders  seq ") || strings.Contains(out, "  later 60 A 192.0.2.77") {
		t.Fatalf("show after a critical extension:\n%s", out)
	}
	var ans module.StateAnswer
	set := regexp.MustCompile(`"base": "([0-9a-f]{64})"`).FindStringSubmatch(r.ok("show", "-origin", com.origin, "-json"))[1]
	if ok, err := chainread.Freeform(context.Background(), r.engURL, module.Query{Kind: module.KindState, Zone: set}, &ans); err != nil || !ok || ans.Renderable || ans.Critical == nil || *ans.Critical != 9 {
		t.Fatalf("the host's state answer: %+v %v", ans, err)
	}
}

// asks records the asks a renderer sends its engine.
type asks struct {
	mu   sync.Mutex
	seen []map[string]any
}

func (a *asks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/admin/topics" {
		http.NotFound(w, r)
		return
	}
	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(raw, &body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	a.seen = append(a.seen, body)
	a.mu.Unlock()
	_, _ = w.Write([]byte(`{"entry":{}}`))
}

func (a *asks) all() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]map[string]any(nil), a.seen...)
}

func list(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

// The renderer asks its engine for a zone's topics: the origin's from the
// start, and the record set's once the origin names it, one ask an origin,
// with the identifiers the module needs in BDNS_ZONES.
func TestRenderAsks(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "www", "300", "A", "192.0.2.1")
	var shown struct{ Base string }
	if err := json.Unmarshal([]byte(r.ok("show", "-origin", com.origin, "-json")), &shown); err != nil {
		t.Fatal(err)
	}
	oid, _ := parseID(com.origin)
	sid, _ := parseID(shown.Base)
	eng := &asks{}
	srv := httptest.NewServer(eng)
	t.Cleanup(srv.Close)
	asking := func(cfg map[string]any) { cfg["engine"] = map[string]any{"url": srv.URL, "ask_ttl_seconds": 60} }

	// Once: the asks are sent in the pass, and the zone is rendered.
	n := r.node(filepath.Join(t.TempDir(), "n"), []zoneArg{com}, asking)
	if _, err := n.r.Once(context.Background()); err != nil || n.zone("example.com") == "" {
		t.Fatalf("once: %v %v", err, n.logs.lines())
	}
	got := eng.all()
	if len(got) != 2 {
		t.Fatalf("%d asks: %v", len(got), got)
	}
	for i, ask := range got {
		s := ask["settings"].(map[string]any)
		topics, zones := list(s["OVERLAY_TOPICS"]), list(s["BDNS_ZONES"])
		wantTopics, wantZones := []string{zonerec.Topic(oid)}, []string{com.origin}
		if i == 1 {
			wantTopics, wantZones = append(wantTopics, zonerec.Topic(sid)), append(wantZones, shown.Base)
		}
		if ask["id"] != "bdns-"+com.origin || ask["ttl_seconds"] != float64(60) || len(s) != 2 || !reflect.DeepEqual(topics, wantTopics) || !reflect.DeepEqual(zones, wantZones) {
			t.Fatalf("ask %d: %v", i, ask)
		}
	}
	if m := n.metrics(); !strings.Contains(m, `bdns_render_ask_ok{zone="example.com"} 1`) || !strings.Contains(m, `bdns_render_asks_total{result="ok",zone="example.com"} 2`) {
		t.Fatalf("metrics:\n%s", m)
	}

	// create printed the renderer's zone entry, record set and all. Named,
	// the record set is in the first ask: one ask, and the zone renders.
	var entry map[string]any
	if err := json.Unmarshal([]byte(com.entry), &entry); err != nil || len(entry) != 4 || entry["domain"] != "example.com" ||
		entry["origin"] != com.origin || entry["key"] != com.key || entry["record_set"] != shown.Base {
		t.Fatalf("the zone entry %q: %v", com.entry, err)
	}
	withSet := func(set string) func(cfg map[string]any) {
		return func(cfg map[string]any) {
			asking(cfg)
			cfg["zones"].([]map[string]any)[0]["record_set"] = set
		}
	}
	eng.mu.Lock()
	eng.seen = nil
	eng.mu.Unlock()
	named := r.node(filepath.Join(t.TempDir(), "named"), []zoneArg{com}, withSet(shown.Base))
	if not, err := named.r.Once(context.Background()); err != nil || len(not) != 0 || named.zone("example.com") == "" {
		t.Fatalf("once with the record set named: %v %v %v", not, err, named.logs.lines())
	}
	if got := eng.all(); len(got) != 1 || len(list(got[0]["settings"].(map[string]any)["BDNS_ZONES"])) != 2 ||
		!reflect.DeepEqual(list(got[0]["settings"].(map[string]any)["OVERLAY_TOPICS"]), []string{zonerec.Topic(oid), zonerec.Topic(sid)}) {
		t.Fatalf("asks with the record set named: %v", got)
	}
	// Another record set named: not rendered, and the ask follows the
	// origin's base.
	eng.mu.Lock()
	eng.seen = nil
	eng.mu.Unlock()
	wrong := strings.Repeat("ab", 32)
	other := r.node(filepath.Join(t.TempDir(), "other"), []zoneArg{com}, withSet(wrong))
	if not, err := other.r.Once(context.Background()); err != nil || not["example.com"] != render.ReasonNoRecordSet || other.zone("example.com") != "" {
		t.Fatalf("once with another record set named: %v %v", not, err)
	}
	got = eng.all()
	if len(got) != 2 || list(got[0]["settings"].(map[string]any)["BDNS_ZONES"])[1] != wrong ||
		!reflect.DeepEqual(list(got[1]["settings"].(map[string]any)["BDNS_ZONES"]), []string{com.origin, shown.Base}) {
		t.Fatalf("asks with another record set named: %v", got)
	}
	if logs := strings.Join(other.logs.lines(), "\n"); !strings.Contains(logs, "not the configured record_set "+wrong) {
		t.Fatalf("logs:\n%s", logs)
	}

	// Running: the ask is kept alive, and the health path answers.
	eng.mu.Lock()
	eng.seen = nil
	eng.mu.Unlock()
	run := r.node(filepath.Join(t.TempDir(), "run"), []zoneArg{com}, func(cfg map[string]any) {
		asking(cfg)
		cfg["listen"] = "127.0.0.1:0"
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run.r.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := eng.all()
		if len(got) >= 2 && len(list(got[len(got)-1]["settings"].(map[string]any)["BDNS_ZONES"])) == 2 && run.zone("example.com") != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("asks %v, logs %v", got, run.logs.lines())
		}
		time.Sleep(20 * time.Millisecond)
	}
	var addr string
	for _, l := range run.logs.lines() {
		if a, ok := strings.CutPrefix(l, "metrics and health on "); ok {
			addr = a
		}
	}
	resp, err := http.Get("http://" + addr + render.HealthPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("health: %d %q", resp.StatusCode, body)
	}
	resp, err = http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `bdns_render_zone_not_rendered{reason="verify",zone="example.com"} 0`) || !strings.Contains(string(body), "bdns_render_build_info") {
		t.Fatalf("metrics:\n%s", body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// What an operator keeps is respected and what an operator mistyped is
// said: a file in a back end's directory that the renderer did not write
// is never replaced, and the zone is not rendered while it is there; a
// line of the refusal list that is not an entry is logged with its line
// and fails bdns render -once.
func TestRenderOperatorFiles(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "www", "300", "A", "192.0.2.1")
	base := t.TempDir()
	refuse := filepath.Join(base, "refuse")
	if err := os.WriteFile(refuse, []byte("domain:example.org\nexample.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "n")
	mine := "; kept by hand\n$ORIGIN example.com.\n"
	theirs := filepath.Join(dir, "knot", "example.com.zone")
	if err := os.MkdirAll(filepath.Dir(theirs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	n := r.node(dir, []zoneArg{com}, func(cfg map[string]any) { cfg["refuse_file"] = refuse })
	for i := 0; i < 2; i++ {
		if not := n.pass(); not["example.com"] != render.ReasonBackend || n.zone("example.com") != mine {
			t.Fatalf("a file of the operator's: %v\n%s", not, n.zone("example.com"))
		}
	}
	logs := strings.Join(n.logs.lines(), "\n")
	if strings.Count(logs, "NOT RENDERED (backend)") != 1 || !strings.Contains(logs, theirs) || !strings.Contains(logs, "it is not replaced") {
		t.Fatalf("logs:\n%s", logs)
	}
	// The bad line is logged once, with its number; the good one applies.
	if strings.Count(logs, "REFUSAL LIST") != 1 || !strings.Contains(logs, "line 2: not kind:value") {
		t.Fatalf("logs:\n%s", logs)
	}
	if m := n.metrics(); !strings.Contains(m, "bdns_render_refusal_list_problems 1") {
		t.Fatalf("metrics:\n%s", m)
	}
	once := func() (string, int) {
		var out, errw bytes.Buffer
		c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
		code := c.run(context.Background(), []string{"render", "-config", n.cfg, "-once"})
		return out.String() + errw.String(), code
	}
	// The operator moves the file away: the zone is rendered at the next
	// pass, and -once still fails for the list.
	if err := os.Remove(theirs); err != nil {
		t.Fatal(err)
	}
	if not := n.pass(); len(not) != 0 || !strings.Contains(n.zone("example.com"), "www 300 IN A 192.0.2.1\n") {
		t.Fatalf("after the file was moved away: %v", not)
	}
	if out, code := once(); code != exitFailed || !strings.Contains(out, "1 line(s) of the refusal list") || !strings.Contains(out, "line 2") {
		t.Fatalf("render -once with a bad list: %d %s", code, out)
	}
	if err := os.WriteFile(refuse, []byte("domain:example.org # theirs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := once(); code != 0 {
		t.Fatalf("render -once with the list mended: %d %s", code, out)
	}
}
