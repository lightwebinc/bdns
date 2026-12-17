package render

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bdns/zonerec"
)

func textLeaf(name zonerec.Name, text string) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeTXT, TTL: 300, Data: []zonerec.Data{{zonerec.Raw(append([]byte{byte(len(text))}, text...))}}}
}

// The child zone at a cut: the cut's NS as its apex NS, each name in their
// data the child's when it is at or below the cut, else absolute under the
// parent; the glue below the cut; the binding. Not the DS, not glue at the
// cut's own name, nothing outside the cut.
func TestChildOf(t *testing.T) {
	a := func(name zonerec.Name, b byte) *zonerec.Leaf {
		return &zonerec.Leaf{Name: name, Type: zonerec.TypeA, TTL: 300, Data: []zonerec.Data{{zonerec.Raw([]byte{192, 0, 2, b})}}}
	}
	answer := []*zonerec.Leaf{
		{Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Abs("ns1", "example", "net")}}},
		{Name: zonerec.Name{"shop"}, Type: zonerec.TypeNS, TTL: 300, Data: []zonerec.Data{
			{zonerec.Rel("ns", "shop")}, {zonerec.Rel("ns1")}, {zonerec.Abs("ns", "example", "org")}, {zonerec.Rel("shop")}}},
		{Name: zonerec.Name{"shop"}, Type: zonerec.TypeDS, TTL: 300, Data: []zonerec.Data{{zonerec.Raw([]byte{0, 1, 14, 4, 9})}}},
		a(zonerec.Name{"shop"}, 1),
		a(zonerec.Name{"ns", "shop"}, 53),
		a(zonerec.Name{"ns1"}, 54),
		a(zonerec.Name{"www"}, 2),
		textLeaf(zonerec.Name{zonerec.LabelBinding, "shop"}, "v=bweb1 site=x"),
		textLeaf(zonerec.Name{zonerec.LabelBinding, "www"}, "v=bweb1 site=y"),
	}
	zonerec.SortLeaves(answer)
	if !isCut(answer, zonerec.Name{"shop"}) || isCut(answer, zonerec.Name{"www"}) || isCut(answer, nil) {
		t.Fatal("isCut")
	}
	c, skipped := childOf(answer, zonerec.Name{"shop"}, "example.com")
	if len(skipped) != 0 || c.Domain != "shop.example.com" || !c.Child {
		t.Fatalf("%+v %v", c, skipped)
	}
	c.Serial = 3
	file, noNS := MasterFile(c)
	got := string(file)
	if noNS {
		t.Fatal("no NS")
	}
	for _, want := range []string{
		"@ 300 IN NS ns\n", "@ 300 IN NS ns1.example.com.\n", "@ 300 IN NS ns.example.org.\n", "@ 300 IN NS @\n",
		"ns 300 IN A 192.0.2.53\n", `_bweb 300 IN TXT "v=bweb1 site=x"` + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q", want)
		}
	}
	for _, not := range []string{" DS ", "192.0.2.1\n", "192.0.2.2", "192.0.2.54", "site=y"} {
		if strings.Contains(got, not) {
			t.Errorf("holds %q", not)
		}
	}
	if t.Failed() {
		t.Fatal(got)
	}

	// The members: the cut's name is the child's apex, _acme-challenge
	// below it.
	fitted, _ := addToChild(c, zonerec.Name{"shop"}, "example.com", []*zonerec.Leaf{
		a(zonerec.Name{"shop"}, 80), textLeaf(zonerec.Name{"_acme-challenge", "shop"}, "token"), a(zonerec.Name{"www"}, 81)})
	if len(fitted) != 2 {
		t.Fatalf("%d fitted", len(fitted))
	}
	got = string(must(MasterFile(c)))
	if !strings.Contains(got, "@ 300 IN A 192.0.2.80\n") || !strings.Contains(got, `_acme-challenge 300 IN TXT "token"`) || strings.Contains(got, "192.0.2.81") {
		t.Fatal(got)
	}
}

func must(b []byte, _ bool) []byte { return b }

// A child's catalog label is neither its parent's nor another child's.
func TestChildLabel(t *testing.T) {
	a, b := id(0x11), id(0x12)
	labels := map[string]bool{CatalogLabel(a): true}
	for _, l := range []string{ChildLabel(a, "shop.example.com"), ChildLabel(a, "www.example.com"), ChildLabel(b, "shop.example.com")} {
		if labels[l] || len(l) != len(CatalogLabel(a)) {
			t.Fatalf("label %s", l)
		}
		labels[l] = true
	}
}

// A child zone's file, in group bdns-child under its own label; at a
// restart its file is kept while its parent is configured under its
// origin, and ChildrenOf names it; otherwise it is withdrawn.
func TestKnotChildren(t *testing.T) {
	dir := t.TempDir()
	none := []string{}
	cfg := BackendConfig{Kind: "knot", Dir: dir, Catalog: true, CatalogZone: DefaultCatalogZone, Reload: &none, CatalogGroups: true}
	a := id(0x11)
	zc := []ZoneConfig{zoneConfig("example.com", a)}
	k := NewKnot(cfg, t.Logf)
	if err := k.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	child := &Zone{Domain: "shop.example.com", Origin: a, Serial: 1, Child: true}
	for _, z := range []*Zone{{Domain: "example.com", Origin: a, Serial: 1, DNSSEC: &Signed{}}, child} {
		if err := k.Render(z); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cat := string(mustRead(t, filepath.Join(dir, DefaultCatalogZone+".zone")))
	label := ChildLabel(a, "shop.example.com")
	for _, want := range []string{
		label + ".zones 0 IN PTR shop.example.com.\n",
		"group." + label + ".zones 0 IN TXT \"bdns-child\"\n",
		CatalogLabel(a) + ".zones 0 IN PTR example.com.\n",
		"group." + CatalogLabel(a) + ".zones 0 IN TXT \"bdns-presigned\"\n",
	} {
		if !strings.Contains(cat, want) {
			t.Fatalf("the catalog lacks %q:\n%s", want, cat)
		}
	}
	if got := k.ChildrenOf(a); len(got) != 1 || got[0] != "shop.example.com" {
		t.Fatalf("ChildrenOf %v", got)
	}

	// Restart: kept, the same catalog.
	k2 := NewKnot(cfg, t.Logf)
	if err := k2.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	if err := k2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, filepath.Join(dir, DefaultCatalogZone+".zone"))); got != cat {
		t.Fatalf("a restart changed the catalog:\n%s", got)
	}
	if got := k2.ChildrenOf(a); len(got) != 1 {
		t.Fatalf("ChildrenOf after a restart %v", got)
	}

	// The parent under another origin: the child is withdrawn with it.
	k3 := NewKnot(cfg, t.Logf)
	if err := k3.Reconcile([]ZoneConfig{zoneConfig("example.com", id(0x12))}); err != nil {
		t.Fatal(err)
	}
	if err := k3.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, filepath.Join(dir, DefaultCatalogZone+".zone"))); strings.Contains(got, "shop.example.com") {
		t.Fatalf("a child of another origin is kept:\n%s", got)
	}
	if _, ok := marked(filepath.Join(dir, "shop.example.com.zone"), ";"); ok {
		t.Fatal("the child's file stays")
	}
}

// dnsmasq refuses a child zone: its server signs it, and dnsmasq cannot.
func TestDnsmasqRefusesChild(t *testing.T) {
	d := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: t.TempDir()}, nil)
	if err := d.Render(&Zone{Domain: "shop.example.com", Origin: id(0x11), Child: true}); !errors.Is(err, ErrChildHosts) {
		t.Fatalf("got %v", err)
	}
}

// Without catalog_groups a knot back end refuses a child zone: Knot DNS
// would serve it unsigned under the parent's DS. A signed zone is still
// written: its file carries the publisher's signatures, and Knot DNS
// serves them as they are under its default template.
func TestKnotRefusesUngroupedChild(t *testing.T) {
	dir := t.TempDir()
	none := []string{}
	k := NewKnot(BackendConfig{Kind: "knot", Dir: dir, Catalog: true, CatalogZone: DefaultCatalogZone, Reload: &none}, t.Logf)
	a := id(0x11)
	if err := k.Reconcile([]ZoneConfig{zoneConfig("example.com", a)}); err != nil {
		t.Fatal(err)
	}
	if err := k.Render(&Zone{Domain: "shop.example.com", Origin: a, Serial: 1, Child: true}); !errors.Is(err, ErrChildUngrouped) {
		t.Fatalf("got %v", err)
	}
	if _, ok := marked(filepath.Join(dir, "shop.example.com.zone"), ";"); ok {
		t.Fatal("the child zone was written")
	}
	if err := k.Render(&Zone{Domain: "example.com", Origin: a, Serial: 1, DNSSEC: &Signed{}}); err != nil {
		t.Fatal(err)
	}
	if len(k.ChildrenOf(a)) != 0 {
		t.Fatal("a refused child is a member")
	}
}

// A child zone is not written inside another configured zone's namespace
// (of any origin), nor when its name or file name would not fit; each is
// logged. A configured zone above the parent is not in the way.
func TestChildZonesRefused(t *testing.T) {
	long := strings.Repeat("a", 63)
	cuts := []zonerec.Name{{"shop"}, {"x", "www"}, {"www"}, {long, long, long, long}, {long, long, long, strings.Repeat("b", 47)}}
	var answer []*zonerec.Leaf
	var rules []rule
	for _, n := range cuts {
		answer = append(answer, &zonerec.Leaf{Name: n, Type: zonerec.TypeNS, TTL: 300, Data: []zonerec.Data{{zonerec.Abs("ns", "example", "net")}}})
		rules = append(rules, rule{name: n, mr: &zonerec.MemberRule{Rule: zonerec.RuleGrant}})
	}
	zonerec.SortLeaves(answer)
	var logs []string
	r := &Renderer{logged: map[string]string{}, Logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}
	for _, d := range []string{"com", "example.com", "www.example.com"} {
		r.zones = append(r.zones, &zone{cfg: zoneConfig(d, id(byte(len(d))))})
	}
	out := &verdict{answer: answer, rules: rules, zone: &Zone{Domain: "example.com", Serial: 3}}
	r.childZones(r.zones[1], out)
	var got []string
	for _, c := range out.children {
		got = append(got, c.Domain)
	}
	if strings.Join(got, " ") != "shop.example.com" || len(out.rules) != 1 {
		t.Fatalf("children %v, %d rules", got, len(out.rules))
	}
	line := strings.Join(logs, "\n")
	for _, want := range []string{
		"no child zone x.www.example.com: it is at or below the configured zone www.example.com",
		"no child zone www.example.com: it is at or below the configured zone www.example.com",
		"its name passes 253 bytes",
		"its file name would pass 255 bytes",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the log lacks %q:\n%s", want, line)
		}
	}
	if childFits("shop.example.com") != "" {
		t.Fatal("childFits")
	}
}

// A child zone whose cut carries keys (Zone.Multi) is in group bdns-multi,
// kept across a restart; once its keys are gone it is back in bdns-child.
// A zone that is not a child is never multi.
func TestKnotMultiGroup(t *testing.T) {
	dir := t.TempDir()
	none := []string{}
	cfg := BackendConfig{Kind: "knot", Dir: dir, Catalog: true, CatalogZone: DefaultCatalogZone, Reload: &none, CatalogGroups: true}
	a := id(0x11)
	zc := []ZoneConfig{zoneConfig("example.com", a)}
	keys := &zonerec.Leaf{Type: zonerec.TypeDNSKEY, TTL: 3600, Data: []zonerec.Data{{zonerec.Raw(append([]byte{1, 0, 3, 14}, make([]byte, 96)...))}}}
	if (&Zone{Domain: "example.com", Leaves: []*zonerec.Leaf{keys}}).Multi() {
		t.Fatal("a zone that is not a child is multi")
	}
	label := ChildLabel(a, "shop.example.com")
	group := func(want string) {
		t.Helper()
		cat := string(mustRead(t, filepath.Join(dir, DefaultCatalogZone+".zone")))
		if !strings.Contains(cat, "group."+label+".zones 0 IN TXT \""+want+"\"\n") {
			t.Fatalf("the child is not in %s:\n%s", want, cat)
		}
	}
	k := NewKnot(cfg, t.Logf)
	if err := k.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	render := func(k *Knot, leaves ...*zonerec.Leaf) {
		t.Helper()
		for _, z := range []*Zone{{Domain: "example.com", Origin: a, Serial: 1, DNSSEC: &Signed{}},
			{Domain: "shop.example.com", Origin: a, Serial: 1, Child: true, Leaves: leaves}} {
			if err := k.Render(z); err != nil {
				t.Fatal(err)
			}
		}
		if err := k.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	render(k, keys)
	group(GroupMulti)

	k2 := NewKnot(cfg, t.Logf)
	if err := k2.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	if err := k2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	group(GroupMulti)
	render(k2)
	group(GroupChild)
}
