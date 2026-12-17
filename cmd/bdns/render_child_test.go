package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// A member name at a cut of a signed origin, end to end: bdns sign accepts
// the binding _bweb.<cut> and does not sign it in the parent; the renderer
// writes the parent with the delegation alone and a child zone at the cut
// with the cut's NS, glue and binding, under its own catalog label and the
// bdns-child group; a restart keeps the child's file, and a child the
// origin no longer has is withdrawn.
func TestRenderSignedChild(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1.example.net.", "ns2.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file, "-rname", "hostmaster.example.com")
	ds := []*dns.DS{derived(t, cold, dnskey.KSK, 1).ToDS(dns.SHA256)}

	// The cut, its glue and DS, its member rule and its binding, in the
	// origin's own leaves; each write is signed as it is written.
	writer := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	site := strings.Repeat("b3", 32)
	r.ok("set", "-origin", "example.com", "shop", "300", "NS", "ns.shop")
	r.ok("set", "-origin", "example.com", "ns.shop", "300", "A", "192.0.2.53")
	r.ok("set", "-origin", "example.com", "shop", "300", "DS", "12345 14 4 "+strings.Repeat("5a", 48))
	r.ok("grant", "-origin", "example.com", "shop", writer)
	r.ok("bind", "-origin", "example.com", "shop", site)
	v := signed(t, r)
	for _, x := range v.sigs.Sets {
		if x.Name.String() == "_bweb.shop" {
			t.Fatal("the binding below the cut is signed in the parent")
		}
	}

	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		b := cfg["backends"].([]map[string]any)[:1]
		b[0]["catalog_groups"] = true
		cfg["backends"] = b
	})
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%s", not, n.logs.lines())
	}
	parent := n.zone("example.com")
	if err := validates(t, r, parent, ds); err != nil {
		t.Fatalf("%v\n%s", err, parent)
	}
	if strings.Contains(parent, "_bweb") || !strings.Contains(parent, "shop 300 IN NS ns.shop\n") || !strings.Contains(parent, "ns.shop 300 IN A 192.0.2.53\n") {
		t.Fatalf("the parent:\n%s", parent)
	}
	child := n.zone("shop.example.com")
	for _, want := range []string{
		"; bdns-render 1 shop.example.com " + com.origin + " child\n",
		"$ORIGIN shop.example.com.\n",
		"@ 300 IN NS ns\n",
		"ns 300 IN A 192.0.2.53\n",
		`_bweb 300 IN TXT "v=bweb1 site=` + site + `"` + "\n",
		"@ 60 IN CAA 0 issue \";\"\n",
	} {
		if !strings.Contains(child, want) {
			t.Fatalf("the child zone lacks %q:\n%s", want, child)
		}
	}
	if strings.Contains(child, "RRSIG") || strings.Contains(child, " DS ") {
		t.Fatalf("the child zone:\n%s", child)
	}
	cat := n.catalog()
	if !strings.Contains(cat, "group.") || !strings.Contains(cat, `"bdns-child"`) || !strings.Contains(cat, `"bdns-presigned"`) || !strings.Contains(cat, " PTR shop.example.com.\n") {
		t.Fatalf("the catalog:\n%s", cat)
	}

	// Without catalog_groups the child zone is refused: Knot DNS would
	// serve it unsigned under the parent's DS. The parent is written.
	u := r.node(filepath.Join(t.TempDir(), "u"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["backends"] = cfg["backends"].([]map[string]any)[:1]
	})
	if not := u.pass(); not["example.com"] != "backend" {
		t.Fatalf("got %v", not)
	}
	if logs := strings.Join(u.logs.lines(), "\n"); !strings.Contains(logs, "child zone shop.example.com: a child zone of a signed origin is not written without catalog_groups") || u.zone("shop.example.com") != "" || u.zone("example.com") == "" {
		t.Fatal(logs)
	}

	// A restart keeps the child's file and its group.
	again := r.node(filepath.Dir(n.knot), []zoneArg{com}, func(cfg map[string]any) {
		b := cfg["backends"].([]map[string]any)[:1]
		b[0]["catalog_groups"] = true
		cfg["backends"] = b
	})
	if again.zone("shop.example.com") != child || again.catalog() != cat {
		t.Fatal("a restart changed the child zone or the catalog")
	}

	// The cut goes: its child zone is withdrawn, after the restart too.
	r.ok("grant", "-origin", "example.com", "-drop", "shop", writer)
	if not := again.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%s", not, again.logs.lines())
	}
	if again.zone("shop.example.com") != "" || strings.Contains(again.catalog(), "shop.example.com") {
		t.Fatalf("the child zone stays:\n%s", again.catalog())
	}
	if logs := strings.Join(again.logs.lines(), "\n"); !strings.Contains(logs, "child zone shop.example.com withdrawn") {
		t.Fatal(logs)
	}
}
