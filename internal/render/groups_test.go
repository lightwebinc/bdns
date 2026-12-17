package render

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bdns/zonerec"
)

// With catalog_groups, a signed zone is a member of group bdns-presigned
// and an unsigned one of none; a restart keeps the groups the catalog on
// disk names until a pass renders the zone again. Without it, no member
// has a group.
func TestCatalogGroups(t *testing.T) {
	dir := t.TempDir()
	none := []string{}
	cfg := BackendConfig{Kind: "knot", Dir: dir, Catalog: true, CatalogZone: DefaultCatalogZone, Reload: &none, CatalogGroups: true}
	a := id(0x11)
	zc := []ZoneConfig{zoneConfig("example.com", a)}
	k := NewKnot(cfg, t.Logf)
	if err := k.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	z := &Zone{Domain: "example.com", Origin: a, Serial: 1}
	flush := func(k *Knot, z *Zone) string {
		t.Helper()
		if z != nil {
			if err := k.Render(z); err != nil {
				t.Fatal(err)
			}
		}
		if err := k.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
		return string(mustRead(t, filepath.Join(dir, DefaultCatalogZone+".zone")))
	}
	group := "group." + CatalogLabel(a) + ".zones 0 IN TXT \"bdns-presigned\"\n"
	if c := flush(k, z); strings.Contains(c, "group.") {
		t.Fatalf("an unsigned zone has a group:\n%s", c)
	}
	z.DNSSEC = &Signed{}
	if c := flush(k, z); !strings.Contains(c, group) {
		t.Fatalf("a signed zone has no group:\n%s", c)
	}
	// A restart: the group stays though no pass rendered the zone yet.
	k2 := NewKnot(cfg, t.Logf)
	if err := k2.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	if c := flush(k2, nil); !strings.Contains(c, group) {
		t.Fatalf("the group is gone at a restart:\n%s", c)
	}
	// Without catalog_groups, none.
	cfg.CatalogGroups = false
	k3 := NewKnot(cfg, t.Logf)
	if err := k3.Reconcile(zc); err != nil {
		t.Fatal(err)
	}
	if c := flush(k3, z); strings.Contains(c, "group.") {
		t.Fatalf("a group without catalog_groups:\n%s", c)
	}
}

// A signed zone is not written to a hosts file: dnsmasq would serve it
// unsigned under its DS. The hosts file written before it was signed goes.
func TestDnsmasqRefusesSigned(t *testing.T) {
	dir := t.TempDir()
	d := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: dir}, nil)
	z := &Zone{Domain: "example.com", Origin: id(0x11), Serial: 1, Leaves: []*zonerec.Leaf{
		{Name: zonerec.Name{"www"}, Type: zonerec.TypeA, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{192, 0, 2, 1})}}}}}
	if err := d.Render(z); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "example.com.hosts")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	z.DNSSEC = &Signed{}
	if err := d.Render(z); !errors.Is(err, ErrSignedHosts) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unsigned hosts file is still there: %v", err)
	}
}
