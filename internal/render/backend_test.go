package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs (run go test ./internal/render -update after a deliberate change)\ngot:\n%s\nwant:\n%s", name, got, want)
	}
}

func id(b byte) [32]byte {
	var x [32]byte
	for i := range x {
		x[i] = b
	}
	return x
}

func leaf(t *testing.T, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, ttl, typ, records, "")
	if err != nil {
		t.Fatalf("%s %s: %v", name, typ, err)
	}
	return l
}

// answer is what an origin answers with the leaves, in key order.
func answer(t *testing.T, origin [32]byte, set []*zonerec.Leaf, own ...*zonerec.Leaf) []*zonerec.Leaf {
	t.Helper()
	zonerec.SortLeaves(set)
	zonerec.SortLeaves(own)
	out, err := zonerec.Answer(set, own, origin)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wires are a leaf's records on the wire under domain, sorted.
func wires(l *zonerec.Leaf, domain string) []string {
	var out []string
	for _, d := range l.Data {
		out = append(out, hex.EncodeToString(d.Wire(labelsOf(domain))))
	}
	sort.Strings(out)
	return out
}

// parses reads a master file with a zone parser of its own and holds it to
// the zone: one SOA with the zone's serial, then exactly the zone's
// records, name for name and byte for byte on the wire.
func parses(t *testing.T, file []byte, z *Zone) *dns.SOA {
	t.Helper()
	var soa *dns.SOA
	got := map[string][]string{}
	ttls := map[string]uint32{}
	zp := dns.NewZoneParser(bytes.NewReader(file), "", "golden")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		h := rr.Header()
		if h.Class != dns.ClassINET {
			t.Fatalf("%s: class %d", h.Name, h.Class)
		}
		if s, ok := rr.(*dns.SOA); ok {
			if soa != nil || h.Name != z.Domain+"." {
				t.Fatalf("SOA %v", rr)
			}
			soa = s
			continue
		}
		buf := make([]byte, dns.MaxMsgSize)
		rr.Header().Rdlength = 0
		off, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			t.Fatalf("%v: %v", rr, err)
		}
		// The data follows the name, type, class, TTL and length.
		start := len(h.Name) + 1 + 10
		if h.Name == "." {
			start = 1 + 10
		}
		key := strings.ToLower(h.Name) + " " + present.TypeName(h.Rrtype)
		got[key] = append(got[key], hex.EncodeToString(buf[start:off]))
		ttls[key] = h.Ttl
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("the master file does not parse: %v\n%s", err, file)
	}
	if soa == nil || soa.Serial != z.Serial {
		t.Fatalf("SOA %v, want serial %d", soa, z.Serial)
	}
	want := map[string][]string{}
	for _, l := range z.Leaves {
		name := z.Domain + "."
		if len(l.Name) > 0 {
			name = strings.Join(l.Name, ".") + "." + name
		}
		key := name + " " + present.TypeName(l.Type)
		want[key] = wires(l, z.Domain)
		if ttls[key] != l.TTL {
			t.Errorf("%s: TTL %d, want %d", key, ttls[key], l.TTL)
		}
	}
	for k := range got {
		sort.Strings(got[k])
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the master file parses to other records than the zone's\ngot:  %v\nwant: %v\n%s", got, want, file)
	}
	return soa
}

// The master file writer: SOA synthesis from the apex NS, relative and
// absolute names in data, TXT escapes, a wildcard, a scoped leaf that wins
// over an unscoped one, an own leaf that wins over both, and types with
// and without a layout. Each golden file parses back to the zone.
func TestMasterFile(t *testing.T) {
	origin := id(0x11)
	scoped := leaf(t, "shop", "60", "A", "192.0.2.80")
	scoped.Scope = origin[:]
	other := leaf(t, "shop", "60", "AAAA", "2001:db8::81")
	otherID := id(0x22)
	other.Scope = otherID[:]
	// A type with no layout here, holding a name: written in RFC 3597 form
	// with the name in full.
	odd := &zonerec.Leaf{Name: zonerec.Name{"odd"}, Type: 65280, TTL: 30,
		Data: []zonerec.Data{{zonerec.Raw([]byte{0, 7}), zonerec.Rel("target")}, {zonerec.Raw([]byte{0, 9}), zonerec.Abs("target", "example", "net")}}}
	if err := odd.SortData(); err != nil {
		t.Fatal(err)
	}
	set := []*zonerec.Leaf{
		leaf(t, "@", "3600", "NS", "ns1", "ns2.example.net."),
		leaf(t, "@", "3600", "MX", "10 mail", "20 backup.example.net."),
		leaf(t, "@", "300", "TXT", `"v=spf1 -all"`, `"semi;colon" "quote\"d" "back\\slash" "bytes\200\001"`),
		leaf(t, "@", "300", "CAA", `0 issue "ca.example.net"`),
		leaf(t, "@", "300", "HTTPS", `1 . alpn="h2,h3"`),
		leaf(t, "ns1", "300", "A", "192.0.2.53"),
		leaf(t, "mail", "300", "A", "192.0.2.25"),
		leaf(t, "mail", "300", "AAAA", "2001:db8::25"),
		leaf(t, "www", "300", "A", "192.0.2.2", "192.0.2.1"),
		leaf(t, "ftp", "300", "CNAME", "www"),
		leaf(t, "*", "60", "A", "192.0.2.99"),
		leaf(t, "*.wild", "60", "TXT", `"any"`),
		leaf(t, "_sip._tcp", "300", "SRV", "10 5 5060 sip", "20 5 5060 sip.example.net."),
		leaf(t, "shop", "60", "A", "192.0.2.1"),
		leaf(t, "api", "60", "A", "192.0.2.3"),
		leaf(t, "raw", "60", "TYPE65281", `\# 3 010203`),
		scoped, other, odd,
	}
	own := leaf(t, "api", "30", "A", "192.0.2.9")
	z := &Zone{Domain: "example.com", Origin: origin, Serial: 7, Leaves: answer(t, origin, set, own)}
	file, noNS := MasterFile(z)
	if noNS {
		t.Fatal("the zone has an apex NS")
	}
	golden(t, "example.com.zone", file)
	soa := parses(t, file, z)
	if soa.Ns != "ns1.example.com." || soa.Mbox != "hostmaster.example.com." || soa.Refresh != 3600 || soa.Retry != 600 || soa.Expire != 604800 || soa.Minttl != 300 || soa.Hdr.Ttl != 3600 {
		t.Fatalf("SOA %v", soa)
	}
	for _, want := range []string{"shop 60 IN A 192.0.2.80\n", "api 30 IN A 192.0.2.9\n", "* 60 IN A 192.0.2.99\n", "@ 3600 IN MX 20 backup.example.net.\n"} {
		if !bytes.Contains(file, []byte(want)) {
			t.Errorf("the file lacks %q", want)
		}
	}
	for _, not := range []string{"192.0.2.1\nshop", "2001:db8::81", "192.0.2.3"} {
		if bytes.Contains(file, []byte(not)) {
			t.Errorf("the file holds %q, which the origin does not answer", not)
		}
	}
	// The same zone, the same bytes: leaves handed over in another order
	// of construction give the same file.
	again, _ := MasterFile(&Zone{Domain: "example.com", Origin: origin, Serial: 7, Leaves: answer(t, origin, append([]*zonerec.Leaf{}, set...), own)})
	if !bytes.Equal(file, again) {
		t.Fatal("the same zone gave two files")
	}
}

// A zone with no apex NS is written, with ns.<domain> in its SOA, and the
// configured SOA fields replace the defaults.
func TestMasterFileSOA(t *testing.T) {
	origin := id(0x33)
	z := &Zone{Domain: "example.org", Origin: origin, Serial: 4294967295, Leaves: answer(t, origin, []*zonerec.Leaf{leaf(t, "www", "300", "A", "192.0.2.1")})}
	file, noNS := MasterFile(z)
	if !noNS {
		t.Fatal("no apex NS was not reported")
	}
	golden(t, "example.org.zone", file)
	if soa := parses(t, file, z); soa.Ns != "ns.example.org." {
		t.Fatalf("SOA %v", soa)
	}
	z.SOA = SOAConfig{MName: "ns.example.net", RName: "dns.example.net", TTL: 60, Refresh: 7200, Retry: 900, Expire: 1209600, Minimum: 60}
	file, _ = MasterFile(z)
	golden(t, "example.org.soa.zone", file)
	soa := parses(t, file, z)
	if soa.Ns != "ns.example.net." || soa.Mbox != "dns.example.net." || soa.Hdr.Ttl != 60 || soa.Refresh != 7200 || soa.Retry != 900 || soa.Expire != 1209600 || soa.Minttl != 60 {
		t.Fatalf("SOA %v", soa)
	}
	// An absolute NS target is the SOA's server as it stands.
	z = &Zone{Domain: "example.org", Origin: origin, Serial: 1, Leaves: answer(t, origin, []*zonerec.Leaf{leaf(t, "@", "300", "NS", "ns.example.net.")})}
	file, noNS = MasterFile(z)
	if soa := parses(t, file, z); noNS || soa.Ns != "ns.example.net." {
		t.Fatalf("SOA %v", soa)
	}
}

// A leaf whose name, or a name in its data, would pass 255 bytes under the
// domain is left out and reported; under a shorter domain it is written.
func TestFit(t *testing.T) {
	origin := id(0x44)
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) // 192 bytes on the wire
	leaves := answer(t, origin, []*zonerec.Leaf{
		leaf(t, long, "300", "A", "192.0.2.1"),
		leaf(t, "mx", "300", "MX", "10 "+long),
		leaf(t, "abs", "300", "MX", "10 "+long+".example.net."),
		leaf(t, "www", "300", "A", "192.0.2.2"),
	})
	domain := strings.Repeat("d", 50) + ".example.com" // 64 bytes on the wire with its root
	kept, skipped := Fit(leaves, domain)
	if len(kept) != 2 || len(skipped) != 2 {
		t.Fatalf("kept %d, skipped %d", len(kept), len(skipped))
	}
	for _, l := range skipped {
		if l.Name.String() != long && l.Name.String() != "mx" {
			t.Fatalf("skipped %s", l.Name)
		}
	}
	z := &Zone{Domain: domain, Origin: origin, Serial: 2, Leaves: kept}
	file, _ := MasterFile(z)
	golden(t, "long.zone", file)
	parses(t, file, z)
	if kept, skipped := Fit(leaves, "example.com"); len(kept) != 4 || len(skipped) != 0 {
		t.Fatalf("under a short domain: kept %d, skipped %d", len(kept), len(skipped))
	}
}

func TestCatalogFile(t *testing.T) {
	a, b := id(0x11), id(0x22)
	file := CatalogFile("bdns.catalog.invalid", 3, map[string][32]byte{"example.org": b, "example.com": a})
	golden(t, "catalog.zone", file)
	members := map[string]string{}
	version := ""
	zp := dns.NewZoneParser(bytes.NewReader(file), "", "catalog")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		switch r := rr.(type) {
		case *dns.TXT:
			if r.Hdr.Name == "version.bdns.catalog.invalid." {
				version = strings.Join(r.Txt, "")
			}
		case *dns.PTR:
			label, ok := strings.CutSuffix(r.Hdr.Name, ".zones.bdns.catalog.invalid.")
			if !ok {
				t.Fatalf("PTR at %s", r.Hdr.Name)
			}
			members[r.Ptr] = label
		case *dns.SOA:
			if r.Serial != 3 {
				t.Fatalf("serial %d", r.Serial)
			}
		}
	}
	if err := zp.Err(); err != nil {
		t.Fatal(err)
	}
	if version != "2" || len(members) != 2 || members["example.com."] != CatalogLabel(a) || members["example.org."] != CatalogLabel(b) || len(CatalogLabel(a)) != 28 {
		t.Fatalf("version %q, members %v", version, members)
	}
	if catalogSerial(file) != 3 {
		t.Fatal("the serial does not read back")
	}
}

func TestHostsFile(t *testing.T) {
	origin := id(0x11)
	bad := &zonerec.Leaf{Name: zonerec.Name{"bad"}, Type: zonerec.TypeA, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{1, 2, 3})}}}
	z := &Zone{Domain: "example.com", Origin: origin, Serial: 7, Leaves: answer(t, origin, []*zonerec.Leaf{
		leaf(t, "@", "300", "A", "192.0.2.10"),
		leaf(t, "@", "300", "NS", "ns1"),
		leaf(t, "@", "300", "TXT", `"text"`),
		leaf(t, "www", "300", "A", "192.0.2.2", "192.0.2.1"),
		leaf(t, "www", "300", "AAAA", "2001:db8::1"),
		leaf(t, "a.b", "300", "AAAA", "2001:db8:0:0:0:0:0:2"),
		leaf(t, "*", "60", "A", "192.0.2.99"),
		leaf(t, "ftp", "300", "CNAME", "www"),
		bad,
	})}
	file, skipped := HostsFile(z)
	golden(t, "example.com.hosts", file)
	// NS, TXT, the wildcard, CNAME and the address that is not one.
	if skipped != 5 {
		t.Fatalf("skipped %d", skipped)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(file)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !strings.HasSuffix(f[1], "example.com") {
			t.Fatalf("line %q", line)
		}
	}
}

func knotConfig(dir string, catalog bool) BackendConfig {
	none := []string{}
	c := BackendConfig{Kind: "knot", Dir: dir, Catalog: catalog, Reload: &none}
	if catalog {
		c.CatalogZone = DefaultCatalogZone
	}
	return c
}

func zoneConfig(domain string, origin [32]byte) ZoneConfig {
	return ZoneConfig{Domain: domain, Origin: hex.EncodeToString(origin[:]), id: origin}
}

func quiet(string, ...any) {}

func listing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// The knot back end: a file a zone, a catalog of them, the reload command
// only when a file changed, and a removal that drops the member first.
func TestKnotBackend(t *testing.T) {
	dir := t.TempDir()
	a, b := id(0x11), id(0x22)
	k := NewKnot(knotConfig(dir, true), quiet)
	k.reload = []string{"reload"}
	reloads := 0
	var fail error
	k.run = func(_ context.Context, argv []string) error {
		if len(argv) != 1 || argv[0] != "reload" {
			t.Errorf("reload ran %v", argv)
		}
		reloads++
		return fail
	}
	zones := []ZoneConfig{zoneConfig("example.com", a), zoneConfig("example.org", b)}
	if err := k.Reconcile(zones); err != nil {
		t.Fatal(err)
	}
	za := &Zone{Domain: "example.com", Origin: a, Serial: 1, Leaves: answer(t, a, []*zonerec.Leaf{leaf(t, "@", "300", "NS", "ns1"), leaf(t, "ns1", "300", "A", "192.0.2.53")})}
	zb := &Zone{Domain: "example.org", Origin: b, Serial: 1, Leaves: answer(t, b, []*zonerec.Leaf{leaf(t, "@", "300", "NS", "ns1"), leaf(t, "ns1", "300", "A", "192.0.2.54")})}
	pass := func(zs ...*Zone) {
		t.Helper()
		for _, z := range zs {
			if err := k.Render(z); err != nil {
				t.Fatal(err)
			}
		}
		if err := k.Flush(); err != nil && fail == nil {
			t.Fatal(err)
		}
	}
	pass(za, zb)
	if reloads != 1 {
		t.Fatalf("%d reloads after the first pass", reloads)
	}
	catalog := filepath.Join(dir, DefaultCatalogZone+".zone")
	raw, _ := os.ReadFile(catalog)
	if catalogSerial(raw) != 1 || !bytes.Contains(raw, []byte(CatalogLabel(a)+".zones 0 IN PTR example.com.\n")) || !bytes.Contains(raw, []byte(" PTR example.org.\n")) {
		t.Fatalf("catalog:\n%s", raw)
	}
	// Nothing changed: nothing is written and nothing reloads.
	pass(za, zb)
	if reloads != 1 {
		t.Fatalf("%d reloads after a pass that changed nothing", reloads)
	}
	// A zone changed: its file, one reload, and the catalog stays.
	za.Serial = 2
	pass(za, zb)
	if again, _ := os.ReadFile(catalog); reloads != 2 || !bytes.Equal(raw, again) {
		t.Fatalf("%d reloads, catalog changed %v", reloads, !bytes.Equal(raw, again))
	}
	// A reload that fails is run again at the next pass.
	za.Serial = 3
	fail = os.ErrDeadlineExceeded
	pass(za, zb)
	fail = nil
	pass(za, zb)
	if reloads != 4 {
		t.Fatalf("%d reloads after a failed one", reloads)
	}
	// A removal: the catalog drops the member, then the file goes.
	if err := k.Remove("example.org"); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(catalog)
	if catalogSerial(raw) != 2 || bytes.Contains(raw, []byte("example.org")) || reloads != 5 {
		t.Fatalf("after a removal: %d reloads, catalog:\n%s", reloads, raw)
	}
	if got := listing(t, dir); !reflect.DeepEqual(got, []string{DefaultCatalogZone + ".zone", "example.com.zone"}) {
		t.Fatalf("directory %v", got)
	}
	// Removing what is not there does nothing.
	if err := k.Remove("example.org"); err != nil || k.Flush() != nil || reloads != 5 {
		t.Fatalf("a second removal: %v, %d reloads", err, reloads)
	}
	// It comes back as a member.
	pass(zb)
	raw, _ = os.ReadFile(catalog)
	if catalogSerial(raw) != 3 || !bytes.Contains(raw, []byte("example.org")) {
		t.Fatalf("after it came back:\n%s", raw)
	}
}

// Two back ends given the same zone write the same bytes, whatever each
// wrote before (statement P1 rests on it).
func TestSameInputSameFile(t *testing.T) {
	origin := id(0x11)
	mk := func() *Zone {
		return &Zone{Domain: "example.com", Origin: origin, Serial: 9, Leaves: answer(t, origin, []*zonerec.Leaf{
			leaf(t, "www", "300", "A", "192.0.2.2", "192.0.2.1"), leaf(t, "@", "300", "NS", "ns1"), leaf(t, "ns1", "300", "A", "192.0.2.53")})}
	}
	d1, d2 := t.TempDir(), t.TempDir()
	k1, k2 := NewKnot(knotConfig(d1, false), quiet), NewKnot(knotConfig(d2, false), quiet)
	// The second wrote an earlier state first.
	earlier := mk()
	earlier.Serial = 8
	if err := k2.Render(earlier); err != nil {
		t.Fatal(err)
	}
	for _, k := range []*Knot{k1, k2} {
		if err := k.Render(mk()); err != nil {
			t.Fatal(err)
		}
		if err := k.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	f1, _ := os.ReadFile(filepath.Join(d1, "example.com.zone"))
	f2, _ := os.ReadFile(filepath.Join(d2, "example.com.zone"))
	if len(f1) == 0 || !bytes.Equal(f1, f2) {
		t.Fatalf("two renderers, two files:\n%s\n%s", f1, f2)
	}
	if st, err := os.Stat(filepath.Join(d1, "example.com.zone")); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", st, err)
	}
}

// A restart: the files of zones no longer configured go, by their marker;
// a configured zone's file stays, and the catalog lists it; nothing the
// renderer did not write is touched.
func TestReconcile(t *testing.T) {
	a, b, c := id(0x11), id(0x22), id(0x33)
	kdir, hdir := t.TempDir(), t.TempDir()
	hosts := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: hdir}, nil)
	k := NewKnot(knotConfig(kdir, true), quiet)
	for domain, origin := range map[string][32]byte{"example.com": a, "example.org": b, "example.net": c} {
		z := &Zone{Domain: domain, Origin: origin, Serial: 1, Leaves: answer(t, origin, []*zonerec.Leaf{leaf(t, "www", "300", "A", "192.0.2.1")})}
		if err := k.Render(z); err != nil {
			t.Fatal(err)
		}
		if err := hosts.Render(z); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	// What an operator keeps beside them, and what a stopped renderer left.
	mine := "; my own zone\n$ORIGIN example.edu.\n"
	for path, body := range map[string]string{
		filepath.Join(kdir, "example.edu.zone"):         mine,
		filepath.Join(kdir, "notes.txt"):                ";" + marker + "example.com x\n",
		filepath.Join(kdir, tmpPrefix+"123"):            "half",
		filepath.Join(hdir, "static.hosts"):             "192.0.2.7 static.example.com\n",
		filepath.Join(hdir, tmpPrefix+"456"):            "half",
		filepath.Join(kdir, "old.catalog.invalid.zone"): ";" + marker + "catalog old.catalog.invalid\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(kdir, "keys.zone"), 0o755); err != nil {
		t.Fatal(err)
	}
	// example.org is no longer configured; example.net is, under another origin.
	zones := []ZoneConfig{zoneConfig("example.com", a), zoneConfig("example.net", id(0x44))}
	k = NewKnot(knotConfig(kdir, true), quiet)
	reloads := 0
	k.reload, k.run = []string{"reload"}, func(context.Context, []string) error { reloads++; return nil }
	hosts = NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: hdir}, nil)
	if err := k.Reconcile(zones); err != nil {
		t.Fatal(err)
	}
	if err := hosts.Reconcile(zones); err != nil {
		t.Fatal(err)
	}
	if got, want := listing(t, kdir), []string{DefaultCatalogZone + ".zone", "example.com.zone", "example.edu.zone", "keys.zone", "notes.txt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("knot directory %v, want %v", got, want)
	}
	if got, want := listing(t, hdir), []string{"example.com.hosts", "static.hosts"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts directory %v, want %v", got, want)
	}
	if raw, _ := os.ReadFile(filepath.Join(kdir, "example.edu.zone")); string(raw) != mine {
		t.Fatal("an operator's file was changed")
	}
	// The first flush brings the catalog in line and reloads once.
	if err := k.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(kdir, DefaultCatalogZone+".zone"))
	if reloads != 1 || catalogSerial(raw) != 2 || !bytes.Contains(raw, []byte("PTR example.com.")) || bytes.Contains(raw, []byte("example.org")) || bytes.Contains(raw, []byte("example.net")) {
		t.Fatalf("%d reloads, catalog:\n%s", reloads, raw)
	}
	if err := k.Flush(); err != nil || reloads != 1 {
		t.Fatalf("a flush with nothing to do: %v, %d reloads", err, reloads)
	}
	// A removal never takes a file the renderer did not write.
	if err := k.Remove("example.edu"); err != nil || k.Flush() != nil {
		t.Fatal(err)
	}
	if err := hosts.Remove("static"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(kdir, "example.edu.zone")); err != nil {
		t.Fatal("a removal took an operator's file")
	}
	if _, err := os.Stat(filepath.Join(hdir, "static.hosts")); err != nil {
		t.Fatal("a removal took an operator's hosts file")
	}
}

// The dnsmasq back end counts what a hosts file cannot hold, and removes
// its own file.
func TestDnsmasqBackend(t *testing.T) {
	dir := t.TempDir()
	left := map[string]int{}
	d := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: dir}, func(domain string, n int) { left[domain] = n })
	origin := id(0x11)
	z := &Zone{Domain: "example.com", Origin: origin, Serial: 1, Leaves: answer(t, origin, []*zonerec.Leaf{
		leaf(t, "www", "300", "A", "192.0.2.1"), leaf(t, "@", "300", "MX", "10 mail"), leaf(t, "mail", "300", "AAAA", "2001:db8::25")})}
	if err := d.Render(z); err != nil || d.Flush() != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "example.com.hosts"))
	if left["example.com"] != 1 || !bytes.Contains(raw, []byte("192.0.2.1 www.example.com\n")) || !bytes.Contains(raw, []byte("2001:db8::25 mail.example.com\n")) || bytes.Contains(raw, []byte("MX")) {
		t.Fatalf("left %v:\n%s", left, raw)
	}
	if err := d.Remove("example.com"); err != nil {
		t.Fatal(err)
	}
	if got := listing(t, dir); len(got) != 0 {
		t.Fatalf("after a removal: %v", got)
	}
}
