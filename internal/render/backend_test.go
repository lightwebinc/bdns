package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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

var line3597 = regexp.MustCompile(`^(\S+) (\d+) IN TYPE(\d+) \\# (\d+) ([0-9a-f]+)$`)

// parses reads a master file back and holds it to the zone: one SOA with
// the zone's serial, then exactly the zone's records and nothing else,
// name for name and byte for byte on the wire.
//
// A line in RFC 3597 form is read here, by its own rule (TYPE<n>, a
// length, that many bytes in hex): a DNS library that knows the type would
// read the bytes as the type's layout and refuse or change the ones that
// are not, and the file's claim is the bytes. Every other line is read by
// the library's zone parser.
func parses(t testing.TB, file []byte, z *Zone) *dns.SOA {
	t.Helper()
	var soa *dns.SOA
	got := map[string][]string{}
	ttls := map[string]uint32{}
	add := func(name string, typ uint16, ttl uint32, wire []byte) {
		key := name + " " + present.TypeName(typ)
		got[key] = append(got[key], hex.EncodeToString(wire))
		ttls[key] = ttl
	}
	var rest bytes.Buffer
	for _, line := range strings.SplitAfter(string(file), "\n") {
		m := line3597.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil {
			rest.WriteString(line)
			continue
		}
		ttl, _ := strconv.ParseUint(m[2], 10, 32)
		typ, _ := strconv.ParseUint(m[3], 10, 16)
		n, _ := strconv.Atoi(m[4])
		wire, err := hex.DecodeString(m[5])
		if err != nil || len(wire) != n || typ == 0 {
			t.Fatalf("a line in RFC 3597 form that is not one: %q", line)
		}
		name := z.Domain + "."
		if m[1] != "@" {
			name = m[1] + "." + name
		}
		add(name, uint16(typ), uint32(ttl), wire)
	}
	zp := dns.NewZoneParser(&rest, "", "golden")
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
		add(strings.ToLower(h.Name), h.Rrtype, h.Ttl, buf[len(h.Name)+1+10:off])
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
	for _, k := range skipped {
		if (k.Leaf.Name.String() != long && k.Leaf.Name.String() != "mx") || !strings.Contains(k.Why, "255 bytes") {
			t.Fatalf("skipped %s: %s", k.Leaf.Name, k.Why)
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
	k.run = func(_ context.Context, argv []string, _ time.Duration) error {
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
		if err := k.Flush(context.Background()); err != nil && fail == nil {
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
	// A reload that fails is not run again at every pass: after 1 s, then
	// 2 s, doubling to a minute, and at once after one that worked.
	clock := time.Unix(1_800_000_000, 0)
	k.now = func() time.Time { return clock }
	var outcomes []bool
	k.reloaded = func(ok bool) { outcomes = append(outcomes, ok) }
	za.Serial = 3
	fail = os.ErrDeadlineExceeded
	pass(za, zb)
	pass(za, zb)
	pass(za, zb)
	if reloads != 3 {
		t.Fatalf("%d reloads: a failed reload was run again at once", reloads)
	}
	clock = clock.Add(time.Second)
	pass(za, zb) // fails again: now 2 s
	clock = clock.Add(time.Second)
	pass(za, zb)
	if reloads != 4 || k.wait != 2*time.Second {
		t.Fatalf("%d reloads, waiting %s", reloads, k.wait)
	}
	for i := 0; i < 10; i++ {
		clock = clock.Add(k.wait)
		pass(za, zb)
	}
	if k.wait != time.Minute || reloads != 14 {
		t.Fatalf("%d reloads, waiting %s", reloads, k.wait)
	}
	// A withdrawal while the reload fails: the catalog drops the member
	// and the file goes all the same.
	if err := k.Remove("example.org"); err != nil {
		t.Fatal(err)
	}
	pass(za)
	if _, err := os.Stat(filepath.Join(dir, "example.org.zone")); err == nil || bytes.Contains(mustRead(t, catalog), []byte("example.org")) {
		t.Fatal("a failing reload held back a withdrawal")
	}
	fail = nil
	clock = clock.Add(time.Minute)
	pass(za, zb)
	if reloads != 15 || k.wait != 0 || k.dirty || outcomes[len(outcomes)-1] != true || outcomes[0] != false || len(outcomes) != 13 {
		t.Fatalf("%d reloads, waiting %s, outcomes %v", reloads, k.wait, outcomes)
	}
	reloads = 4
	// A removal: the catalog drops the member, then the file goes.
	if err := k.Remove("example.org"); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(catalog)
	if catalogSerial(raw) != 4 || bytes.Contains(raw, []byte("example.org")) || reloads != 5 {
		t.Fatalf("after a removal: %d reloads, catalog:\n%s", reloads, raw)
	}
	if got := listing(t, dir); !reflect.DeepEqual(got, []string{DefaultCatalogZone + ".zone", "example.com.zone"}) {
		t.Fatalf("directory %v", got)
	}
	// Removing what is not there does nothing.
	if err := k.Remove("example.org"); err != nil || k.Flush(context.Background()) != nil || reloads != 5 {
		t.Fatalf("a second removal: %v, %d reloads", err, reloads)
	}
	// It comes back as a member.
	pass(zb)
	raw, _ = os.ReadFile(catalog)
	if catalogSerial(raw) != 5 || !bytes.Contains(raw, []byte("example.org")) {
		t.Fatalf("after it came back:\n%s", raw)
	}
}

// Two back ends given the same zone write the same bytes, whatever each
// wrote before: two renderers that write the same files rest on it.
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
		if err := k.Flush(context.Background()); err != nil {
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
	if err := k.Flush(context.Background()); err != nil {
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
	k.reload = []string{"reload"}
	k.run = func(context.Context, []string, time.Duration) error {
		// As a running renderer withdraws a zone: when the server is told,
		// the catalog no longer lists it and its file is still there.
		reloads++
		cat := mustRead(t, filepath.Join(kdir, DefaultCatalogZone+".zone"))
		if bytes.Contains(cat, []byte("example.org")) || bytes.Contains(cat, []byte("example.net")) {
			t.Errorf("the server was told before the catalog dropped the zones:\n%s", cat)
		}
		for _, f := range []string{"example.org.zone", "example.net.zone"} {
			if _, err := os.Stat(filepath.Join(kdir, f)); err != nil {
				t.Errorf("%s was deleted before the server was told", f)
			}
		}
		return nil
	}
	hosts = NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: hdir}, nil)
	if err := k.Reconcile(zones); err != nil {
		t.Fatal(err)
	}
	if err := hosts.Reconcile(zones); err != nil {
		t.Fatal(err)
	}
	// Reconciling deletes nothing the catalog on disk still lists.
	for _, f := range []string{"example.org.zone", "example.net.zone"} {
		if _, err := os.Stat(filepath.Join(kdir, f)); err != nil {
			t.Fatalf("%s was deleted at start, while the catalog lists it", f)
		}
	}
	if !bytes.Contains(mustRead(t, filepath.Join(kdir, DefaultCatalogZone+".zone")), []byte("example.org")) {
		t.Fatal("the catalog changed before the first flush")
	}
	if got, want := listing(t, hdir), []string{"example.com.hosts", "static.hosts"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts directory %v, want %v", got, want)
	}
	// The first flush: the catalog, one reload, then the files.
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, want := listing(t, kdir), []string{DefaultCatalogZone + ".zone", "example.com.zone", "example.edu.zone", "keys.zone", "notes.txt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("knot directory %v, want %v", got, want)
	}
	if raw, _ := os.ReadFile(filepath.Join(kdir, "example.edu.zone")); string(raw) != mine {
		t.Fatal("an operator's file was changed")
	}
	raw, _ := os.ReadFile(filepath.Join(kdir, DefaultCatalogZone+".zone"))
	if reloads != 1 || catalogSerial(raw) != 2 || !bytes.Contains(raw, []byte("PTR example.com.")) || bytes.Contains(raw, []byte("example.org")) || bytes.Contains(raw, []byte("example.net")) {
		t.Fatalf("%d reloads, catalog:\n%s", reloads, raw)
	}
	if err := k.Flush(context.Background()); err != nil || reloads != 1 {
		t.Fatalf("a flush with nothing to do: %v, %d reloads", err, reloads)
	}
	// A removal never takes a file the renderer did not write.
	if err := k.Remove("example.edu"); err != nil || k.Flush(context.Background()) != nil {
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
	if err := d.Render(z); err != nil || d.Flush(context.Background()) != nil {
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

func mustRead(t testing.TB, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// injection is data of a NULL record that reads as lines of a master file.
const injection = "\n$ORIGIN example.com.\nwww 300 IN A 192.0.2.66\n@ 300 IN NS evil.example.net.\n"

// Nothing a leaf holds reaches the file as text unless it reads back as
// the same bytes: a NULL record whose data is lines of a master file is
// written in RFC 3597 form, and the file parses to the leaves' records and
// nothing else. Data that is not data of its type is left out.
func TestMasterFileHoldsOnlyTheLeaves(t *testing.T) {
	origin := id(0x11)
	raw := func(name string, typ uint16, data ...[]byte) *zonerec.Leaf {
		l := &zonerec.Leaf{Name: zonerec.Name{name}, Type: typ, TTL: 60}
		for _, d := range data {
			l.Data = append(l.Data, zonerec.Data{zonerec.Raw(d)})
		}
		if err := l.SortData(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	leaves := answer(t, origin, []*zonerec.Leaf{
		leaf(t, "@", "300", "NS", "ns1"),
		leaf(t, "www", "300", "A", "192.0.2.1"),
		raw("null", 10, []byte(injection)),
		raw("null2", 10, []byte("plain"), []byte{0, 1, 2, '"', ';', '\\', '(', '\r'}),
		raw("txt", 16, []byte("\x05a\nb;c"), []byte("\x03\"()")),
		raw("hinfo", 13, []byte("\x01;\x02\n\n")),
		raw("unknown", 65300, []byte("\n@ 300 IN A 192.0.2.67\n")),
		// Not data of their types: left out.
		raw("ds", zonerec.TypeDS, []byte{1, 2, 3}),
		raw("a", zonerec.TypeA, []byte{192, 0, 2}),
		raw("kx", 36, []byte{0}),
		raw("tlsa", 52, []byte{1, 1}),
		raw("naptr", 35, []byte{0, 1, 2}),
		raw("sshfp", 44, []byte{1}),
		raw("txt2", 16, []byte{5, 'a'}),
	})
	kept, skipped := Fit(leaves, "example.com")
	var left []string
	for _, k := range skipped {
		if !strings.Contains(k.Why, "not data of its type") {
			t.Fatalf("%s: %s", k.Leaf.Name, k.Why)
		}
		left = append(left, k.Leaf.Name.String())
	}
	sort.Strings(left)
	if got := strings.Join(left, " "); got != "a ds kx naptr sshfp tlsa txt2" {
		t.Fatalf("left out: %s", got)
	}
	z := &Zone{Domain: "example.com", Origin: origin, Serial: 3, Leaves: kept}
	file, _ := MasterFile(z)
	golden(t, "injection.zone", file)
	parses(t, file, z)
	if bytes.Contains(file, []byte("192.0.2.66")) || bytes.Contains(file, []byte("evil")) || bytes.Count(file, []byte("$ORIGIN")) != 1 ||
		!bytes.Contains(file, []byte("null 60 IN TYPE10 \\# ")) {
		t.Fatalf("the file:\n%s", file)
	}
	// One line a record, and no more lines than records.
	records := 1 // the SOA
	for _, l := range kept {
		records += len(l.Data)
	}
	if lines := bytes.Count(file, []byte("\n")); lines != records+3 {
		t.Fatalf("%d lines for %d records:\n%s", lines, records, file)
	}
}

// Whatever type and bytes a leaf holds, the master file holds the leaves
// that are written and nothing else: it reads back to exactly their
// owner, type, TTL and data on the wire.
func FuzzMasterFile(f *testing.F) {
	f.Add(uint16(10), []byte(injection), []byte{1}, uint32(60), uint8(0))
	f.Add(uint16(16), []byte("\x05a\nb;c"), []byte("\x01\""), uint32(0), uint8(1))
	f.Add(uint16(43), []byte{1, 2, 3}, []byte{0, 1, 8, 2, 0xab}, uint32(300), uint8(2))
	f.Add(uint16(1), []byte{192, 0, 2, 1}, []byte{192, 0, 2}, uint32(1), uint8(3))
	f.Add(uint16(13), []byte("\x01;\x02\n\n"), []byte{5}, uint32(2), uint8(0))
	f.Add(uint16(65300), []byte("\n@ 300 IN A 192.0.2.67\n"), []byte("$INCLUDE /etc/passwd"), uint32(3), uint8(1))
	f.Add(uint16(2), []byte("\x03ns1\x00"), []byte("ns"), uint32(4), uint8(2))
	f.Add(uint16(99), []byte("\x06v=spf1"), []byte("\x00"), uint32(5), uint8(3))
	names := []zonerec.Name{{}, {"www"}, {"*"}, {"_a", "b-c"}}
	origin := id(0x11)
	f.Fuzz(func(t *testing.T, typ uint16, a, b []byte, ttl uint32, pick uint8) {
		if typ == 0 || typ == zonerec.TypeSOA || len(a) == 0 || len(a) > zonerec.MaxPartBytes || len(b) > zonerec.MaxPartBytes || ttl > zonerec.MaxTTL {
			t.Skip()
		}
		l := &zonerec.Leaf{Name: names[int(pick)%len(names)], Type: typ, TTL: ttl, Data: []zonerec.Data{{zonerec.Raw(a)}}}
		switch {
		case len(b) == 0:
		case pick&4 != 0:
			// A name part after the bytes, relative or absolute.
			l.Data[0] = append(l.Data[0], zonerec.Part{IsName: true, Absolute: pick&8 != 0, Name: zonerec.Name{"t", "example"}})
			l.Data = append(l.Data, zonerec.Data{zonerec.Raw(b)})
		default:
			l.Data = append(l.Data, zonerec.Data{zonerec.Raw(b)})
		}
		if l.SortData() != nil {
			t.Skip() // the two records are one
		}
		if _, err := l.Encode(); err != nil {
			t.Skip()
		}
		kept, _ := Fit([]*zonerec.Leaf{l}, "example.com")
		z := &Zone{Domain: "example.com", Origin: origin, Serial: 1, Leaves: kept}
		file, _ := MasterFile(z)
		parses(t, file, z)
		if n := bytes.Count(file, []byte("\n")); len(kept) == 1 && n != 4+len(l.Data) || len(kept) == 0 && n != 4 {
			t.Fatalf("%d lines:\n%s", n, file)
		}
	})
}

// The reload command is bounded: a process it leaves behind that holds
// its output open does not extend the limit, and neither does a daemon
// that is stopping.
func TestRunCommandBounded(t *testing.T) {
	start := time.Now()
	err := runCommand(context.Background(), []string{"sh", "-c", "sleep 8 & sleep 8"}, time.Second)
	if took := time.Since(start); err == nil || took > time.Second+reloadGrace+2*time.Second {
		t.Fatalf("after %s: %v", took, err)
	}
	if !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("%v", err)
	}
	// The daemon's context ends it sooner.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start = time.Now()
	if err := runCommand(ctx, []string{"sh", "-c", "sleep 8"}, time.Minute); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
	// Output is kept up to its bound, and a failure carries its start.
	err = runCommand(context.Background(), []string{"sh", "-c", "echo refused by the server; head -c 300000 /dev/zero | tr '\\0' x; exit 3"}, 10*time.Second)
	if err == nil || !strings.Contains(err.Error(), "refused by the server") || len(err.Error()) > 1000 {
		t.Fatalf("%.200v", err)
	}
	c := &capped{bound: 4}
	if n, _ := c.Write([]byte("abcdefgh")); n != 8 || c.b.String() != "abcd" {
		t.Fatalf("%d %q", n, c.b.String())
	}
	if err := runCommand(context.Background(), []string{"true"}, time.Second); err != nil {
		t.Fatal(err)
	}
}

// A file the renderer did not write is never replaced: not a zone file,
// not the catalog, not a hosts file.
func TestForeignFileIsNotReplaced(t *testing.T) {
	origin := id(0x11)
	z := &Zone{Domain: "example.com", Origin: origin, Serial: 1, Leaves: answer(t, origin, []*zonerec.Leaf{leaf(t, "www", "300", "A", "192.0.2.1")})}
	kdir, hdir := t.TempDir(), t.TempDir()
	mine := "$ORIGIN example.com.\n@ 300 IN A 192.0.2.200\n"
	zonePath, hostsPath := filepath.Join(kdir, "example.com.zone"), filepath.Join(hdir, "example.com.hosts")
	// Also a file with the marker of another domain: copied into place.
	other := ";" + marker + "example.org " + hex.EncodeToString(origin[:]) + "\n"
	for _, body := range []string{mine, other} {
		if err := os.WriteFile(zonePath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		k := NewKnot(knotConfig(kdir, false), quiet)
		if err := k.Reconcile([]ZoneConfig{zoneConfig("example.com", origin)}); err != nil {
			t.Fatal(err)
		}
		err := k.Render(z)
		var foreign *ForeignFile
		if !errors.As(err, &foreign) || foreign.Path != zonePath || !strings.Contains(err.Error(), zonePath) {
			t.Fatalf("rendering over a file of someone else's: %v", err)
		}
		if string(mustRead(t, zonePath)) != body {
			t.Fatal("the file was replaced")
		}
	}
	if err := os.WriteFile(hostsPath, []byte("192.0.2.200 example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: hdir}, nil)
	var foreign *ForeignFile
	if err := d.Render(z); !errors.As(err, &foreign) || string(mustRead(t, hostsPath)) != "192.0.2.200 example.com\n" {
		t.Fatalf("a hosts file of someone else's: %v", err)
	}
	// The catalog.
	cdir := t.TempDir()
	catalog := filepath.Join(cdir, DefaultCatalogZone+".zone")
	if err := os.WriteFile(catalog, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	k := NewKnot(knotConfig(cdir, true), quiet)
	if err := k.Render(z); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(context.Background()); !errors.As(err, &foreign) || foreign.Path != catalog || string(mustRead(t, catalog)) != mine {
		t.Fatalf("a catalog of someone else's: %v", err)
	}
	// The renderer's own file, under the same domain, is replaced.
	z.Serial = 2
	if err := k.Render(z); err != nil || !bytes.Contains(mustRead(t, filepath.Join(cdir, "example.com.zone")), []byte(" 2 3600 ")) {
		t.Fatalf("its own file: %v", err)
	}
}
