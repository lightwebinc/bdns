package present

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lightwebinc/bdns/zonerec"
)

// same reports data of the same encoding.
func same(a, b zonerec.Data) bool {
	x, err1 := a.Encode()
	y, err2 := b.Encode()
	return err1 == nil && err2 == nil && string(x) == string(y)
}

func leaf(t *testing.T, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	l, err := Leaf(name, ttl, typ, records, "")
	if err != nil {
		t.Fatalf("%s %s %s %v: %v", name, ttl, typ, records, err)
	}
	return l
}

// A name in the data of each type check C6 lists is a name part: relative
// to the origin when it is written without a trailing dot, absolute when
// it ends in one, and never bytes.
func TestNamesInData(t *testing.T) {
	rel, abs := zonerec.Rel("mail"), zonerec.Abs("mail", "example", "net")
	for _, c := range []struct {
		typ      string
		code     uint16
		relative string
		absolute string
		// before and after are the byte parts around the name.
		before, after []byte
	}{
		{"NS", zonerec.TypeNS, "mail", "mail.example.net.", nil, nil},
		{"CNAME", zonerec.TypeCNAME, "mail", "mail.example.net.", nil, nil},
		{"PTR", zonerec.TypePTR, "mail", "mail.example.net.", nil, nil},
		{"DNAME", zonerec.TypeDNAME, "mail", "mail.example.net.", nil, nil},
		{"MX", zonerec.TypeMX, "10 mail", "10 mail.example.net.", []byte{0, 10}, nil},
		{"SRV", zonerec.TypeSRV, "1 2 443 mail", "1 2 443 mail.example.net.", []byte{0, 1, 0, 2, 1, 187}, nil},
		{"SVCB", zonerec.TypeSVCB, "1 mail port=8443", "1 mail.example.net. port=8443", []byte{0, 1}, []byte{0, 3, 0, 2, 0x20, 0xfb}},
		{"HTTPS", zonerec.TypeHTTPS, "1 mail port=8443", "1 mail.example.net. port=8443", []byte{0, 1}, []byte{0, 3, 0, 2, 0x20, 0xfb}},
	} {
		for _, form := range []struct {
			text    string
			name    zonerec.Part
			written string
		}{{c.relative, rel, "mail"}, {c.absolute, abs, "mail.example.net."}} {
			l := leaf(t, "host", "300", c.typ, form.text)
			var want zonerec.Data
			if c.before != nil {
				want = append(want, zonerec.Raw(c.before))
			}
			want = append(want, form.name)
			if c.after != nil {
				want = append(want, zonerec.Raw(c.after))
			}
			if l.Type != c.code || l.TTL != 300 || len(l.Data) != 1 || !same(l.Data[0], want) {
				t.Errorf("%s %q: %+v, want %+v", c.typ, form.text, l.Data, want)
			}
			if !l.Data[0].HasName() || zonerec.CheckLeaves([]*zonerec.Leaf{l}) != nil {
				t.Errorf("%s %q: check C6 would refuse it", c.typ, form.text)
			}
			// What is printed reads back as the same data, and keeps the
			// name's form.
			got := Records(l)
			if len(got) != 1 || !slices.Contains(strings.Fields(got[0]), form.written) {
				t.Errorf("%s %q is printed as %q", c.typ, form.text, got)
			}
			if back := leaf(t, "host", "300", c.typ, got...); !same(back.Data[0], l.Data[0]) {
				t.Errorf("%s %q is printed as %q, which reads as %+v", c.typ, form.text, got, back.Data)
			}
		}
	}
}

// The origin itself and the root are names too.
func TestApexAndRoot(t *testing.T) {
	if l := leaf(t, "www", "60", "CNAME", "@"); !same(l.Data[0], zonerec.Data{zonerec.Rel()}) || Records(l)[0] != "@" {
		t.Errorf("a name that is the origin: %+v", l.Data)
	}
	if l := leaf(t, "@", "60", "MX", "0 ."); !same(l.Data[0], zonerec.Data{zonerec.Raw([]byte{0, 0}), zonerec.Abs()}) || Records(l)[0] != "0 ." {
		t.Errorf("the null MX: %+v", l.Data)
	}
	if l := leaf(t, "@", "60", "HTTPS", "0 ."); !same(l.Data[0], zonerec.Data{zonerec.Raw([]byte{0, 0}), zonerec.Abs()}) {
		t.Errorf("an HTTPS alias to the root: %+v", l.Data)
	}
	if l := leaf(t, "@", "60", "NS", "NS1.Example.NET."); !same(l.Data[0], zonerec.Data{zonerec.Abs("ns1", "example", "net")}) {
		t.Errorf("names are lower case: %+v", l.Data)
	}
}

// Data with no name is bytes as the wire has them; records are distinct
// and in the leaf's order.
func TestBytes(t *testing.T) {
	l := leaf(t, "www", "1h", "A", "192.0.2.2", "192.0.2.1", "192.0.2.2")
	if l.TTL != 3600 || len(l.Data) != 2 || !reflect.DeepEqual(l.Data[0], zonerec.Data{zonerec.Raw([]byte{192, 0, 2, 1})}) {
		t.Fatalf("A: %+v", l)
	}
	if got := Records(l); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Fatalf("A reads back as %q", got)
	}
	for typ, rec := range map[string]string{"AAAA": "2001:db8::1", "TXT": `"v=spf1 ~all" "two"`, "CAA": `0 issue "ca.example.net"`,
		"TLSA": "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "DS": "12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {
		l := leaf(t, "@", "300", typ, rec)
		if l.Data[0].HasName() || len(l.Data[0]) != 1 {
			t.Errorf("%s: %+v", typ, l.Data)
		}
		if got := Records(l)[0]; !strings.EqualFold(got, rec) {
			t.Errorf("%s %q reads back as %q", typ, rec, got)
		}
	}
	// A type with no mnemonic, in RFC 3597's form.
	l = leaf(t, "@", "300", "TYPE65280", `\# 4 c0000201`)
	if l.Type != 65280 || !reflect.DeepEqual(l.Data[0], zonerec.Data{zonerec.Raw([]byte{192, 0, 2, 1})}) || Records(l)[0] != `\# 4 c0000201` {
		t.Errorf("an unknown type: %+v %q", l, Records(l))
	}
	if TypeName(65280) != "TYPE65280" || TypeName(1) != "A" {
		t.Error("type names")
	}
}

func TestRefused(t *testing.T) {
	for name, c := range map[string][]string{
		"a name with no layout": {"@", "300", "RP", "admin mail"},
		"not a type":            {"@", "300", "NOPE", "x"},
		"no record":             {"@", "300", "A"},
		"not an address":        {"@", "300", "A", "mail"},
		"two records in one":    {"@", "300", "A", "192.0.2.1\n@ 300 IN A 192.0.2.2"},
		"a label with a space":  {"w w", "300", "A", "192.0.2.1"},
		"a full name":           {"www.example.com.", "300", "A", "192.0.2.1"},
		"a wildcard inside":     {"a.*", "300", "A", "192.0.2.1"},
		"a bad label in data":   {"@", "300", "NS", "a!b"},
	} {
		if _, err := Leaf(c[0], c[1], c[2], c[3:], ""); err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
	if _, err := Leaf("@", "300", "RP", []string{"admin mail"}, ""); !errors.Is(err, ErrNamedType) {
		t.Errorf("RP: %v", err)
	}
	// A full name is read under the domain it is given.
	l, err := Leaf("www.example.com.", "300", "A", []string{"192.0.2.1"}, "example.com")
	if err != nil || !l.Name.Equal(zonerec.Name{"www"}) {
		t.Errorf("a full name under its domain: %+v %v", l, err)
	}
	if _, err := Leaf("www.example.org.", "300", "A", []string{"192.0.2.1"}, "example.com"); err == nil {
		t.Error("a name of another domain was not refused")
	}
	if n, err := Owner("WWW", ""); err != nil || !n.Equal(zonerec.Name{"www"}) {
		t.Errorf("a name is read in lower case: %v %v", n, err)
	}
	if n, err := Owner("@", ""); err != nil || len(n) != 0 {
		t.Errorf("the apex: %v %v", n, err)
	}
	if n, err := Owner("*.dev", ""); err != nil || !n.Equal(zonerec.Name{"*", "dev"}) {
		t.Errorf("a wildcard: %v %v", n, err)
	}
}

const master = `$TTL 3600
$ORIGIN example.com.
@    IN SOA  ns1 hostmaster 2026010101 7200 900 1209600 300
@    IN NS   ns1
     IN NS   ns2.example.net.
     IN MX   10 mail.example.com.
     IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==
ns1  IN A    192.0.2.53
mail 300 IN A 192.0.2.25
www  IN A    192.0.2.1
www  IN A    192.0.2.2
_sip._tcp IN SRV 1 2 5060 sip.example.org.
`

// A master file: names at or under the domain are relative, others stay
// absolute, and what a renderer writes is left out with a note.
func TestZone(t *testing.T) {
	leaves, notes, err := Zone(strings.NewReader(master), "example.com", "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "1 SOA") || !strings.Contains(notes[1], "1 DNSKEY") {
		t.Fatalf("notes: %q", notes)
	}
	if err := zonerec.CheckOrder(leaves); err != nil {
		t.Fatal(err)
	}
	if err := zonerec.CheckLeaves(leaves); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range leaves {
		for _, r := range Records(l) {
			got = append(got, l.Name.String()+" "+TypeName(l.Type)+" "+r)
		}
	}
	want := []string{"@ NS ns1", "@ NS ns2.example.net.", "@ MX 10 mail", "_sip._tcp SRV 1 2 5060 sip.example.org.", "mail A 192.0.2.25", "ns1 A 192.0.2.53",
		"www A 192.0.2.1", "www A 192.0.2.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("leaves:\n%q\nwant\n%q", got, want)
	}
	for _, l := range leaves {
		if l.Name.String() == "mail" && l.TTL != 300 || l.Name.String() == "www" && l.TTL != 3600 {
			t.Errorf("%s has TTL %d", l.Name, l.TTL)
		}
	}
	for name, file := range map[string]string{
		"another domain": "www.example.org. 300 IN A 192.0.2.1\n",
		"two TTLs":       "www 300 IN A 192.0.2.1\nwww 600 IN A 192.0.2.2\n",
		"another class":  "www 300 CH A 192.0.2.1\n",
		"an include":     "$INCLUDE other.zone\n",
		"not a record":   "www 300 IN A\n",
	} {
		if _, _, err := Zone(strings.NewReader(file), "example.com", "test"); err == nil {
			t.Errorf("%s: not refused", name)
		}
	}
	if _, _, err := Zone(strings.NewReader(""), "nodots", "test"); err == nil {
		t.Error("a domain of one label was not refused")
	}
}
