package zonerec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
)

func TestNames(t *testing.T) {
	long := strings.Repeat("a", 63)
	for _, tc := range []struct {
		name   string
		n      Name
		reason string
	}{
		{"the apex", nil, ""},
		{"letters, digits, hyphen, underscore", Name{"_dmarc", "a-1", "0"}, ""},
		{"a leading hyphen", Name{"-a"}, ""},
		{"a wildcard first", Name{"*", "a"}, ""},
		{"a wildcard alone", Name{"*"}, ""},
		{"63 bytes", Name{long}, ""},
		{"200 bytes on the wire", Name{long, long, long, "aaaaaaa"}, ""},
		{"100 labels", Name(strings.Split(strings.Repeat("a.", 99)+"a", ".")), ""},
		{"an empty label", Name{""}, "label"},
		{"64 bytes", Name{long + "a"}, "label"},
		{"upper case", Name{"A"}, "label"},
		{"a dot", Name{"a.b"}, "label"},
		{"non-ASCII", Name{"é"}, "label"},
		{"a wildcard inside a label", Name{"a*"}, "label"},
		{"two asterisks", Name{"**"}, "label"},
		{"a wildcard second", Name{"a", "*"}, "name"},
		{"a wildcard twice", Name{"*", "*"}, "name"},
		{"201 bytes on the wire", Name{long, long, long, "aaaaaaaa"}, "name"},
		{"101 labels", Name(strings.Split(strings.Repeat("a.", 100)+"a", ".")), "name"},
		{"128 labels", make(Name, 128), "name"},
	} {
		raw, err := EncodeName(tc.n)
		if tc.reason == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
				continue
			}
			got, err := DecodeName(raw)
			if err != nil || !got.Equal(tc.n) {
				t.Errorf("%s: %v %v", tc.name, got, err)
			}
			continue
		}
		if Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
		// The decoder refuses the same name for the same reason.
		raw, _ = cbor.Encode(tc.n.value())
		if _, err := DecodeName(raw); Reason(err) != tc.reason {
			t.Errorf("%s decoded: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	for name, raw := range map[string]string{
		"a label as bytes": "814161",
		"a name as a map":  "a0",
		"a name as text":   "6161",
	} {
		b, _ := hex.DecodeString(raw)
		if _, err := DecodeName(b); Reason(err) != "type" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := DecodeName([]byte{0x81, 0x78, 0x01, 0x61}); Reason(err) != "cbor" {
		t.Errorf("a label with a long head: %v", err)
	}
	if _, err := DecodeName(make([]byte, 1024)); Reason(err) != "too-large" {
		t.Errorf("over the bound: %v", err)
	}
	// One name, one encoding: ["www", "a"].
	if raw, _ := EncodeName(Name{"www", "a"}); hex.EncodeToString(raw) != "82637777776161" {
		t.Errorf("encoding: %x", raw)
	}
}

func TestData(t *testing.T) {
	big := make([]byte, MaxPartBytes)
	long := strings.Repeat("a", 63)
	for _, tc := range []struct {
		name   string
		d      Data
		reason string
	}{
		{"bytes", Data{Raw([]byte{1})}, ""},
		{"4,096 bytes", Data{Raw(big)}, ""},
		{"a name", Data{Rel("a")}, ""},
		{"the origin", Data{Rel()}, ""},
		{"the root", Data{Abs()}, ""},
		{"two names", Data{Rel("a"), Abs("b")}, ""},
		{"bytes around a name", Data{Raw([]byte{1}), Rel("a"), Raw([]byte{2})}, ""},
		{"no parts", nil, "data"},
		{"17 parts", make(Data, 17), "data"},
		{"empty bytes", Data{Raw(nil)}, "part"},
		{"4,097 bytes", Data{Raw(append(big, 0))}, "part"},
		{"adjacent bytes", Data{Raw([]byte{1}), Raw([]byte{2})}, "part"},
		{"a bad label", Data{Rel("A")}, "label"},
		{"a wildcard second", Data{Abs("a", "*")}, "name"},
		{"a relative name of 200 bytes", Data{Rel(long, long, long, "aaaaaaa")}, ""},
		{"a relative name of 201 bytes", Data{Rel(long, long, long, "aaaaaaaa")}, "name"},
		{"an absolute name of 255 bytes", Data{Abs(long, long, long, strings.Repeat("a", 61))}, ""},
		{"an absolute name of 256 bytes", Data{Abs(long, long, long, strings.Repeat("a", 62))}, "name"},
		{"an absolute name of 127 labels", Data{Part{IsName: true, Absolute: true, Name: Name(strings.Split(strings.Repeat("a.", 126)+"a", "."))}}, ""},
		{"an absolute name of 128 labels", Data{Part{IsName: true, Absolute: true, Name: Name(strings.Split(strings.Repeat("a.", 127)+"a", "."))}}, "name"},
	} {
		raw, err := tc.d.Encode()
		if Reason(err) != tc.reason && !(tc.reason == "" && err == nil) {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
			continue
		}
		if tc.reason == "" {
			if got, err := DecodeData(raw); err != nil || !reflect.DeepEqual(got, tc.d) {
				t.Errorf("%s: %+v %v", tc.name, got, err)
			}
			continue
		}
		raw, _ = cbor.Encode(tc.d.value())
		if _, err := DecodeData(raw); Reason(err) != tc.reason {
			t.Errorf("%s decoded: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	for name, raw := range map[string]string{
		"form 2":               "81820280",
		"a name part of three": "8183008000",
		"a part as a number":   "8101",
		"a form as text":       "8182613080",
		"data as bytes":        "4101",
	} {
		b, _ := hex.DecodeString(raw)
		_, err := DecodeData(b)
		if want := map[bool]string{true: "type", false: "part"}[name == "data as bytes"]; Reason(err) != want {
			t.Errorf("%s: %v (%s)", name, err, Reason(err))
		}
	}
	joined := Data{Raw([]byte{1}), Raw([]byte{2}), Rel("a"), Raw([]byte{3})}.Join()
	if !reflect.DeepEqual(joined, Data{Raw([]byte{1, 2}), Rel("a"), Raw([]byte{3})}) {
		t.Errorf("join: %+v", joined)
	}
}

func TestWire(t *testing.T) {
	origin := []string{"example", "com"}
	for _, tc := range []struct {
		name string
		d    Data
		want string
	}{
		{"bytes as they are", Data{Raw([]byte{192, 0, 2, 1})}, "c0000201"},
		{"MX to a relative name", Data{Raw([]byte{0, 10}), Rel("mail")}, "000a" + "046d61696c" + "076578616d706c65" + "03636f6d" + "00"},
		{"the origin itself", Data{Rel()}, "076578616d706c65" + "03636f6d" + "00"},
		{"an absolute name", Data{Abs("ns", "example", "net")}, "026e73" + "076578616d706c65" + "036e6574" + "00"},
		{"the root", Data{Abs()}, "00"},
		{"two names and bytes after", Data{Rel("a"), Abs("b"), Raw([]byte{0xff})}, "0161" + "076578616d706c65" + "03636f6d" + "00" + "0162" + "00" + "ff"},
	} {
		if got := hex.EncodeToString(tc.d.Wire(origin)); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	long := strings.Repeat("a", 63)
	d := Data{Rel(long, long, long, "aaaaaaa")} // 200 bytes
	if got := d.Wire([]string{strings.Repeat("b", 53)}); len(got) != 255 {
		t.Errorf("a name of 255 bytes: %d", len(got))
	}
	if d.Wire([]string{strings.Repeat("b", 54)}) != nil {
		t.Error("a name of 256 bytes has a wire form")
	}
	if d.Wire([]string{""}) != nil || d.Wire([]string{long + "a"}) != nil {
		t.Error("an origin label out of bounds has a wire form")
	}
	if (Data{Raw(nil)}).Wire(origin) != nil {
		t.Error("refused data has a wire form")
	}
}

func TestLeafKey(t *testing.T) {
	zero := strings.Repeat("00", 32)
	for _, tc := range []struct {
		name string
		l    Leaf
		want string
	}{
		{"the apex", Leaf{Type: 1}, "00" + "0001" + zero},
		{"labels last to first", Leaf{Name: Name{"www", "a"}, Type: 28}, "6100" + "77777700" + "00" + "001c" + zero},
		{"a scope", Leaf{Name: Name{"a"}, Type: 65535, Scope: bytes.Repeat([]byte{0xee}, 32)}, "6100" + "00" + "ffff" + strings.Repeat("ee", 32)},
	} {
		if got := hex.EncodeToString(tc.l.Key()); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	// A name sorts before every name below it, and all of one name's
	// leaves are together.
	l := setLeaves()
	if l[0].Name != nil || l[1].Name != nil {
		t.Fatal("the apex is not first")
	}
	if !bytes.HasPrefix(l[0].Key(), Name(nil).KeyPrefix()) || bytes.HasPrefix((&Leaf{Name: Name{"a"}}).Key(), Name(nil).KeyPrefix()) {
		t.Fatal("the apex's key prefix")
	}
}

func leaf() *Leaf {
	return &Leaf{Name: Name{"www"}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 1})}}}
}

func TestLeafEncoding(t *testing.T) {
	// [["www"], 1, 300, [[h'c0000201']], h''], written by hand.
	const want = "85" + "8163777777" + "01" + "19012c" + "81" + "81" + "44c0000201" + "40"
	raw, err := leaf().Encode()
	if err != nil || hex.EncodeToString(raw) != want {
		t.Fatalf("%x %v", raw, err)
	}
	got, err := DecodeLeaf(raw)
	if err != nil || !reflect.DeepEqual(got, leaf()) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestLeafRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*Leaf)
		reason string
	}{
		{"a bad label", func(l *Leaf) { l.Name = Name{"WWW"} }, "label"},
		{"a wildcard second", func(l *Leaf) { l.Name = Name{"a", "*"} }, "name"},
		{"type 0", func(l *Leaf) { l.Type = 0 }, "range"},
		{"ttl of 2^31", func(l *Leaf) { l.TTL = 1 << 31 }, "range"},
		{"no records", func(l *Leaf) { l.Data = nil }, "data"},
		{"65 records", func(l *Leaf) {
			l.Data = nil
			for i := 0; i < 65; i++ {
				l.Data = append(l.Data, Data{Raw([]byte{byte(i)})})
			}
		}, "data"},
		{"a record twice", func(l *Leaf) { l.Data = append(l.Data, l.Data[0]) }, "data"},
		{"records not ascending", func(l *Leaf) { l.Data = []Data{{Raw([]byte{2})}, {Raw([]byte{1})}} }, "data"},
		{"a record with no parts", func(l *Leaf) { l.Data = []Data{{}} }, "data"},
		{"adjacent byte parts", func(l *Leaf) { l.Data = []Data{{Raw([]byte{1}), Raw([]byte{2})}} }, "part"},
		{"a scope of 31 bytes", func(l *Leaf) { l.Scope = make([]byte, 31) }, "scope"},
		{"a scope of 33 bytes", func(l *Leaf) { l.Scope = make([]byte, 33) }, "scope"},
		{"a scope of 32 zero bytes", func(l *Leaf) { l.Scope = make([]byte, 32) }, "scope"},
		{"over 16 KiB", func(l *Leaf) {
			l.Data = nil
			for i := 0; i < 5; i++ {
				l.Data = append(l.Data, Data{Raw(append(make([]byte, 4095), byte(i)))})
			}
		}, "too-large"},
	} {
		l := leaf()
		tc.edit(l)
		if _, err := l.Encode(); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	for _, tc := range []struct {
		name, raw, reason string
	}{
		{"four items", "84" + "80" + "01" + "00" + "81814101", "leaf"},
		{"six items", "86" + "80" + "01" + "00" + "81814101" + "40" + "00", "leaf"},
		{"a map", "a0", "leaf"},
		{"type 65536", "85" + "80" + "1a00010000" + "00" + "81814101" + "40", "range"},
		{"type as text", "85" + "80" + "6141" + "00" + "81814101" + "40", "type"},
		{"ttl negative", "85" + "80" + "01" + "20" + "81814101" + "40", "type"},
		{"data as bytes", "85" + "80" + "01" + "00" + "4101" + "40", "type"},
		{"scope as text", "85" + "80" + "01" + "00" + "81814101" + "60", "type"},
		{"not canonical", "85" + "80" + "1801" + "00" + "81814101" + "40", "cbor"},
		{"trailing bytes", "85" + "80" + "01" + "00" + "81814101" + "40" + "00", "cbor"},
	} {
		b, _ := hex.DecodeString(tc.raw)
		if _, err := DecodeLeaf(b); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	l := leaf()
	l.Data = []Data{{Raw([]byte{2})}, {Raw([]byte{1})}, {Raw([]byte{2})}, {Raw([]byte{1, 0})}}
	if err := l.SortData(); err != nil || len(l.Data) != 3 {
		t.Fatalf("sort: %v %+v", err, l.Data)
	}
	if _, err := l.Encode(); err != nil {
		t.Fatalf("sorted records: %v", err)
	}
}

func TestLeavesObject(t *testing.T) {
	leaves := setLeaves()
	raw, err := EncodeLeaves(leaves, MaxSetCount, MaxSetSize)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeLeaves(raw, MaxSetCount, MaxSetSize)
	if err != nil || !reflect.DeepEqual(got, leaves) {
		t.Fatalf("%v", err)
	}
	// It is the canonical CBOR array of the leaves.
	var vals []cbor.Value
	for _, l := range leaves {
		vals = append(vals, l.value())
	}
	if want, _ := cbor.Encode(vals); !bytes.Equal(raw, want) {
		t.Fatal("the leaves object is not the canonical array")
	}
	if raw, err := EncodeLeaves(nil, 0, 1); err != nil || !bytes.Equal(raw, []byte{0x80}) {
		t.Fatalf("no leaves: %x %v", raw, err)
	}

	rev := setLeaves()
	rev[2], rev[3] = rev[3], rev[2]
	dup := append(setLeaves()[:1], setLeaves()[0])
	for _, tc := range []struct {
		name            string
		leaves          []*Leaf
		maxCount, maxSz int
		reason          string
	}{
		{"out of order", rev, MaxSetCount, MaxSetSize, "order"},
		{"a key twice", dup, MaxSetCount, MaxSetSize, "duplicate"},
		{"over the count", leaves, len(leaves) - 1, MaxSetSize, "too-large"},
		{"over the size", leaves, MaxSetCount, len(raw) - 1, "too-large"},
		{"a refused leaf", []*Leaf{{Type: 0, Data: []Data{{Raw([]byte{1})}}}}, MaxSetCount, MaxSetSize, "range"},
	} {
		if _, err := EncodeLeaves(tc.leaves, tc.maxCount, tc.maxSz); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
		var vals []cbor.Value
		for _, l := range tc.leaves {
			vals = append(vals, l.value())
		}
		b, _ := cbor.Encode(vals)
		if _, err := DecodeLeaves(b, tc.maxCount, tc.maxSz); Reason(err) != tc.reason {
			t.Errorf("%s decoded: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	if _, err := DecodeLeaves([]byte{0xa0}, 1, 1); Reason(err) != "type" {
		t.Errorf("a map: %v", err)
	}
	if _, err := DecodeLeaves([]byte{0x9f, 0xff}, 1, 2); Reason(err) != "cbor" {
		t.Errorf("an indefinite array: %v", err)
	}
}

// randomLeaves is n valid leaves in key order, from a seeded source.
func randomLeaves(r *rand.Rand, n int) []*Leaf {
	label := func() string {
		const set = "abcdefghijklmnopqrstuvwxyz0123456789-_"
		b := make([]byte, 1+r.Intn(4))
		for i := range b {
			b[i] = set[r.Intn(len(set))]
		}
		return string(b)
	}
	name := func() Name {
		var n Name
		if r.Intn(8) == 0 {
			n = append(n, "*")
		}
		for i := r.Intn(4); i > 0; i-- {
			n = append(n, label())
		}
		return n
	}
	seen := map[string]bool{}
	var out []*Leaf
	for len(out) < n {
		l := &Leaf{Name: name(), Type: uint16(1 + r.Intn(70)), TTL: uint32(r.Intn(MaxTTL + 1))}
		if r.Intn(4) == 0 {
			l.Scope = make([]byte, 32)
			r.Read(l.Scope)
		}
		for i := 1 + r.Intn(3); i > 0; i-- {
			var d Data
			for j := 1 + r.Intn(3); j > 0; j-- {
				switch r.Intn(3) {
				case 0:
					b := make([]byte, 1+r.Intn(20))
					r.Read(b)
					d = append(d, Raw(b))
				case 1:
					d = append(d, Part{IsName: true, Name: name()})
				default:
					d = append(d, Part{IsName: true, Absolute: true, Name: name()})
				}
			}
			l.Data = append(l.Data, d.Join())
		}
		if l.SortData() != nil || seen[string(l.Key())] {
			continue
		}
		seen[string(l.Key())] = true
		out = append(out, l)
	}
	SortLeaves(out)
	return out
}

// The round trip, both ways, over many leaves: decode(encode(x)) is x, and
// encode(decode(b)) is b.
func TestLeafRoundTripProperty(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		leaves := randomLeaves(r, 1+r.Intn(30))
		for _, l := range leaves {
			raw, err := l.Encode()
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeLeaf(raw)
			if err != nil || !reflect.DeepEqual(got, l) {
				t.Fatalf("decode(encode(x)): %v\n got %+v\nwant %+v", err, got, l)
			}
			if again, err := got.Encode(); err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("encode(decode(b)): %v", err)
			}
		}
		raw, err := EncodeLeaves(leaves, MaxSetCount, MaxSetSize)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeLeaves(raw, MaxSetCount, MaxSetSize)
		if err != nil || !reflect.DeepEqual(got, leaves) {
			t.Fatalf("leaves object: %v", err)
		}
		if again, err := EncodeLeaves(got, MaxSetCount, MaxSetSize); err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("leaves object again: %v", err)
		}
	}
}

// rfc4034Less is RFC 4034 section 6.1 from its text: names compare label by
// label from the rightmost; a label that is absent sorts first; labels
// compare as octet strings, a shorter one first when it starts the longer.
func rfc4034Less(a, b Name) bool {
	for i := 1; ; i++ {
		switch {
		case i > len(a) && i > len(b):
			return false
		case i > len(a):
			return true
		case i > len(b):
			return false
		}
		x, y := a[len(a)-i], b[len(b)-i]
		for j := 0; j < len(x) && j < len(y); j++ {
			if x[j] != y[j] {
				return x[j] < y[j]
			}
		}
		if len(x) != len(y) {
			return len(x) < len(y)
		}
	}
}

// Leaf keys order names as RFC 4034 does, so a renderer's NSEC chain follows
// the leaves; and all of one name's leaves are together, by type.
func TestKeyOrderIsCanonical(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	labels := []string{"*", "-", "0", "9", "_", "_a", "a", "a-", "a0", "aa", "ab", "b", "z", "zz", strings.Repeat("a", 63)}
	name := func() Name {
		var n Name
		for i := r.Intn(5); i > 0; i-- {
			n = append(n, labels[r.Intn(len(labels))])
		}
		return n
	}
	for i := 0; i < 20000; i++ {
		a, b := name(), name()
		ka, kb := LeafKey(a, 1, nil), LeafKey(b, 1, nil)
		if got := bytes.Compare(ka, kb) < 0; got != rfc4034Less(a, b) {
			t.Fatalf("%v and %v: by key %v, by RFC 4034 %v", a, b, got, rfc4034Less(a, b))
		}
		if a.Equal(b) != bytes.Equal(a.KeyPrefix(), b.KeyPrefix()) {
			t.Fatalf("%v and %v: prefixes", a, b)
		}
		// A leaf is at a name exactly when its key has the name's prefix.
		if bytes.HasPrefix(kb, a.KeyPrefix()) != a.Equal(b) {
			t.Fatalf("%v has the prefix of %v", b, a)
		}
		// Of one name, a lower type sorts first, then a lower scope.
		if bytes.Compare(LeafKey(a, 2, bytes.Repeat([]byte{0xff}, 32)), LeafKey(a, 3, nil)) >= 0 ||
			bytes.Compare(LeafKey(a, 2, nil), LeafKey(a, 2, bytes.Repeat([]byte{1}, 32))) >= 0 {
			t.Fatalf("%v: type and scope order", a)
		}
	}
	// RFC 4034 section 6.1's own example, in lower case and without its
	// labels this codec does not write.
	want := []Name{nil, {"a"}, {"yljkjljk", "a"}, {"z", "a"}, {"zabc", "a"}, {"z"}, {"*", "z"}}
	for i := 1; i < len(want); i++ {
		if bytes.Compare(LeafKey(want[i-1], 1, nil), LeafKey(want[i], 1, nil)) >= 0 || !rfc4034Less(want[i-1], want[i]) {
			t.Fatalf("%v is not before %v", want[i-1], want[i])
		}
	}
}

// An in-memory part that is both bytes and a name is refused, not written
// as one of the two.
func TestEncodeRefusesMixedPart(t *testing.T) {
	l := Leaf{Name: Name{"www"}, Type: 5, TTL: 60, Data: []Data{{Part{IsName: true, Bytes: []byte{9}, Name: Name{"x"}}}}}
	if _, err := l.Encode(); !errors.Is(err, ErrPart) {
		t.Fatalf("mixed part: %v", err)
	}
}
