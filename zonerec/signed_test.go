package zonerec

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// The version 3 fixtures: a signed origin state (spec section 6.1) whose
// DNSKEYs are bdns's own derivation from fixed HMACs, and own leaves that
// delegate www to a child zone with a member rule at the cut.

func testDNSKEY(t testing.TB, role dnskey.Role, b byte) []byte {
	var mac [32]byte
	for i := range mac {
		mac[i] = b + byte(i)
	}
	k, err := dnskey.FromHMAC(mac, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	rdata, err := k.RDATA()
	if err != nil {
		t.Fatal(err)
	}
	return rdata
}

func testDNSKEYs(t testing.TB) [][]byte {
	a, b := testDNSKEY(t, dnskey.KSK, 0), testDNSKEY(t, dnskey.ZSK, 0x20)
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	return [][]byte{a, b}
}

// cutLeaves is a signed origin's own leaves: the apex NS, and www delegated
// with NS and DS, a member rule at the cut, and glue.
func cutLeaves(t testing.TB) []*Leaf {
	l := []*Leaf{
		{Type: TypeNS, TTL: 3600, Data: []Data{{Abs("ns1", "example", "net")}}},
		{Name: Name{"www"}, Type: TypeNS, TTL: 300, Data: []Data{{Rel("ns", "www")}}},
		{Name: Name{"www"}, Type: TypeDS, TTL: 300, Data: []Data{{Raw(append([]byte{0xfc, 0x96, 14, 2}, bytes.Repeat([]byte{0x5a}, 32)...))}}},
		{Name: Name{"ns", "www"}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 53})}}},
		grantLeaf(t),
	}
	SortLeaves(l)
	return l
}

func signedOrigin(t testing.TB) (*Origin, []byte) {
	o, _ := origin(t)
	o.SetDNSSEC(&DNSSEC{
		DNSKEYs: testDNSKEYs(t), Sigs: h32(0x51), SigSize: 70000,
		CoversTxid: h32(0x52), CoversVout: 0,
	})
	object, err := o.Commit(cutLeaves(t))
	if err != nil {
		t.Fatal(err)
	}
	return o, object
}

func TestSignedRoundTrip(t *testing.T) {
	o, object := signedOrigin(t)
	o.Extra = cbor.Map{{Key: uint64(40), Val: "kept"}}
	raw, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeOrigin(raw)
	if err != nil || !reflect.DeepEqual(got, o) {
		t.Fatalf("signed origin: %v\n got %+v\nwant %+v", err, got, o)
	}
	if !got.Signed() || len(got.Extensions) != 1 || !reflect.DeepEqual(got.Extensions[0], Extension{Kind: ExtSigned, Critical: true}) {
		t.Fatalf("not signed, or the extension is wrong: %+v", got.Extensions)
	}
	if _, err := got.Check(object); err != nil {
		t.Fatalf("a signed origin's cut does not pass: %v", err)
	}
	// A reader that knows no kind stops at the state (section 12.4); one that
	// knows kind 1 does not.
	if kind, stop := got.UnknownCritical(nil); !stop || kind != ExtSigned {
		t.Fatalf("kind 1 does not stop a reader that does not know it: %d %v", kind, stop)
	}
	if _, stop := got.UnknownCritical(func(k uint64) bool { return k == ExtSigned }); stop {
		t.Fatal("kind 1 stops a reader that knows it")
	}
	// A host knows kind 1 in an origin state, and no other kind, nor kind 1
	// in a record set state.
	st := &State{Chain: ChainOrigin, Origin: got}
	if _, stop := st.HostStops(); stop {
		t.Fatal("a signed state stops its chain on a host")
	}
	if HostKnows(ChainRecordSet, ExtSigned) || HostKnows(ChainOrigin, 9) || !HostKnows(ChainOrigin, ExtSigned) {
		t.Fatal("HostKnows")
	}
	// Unsigned again: the state is the plain origin's bytes.
	plain, _ := origin(t)
	got.SetDNSSEC(nil)
	got.Extra, got.Root, got.Count, got.Data, got.Size = nil, plain.Root, plain.Count, plain.Data, plain.Size
	a, err1 := got.Encode()
	b, err2 := plain.Encode()
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Fatalf("SetDNSSEC(nil) does not give the unsigned state: %v %v", err1, err2)
	}
}

// SetDNSSEC keeps the extensions in kind order and adds kind 1 once.
func TestSetDNSSECOrder(t *testing.T) {
	o, _ := origin(t)
	o.Extensions = []Extension{{Kind: 0}, {Kind: 1, Body: []byte{9}}, {Kind: 5, Critical: true}}
	o.SetDNSSEC(&DNSSEC{DNSKEYs: testDNSKEYs(t), Sigs: h32(1), SigSize: 1})
	want := []Extension{{Kind: 0}, {Kind: 1, Critical: true}, {Kind: 5, Critical: true}}
	if !reflect.DeepEqual(o.Extensions, want) {
		t.Fatalf("extensions %+v", o.Extensions)
	}
	if _, err := o.Encode(); err != nil {
		t.Fatal(err)
	}
	o.SetDNSSEC(nil)
	if !reflect.DeepEqual(o.Extensions, []Extension{{Kind: 0}, {Kind: 5, Critical: true}}) || o.Signed() {
		t.Fatalf("extensions %+v", o.Extensions)
	}
}

// Every refusal of section 6.1's keys, with its label. Each case starts from
// the signed fixture.
func TestSignedRefusals(t *testing.T) {
	keys := testDNSKEYs(t)
	zsk := testDNSKEY(t, dnskey.ZSK, 0x40)
	with := func(f func(b []byte)) []byte {
		b := append([]byte{}, keys[0]...)
		f(b)
		return b
	}
	cases := []struct {
		name  string
		edit  func(o *Origin)
		label string
	}{
		{"no DNSKEY", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{} }, "signed"},
		{"five DNSKEYs", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{keys[0], keys[0], keys[0], keys[0], keys[0]} }, "list"},
		{"a DNSKEY of 99 bytes", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{keys[0][:99]} }, "signed"},
		{"a DNSKEY of 101 bytes", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{append(append([]byte{}, keys[0]...), 0)} }, "signed"},
		{"flags 258", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{with(func(b []byte) { b[0], b[1] = 1, 2 })} }, "signed"},
		{"flags 0", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{with(func(b []byte) { b[0], b[1] = 0, 0 })} }, "signed"},
		{"protocol 2", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{with(func(b []byte) { b[2] = 2 })} }, "signed"},
		{"algorithm 13 (P-256)", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{with(func(b []byte) { b[3] = 13 })} }, "signed"},
		{"algorithm 15 (Ed25519)", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{with(func(b []byte) { b[3] = 15 })} }, "signed"},
		{"no KSK", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{zsk} }, "signed"},
		{"a DNSKEY twice", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{keys[0], keys[0]} }, "signed"},
		{"DNSKEYs descending", func(o *Origin) { o.DNSSEC.DNSKEYs = [][]byte{keys[1], keys[0]} }, "signed"},
		{"sigsize 0", func(o *Origin) { o.DNSSEC.SigSize = 0 }, "range"},
		{"sigsize over 16 MiB", func(o *Origin) { o.DNSSEC.SigSize = MaxSigSize + 1 }, "range"},
		{"no signed extension", func(o *Origin) { o.Extensions = nil }, "signed"},
		{"the extension not critical", func(o *Origin) { o.Extensions[0].Critical = false }, "signed"},
		{"the extension with a body", func(o *Origin) { o.Extensions[0].Body = []byte{0} }, "signed"},
		{"the extension with no keys", func(o *Origin) { o.DNSSEC = nil }, "signed"},
		{"key 14 still empty", func(o *Origin) { o.Signing = [][]byte{keys[0]} }, "list"},
	}
	for _, c := range cases {
		o, _ := signedOrigin(t)
		c.edit(o)
		if _, err := o.Encode(); err == nil || Reason(err) != c.label {
			t.Errorf("%s: %v (%s), want %s", c.name, err, Reason(err), c.label)
		}
	}
	// The bounds themselves are admitted: four keys, one KSK, sigsize 16 MiB.
	o, _ := signedOrigin(t)
	four := [][]byte{keys[0], keys[1], zsk, testDNSKEY(t, dnskey.KSK, 0x60)}
	sortBytes(four)
	o.DNSSEC.DNSKEYs, o.DNSSEC.SigSize = four, MaxSigSize
	if _, err := o.Encode(); err != nil {
		t.Fatal(err)
	}
}

// Keys 19 to 22 written by hand: each missing, and each of the wrong type,
// is refused.
func TestSignedKeysByHand(t *testing.T) {
	o, _ := signedOrigin(t)
	full, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	v, err := cbor.DecodeValue(full)
	if err != nil {
		t.Fatal(err)
	}
	pairs := v.(cbor.Map)
	edit := func(k uint64, val cbor.Value, drop bool) []byte {
		var out cbor.Map
		for _, p := range pairs {
			switch {
			case p.Key.(uint64) != k:
				out = append(out, p)
			case !drop:
				out = append(out, cbor.Pair{Key: k, Val: val})
			}
		}
		raw, err := cbor.Encode(out)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for k := uint64(OKDNSKEYs); k <= OKCovers; k++ {
		if _, err := DecodeOrigin(edit(k, nil, true)); Reason(err) != "signed" {
			t.Errorf("key %d missing: %v", k, err)
		}
	}
	bad := []struct {
		k     uint64
		v     cbor.Value
		label string
	}{
		{OKDNSKEYs, []byte{1}, "type"},
		{OKDNSKEYs, []cbor.Value{"text"}, "signed"},
		{OKSigs, make([]byte, 31), "range"},
		{OKSigs, uint64(1), "type"},
		{OKSigSize, []byte{1}, "type"},
		{OKCovers, make([]byte, 35), "range"},
	}
	for _, c := range bad {
		if _, err := DecodeOrigin(edit(c.k, c.v, false)); Reason(err) != c.label {
			t.Errorf("key %d as %v: %v (%s), want %s", c.k, c.v, err, Reason(err), c.label)
		}
	}
}

// Kind 1 is an origin's: a record set state with an extension of kind 1
// reads as version 2 read it, a kind no version defines for it (the
// record_set vector carries one).
func TestKindOneInRecordSet(t *testing.T) {
	s, _ := recordSet(t)
	s.Extensions = []Extension{{Kind: ExtSigned, Critical: true}}
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecordSet(raw)
	if err != nil {
		t.Fatal(err)
	}
	if kind, stop := got.UnknownCritical(nil); !stop || kind != ExtSigned {
		t.Fatal("kind 1 in a record set does not stop a reader")
	}
}

// C5 at a cut (spec section 6.1): in a signed origin a member rule at the
// cut's own name is let through; anywhere else C5 is version 2's.
func TestSignedCut(t *testing.T) {
	leaves := cutLeaves(t)
	if err := CheckLeaves(leaves); Reason(err) != "cut" {
		t.Fatalf("unsigned: %v", err)
	}
	if err := CheckSignedLeaves(leaves); err != nil {
		t.Fatalf("signed: %v", err)
	}
	o, object := signedOrigin(t)
	plain := *o
	plain.SetDNSSEC(nil)
	if _, err := plain.Check(object); Reason(err) != "cut" {
		t.Fatalf("an unsigned origin passes a member rule at a cut: %v", err)
	}
	if _, err := o.Check(object); err != nil {
		t.Fatal(err)
	}
	// What a signed origin answers: the cut from its own leaves, the rest
	// from the record set (less its own www, which the cut would refuse).
	var set []*Leaf
	for _, l := range setLeaves() {
		if len(l.Name) == 0 || l.Name[len(l.Name)-1] != "www" {
			set = append(set, l)
		}
	}
	if _, err := o.Answer(setLeaves(), leaves); Reason(err) != "cut" {
		t.Fatalf("a record set's A at the child's name passes: %v", err)
	}
	if _, err := o.Answer(set, leaves); err != nil {
		t.Fatalf("signed answer: %v", err)
	}
	if err := CheckSignedAnswer(leaves); err != nil {
		t.Fatalf("signed answer check: %v", err)
	}
	if _, err := Answer(set, leaves, o.ID); Reason(err) != "cut" {
		t.Fatalf("unsigned answer: %v", err)
	}
	if _, err := plain.Answer(set, leaves); Reason(err) != "cut" {
		t.Fatalf("unsigned origin's answer: %v", err)
	}

	// Still refused in a signed origin: a member rule below the cut, other
	// types at the cut, DS and NS below it, an A at the cut that is not glue.
	below, err := (&MemberRule{Rule: RuleGrant, Keys: [][]byte{key33(3)}}).Leaf(Name{"a", "www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string]*Leaf{
		"member rule below the cut": below,
		"TXT at the cut":            {Name: Name{"www"}, Type: TypeTXT, TTL: 60, Data: []Data{{Raw([]byte("\x01x"))}}},
		"DS below the cut":          {Name: Name{"b", "www"}, Type: TypeDS, TTL: 300, Data: []Data{{Raw([]byte{0, 1, 14, 2, 9})}}},
		"NS below the cut":          {Name: Name{"c", "www"}, Type: TypeNS, TTL: 60, Data: []Data{{Abs("ns", "example", "org")}}},
		"A at the cut, not glue":    {Name: Name{"www"}, Type: TypeA, TTL: 60, Data: []Data{{Raw([]byte{192, 0, 2, 1})}}},
	} {
		l := append(append([]*Leaf{}, leaves...), extra)
		SortLeaves(l)
		if err := CheckSignedLeaves(l); Reason(err) != "cut" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// C5's binding exception (spec section 8, rule 7): in a signed origin a TXT
// leaf at _bweb.<cut> is let through, the child zone's; nothing else below
// the cut is, and an unsigned origin refuses it.
func TestSignedCutBinding(t *testing.T) {
	txt := func(name ...string) *Leaf {
		return &Leaf{Name: Name(name), Type: TypeTXT, TTL: 300, Data: []Data{{Raw([]byte("\x0ev=bweb1 site=x"))}}}
	}
	with := func(extra *Leaf) []*Leaf {
		l := append(append([]*Leaf{}, cutLeaves(t)...), extra)
		SortLeaves(l)
		return l
	}
	binding := with(txt(LabelBinding, "www"))
	if err := CheckSignedLeaves(binding); err != nil {
		t.Fatalf("signed: %v", err)
	}
	if err := CheckSignedAnswer(binding); err != nil {
		t.Fatalf("signed answer: %v", err)
	}
	if err := CheckLeaves(binding); Reason(err) != "cut" {
		t.Fatalf("unsigned: %v", err)
	}
	if err := CheckAnswer(binding); Reason(err) != "cut" {
		t.Fatalf("unsigned answer: %v", err)
	}
	o, _ := signedOrigin(t)
	object, err := o.Commit(binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Check(object); err != nil {
		t.Fatalf("signed origin: %v", err)
	}
	plain := *o
	plain.SetDNSSEC(nil)
	if _, err := plain.Check(object); Reason(err) != "cut" {
		t.Fatalf("unsigned origin: %v", err)
	}
	if !binding[indexOf(binding, LabelBinding)].IsCutBinding(1) {
		t.Fatal("IsCutBinding misses the binding")
	}

	for name, extra := range map[string]*Leaf{
		"A at _bweb.<cut>":     {Name: Name{LabelBinding, "www"}, Type: TypeA, TTL: 60, Data: []Data{{Raw([]byte{192, 0, 2, 1})}}},
		"TXT at x.<cut>":       txt("x", "www"),
		"TXT at _bweb.y.<cut>": txt(LabelBinding, "y", "www"),
		"TXT at x._bweb.<cut>": txt("x", LabelBinding, "www"),
		"TXT at _BWEB.<cut>":   txt("_BWEB", "www"),
		"TXT at the cut":       txt("www"),
	} {
		if err := CheckSignedLeaves(with(extra)); Reason(err) != "cut" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// indexOf is the index of the first leaf whose first label is label.
func indexOf(leaves []*Leaf, label string) int {
	for i, l := range leaves {
		if len(l.Name) > 0 && l.Name[0] == label {
			return i
		}
	}
	return -1
}

// The signed C5 only lets more through: whatever an unsigned origin's
// leaves pass, a signed origin's pass, and where the two differ the unsigned
// refusal is C5's.
func FuzzSignedCheck(f *testing.F) {
	_, signedObject := signedOrigin(f)
	_, ownObject := origin(f)
	_, setObject := recordSet(f)
	f.Add(signedObject)
	f.Add(ownObject)
	f.Add(setObject)
	bound := append(cutLeaves(f), &Leaf{Name: Name{LabelBinding, "www"}, Type: TypeTXT, TTL: 300, Data: []Data{{Raw([]byte("\x01x"))}}})
	SortLeaves(bound)
	if b, err := EncodeLeaves(bound, MaxOriginCount, MaxOriginSize); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		leaves, err := DecodeLeaves(b, MaxOriginCount, MaxOriginSize)
		if err != nil {
			return
		}
		u, s := CheckLeaves(leaves), CheckSignedLeaves(leaves)
		if u == nil && s != nil {
			t.Fatalf("signed refuses what unsigned passes: %v", s)
		}
		if (u == nil) != (s == nil) || Reason(u) != Reason(s) {
			if Reason(u) != "cut" {
				t.Fatalf("unsigned %v, signed %v", u, s)
			}
		}
		u, s = CheckAnswer(leaves), CheckSignedAnswer(leaves)
		if u == nil && s != nil {
			t.Fatalf("signed answer refuses what unsigned passes: %v", s)
		}
	})
}

// sortBytes sorts byte strings ascending, for fixtures.
func sortBytes(a [][]byte) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && bytes.Compare(a[j-1], a[j]) > 0; j-- {
			a[j-1], a[j] = a[j], a[j-1]
		}
	}
}

// A cut's keys (spec section 8, C3 and C5 rule 8): a DNSKEY leaf at a cut's
// own name, every record a ZSK of key 19's form, beside a DS set of
// algorithm 14 alone, passes in a signed origin only; anywhere else, of
// another form, or beside another DS set, it is the renderer's type.
func TestSignedCutKeys(t *testing.T) {
	key := func(flags uint16, alg byte, n int) Data {
		return Data{Raw(append([]byte{byte(flags >> 8), byte(flags), DNSProtocol, alg}, bytes.Repeat([]byte{0x33}, n)...))}
	}
	keys := func(name Name, d ...Data) *Leaf { return &Leaf{Name: name, Type: TypeDNSKEY, TTL: 3600, Data: d} }
	with := func(extra *Leaf) []*Leaf {
		l := append(append([]*Leaf{}, cutLeaves(t)...), extra)
		SortLeaves(l)
		return l
	}
	zsk2 := key(FlagsZSK, AlgP384, 96)
	zsk2[0].Bytes[10] = 0x44
	good := with(keys(Name{"www"}, key(FlagsZSK, AlgP384, 96), zsk2))
	if err := CheckSignedLeaves(good); err != nil {
		t.Fatalf("signed: %v", err)
	}
	if err := CheckSignedAnswer(good); err != nil {
		t.Fatalf("signed answer: %v", err)
	}
	if err := CheckLeaves(good); Reason(err) != "renderer-type" {
		t.Fatalf("unsigned: %v", err)
	}
	if err := CheckAnswer(good); Reason(err) != "renderer-type" {
		t.Fatalf("unsigned answer: %v", err)
	}
	o, _ := signedOrigin(t)
	object, err := o.Commit(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Check(object); err != nil {
		t.Fatalf("signed origin: %v", err)
	}
	plain := *o
	plain.SetDNSSEC(nil)
	if _, err := plain.Check(object); Reason(err) != "renderer-type" {
		t.Fatalf("unsigned origin: %v", err)
	}

	for name, extra := range map[string]*Leaf{
		"at the apex":         keys(nil, key(FlagsZSK, AlgP384, 96)),
		"off a cut":           keys(Name{"api"}, key(FlagsZSK, AlgP384, 96)),
		"below the cut":       keys(Name{"x", "www"}, key(FlagsZSK, AlgP384, 96)),
		"algorithm 13":        keys(Name{"www"}, key(FlagsZSK, 13, 64)),
		"one of algorithm 13": keys(Name{"www"}, key(FlagsZSK, AlgP384, 96), key(FlagsZSK, 13, 96)),
		"revoked":             keys(Name{"www"}, key(FlagsKSK|0x80, AlgP384, 96)),
		"a KSK or CSK":        keys(Name{"www"}, key(FlagsKSK, AlgP384, 96)),
		"a short key":         keys(Name{"www"}, key(FlagsZSK, AlgP384, 95)),
		"a name in its data":  keys(Name{"www"}, Data{Rel("www")}),
	} {
		if err := CheckSignedLeaves(with(extra)); Reason(err) != "renderer-type" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Beside a DS of another algorithm, or no DS at all.
	ds13 := append([]*Leaf{}, cutLeaves(t)...)
	for i, l := range ds13 {
		if l.Type == TypeDS {
			c := *l
			c.Data = []Data{{Raw(append([]byte{0xfc, 0x96, 13, 2}, bytes.Repeat([]byte{0x5a}, 32)...))}}
			ds13[i] = &c
		}
	}
	ds13 = append(ds13, keys(Name{"www"}, key(FlagsZSK, AlgP384, 96)))
	SortLeaves(ds13)
	if err := CheckSignedLeaves(ds13); Reason(err) != "renderer-type" {
		t.Errorf("beside a DS of algorithm 13: %v", err)
	}
	var noDS []*Leaf
	for _, l := range good {
		if l.Type != TypeDS {
			noDS = append(noDS, l)
		}
	}
	if err := CheckSignedLeaves(noDS); Reason(err) != "renderer-type" {
		t.Errorf("beside no DS: %v", err)
	}

	// CDS and CDNSKEY stay refused at a cut.
	for _, typ := range []uint16{TypeCDS, TypeCDNSKEY} {
		l := keys(Name{"www"}, key(FlagsKSK, AlgP384, 96))
		l.Type = typ
		if err := CheckSignedLeaves(with(l)); Reason(err) != "renderer-type" {
			t.Errorf("type %d: %v", typ, err)
		}
	}
}
