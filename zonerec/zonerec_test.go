package zonerec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bcommon/cbor"
)

// key33 is a real compressed key: b times the generator, b from 2 to 5.
func key33(b byte) []byte {
	k, err := hex.DecodeString(map[byte]string{
		2: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
		3: "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
		4: "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13",
		5: "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4",
	}[b])
	if err != nil || len(k) != 33 {
		panic("no such test key")
	}
	return k
}

func h32(b byte) [32]byte {
	var x [32]byte
	for i := range x {
		x[i] = b
	}
	return x
}

// originID is the identifier the scoped leaves of the fixtures stand under.
var originID = OriginID(key33(3), h32(9), 2)

// setLeaves is a record set's leaves, in key order.
func setLeaves() []*Leaf {
	l := []*Leaf{
		{Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 1})}, {Raw([]byte{192, 0, 2, 2})}}},
		{Type: TypeMX, TTL: 3600, Data: []Data{{Raw([]byte{0, 10}), Rel("mail")}}},
		{Name: Name{"www"}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 3})}}},
		{Name: Name{"www"}, Type: TypeAAAA, TTL: 300, Data: []Data{{Raw(append([]byte{0x20, 0x01, 0x0d, 0xb8}, make([]byte, 12)...))}}},
		{Name: Name{"mail"}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 4})}}},
		{Name: Name{"alias"}, Type: TypeCNAME, TTL: 60, Data: []Data{{Abs("target", "example", "net")}}},
		{Name: Name{"*", "wild"}, Type: 16, TTL: 60, Data: []Data{{Raw([]byte("\x05hello"))}}},
		{Name: Name{"only"}, Type: TypeA, TTL: 30, Data: []Data{{Raw([]byte{198, 51, 100, 7})}}, Scope: originID[:]},
		{Name: Name{"zz"}, Type: 16, TTL: 60, Data: []Data{{Raw([]byte("\x02zz"))}}},
		{Name: Name{"_sip", "_tcp"}, Type: TypeSRV, TTL: 60, Data: []Data{{Raw([]byte{0, 1, 0, 2, 0x13, 0xc4}), Rel("sip")}}},
	}
	SortLeaves(l)
	return l
}

// ownLeaves is an origin's own leaves, in key order.
func ownLeaves() []*Leaf {
	l := []*Leaf{
		{Type: TypeNS, TTL: 3600, Data: []Data{{Abs("ns1", "example", "net")}, {Abs("ns2", "example", "net")}}},
		{Name: Name{"mail"}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{203, 0, 113, 9})}}},
	}
	SortLeaves(l)
	return l
}

func recordSet(t testing.TB) (*RecordSet, []byte) {
	s := &RecordSet{
		Seq: 3, Genesis: key33(2), Owner: key33(4), AnchorTxid: h32(7), AnchorVout: 1,
		Accepts:    [][32]byte{Commitment(originID, h32(8))},
		Extensions: []Extension{{Kind: 1, Body: []byte{1, 2}}, {Kind: 9, Critical: true}},
		Lapse:      1795549580,
	}
	s.ID = RecordSetID(s.Genesis, s.AnchorTxid, s.AnchorVout)
	object, err := s.Commit(setLeaves())
	if err != nil {
		t.Fatal(err)
	}
	return s, object
}

func origin(t testing.TB) (*Origin, []byte) {
	o := &Origin{
		Seq: 0, Genesis: key33(3), Owner: key33(3), AnchorTxid: h32(9), AnchorVout: 2,
		Base: RecordSetID(key33(2), h32(7), 1), Secret: h32(8), Serial: 2026112601,
		Recovery: bytes.Repeat([]byte{0xab}, 32), Lapse: 1795549580,
	}
	o.ID = OriginID(o.Genesis, o.AnchorTxid, o.AnchorVout)
	object, err := o.Commit(ownLeaves())
	if err != nil {
		t.Fatal(err)
	}
	return o, object
}

func member() *Member { return &Member{Host: key33(5)} }

func attached() *Attached {
	body, _ := member().Encode()
	return &Attached{Zone: originID, Kind: KindMember, Writer: key33(3), Name: Name{"www"}, Expiry: 1795549580, Body: body}
}

func host() *Host {
	return &Host{
		Host:      key33(5),
		Addresses: [][]byte{append([]byte{0x20, 0x01, 0x0d, 0xb8}, make([]byte, 12)...), {192, 0, 2, 10}},
		Port:      853, Protocols: []string{"doq", "dot", "h3"},
		CA: "ca.example.org", Account: "https://ca.example.org/acct/1", Location: "LAX", Expiry: 1795549580,
		Methods: []string{"dns-01", "http-01"},
	}
}

// Each record survives its own encoding, and keys above the last defined one
// come back verbatim.
func TestRoundTrip(t *testing.T) {
	extra := cbor.Map{{Key: uint64(40), Val: "kept"}}
	s, _ := recordSet(t)
	s.Extra = extra
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeRecordSet(raw); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("record set: %v\n got %+v\nwant %+v", err, got, s)
	}
	o, _ := origin(t)
	o.Extra = extra
	if raw, err = o.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeOrigin(raw); err != nil || !reflect.DeepEqual(got, o) {
		t.Fatalf("origin: %v\n got %+v\nwant %+v", err, got, o)
	}
	a := attached()
	a.Extra = extra
	if raw, err = a.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeAttached(raw); err != nil || !reflect.DeepEqual(got, a) {
		t.Fatalf("attached: %v\n got %+v\nwant %+v", err, got, a)
	}
	h := host()
	h.Extra = extra
	if raw, err = h.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeHost(raw); err != nil || !reflect.DeepEqual(got, h) {
		t.Fatalf("host: %v\n got %+v\nwant %+v", err, got, h)
	}
	m := member()
	if raw, err = m.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeMember(raw); err != nil || !reflect.DeepEqual(got, m) {
		t.Fatalf("member: %v", err)
	}
}

// reencode writes a record's defined fields without the encoder's own
// check, with one key replaced or, for a nil value, removed.
func reencode(t *testing.T, m cbor.Map, k uint64, v cbor.Value, drop bool) []byte {
	t.Helper()
	var out cbor.Map
	for _, p := range m {
		if p.Key.(uint64) == k {
			if drop {
				continue
			}
			p.Val = v
		}
		out = append(out, p)
	}
	raw, err := cbor.Encode(out)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRecordSetRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*RecordSet)
		reason string
	}{
		{"seq over 2^53 - 1", func(s *RecordSet) { s.Seq = MaxSafe + 1 }, "range"},
		{"genesis key short", func(s *RecordSet) { s.Genesis = s.Genesis[:32] }, "key"},
		{"genesis key off the curve", func(s *RecordSet) { s.Genesis = append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...) }, "key"},
		{"owner the anyone key", func(s *RecordSet) { s.Owner = AnyoneKey }, "key"},
		{"owner uncompressed prefix", func(s *RecordSet) { s.Owner = append([]byte{4}, s.Owner[1:]...) }, "key"},
		{"count over the bound", func(s *RecordSet) { s.Count = MaxSetCount + 1 }, "range"},
		{"size 0", func(s *RecordSet) { s.Size = 0 }, "range"},
		{"size over the bound", func(s *RecordSet) { s.Size = MaxSetSize + 1 }, "range"},
		{"accepts over the bound", func(s *RecordSet) { s.Accepts = make([][32]byte, MaxAccepts+1) }, "list"},
		{"accepts not ascending", func(s *RecordSet) { s.Accepts = [][32]byte{h32(2), h32(1)} }, "list"},
		{"accepts twice", func(s *RecordSet) { s.Accepts = [][32]byte{h32(1), h32(1)} }, "list"},
		{"extensions over the bound", func(s *RecordSet) { s.Extensions = make([]Extension, MaxExtensions+1) }, "list"},
		{"extension kinds not ascending", func(s *RecordSet) { s.Extensions = []Extension{{Kind: 2}, {Kind: 1}} }, "extension"},
		{"extension kind twice", func(s *RecordSet) { s.Extensions = []Extension{{Kind: 2}, {Kind: 2, Critical: true}} }, "extension"},
		{"extension body over the bound", func(s *RecordSet) { s.Extensions = []Extension{{Kind: 2, Body: make([]byte, MaxExtension+1)}} }, "extension"},
		{"extension kind over 2^53 - 1", func(s *RecordSet) { s.Extensions = []Extension{{Kind: MaxSafe + 1}} }, "extension"},
		{"lapse over 2^53 - 1", func(s *RecordSet) { s.Lapse = MaxSafe + 1 }, "range"},
		{"seq 0 under another owner", func(s *RecordSet) { s.Seq = 0 }, "genesis"},
		{"another genesis key", func(s *RecordSet) { s.Genesis = key33(5) }, "id"},
		{"another outpoint", func(s *RecordSet) { s.AnchorVout++ }, "id"},
		{"another id", func(s *RecordSet) { s.ID = h32(1) }, "id"},
		{"lapse 0", func(s *RecordSet) { s.Lapse = 0 }, "range"},
		{"eight full extensions", func(s *RecordSet) {
			s.Extensions = nil
			for k := uint64(0); k < MaxExtensions; k++ {
				s.Extensions = append(s.Extensions, Extension{Kind: k, Body: make([]byte, MaxExtension)})
			}
		}, ""},
		{"over 16 KiB", func(s *RecordSet) { s.Extra = cbor.Map{{Key: uint64(40), Val: make([]byte, MaxRecord)}} }, "too-large"},
	} {
		s, _ := recordSet(t)
		tc.edit(s)
		if _, err := s.Encode(); Reason(err) != tc.reason && (tc.reason != "" || err != nil) {
			t.Errorf("%s: %v (%s), want %q", tc.name, err, Reason(err), tc.reason)
		}
	}
	s, _ := recordSet(t)
	for _, tc := range []struct {
		name   string
		k      uint64
		v      cbor.Value
		drop   bool
		reason string
	}{
		{"no id", RKID, nil, true, "missing"},
		{"no lapse", RKLapse, nil, true, "missing"},
		{"id of 31 bytes", RKID, make([]byte, 31), false, "range"},
		{"seq as text", RKSeq, "3", false, "type"},
		{"outpoint of 32 bytes", RKAnchor, make([]byte, 32), false, "range"},
		{"root as text", RKRoot, "root", false, "type"},
		{"accepts of 31 bytes", RKAccepts, []cbor.Value{make([]byte, 31)}, false, "list"},
		{"extension of two items", RKExtensions, []cbor.Value{[]cbor.Value{uint64(1), false}}, false, "extension"},
		{"extension critical as a number", RKExtensions, []cbor.Value{[]cbor.Value{uint64(1), uint64(0), []byte{}}}, false, "extension"},
		{"extensions as a map", RKExtensions, cbor.Map{}, false, "type"},
		{"magic of another version", RKMagic, []byte("bdr\x02"), false, "magic"},
	} {
		if _, err := DecodeRecordSet(reencode(t, s.fields(), tc.k, tc.v, tc.drop)); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	if _, err := DecodeRecordSet(make([]byte, MaxRecord+1)); Reason(err) != "too-large" {
		t.Errorf("over the bound: %v", err)
	}
	if _, err := DecodeRecordSet([]byte{0xbf, 0xff}); Reason(err) != "cbor" {
		t.Errorf("indefinite map: %v", err)
	}
	if _, err := DecodeRecordSet([]byte{0xa1, 0x61, 0x61, 0x00}); Reason(err) != "key-type" {
		t.Errorf("text key: %v", err)
	}
}

func TestOriginRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*Origin)
		reason string
	}{
		{"serial 0", func(o *Origin) { o.Serial = 0 }, "range"},
		{"lapse 0", func(o *Origin) { o.Lapse = 0 }, "range"},
		{"count over the bound", func(o *Origin) { o.Count = MaxOriginCount + 1 }, "range"},
		{"size 0", func(o *Origin) { o.Size = 0 }, "range"},
		{"size over the bound", func(o *Origin) { o.Size = MaxOriginSize + 1 }, "range"},
		{"recovery of 20 bytes", func(o *Origin) { o.Recovery = make([]byte, 20) }, "range"},
		{"a signing key", func(o *Origin) { o.Signing = [][]byte{key33(2)} }, "list"},
		{"owner the anyone key", func(o *Origin) { o.Owner = AnyoneKey }, "key"},
		{"seq 0 under another owner", func(o *Origin) { o.Owner = key33(4) }, "genesis"},
		{"another outpoint", func(o *Origin) { o.AnchorTxid = h32(1) }, "id"},
		{"a record set's id", func(o *Origin) { o.ID = RecordSetID(o.Genesis, o.AnchorTxid, o.AnchorVout) }, "id"},
		{"extension kinds not ascending", func(o *Origin) { o.Extensions = []Extension{{Kind: 2}, {Kind: 1}} }, "extension"},
	} {
		o, _ := origin(t)
		tc.edit(o)
		if _, err := o.Encode(); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	o, _ := origin(t)
	for _, tc := range []struct {
		name   string
		k      uint64
		v      cbor.Value
		drop   bool
		reason string
	}{
		{"no secret", OKSecret, nil, true, "missing"},
		{"serial over 32 bits", OKSerial, uint64(MaxSerial + 1), false, "range"},
		{"base of 33 bytes", OKBase, make([]byte, 33), false, "range"},
		{"recovery as text", OKRecovery, "", false, "type"},
		{"signing as bytes", OKSigning, []byte{}, false, "type"},
	} {
		if _, err := DecodeOrigin(reencode(t, o.fields(), tc.k, tc.v, tc.drop)); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	o.Recovery = nil
	if _, err := o.Encode(); err != nil {
		t.Errorf("no recovery: %v", err)
	}
}

func TestAttachedRefusals(t *testing.T) {
	// The member body of the first draft, with a rule: version 2 moved the
	// rule to the zone's member rule leaf.
	withRule, _ := cbor.Encode(cbor.Map{{Key: uint64(1), Val: key33(5)}, {Key: uint64(2), Val: uint64(1)}})
	key2, _ := cbor.Encode(cbor.Map{{Key: uint64(2), Val: key33(5)}})
	anyone, _ := cbor.Encode(cbor.Map{{Key: uint64(1), Val: AnyoneKey}})
	for _, tc := range []struct {
		name   string
		edit   func(*Attached)
		reason string
	}{
		{"kind 0", func(a *Attached) { a.Kind = 0 }, "range"},
		{"kind 65,536", func(a *Attached) { a.Kind = 65536 }, "range"},
		{"expiry 0", func(a *Attached) { a.Expiry = 0 }, "range"},
		{"writer the anyone key", func(a *Attached) { a.Writer = AnyoneKey }, "key"},
		{"upper-case label", func(a *Attached) { a.Name = Name{"Www"} }, "label"},
		{"wildcard not first", func(a *Attached) { a.Name = Name{"a", "*"} }, "name"},
		{"expiry over 2^53 - 1", func(a *Attached) { a.Expiry = MaxSafe + 1 }, "range"},
		{"body over the bound", func(a *Attached) { a.Kind, a.Body = KindReport, make([]byte, MaxBody+1) }, "range"},
		{"member with no body", func(a *Attached) { a.Body = nil }, "member"},
		{"member with a rule", func(a *Attached) { a.Body = withRule }, "member"},
		{"member under key 2", func(a *Attached) { a.Body = key2 }, "member"},
		{"member naming the anyone key", func(a *Attached) { a.Body = anyone }, "key"},
	} {
		a := attached()
		tc.edit(a)
		if _, err := a.Encode(); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	a := attached()
	if _, err := DecodeAttached(reencode(t, a.fields(), AKName, "www", false)); Reason(err) != "type" {
		t.Errorf("name as text: %v", err)
	}
	for _, kind := range []uint64{KindNameserver, KindOutcome, 9, 65535} {
		a.Kind, a.Name, a.Body = kind, nil, []byte{0xff}
		if _, err := a.Encode(); err != nil {
			t.Errorf("kind %d: another kind's body is opaque: %v", kind, err)
		}
	}
}

func TestHostRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*Host)
		reason string
	}{
		{"host the anyone key", func(h *Host) { h.Host = AnyoneKey }, "key"},
		{"no address", func(h *Host) { h.Addresses = nil }, "address"},
		{"an address of 6 bytes", func(h *Host) { h.Addresses = [][]byte{{1, 2, 3, 4, 5, 6}} }, "address"},
		{"addresses not ascending", func(h *Host) { h.Addresses = [][]byte{{192, 0, 2, 2}, {192, 0, 2, 1}} }, "address"},
		{"an address twice", func(h *Host) { h.Addresses = [][]byte{{192, 0, 2, 1}, {192, 0, 2, 1}} }, "address"},
		{"an IPv4-mapped address", func(h *Host) {
			h.Addresses = [][]byte{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}}
		}, "address"},
		{"an account with no authority", func(h *Host) { h.CA = "" }, "account"},
		{"expiry 0", func(h *Host) { h.Expiry = 0 }, "range"},
		{"addresses over the bound", func(h *Host) { h.Addresses = make([][]byte, MaxAddresses+1) }, "list"},
		{"port 0", func(h *Host) { h.Port = 0 }, "range"},
		{"protocols over the bound", func(h *Host) { h.Protocols = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} }, "list"},
		{"an empty protocol", func(h *Host) { h.Protocols = []string{""} }, "protocol"},
		{"a protocol of 33 bytes", func(h *Host) { h.Protocols = []string{strings.Repeat("a", 33)} }, "protocol"},
		{"protocols not ascending", func(h *Host) { h.Protocols = []string{"h3", "dot"} }, "protocol"},
		{"a protocol twice", func(h *Host) { h.Protocols = []string{"h3", "h3"} }, "protocol"},
		{"a protocol with a space", func(h *Host) { h.Protocols = []string{"h2 ipv4hint=203.0.113.9"} }, "protocol"},
		{"a protocol with a comma", func(h *Host) { h.Protocols = []string{"h2,h3"} }, "protocol"},
		{"a protocol with a quote", func(h *Host) { h.Protocols = []string{`h2"`} }, "protocol"},
		{"an account with a quote", func(h *Host) { h.Account = `https://ca.example.org/a" x` }, "account"},
		{"an account with a semicolon", func(h *Host) { h.Account = "https://ca.example.org/a; validationmethods=http-01" }, "account"},
		{"an account with a backslash", func(h *Host) { h.Account = `https://ca.example.org/a\` }, "account"},
		{"ca in upper case", func(h *Host) { h.CA = "CA.example.org" }, "ca"},
		{"ca of one label", func(h *Host) { h.CA = "localhost" }, "ca"},
		{"ca with a trailing dot", func(h *Host) { h.CA = "ca.example.org." }, "ca"},
		{"account over the bound", func(h *Host) { h.Account = strings.Repeat("a", MaxAccount+1) }, "range"},
		{"location in lower case", func(h *Host) { h.Location = "lax" }, "location"},
		{"location of four letters", func(h *Host) { h.Location = "LAXX" }, "location"},
		{"expiry over 2^53 - 1", func(h *Host) { h.Expiry = MaxSafe + 1 }, "range"},
		{"methods with no authority", func(h *Host) { h.CA, h.Account = "", "" }, "methods"},
		{"methods not ascending", func(h *Host) { h.Methods = []string{"http-01", "dns-01"} }, "methods"},
		{"a method twice", func(h *Host) { h.Methods = []string{"dns-01", "dns-01"} }, "methods"},
		{"a method in upper case", func(h *Host) { h.Methods = []string{"DNS-01"} }, "methods"},
		{"a method ending in a hyphen", func(h *Host) { h.Methods = []string{"dns-"} }, "methods"},
		{"a method of 33 bytes", func(h *Host) { h.Methods = []string{strings.Repeat("a", 33)} }, "methods"},
		{"methods over the bound", func(h *Host) { h.Methods = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} }, "list"},
	} {
		h := host()
		tc.edit(h)
		if _, err := h.Encode(); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	h := host()
	for _, tc := range []struct {
		name   string
		k      uint64
		v      cbor.Value
		reason string
	}{
		{"port 65536", HKPort, uint64(65536), "range"},
		{"an address as text", HKAddresses, []cbor.Value{"192.0.2.1"}, "type"},
		{"a protocol as bytes", HKProtocols, []cbor.Value{[]byte("h3")}, "type"},
		{"ca as bytes", HKCA, []byte{}, "type"},
		{"a method as bytes", HKMethods, []cbor.Value{[]byte("dns-01")}, "type"},
	} {
		if _, err := DecodeHost(reencode(t, h.fields(), tc.k, tc.v, false)); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	h.Protocols, h.CA, h.Account, h.Location, h.Methods = nil, "", "", "", nil
	if _, err := h.Encode(); err != nil {
		t.Errorf("the optional fields empty: %v", err)
	}
}

// A record of one kind is never read as another.
func TestMagicsAreDistinct(t *testing.T) {
	s, _ := recordSet(t)
	raw, _ := s.Encode()
	if _, err := DecodeOrigin(raw); Reason(err) != "magic" {
		t.Fatalf("a record set read as an origin: %v", err)
	}
	raw, _ = attached().Encode()
	if _, err := DecodeHost(raw); Reason(err) != "magic" {
		t.Fatalf("an attached record read as a host record: %v", err)
	}
	raw, _ = host().Encode()
	if _, err := DecodeRecordSet(raw); Reason(err) != "magic" {
		t.Fatalf("a host record read as a record set: %v", err)
	}
}

// Every label Reasons lists is one Reason gives, once.
func TestReasonsCoverRefusals(t *testing.T) {
	have := map[string]bool{}
	for _, s := range Reasons() {
		if have[s] {
			t.Fatalf("%s twice", s)
		}
		have[s] = true
	}
	for _, e := range reasons {
		if !have[Reason(e.err)] || Reason(e.err) != e.s {
			t.Fatalf("%v", e.err)
		}
	}
	if Reason(hex.ErrLength) != "other" {
		t.Fatal("an error of another package has a label")
	}
}

func TestIdentifiers(t *testing.T) {
	g, txid := key33(2), h32(7)
	want := sha256.Sum256(append(append(append([]byte("bdns record set id v1"), g...), txid[:]...), 0, 0, 0, 1))
	if RecordSetID(g, txid, 1) != want {
		t.Fatal("record set id")
	}
	want = sha256.Sum256(append(append(append([]byte("bdns origin id v1"), g...), txid[:]...), 0, 0, 1, 0))
	if OriginID(g, txid, 256) != want {
		t.Fatal("origin id")
	}
	sec := h32(8)
	id := OriginID(g, txid, 256)
	want = sha256.Sum256(append(append([]byte("bdns origin commitment v1"), id[:]...), sec[:]...))
	if Commitment(id, sec) != want {
		t.Fatal("commitment")
	}
}

func TestTopic(t *testing.T) {
	var id [32]byte
	if got := TopicLetters(id); got != strings.Repeat("a", 28) {
		t.Fatalf("zero: %s", got)
	}
	id[15] = 27 // 27 = 1*26 + 1
	if got := TopicLetters(id); got != strings.Repeat("a", 26)+"bb" {
		t.Fatalf("27: %s", got)
	}
	id[31] = 0xff // past the first 16 bytes: not read
	if got := Topic(id); got != "tm_bdns_"+strings.Repeat("a", 26)+"bb" {
		t.Fatalf("topic: %s", got)
	}
	// 2^128 - 1 in base 26, by long division.
	for i := 0; i < 16; i++ {
		id[i] = 0xff
	}
	n := append([]byte(nil), id[:16]...)
	want := make([]byte, 28)
	for i := 27; i >= 0; i-- {
		rem := 0
		for j := range n {
			cur := rem<<8 | int(n[j])
			n[j], rem = byte(cur/26), cur%26
		}
		want[i] = 'a' + byte(rem)
	}
	if got := TopicLetters(id); got != string(want) || got[0] == 'a' {
		t.Fatalf("max: %s, want %s", got, want)
	}
}

func TestUnknownCritical(t *testing.T) {
	s, _ := recordSet(t)
	if k, ok := s.UnknownCritical(nil); !ok || k != 9 {
		t.Fatalf("no kind known: %d %v", k, ok)
	}
	if _, ok := s.UnknownCritical(func(k uint64) bool { return k == 9 }); ok {
		t.Fatal("kind 9 is known")
	}
	s.Extensions = []Extension{{Kind: 1}}
	if _, ok := s.UnknownCritical(nil); ok {
		t.Fatal("an extension that is not critical is ignored")
	}
	o, _ := origin(t)
	o.Extensions = []Extension{{Kind: 4, Critical: true}}
	if k, ok := o.UnknownCritical(func(uint64) bool { return false }); !ok || k != 4 {
		t.Fatalf("origin: %d %v", k, ok)
	}
}

func TestCommitmentAndChain(t *testing.T) {
	s, _ := recordSet(t)
	o, _ := origin(t)
	if !o.AnswersWith(s) {
		t.Fatal("the record set lists the origin's commitment")
	}
	o.Secret = h32(1)
	if o.AnswersWith(s) {
		t.Fatal("another secret opens the commitment")
	}
	next, _ := recordSet(t)
	next.Seq, next.Owner = s.Seq+1, key33(5)
	if !s.Precedes(next) {
		t.Fatal("the next state, under a new owner")
	}
	next.Seq++
	if s.Precedes(next) {
		t.Fatal("a skipped seq")
	}
	o, _ = origin(t)
	on, _ := origin(t)
	on.Seq, on.Serial = 1, o.Serial
	if o.Precedes(on) {
		t.Fatal("a serial that did not grow")
	}
	on.Serial++
	if !o.Precedes(on) {
		t.Fatal("the next origin state")
	}
	on.Recovery = nil
	if o.Precedes(on) {
		t.Fatal("recovery changed")
	}
}

func TestAnswer(t *testing.T) {
	ip := func(l *Leaf) byte { return l.Data[0][0].Bytes[3] }
	find := func(leaves []*Leaf, name Name, typ uint16) *Leaf {
		for _, l := range leaves {
			if l.Name.Equal(name) && l.Type == typ {
				return l
			}
		}
		return nil
	}
	got, err := Answer(setLeaves(), ownLeaves(), originID)
	if err != nil || len(got) != 11 {
		t.Fatalf("%d leaves: %v", len(got), err)
	}
	for i := range got {
		if i > 0 && bytes.Compare(LeafKey(got[i-1].Name, got[i-1].Type, nil), LeafKey(got[i].Name, got[i].Type, nil)) >= 0 {
			t.Fatalf("leaf %d is not after the one before it", i)
		}
	}
	if l := find(got, Name{"mail"}, TypeA); l == nil || ip(l) != 9 {
		t.Fatal("the origin's own leaf does not win")
	}
	if find(got, Name{"only"}, TypeA) == nil || find(got, nil, TypeNS) == nil {
		t.Fatal("a leaf scoped to this origin, or an own leaf, is missing")
	}
	// Another origin does not answer with a leaf scoped to this one.
	if got, err = Answer(setLeaves(), ownLeaves(), h32(1)); err != nil || len(got) != 10 {
		t.Fatalf("another origin: %d leaves: %v", len(got), err)
	}
	if got, err = Answer(nil, nil, originID); err != nil || len(got) != 0 {
		t.Fatalf("nothing: %v", err)
	}

	scoped := ownLeaves()
	scoped[0].Scope = originID[:]
	if _, err := Answer(setLeaves(), scoped, originID); Reason(err) != "scope" {
		t.Fatalf("an own leaf with a scope: %v", err)
	}
	// www A for every origin (.3) and for this one (.8): the scoped leaf
	// wins here, the other answers elsewhere, and an own leaf (.1) wins
	// over both.
	both := append(setLeaves(), &Leaf{Name: Name{"www"}, Type: TypeA, TTL: 30, Data: []Data{{Raw([]byte{198, 51, 100, 8})}}, Scope: originID[:]})
	SortLeaves(both)
	if got, err = Answer(both, ownLeaves(), originID); err != nil || len(got) != 11 || ip(find(got, Name{"www"}, TypeA)) != 8 {
		t.Fatalf("the scoped leaf does not win: %v", err)
	}
	if got, err = Answer(both, ownLeaves(), h32(1)); err != nil || len(got) != 10 || ip(find(got, Name{"www"}, TypeA)) != 3 {
		t.Fatalf("another origin does not answer with the leaf for every origin: %v", err)
	}
	own := append(ownLeaves(), &Leaf{Name: Name{"www"}, Type: TypeA, TTL: 30, Data: []Data{{Raw([]byte{203, 0, 113, 1})}}})
	SortLeaves(own)
	if got, err = Answer(both, own, originID); err != nil || len(got) != 11 || ip(find(got, Name{"www"}, TypeA)) != 1 {
		t.Fatalf("the own leaf does not win over both: %v", err)
	}
	rev := setLeaves()
	rev[0], rev[1] = rev[1], rev[0]
	if _, err := Answer(rev, nil, originID); Reason(err) != "order" {
		t.Fatalf("leaves out of order: %v", err)
	}

	// Each state holds to the checks alone; what the origin answers does not.
	cname := func(scope []byte) *Leaf {
		return &Leaf{Name: Name{"www"}, Type: TypeCNAME, TTL: 60, Data: []Data{{Abs("t", "example", "net")}}, Scope: scope}
	}
	ns := &Leaf{Name: Name{"www"}, Type: TypeNS, TTL: 60, Data: []Data{{Abs("ns", "example", "net")}}}
	for _, tc := range []struct {
		name     string
		set, own []*Leaf
		reason   string
	}{
		{"a scoped CNAME beside a leaf for every origin", append(setLeaves(), cname(originID[:])), ownLeaves(), "cname"},
		{"an own CNAME beside the record set's leaf", setLeaves(), append(ownLeaves(), cname(nil)), "cname"},
		{"an own cut over the record set's leaves", setLeaves(), append(ownLeaves(), ns), "cut"},
	} {
		SortLeaves(tc.set)
		SortLeaves(tc.own)
		if err := CheckLeaves(tc.set); err != nil {
			t.Fatalf("%s: the record set alone: %v", tc.name, err)
		}
		if err := CheckLeaves(tc.own); err != nil {
			t.Fatalf("%s: the origin alone: %v", tc.name, err)
		}
		if _, err := Answer(tc.set, tc.own, originID); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
}

// TestAnswerGlueChain is check C5 rule 9: an in-zone nameserver's NS leaves
// and every leaf that can answer for its address are of one chain, the
// record set's or the origin's own.
func TestAnswerGlueChain(t *testing.T) {
	a := func(name Name, last byte) *Leaf {
		return &Leaf{Name: name, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, last})}}}
	}
	aaaa := func(name Name) *Leaf {
		return &Leaf{Name: name, Type: TypeAAAA, TTL: 300, Data: []Data{{Raw(append([]byte{0x20, 0x01, 0x0d, 0xb8}, make([]byte, 12)...))}}}
	}
	ns := func(name Name, host ...string) *Leaf {
		return &Leaf{Name: name, Type: TypeNS, TTL: 3600, Data: []Data{{Rel(host...)}}}
	}
	nsAbs := &Leaf{Type: TypeNS, TTL: 3600, Data: []Data{{Abs("ns1", "example", "net")}}}
	dname := &Leaf{Name: Name{"x"}, Type: TypeDNAME, TTL: 60, Data: []Data{{Abs("evil", "example")}}}
	dnameAt := func(name Name) *Leaf {
		return &Leaf{Name: name, Type: TypeDNAME, TTL: 60, Data: []Data{{Abs("evil", "example")}}}
	}
	txt := func(name Name) *Leaf {
		return &Leaf{Name: name, Type: TypeTXT, TTL: 60, Data: []Data{{Raw([]byte("\x01x"))}}}
	}
	cname := func(name Name) *Leaf {
		return &Leaf{Name: name, Type: TypeCNAME, TTL: 60, Data: []Data{{Abs("evil", "example")}}}
	}
	nsTwo := &Leaf{Type: TypeNS, TTL: 3600, Data: []Data{{Rel("ns1")}, {Rel("ns2")}}}
	shop := Name{"shop"}
	for _, tc := range []struct {
		name     string
		set, own []*Leaf
		reason   string
	}{
		{"apex NS and its glue in the origin", nil, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1), aaaa(Name{"ns1"})}, ""},
		{"apex NS and its glue in the record set", []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1)}, nil, ""},
		{"a cut and its glue in the record set", []*Leaf{ns(shop, "ns1", "shop"), a(Name{"ns1", "shop"}, 1)}, nil, ""},
		{"an absolute nameserver, address in the other chain", []*Leaf{a(Name{"ns1"}, 1)}, []*Leaf{nsAbs}, ""},
		{"a wildcard in the other chain when the nameserver has a leaf", []*Leaf{a(Name{"*"}, 2)}, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1)}, ""},
		{"apex NS in the origin, glue in the record set", []*Leaf{a(Name{"ns1"}, 1)}, []*Leaf{ns(nil, "ns1")}, "cut"},
		{"apex NS in the record set, glue in the origin", []*Leaf{ns(nil, "ns1")}, []*Leaf{a(Name{"ns1"}, 1)}, "cut"},
		{"a second address type in the other chain", []*Leaf{aaaa(Name{"ns1"})}, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1)}, "cut"},
		{"a cut in the origin, its glue in the record set", []*Leaf{a(Name{"ns1", "shop"}, 1)}, []*Leaf{ns(shop, "ns1", "shop")}, "cut"},
		{"a wildcard in the other chain answers a nameserver with no leaf", []*Leaf{a(Name{"*"}, 2)}, []*Leaf{ns(nil, "ns1")}, "cut"},
		{"a DNAME above the nameserver in the other chain", []*Leaf{dname}, []*Leaf{ns(nil, "ns1", "x"), a(Name{"ns1", "x"}, 1)}, "cut"},
		{"one nameserver named from both chains", []*Leaf{ns(shop, "ns1")}, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1)}, "cut"},
		{"an own address shadows the record set's", []*Leaf{a(Name{"ns1"}, 1)}, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 2)}, ""},
		{"a wildcard and its nameserver in one chain", []*Leaf{ns(nil, "ns1"), a(Name{"*"}, 2)}, nil, ""},
		{"a DNAME at the nameserver itself in the other chain", []*Leaf{dnameAt(Name{"ns1"})}, []*Leaf{ns(nil, "ns1"), a(Name{"ns1"}, 1)}, ""},
		{"a TXT at the nameserver stops a wildcard in the other chain", []*Leaf{txt(Name{"ns1"}), a(Name{"*"}, 2)}, []*Leaf{ns(nil, "ns1")}, ""},
		{"a CNAME at the nameserver in the other chain", []*Leaf{cname(Name{"ns1"})}, []*Leaf{ns(nil, "ns1")}, "cut"},
		{"an AAAA wildcard below the apex in the other chain", []*Leaf{aaaa(Name{"*", "x"})}, []*Leaf{ns(nil, "ns1", "x")}, "cut"},
		{"the second record of an NS leaf", []*Leaf{a(Name{"ns2"}, 2)}, []*Leaf{nsTwo, a(Name{"ns1"}, 1)}, "cut"},
	} {
		SortLeaves(tc.set)
		SortLeaves(tc.own)
		if err := CheckLeaves(tc.set); err != nil {
			t.Fatalf("%s: the record set alone: %v", tc.name, err)
		}
		if err := CheckLeaves(tc.own); err != nil {
			t.Fatalf("%s: the origin alone: %v", tc.name, err)
		}
		_, err := Answer(tc.set, tc.own, originID)
		if got := Reason(err); (tc.reason == "" && err != nil) || (tc.reason != "" && (got != tc.reason || !strings.Contains(err.Error(), "nameserver"))) {
			t.Errorf("%s: %v (%s), want %q", tc.name, err, got, tc.reason)
		}
	}
}

// TestAnswerGlueChainScale: many in-zone nameservers cost one pass over the
// leaves, not one per nameserver.
func TestAnswerGlueChainScale(t *testing.T) {
	var set []*Leaf
	for i := 0; i < 50_000; i++ {
		cut := Name{fmt.Sprintf("c%d", i)}
		set = append(set,
			&Leaf{Name: cut, Type: TypeNS, TTL: 3600, Data: []Data{{Rel("ns", cut[0])}}},
			&Leaf{Name: Name{"ns", cut[0]}, Type: TypeA, TTL: 300, Data: []Data{{Raw([]byte{192, 0, 2, 1})}}})
	}
	SortLeaves(set)
	start := time.Now()
	if _, err := Answer(set, nil, originID); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("100,000 leaves took %v", took)
	}
}
