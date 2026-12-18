package zonerec

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// The version 2 fixtures: a finding, a challenge text, the two member rule
// leaves, and states that name a guard.

func finding() *Attached {
	body, _ := (&Finding{Host: key33(5)}).Encode()
	return &Attached{Zone: originID, Kind: KindFinding, Writer: key33(4), Name: Name{"www"}, Expiry: 1795549580, Body: body}
}

func challenge() *Attached {
	body, _ := (&Challenge{Texts: []string{"LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0", "eW91IGNhbiBpZ25vcmUgdGhpcyB0ZXN0IHZhbHVlISE"}}).Encode()
	return &Attached{Zone: originID, Kind: KindChallenge, Writer: key33(3), Name: Name{"www"}, Expiry: 1795549580, Body: body}
}

func grantLeaf(t testing.TB) *Leaf {
	l, err := (&MemberRule{Rule: RuleGrant, Keys: [][]byte{key33(3)}}).Leaf(Name{"www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func grantTwo(t testing.TB) *Leaf {
	keys := [][]byte{key33(2), key33(3)}
	if bytes.Compare(keys[0], keys[1]) > 0 {
		keys[0], keys[1] = keys[1], keys[0]
	}
	l, err := (&MemberRule{Rule: RuleGrant, Keys: keys}).Leaf(Name{"www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// grantOrgLeaf is a grant naming a borg organization by [hall, origin],
// with one key.
func grantOrgLeaf(t testing.TB) *Leaf {
	origin := make([]byte, OriginLen)
	for i := range origin {
		origin[i] = byte(i)
	}
	l, err := (&MemberRule{Rule: RuleGrant, Keys: [][]byte{key33(2)}, Hall: "example_hall_vkqzmtrwxp", Origin: origin}).Leaf(Name{"www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func advertLeaf(t testing.TB) *Leaf {
	l, err := (&MemberRule{Rule: RuleAdvert}).Leaf(Name{"site"}, b32(originID))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func guardedSet(t testing.TB) *RecordSet {
	s, _ := recordSet(t)
	s.Guard = key33(5)
	s.GuardSig = bytes.Repeat([]byte{0x30}, 70)
	return s
}

func guardedOrigin(t testing.TB) *Origin {
	o, _ := origin(t)
	o.Guard = key33(5)
	return o
}

func TestV2RoundTrip(t *testing.T) {
	extra := cbor.Map{{Key: uint64(40), Val: "kept"}}
	for name, a := range map[string]*Attached{"finding": finding(), "challenge": challenge()} {
		a.Extra = extra
		raw, err := a.Encode()
		if err != nil {
			t.Fatal(name, err)
		}
		if got, err := DecodeAttached(raw); err != nil || !reflect.DeepEqual(got, a) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	s := guardedSet(t)
	s.Extra = extra
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeRecordSet(raw); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("guarded record set: %v", err)
	}
	o := guardedOrigin(t)
	if raw, err = o.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeOrigin(raw); err != nil || !reflect.DeepEqual(got, o) {
		t.Fatalf("guarded origin: %v", err)
	}
	for _, l := range []*Leaf{grantLeaf(t), grantTwo(t), advertLeaf(t)} {
		raw, err := l.Encode()
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeLeaf(raw)
		if err != nil {
			t.Fatal(err)
		}
		r, err := DecodeMemberRule(back)
		if err != nil {
			t.Fatal(err)
		}
		again, err := r.Leaf(back.Name, back.Scope)
		if err != nil || !reflect.DeepEqual(again, back) {
			t.Fatalf("member rule: %v", err)
		}
	}
	if r, _ := DecodeMemberRule(grantLeaf(t)); !r.Grants(key33(3)) || r.Grants(key33(4)) {
		t.Fatal("a grant admits exactly its keys")
	}
	if r, _ := DecodeMemberRule(advertLeaf(t)); r.Grants(key33(3)) {
		t.Fatal("an advert grants no key")
	}
}

// A version 1 state, with neither guard key, decodes with no guard and
// encodes back to its own bytes: the keys were added above the last one
// version 1 defined, and are optional.
func TestVersion1StatesStillDecode(t *testing.T) {
	s, _ := recordSet(t)
	raw, _ := s.Encode()
	got, err := DecodeRecordSet(raw)
	if err != nil || got.Guard != nil || got.GuardSig != nil {
		t.Fatalf("%v", err)
	}
	if again, _ := got.Encode(); !bytes.Equal(again, raw) {
		t.Fatal("a version 1 record set does not re-encode to itself")
	}
	o, _ := origin(t)
	raw, _ = o.Encode()
	if got, err := DecodeOrigin(raw); err != nil || got.Guard != nil || got.GuardSig != nil {
		t.Fatalf("%v", err)
	}
}

func TestGuardFieldRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		k      uint64
		v      cbor.Value
		reason string
	}{
		{"guard the anyone key", RKGuard, AnyoneKey, "key"},
		{"guard of 32 bytes", RKGuard, make([]byte, 32), "key"},
		{"guard as text", RKGuard, "k", "type"},
		{"empty guard signature", RKGuardSig, []byte{}, "range"},
		{"guard signature of 73 bytes", RKGuardSig, make([]byte, 73), "range"},
	} {
		s := guardedSet(t)
		if _, err := DecodeRecordSet(reencode(t, s.fields(), tc.k, tc.v, false)); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	o := guardedOrigin(t)
	if _, err := DecodeOrigin(reencode(t, o.fields(), OKGuard, AnyoneKey, false)); Reason(err) != "key" {
		t.Errorf("origin guard the anyone key: %v", err)
	}
	// The signature alone, with no guard in the same state, is a codec matter
	// of nothing: it is the previous state's guard's (CheckGuard).
	s := guardedSet(t)
	s.Guard = nil
	if _, err := s.Encode(); err != nil {
		t.Errorf("a signature with no guard of its own: %v", err)
	}
}

func TestBodyRefusals(t *testing.T) {
	enc := func(m cbor.Map) []byte {
		b, err := cbor.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	texts := func(a ...string) cbor.Map {
		v := make([]cbor.Value, len(a))
		for i, s := range a {
			v[i] = s
		}
		return cbor.Map{{Key: uint64(1), Val: v}}
	}
	for _, tc := range []struct {
		name   string
		kind   uint64
		body   []byte
		reason string
	}{
		{"finding with no body", KindFinding, nil, "finding"},
		{"finding with two keys", KindFinding, enc(cbor.Map{{Key: uint64(1), Val: key33(5)}, {Key: uint64(2), Val: uint64(1)}}), "finding"},
		{"finding naming the anyone key", KindFinding, enc(cbor.Map{{Key: uint64(1), Val: AnyoneKey}}), "key"},
		{"challenge with no texts", KindChallenge, enc(texts()), "challenge"},
		{"challenge of five texts", KindChallenge, enc(texts("a", "b", "c", "d", "e")), "challenge"},
		{"challenge texts not ascending", KindChallenge, enc(texts("b", "a")), "challenge"},
		{"challenge text twice", KindChallenge, enc(texts("a", "a")), "challenge"},
		{"challenge text with a space", KindChallenge, enc(texts("a b")), "challenge"},
		{"challenge text with padding", KindChallenge, enc(texts("YQ==")), "challenge"},
		{"challenge text of 256 bytes", KindChallenge, enc(texts(strings.Repeat("a", 256))), "challenge"},
		{"challenge text as bytes", KindChallenge, enc(cbor.Map{{Key: uint64(1), Val: []cbor.Value{[]byte("a")}}}), "challenge"},
		{"challenge under key 2", KindChallenge, enc(cbor.Map{{Key: uint64(2), Val: []cbor.Value{"a"}}}), "challenge"},
		{"member body as a challenge", KindChallenge, enc(cbor.Map{{Key: uint64(1), Val: key33(5)}}), "challenge"},
	} {
		a := attached()
		a.Kind, a.Body = tc.kind, tc.body
		if _, err := a.Encode(); Reason(err) != tc.reason {
			t.Errorf("%s: %v (%s), want %s", tc.name, err, Reason(err), tc.reason)
		}
	}
	for kind, want := range map[uint64]uint64{KindMember: 3600, KindFinding: 3600, KindChallenge: 600} {
		if got, ok := Ahead(kind); !ok || got != want {
			t.Errorf("kind %d: %d ahead", kind, got)
		}
	}
	if _, ok := Ahead(KindReport); ok {
		t.Error("a kind version 2 does not admit has a bound")
	}
}

func TestMemberRuleCheck(t *testing.T) {
	g := grantLeaf(t)
	raw := func(b []byte) *Leaf {
		return &Leaf{Name: Name{"www"}, Type: TypeMemberRule, Data: []Data{{Raw(b)}}}
	}
	twice := append(append([]byte{RuleGrant}, key33(3)...), key33(3)...)
	desc := append(append([]byte{RuleGrant}, key33(4)...), key33(3)...)
	if bytes.Compare(key33(4), key33(3)) < 0 {
		desc = append(append([]byte{RuleGrant}, key33(3)...), key33(4)...)
	}
	many := []byte{RuleGrant}
	for i := 0; i <= MaxGrantKeys; i++ {
		many = append(many, key33(3)...)
	}
	for _, tc := range []struct {
		name   string
		leaves []*Leaf
		reason string
	}{
		{"a grant", []*Leaf{g}, ""},
		{"an advert, scoped", []*Leaf{advertLeaf(t)}, ""},
		{"a grant beside TXT", []*Leaf{g, {Name: Name{"www"}, Type: 16, Data: []Data{{Raw([]byte{1, 'x'})}}}}, ""},
		{"a grant beside A", []*Leaf{a(Name{"www"}, nil), g}, "member-rule"},
		{"a grant beside AAAA", []*Leaf{g, {Name: Name{"www"}, Type: TypeAAAA, Data: []Data{{Raw(make([]byte, 16))}}}}, "member-rule"},
		{"a grant beside A of another scope", []*Leaf{a(Name{"www"}, b32(originID)), g}, ""},
		{"a TTL", []*Leaf{{Name: g.Name, Type: TypeMemberRule, TTL: 60, Data: g.Data}}, "member-rule"},
		{"at a wildcard", []*Leaf{{Name: Name{"*"}, Type: TypeMemberRule, Data: g.Data}}, "member-rule"},
		{"two records", []*Leaf{{Name: g.Name, Type: TypeMemberRule, Data: []Data{{Raw([]byte{RuleAdvert})}, {Raw([]byte{RuleAdvert, 0})}}}}, "member-rule"},
		{"a name part", []*Leaf{{Name: g.Name, Type: TypeMemberRule, Data: []Data{{Rel("x")}}}}, "member-rule"},
		{"rule 3", []*Leaf{raw([]byte{3})}, "member-rule"},
		{"a grant of no key", []*Leaf{raw([]byte{RuleGrant})}, "member-rule"},
		{"a grant of a short key", []*Leaf{raw(append([]byte{RuleGrant}, key33(3)[:32]...))}, "member-rule"},
		{"a grant of the anyone key", []*Leaf{raw(append([]byte{RuleGrant}, AnyoneKey...))}, "member-rule"},
		{"a grant of one key twice", []*Leaf{raw(twice)}, "member-rule"},
		{"a grant not ascending", []*Leaf{raw(desc)}, "member-rule"},
		{"a grant of 65 keys", []*Leaf{raw(many)}, "member-rule"},
		{"an advert with a key", []*Leaf{raw(append([]byte{RuleAdvert}, key33(3)...))}, "member-rule"},
	} {
		SortLeaves(tc.leaves)
		err := CheckLeaves(tc.leaves)
		if Reason(err) != tc.reason && (tc.reason != "" || err != nil) {
			t.Errorf("%s: %v (%s), want %q", tc.name, err, Reason(err), tc.reason)
		}
		if err != nil && checkNumber(err) != "C7" {
			t.Errorf("%s: check %s", tc.name, checkNumber(err))
		}
	}
	// Over what an origin answers, scopes merge: an unscoped A beside a
	// scoped grant is two answers for one name.
	if err := CheckAnswer([]*Leaf{a(Name{"www"}, nil), {Name: g.Name, Type: TypeMemberRule, Data: g.Data, Scope: b32(originID)}}); Reason(err) != "member-rule" {
		t.Errorf("merged: %v", err)
	}
	// C6 comes before C7.
	if err := CheckLeaves([]*Leaf{{Type: TypeMX, Data: []Data{{Raw([]byte{0, 1})}}}, raw([]byte{3})}); Reason(err) != "no-name" {
		t.Errorf("order: %v", err)
	}
}

// A carrier's one field claims its record by magic; the retired tags claim
// only "retired".
func TestClassifyCarriers(t *testing.T) {
	sig := bytes.Repeat([]byte{0x30}, 8)
	ak := mustLockingKey(MemberDerivation(KeyIDAttach), key33(3))
	hk := mustLockingKey(MemberDerivation(KeyIDHost), key33(5))
	ar, _ := attached().Encode()
	hr, _ := host().Encode()
	for _, tc := range []struct {
		s    []byte
		want Claim
	}{
		{pushdrop.Script(ak, [][]byte{ar}, sig), ClaimAttached},
		{pushdrop.Script(hk, [][]byte{hr}, sig), ClaimHost},
		{pushdrop.Script(ak, [][]byte{TagAttached, ar}, sig), ClaimRetired},
		{pushdrop.Script(hk, [][]byte{TagHost, hr}, sig), ClaimRetired},
		{FundingScript(ak), ClaimFunding},
	} {
		if got := Classify(tc.s); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
	if ak.IsEqual(mustLockingKey(MemberDerivation(KeyIDHost), key33(3))) {
		t.Error("one key under two key ids")
	}
}

func TestProtected(t *testing.T) {
	caa := &Leaf{Name: Name{"www"}, Type: TypeCAA, TTL: 300, Data: []Data{{Raw([]byte("\x00\x05issue;"))}}}
	bind := &Leaf{Name: Name{"_bweb", "www"}, Type: 16, TTL: 300, Data: []Data{{Raw([]byte("\x0bv=bweb1 x=1"))}}}
	apexNS := &Leaf{Type: TypeNS, TTL: 300, Data: []Data{{Abs("ns1", "example", "net")}}}
	subNS := &Leaf{Name: Name{"sub"}, Type: TypeNS, TTL: 300, Data: []Data{{Abs("ns1", "example", "net")}}}
	for _, tc := range []struct {
		l    *Leaf
		want bool
	}{{caa, true}, {bind, true}, {apexNS, true}, {grantLeaf(t), true}, {subNS, true}, {a(Name{"www"}, nil), false}, {a(Name{"_bweb"}, nil), true}} {
		if Protected(tc.l) != tc.want {
			t.Errorf("%s type %d: %v", tc.l.Name, tc.l.Type, !tc.want)
		}
	}
	base := []*Leaf{a(Name{"www"}, nil), caa}
	SortLeaves(base)
	changed := []*Leaf{a(Name{"www"}, nil), {Name: caa.Name, Type: TypeCAA, TTL: 60, Data: caa.Data}}
	SortLeaves(changed)
	other := []*Leaf{a(Name{"mail"}, nil), caa}
	SortLeaves(other)
	switch {
	case ChangesProtected(key33(5), base, key33(5), base):
		t.Error("the same leaves and guard")
	case ChangesProtected(key33(5), base, key33(5), other):
		t.Error("only an unprotected leaf changed")
	case !ChangesProtected(key33(5), base, key33(5), changed):
		t.Error("a CAA leaf's TTL changed")
	case !ChangesProtected(key33(5), base, key33(4), base):
		t.Error("the guard changed")
	case !ChangesProtected(key33(5), base, nil, base):
		t.Error("the guard was dropped")
	case !ChangesProtected(nil, base, nil, []*Leaf{a(Name{"www"}, nil)}):
		t.Error("a CAA leaf was dropped")
	}
}

// A grant naming an organization by [hall, origin]: round trips with no key
// and with keys, and is refused with a bad hall, a hall past the bytes, a
// short origin, or keys out of order; only a grant names one. The version 1
// form (byte 3, an organization's identity key) is refused.
func TestMemberRuleOrg(t *testing.T) {
	origin := bytes.Repeat([]byte{0x5a}, OriginLen)
	const hall = "example_hall_vkqzmtrwxp"
	for _, keys := range [][][]byte{nil, {key33(4), key33(3)}} {
		mr := &MemberRule{Rule: RuleGrant, Keys: keys, Origin: origin, Hall: hall}
		l, err := mr.Leaf(Name{"www"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeMemberRule(l)
		if err != nil || got.Rule != RuleGrant || !bytes.Equal(got.Origin, origin) || got.Hall != hall || len(got.Keys) != len(keys) {
			t.Fatalf("%v %+v", err, got)
		}
		if l.Data[0][0].Bytes[0] != grantOrg {
			t.Fatalf("byte %d", l.Data[0][0].Bytes[0])
		}
	}
	if _, err := (&MemberRule{Rule: RuleAdvert, Origin: origin, Hall: hall}).Leaf(Name{"www"}, nil); err == nil {
		t.Fatal("an advert named an organization")
	}
	for _, o := range [][]byte{origin[:35], append(append([]byte(nil), origin...), 0)} {
		if _, err := (&MemberRule{Rule: RuleGrant, Origin: o, Hall: hall}).Leaf(Name{"www"}, nil); !errors.Is(err, ErrMemberRule) {
			t.Fatalf("an origin of %d bytes: %v", len(o), err)
		}
	}
	raw := func(b []byte) *Leaf {
		return &Leaf{Name: Name{"www"}, Type: TypeMemberRule, Data: []Data{{Raw(b)}}}
	}
	body := func(hall string, origin []byte, keys ...[]byte) []byte {
		b := []byte{grantOrg, byte(len(hall))}
		b = append(b, hall...)
		b = append(b, origin...)
		for _, k := range keys {
			b = append(b, k...)
		}
		return b
	}
	v1 := append([]byte{3}, key33(5)...)
	v1 = append(v1, byte(len(hall)))
	v1 = append(v1, hall...)
	for name, b := range map[string][]byte{
		"bad hall":         body("Example_hall_vkqzmtrwxp", origin),
		"short suffix":     body("example_hall_vkq", origin),
		"hall past end":    {grantOrg, 40, 'a'},
		"no hall byte":     {grantOrg},
		"short origin":     body(hall, origin[:35]),
		"no origin":        body(hall, nil),
		"keys order":       body(hall, origin, key33(3), key33(4)),
		"partial key":      append(body(hall, origin), key33(3)[:20]...),
		"version 1 form":   v1,
		"origin past keys": append(body(hall, origin), 0x02),
	} {
		if _, err := DecodeMemberRule(raw(b)); !errors.Is(err, ErrMemberRule) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPermission(t *testing.T) {
	for _, c := range []struct {
		domain string
		name   Name
		want   string
	}{
		{"Example.COM.", Name{"www"}, "bdns/write/example.com/www.example.com"},
		{"example.com", nil, "bdns/write/example.com/example.com"},
		{"example.com", Name{"_acme-challenge", "a"}, "bdns/write/example.com/_acme-challenge.a.example.com"},
	} {
		if got, err := Permission(c.domain, c.name); err != nil || got != c.want {
			t.Fatalf("%s %v: %q %v", c.domain, c.name, got, err)
		}
	}
	long := Name{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63)}
	if _, err := Permission("example.com", long); !errors.Is(err, ErrMemberRule) {
		t.Fatalf("too long: %v", err)
	}
}
