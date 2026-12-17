package zonerec_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

func caa(ttl uint32) *zonerec.Leaf {
	return &zonerec.Leaf{Name: zonerec.Name{"www"}, Type: zonerec.TypeCAA, TTL: ttl,
		Data: []zonerec.Data{{zonerec.Raw([]byte("\x00\x05issue\"ca.example.org\""))}}}
}

func with(leaves []*zonerec.Leaf, more ...*zonerec.Leaf) []*zonerec.Leaf {
	out := append(append([]*zonerec.Leaf{}, leaves...), more...)
	zonerec.SortLeaves(out)
	return out
}

// The guard check, both chains: the previous state's guard must sign a
// state that changes a protected name, and nothing else needs it.
func TestCheckGuard(t *testing.T) {
	ctx := context.Background()
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		guard, thief := zonetest.NewParty(t, 9), zonetest.NewParty(t, 11)
		setGuard := func(g []byte) func(*zonerec.RecordSet, *zonerec.Origin) {
			return func(s *zonerec.RecordSet, o *zonerec.Origin) {
				if o != nil {
					o.Guard = g
				} else {
					s.Guard = g
				}
			}
		}
		base := with(zonetest.Leaves(1), caa(300))
		st0, _ := r.State(0, r.Owner, base, lapse, setGuard(guard.ID))
		spent := transaction.Outpoint{Txid: [32]byte{0xaa}, Index: 1}

		// sign builds a state at seq 1 with leaves and guard g, signed by
		// signer's guard key when signer is not nil.
		sign := func(leaves []*zonerec.Leaf, g []byte, signer *zonetest.Party) *zonerec.State {
			st, _ := r.State(1, r.Owner, leaves, lapse, setGuard(g))
			if signer == nil {
				return st
			}
			sig, err := zonerec.GuardSign(ctx, signer.W, "bdns.test", st, spent)
			if err != nil {
				t.Fatal(err)
			}
			st, _ = r.State(1, r.Owner, leaves, lapse, setGuard(g), func(s *zonerec.RecordSet, o *zonerec.Origin) {
				if o != nil {
					o.GuardSig = sig
				} else {
					s.GuardSig = sig
				}
			})
			return st
		}
		changed := with(zonetest.Leaves(1), caa(60))
		unprotected := with(zonetest.Leaves(2), caa(300))
		for _, tc := range []struct {
			name   string
			before *zonerec.State
			st     *zonerec.State
			leaves []*zonerec.Leaf
			spent  transaction.Outpoint
			want   string
		}{
			{"seq 0", nil, st0, base, spent, ""},
			{"no protected change, unsigned", st0, sign(unprotected, guard.ID, nil), unprotected, spent, ""},
			{"no protected change, signed", st0, sign(unprotected, guard.ID, &guard), unprotected, spent, ""},
			{"a protected change, unsigned", st0, sign(changed, guard.ID, nil), changed, spent, "guard"},
			{"a protected change, signed", st0, sign(changed, guard.ID, &guard), changed, spent, ""},
			{"a protected change, signed by another key", st0, sign(changed, guard.ID, &thief), changed, spent, "guard"},
			{"a protected change, signed for another place", st0, sign(changed, guard.ID, &guard), changed, transaction.Outpoint{Index: 1}, "guard"},
			{"the guard replaced, unsigned", st0, sign(base, thief.ID, nil), base, spent, "guard"},
			{"the guard dropped, unsigned", st0, sign(base, nil, nil), base, spent, "guard"},
			{"the guard replaced, signed by the guard before", st0, sign(base, thief.ID, &guard), base, spent, ""},
			{"the guard replaced, signed by the new guard", st0, sign(base, thief.ID, &thief), base, spent, "guard"},
		} {
			err := zonerec.CheckGuard(tc.before, tc.st, base, tc.leaves, tc.spent)
			if got := zonerec.Reason(err); err != nil && got != tc.want || err == nil && tc.want != "" {
				t.Errorf("%s %s: %v, want %q", kind, tc.name, err, tc.want)
			}
		}

		// With no guard before, nothing is protected, and a signature that
		// nothing can check marks the state.
		open, _ := r.State(0, r.Owner, base, lapse)
		if err := zonerec.CheckGuard(open, sign(changed, nil, nil), base, changed, spent); err != nil {
			t.Errorf("%s: no guard before: %v", kind, err)
		}
		if err := zonerec.CheckGuard(open, sign(changed, guard.ID, &guard), base, changed, spent); zonerec.Reason(err) != "guard" {
			t.Errorf("%s: a signature with no guard before: %v", kind, err)
		}
		if err := zonerec.CheckGuard(nil, sign(changed, guard.ID, &guard), nil, changed, spent); zonerec.Reason(err) != "guard" {
			t.Errorf("%s: a signature at seq 0: %v", kind, err)
		}
	}
}

// A TXT leaf at a wildcard can answer for a _bweb name with no leaf of its
// own, so it is protected; other wildcard types and plain TXT are not.
func TestProtectedWildcard(t *testing.T) {
	txt := func(n zonerec.Name, typ uint16) *zonerec.Leaf {
		return &zonerec.Leaf{Name: n, Type: typ, TTL: 300, Data: []zonerec.Data{{zonerec.Raw([]byte("x"))}}}
	}
	for _, c := range []struct {
		l    *zonerec.Leaf
		want bool
	}{
		{txt(zonerec.Name{"*"}, zonerec.TypeTXT), true},
		{txt(zonerec.Name{"*", "www"}, zonerec.TypeTXT), true},
		{txt(zonerec.Name{"_bweb", "www"}, zonerec.TypeTXT), true},
		{txt(zonerec.Name{"www"}, zonerec.TypeTXT), false},
		{txt(zonerec.Name{"*"}, zonerec.TypeA), false},
	} {
		if got := zonerec.Protected(c.l); got != c.want {
			t.Errorf("Protected(%v type %d) = %v", c.l.Name, c.l.Type, got)
		}
	}
	empty := &zonerec.Leaf{Name: zonerec.Name{"www"}, Type: zonerec.TypeMemberRule, Data: []zonerec.Data{{zonerec.Raw(nil)}}}
	if _, err := zonerec.DecodeMemberRule(empty); err == nil {
		t.Error("an empty member rule decoded")
	}
}

// testKeys are a signed origin state's DNSKEYs: a KSK and a ZSK, ascending.
func testKeys(t testing.TB) [][]byte {
	t.Helper()
	var keys [][]byte
	for i, role := range []dnskey.Role{dnskey.KSK, dnskey.ZSK} {
		k, err := dnskey.FromHMAC([32]byte{byte(i + 7)}, role, 1)
		if err != nil {
			t.Fatal(err)
		}
		rd, err := k.RDATA()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, rd)
	}
	if bytes.Compare(keys[0], keys[1]) > 0 {
		keys[0], keys[1] = keys[1], keys[0]
	}
	return keys
}

// cutNS and cutDS are a cut's delegation at shop.
func cutNS(host string) *zonerec.Leaf {
	return &zonerec.Leaf{Name: zonerec.Name{"shop"}, Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Abs(host, "example", "net")}}}
}

func cutDS(b byte) *zonerec.Leaf {
	return &zonerec.Leaf{Name: zonerec.Name{"shop"}, Type: zonerec.TypeDS, TTL: 3600,
		Data: []zonerec.Data{{zonerec.Raw(append([]byte{0x30, 0x39, 14, 4}, bytes.Repeat([]byte{b}, 48)...))}}}
}

// ProtectedIn: in a signed origin state, NS and DS below the apex are
// protected too; unsigned, version 2's set alone.
func TestProtectedIn(t *testing.T) {
	apexNS := &zonerec.Leaf{Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Abs("ns1", "example", "net")}}}
	apexDS := &zonerec.Leaf{Type: zonerec.TypeDS, TTL: 3600, Data: cutDS(1).Data}
	deepNS := &zonerec.Leaf{Name: zonerec.Name{"a", "shop"}, Type: zonerec.TypeNS, TTL: 3600, Data: cutNS("ns2").Data}
	glue := zonetest.A(zonerec.Name{"ns", "shop"}, 9)
	for _, c := range []struct {
		l                *zonerec.Leaf
		unsigned, signed bool
	}{
		{cutNS("ns1"), false, true},
		{cutDS(1), false, true},
		{deepNS, false, true},
		{apexNS, true, true},
		{apexDS, false, false},
		{glue, false, false},
		{caa(300), true, true},
		{zonetest.A(zonerec.Name{"www"}, 1), false, false},
	} {
		if got := zonerec.ProtectedIn(c.l, false); got != c.unsigned || zonerec.Protected(c.l) != c.unsigned {
			t.Errorf("%v type %d unsigned: %v", c.l.Name, c.l.Type, got)
		}
		if got := zonerec.ProtectedIn(c.l, true); got != c.signed {
			t.Errorf("%v type %d signed: %v", c.l.Name, c.l.Type, got)
		}
	}
}

// The guard check over a signed origin (spec section 5.1): a cut's NS and
// DS are protected while either state is signed, and dropping the signing
// is a protected change; between two unsigned states, or in a record set,
// a cut stays version 2's, unprotected.
func TestCheckGuardSignedCuts(t *testing.T) {
	ctx := context.Background()
	guard := zonetest.NewParty(t, 9)
	keys := testKeys(t)
	spent := transaction.Outpoint{Txid: [32]byte{0xbb}, Index: 0}
	base := with(zonetest.Leaves(1), caa(300), cutNS("ns1"), cutDS(1))
	nsMoved := with(zonetest.Leaves(1), caa(300), cutNS("evil"), cutDS(1))
	dsMoved := with(zonetest.Leaves(1), caa(300), cutNS("ns1"), cutDS(2))
	noDS := with(zonetest.Leaves(1), caa(300), cutNS("ns1"))
	noCut := with(zonetest.Leaves(1), caa(300))
	unprotected := with(zonetest.Leaves(2), caa(300), cutNS("ns1"), cutDS(1))

	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		state := func(seq uint64, leaves []*zonerec.Leaf, signed bool, signer *zonetest.Party) *zonerec.State {
			change := func(s *zonerec.RecordSet, o *zonerec.Origin) {
				if o == nil {
					s.Guard = guard.ID
					return
				}
				o.Guard = guard.ID
				if signed {
					o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: [32]byte{byte(seq)}, SigSize: 1})
				}
			}
			st, _ := r.State(seq, r.Owner, leaves, lapse, change)
			if signer == nil {
				return st
			}
			sig, err := zonerec.GuardSign(ctx, signer.W, "bdns.test", st, spent)
			if err != nil {
				t.Fatal(err)
			}
			st, _ = r.State(seq, r.Owner, leaves, lapse, change, func(s *zonerec.RecordSet, o *zonerec.Origin) {
				if o != nil {
					o.GuardSig = sig
				} else {
					s.GuardSig = sig
				}
			})
			return st
		}
		origin := kind == zonerec.ChainOrigin
		for _, tc := range []struct {
			name           string
			before, after  bool // signed
			leaves         []*zonerec.Leaf
			signedByGuard  bool
			want, wantRSet string // the origin's verdict, the record set's
		}{
			{"signed: the cut's NS moved", true, true, nsMoved, false, "guard", ""},
			{"signed: the cut's NS moved, by the guard", true, true, nsMoved, true, "", ""},
			{"signed: the cut's DS changed", true, true, dsMoved, false, "guard", ""},
			{"signed: the cut's DS dropped", true, true, noDS, false, "guard", ""},
			{"signed: the cut dropped", true, true, noCut, false, "guard", ""},
			{"signed: the cut dropped, by the guard", true, true, noCut, true, "", ""},
			{"signed: an unprotected change", true, true, unprotected, false, "", ""},
			{"signed: no change", true, true, base, false, "", ""},
			{"unsigned: the cut's NS moved", false, false, nsMoved, false, "", ""},
			{"unsigned: the cut's DS changed", false, false, dsMoved, false, "", ""},
			{"turned on: no change", false, true, base, false, "", ""},
			{"turned on: the cut's NS moved", false, true, nsMoved, false, "guard", ""},
			{"turned on: the cut's NS moved, by the guard", false, true, nsMoved, true, "", ""},
			{"turned off: no change", true, false, base, false, "guard", ""},
			{"turned off: by the guard", true, false, base, true, "", ""},
			{"turned off: the cut's NS moved", true, false, nsMoved, false, "guard", ""},
		} {
			before := state(0, base, tc.before, nil)
			st := state(1, tc.leaves, tc.after, map[bool]*zonetest.Party{true: &guard}[tc.signedByGuard])
			want := tc.want
			if !origin {
				want = tc.wantRSet
			}
			err := zonerec.CheckGuard(before, st, base, tc.leaves, spent)
			if got := zonerec.Reason(err); err != nil && got != want || err == nil && want != "" {
				t.Errorf("%s %s: %v, want %q", kind, tc.name, err, want)
			}
		}
	}
}

// Whatever two states and their leaves, the guard check over signed origin
// states marks at least what it marks over the same states unsigned: the
// signed rule only adds protected names (spec section 5.1).
func FuzzChangesProtectedSigned(f *testing.F) {
	enc := func(ls []*zonerec.Leaf) []byte {
		b, err := zonerec.EncodeLeaves(ls, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	base := with(zonetest.Leaves(1), caa(300), cutNS("ns1"), cutDS(1))
	f.Add(enc(base), enc(with(zonetest.Leaves(1), caa(300), cutNS("evil"), cutDS(1))))
	f.Add(enc(base), enc(with(zonetest.Leaves(2), caa(300), cutNS("ns1"), cutDS(1))))
	f.Add(enc(base), enc(with(zonetest.Leaves(1), caa(60))))
	f.Fuzz(func(t *testing.T, x, y []byte) {
		a, err1 := zonerec.DecodeLeaves(x, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		b, err2 := zonerec.DecodeLeaves(y, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		if err1 != nil || err2 != nil {
			return
		}
		g := []byte{2}
		unsigned := zonerec.ChangesProtected(g, a, false, g, b, false)
		for _, s := range [][2]bool{{true, true}, {false, true}, {true, false}} {
			if unsigned && !zonerec.ChangesProtected(g, a, s[0], g, b, s[1]) {
				t.Fatalf("signed %v protects less than unsigned", s)
			}
		}
		if !zonerec.ChangesProtected(g, a, true, g, a, false) {
			t.Fatal("dropping the signing is not a protected change")
		}
		if zonerec.ChangesProtected(g, a, true, g, a, true) || zonerec.ChangesProtected(g, a, false, g, a, true) {
			t.Fatal("the same leaves, signed, changed a protected name")
		}
		// A change between two signed states that leaves every NS and DS
		// below the apex alone is protected exactly as unsigned.
		cuts := func(ls []*zonerec.Leaf) [][]byte {
			var out [][]byte
			for _, l := range ls {
				if zonerec.ProtectedIn(l, true) && !zonerec.Protected(l) {
					e, _ := l.Encode()
					out = append(out, e)
				}
			}
			return out
		}
		if ca, cb := cuts(a), cuts(b); len(ca) == len(cb) && bytes.Equal(bytes.Join(ca, nil), bytes.Join(cb, nil)) {
			if zonerec.ChangesProtected(g, a, true, g, b, true) != unsigned {
				t.Fatal("with the cuts unchanged, signed and unsigned differ")
			}
		}
	})
}
