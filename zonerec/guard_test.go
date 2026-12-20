package zonerec_test

import (
	"bytes"
	"context"
	"slices"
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
		// Every label of bcommon's binding registry is protected, not only _bweb.
		{txt(zonerec.Name{"_overlay"}, zonerec.TypeTXT), true},
		{txt(zonerec.Name{"_trust", "www"}, zonerec.TypeTXT), true},
		{txt(zonerec.Name{"_bdns", "shop"}, zonerec.TypeA), true},
		{txt(zonerec.Name{"_mail", "www"}, zonerec.TypeTXT), false},
		{txt(zonerec.Name{"www", "_overlay"}, zonerec.TypeTXT), false},
		{txt(zonerec.Name{"www"}, zonerec.TypeTXT), false},
		// Any type at a wildcard, and any DNAME, can answer for a binding
		// name below it: protected.
		{txt(zonerec.Name{"*"}, zonerec.TypeA), true},
		{txt(zonerec.Name{"*", "www"}, zonerec.TypeCNAME), true},
		{txt(zonerec.Name{"www"}, zonerec.TypeDNAME), true},
		{txt(zonerec.Name{"www"}, zonerec.TypeCNAME), false},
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

// nsAt and dsAt are a delegation's leaves at name, the apex when nil.
func nsAt(name zonerec.Name, host string) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Abs(host, "example", "net")}}}
}

// keysAt is a cut's keys at name: one ZSK, its key filled with b.
func keysAt(name zonerec.Name, b byte) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeDNSKEY, TTL: 3600,
		Data: []zonerec.Data{{zonerec.Raw(append([]byte{1, 0, 3, 14}, bytes.Repeat([]byte{b}, 96)...))}}}
}

func dsAt(name zonerec.Name, b byte) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeDS, TTL: 3600,
		Data: []zonerec.Data{{zonerec.Raw(append([]byte{0x30, 0x39, 14, 4}, bytes.Repeat([]byte{b}, 48)...))}}}
}

// Every NS, DS and DNSKEY leaf is protected whatever the state, at the apex
// or below it; glue depends on the NS beside it (TestProtectedIn), and other
// leaves of a cut are not protected.
func TestProtectedDelegation(t *testing.T) {
	shop := zonerec.Name{"shop"}
	for _, c := range []struct {
		l    *zonerec.Leaf
		want bool
	}{
		{nsAt(nil, "ns1"), true},
		{dsAt(nil, 1), true},
		{nsAt(shop, "ns1"), true},
		{dsAt(shop, 1), true},
		{keysAt(shop, 1), true},
		{nsAt(zonerec.Name{"a", "shop"}, "ns2"), true},
		{zonetest.A(zonerec.Name{"ns", "shop"}, 9), false},
		{zonetest.A(zonerec.Name{"www"}, 1), false},
		{caa(300), true},
	} {
		if got := zonerec.Protected(c.l); got != c.want {
			t.Errorf("%v type %d: %v", c.l.Name, c.l.Type, got)
		}
	}
}

// guardedStates builds a chain's states under guard, signed origin states
// when signed, each signed by signer's guard key for spent when signer is
// not nil.
func guardedStates(t *testing.T, r *zonetest.Rig, guard zonetest.Party, signed bool, spent transaction.Outpoint) func(uint64, []*zonerec.Leaf, *zonetest.Party) *zonerec.State {
	keys := testKeys(t)
	return func(seq uint64, leaves []*zonerec.Leaf, signer *zonetest.Party) *zonerec.State {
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
		sig, err := zonerec.GuardSign(context.Background(), signer.W, "bdns.test", st, spent)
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
}

// guardCase is a change from a base state and the label the guard check
// gives it without the guard's signature.
type guardCase struct {
	name   string
	leaves []*zonerec.Leaf
	want   string
}

// checkGuardCases runs cases from base in both chains, and in an origin
// with its states signed or not, each without the guard's signature and
// with it.
func checkGuardCases(t *testing.T, base []*zonerec.Leaf, cases []guardCase) {
	t.Helper()
	guard := zonetest.NewParty(t, 9)
	spent := transaction.Outpoint{Txid: [32]byte{0xbb}, Index: 0}
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		for _, signed := range []bool{false, true} {
			if signed && kind != zonerec.ChainOrigin {
				continue
			}
			state := guardedStates(t, r, guard, signed, spent)
			before := state(0, base, nil)
			for _, tc := range cases {
				for _, signer := range []*zonetest.Party{nil, &guard} {
					want := tc.want
					if signer != nil {
						want = ""
					}
					err := zonerec.CheckGuard(before, state(1, tc.leaves, signer), base, tc.leaves, spent)
					if got := zonerec.Reason(err); err != nil && got != want || err == nil && want != "" {
						t.Errorf("%s signed %v, %s, by the guard %v: %v, want %q", kind, signed, tc.name, signer != nil, err, want)
					}
				}
			}
		}
	}
}

// The guard check over a delegation (spec section 5.1): changing an NS or
// DS leaf, at the apex or at a cut, needs the guard's field signature, in
// both chains, and in an origin whether its states are signed or not.
func TestCheckGuardDelegation(t *testing.T) {
	shop := zonerec.Name{"shop"}
	base := with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1"), dsAt(shop, 1))
	checkGuardCases(t, base, []guardCase{
		{"the apex NS moved", with(zonetest.Leaves(1), caa(300), nsAt(nil, "evil"), nsAt(shop, "ns1"), dsAt(shop, 1)), "guard"},
		{"an apex DS added", with(base, dsAt(nil, 3)), "guard"},
		{"the cut's NS moved", with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "evil"), dsAt(shop, 1)), "guard"},
		{"the cut's DS changed", with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1"), dsAt(shop, 2)), "guard"},
		{"the cut's DS dropped", with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1")), "guard"},
		{"the cut dropped", with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1")), "guard"},
		{"a new cut", with(base, nsAt(zonerec.Name{"new"}, "ns1")), "guard"},
		{"an unprotected change", with(zonetest.Leaves(2), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1"), dsAt(shop, 1)), ""},
	})
}

// nsIn is an NS leaf at name, the apex when nil, whose nameserver is in the
// zone: target, a name relative to the origin.
func nsIn(name zonerec.Name, target ...string) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Rel(target...)}}}
}

// typed is a leaf of typ at name holding raw.
func typed(name zonerec.Name, typ uint16, raw ...byte) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: typ, TTL: 300, Data: []zonerec.Data{{zonerec.Raw(raw)}}}
}

// aaaa is an AAAA leaf at name ending in last.
func aaaa(name zonerec.Name, last byte) *zonerec.Leaf {
	return typed(name, zonerec.TypeAAAA, append(make([]byte, 15), last)...)
}

// alias is a CNAME or DNAME leaf at name to an absolute target.
func alias(name zonerec.Name, typ uint16, target string) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: typ, TTL: 300, Data: []zonerec.Data{{zonerec.Abs(target, "example", "net")}}}
}

// Glue (spec section 5.1): a leaf that answers for the address of a
// nameserver the zone names, at the apex's NS or a cut's, is protected
// beside the NS that names it; one at a name no NS names is not.
func TestProtectedIn(t *testing.T) {
	ns1, ns1shop := zonerec.Name{"ns1"}, zonerec.Name{"ns1", "shop"}
	before := []*zonerec.Leaf{nsIn(nil, "ns1"), nsIn(zonerec.Name{"shop"}, "ns1", "shop")}
	p := zonerec.ProtectedIn(before, nil)
	for _, c := range []struct {
		l    *zonerec.Leaf
		want bool
	}{
		{zonetest.A(ns1, 1), true},
		{aaaa(ns1, 1), true},
		{zonetest.A(ns1shop, 1), true},
		{aaaa(ns1shop, 1), true},
		{alias(ns1, zonerec.TypeCNAME, "evil"), true},
		{zonetest.A(zonerec.Name{"*"}, 1), true},
		{aaaa(zonerec.Name{"*", "shop"}, 1), true},
		{alias(nil, zonerec.TypeDNAME, "evil"), true},
		{alias(zonerec.Name{"shop"}, zonerec.TypeDNAME, "evil"), true},
		{zonetest.A(zonerec.Name{"ns2"}, 1), false},
		{zonetest.A(zonerec.Name{"www"}, 1), false},
		{zonetest.A(nil, 1), false},
		{zonetest.A(zonerec.Name{"a", "ns1"}, 1), false},
		{zonetest.A(zonerec.Name{"*", "ns1"}, 1), true}, // every wildcard and DNAME is protected (bindings below)
		{alias(ns1, zonerec.TypeDNAME, "evil"), true},   // every wildcard and DNAME is protected (bindings below)
		{typed(ns1, zonerec.TypeTXT, 'x'), false},
		{zonetest.A(zonerec.Name{"*", "www"}, 1), true}, // every wildcard and DNAME is protected (bindings below)
	} {
		if got := p(c.l); got != c.want {
			t.Errorf("%v type %d: %v", c.l.Name, c.l.Type, got)
		}
	}
	// The NS of either state names glue; an absolute nameserver none.
	if !zonerec.ProtectedIn(nil, before)(zonetest.A(ns1, 1)) {
		t.Error("the state after names no glue")
	}
	if zonerec.ProtectedIn([]*zonerec.Leaf{nsAt(nil, "ns1")}, nil)(zonetest.A(ns1, 1)) {
		t.Error("an absolute nameserver names glue")
	}
}

// The guard check over glue: changing, adding or dropping an A or AAAA
// leaf of a nameserver in the zone, at the apex's NS or a cut's, needs the
// guard, in both chains, signed and unsigned; an A leaf at a name no NS
// names does not.
func TestCheckGuardGlue(t *testing.T) {
	ns1, ns1shop, shop := zonerec.Name{"ns1"}, zonerec.Name{"ns1", "shop"}, zonerec.Name{"shop"}
	deleg := func(more ...*zonerec.Leaf) []*zonerec.Leaf {
		return with(zonetest.Leaves(1), append([]*zonerec.Leaf{nsIn(nil, "ns1"), nsIn(shop, "ns1", "shop"), dsAt(shop, 1)}, more...)...)
	}
	base := deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 1))
	checkGuardCases(t, base, []guardCase{
		{"the apex's glue changed", deleg(zonetest.A(ns1, 66), zonetest.A(ns1shop, 1)), "guard"},
		{"the apex's glue dropped", deleg(zonetest.A(ns1shop, 1)), "guard"},
		{"AAAA glue added at the apex's nameserver", deleg(zonetest.A(ns1, 1), aaaa(ns1, 66), zonetest.A(ns1shop, 1)), "guard"},
		{"the cut's glue changed", deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 66)), "guard"},
		{"the cut's glue dropped", deleg(zonetest.A(ns1, 1)), "guard"},
		{"AAAA glue added under the cut", deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 1), aaaa(ns1shop, 66)), "guard"},
		{"a wildcard A added", deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 1), zonetest.A(zonerec.Name{"*"}, 66)), "guard"},
		{"a DNAME at the apex", deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 1), alias(nil, zonerec.TypeDNAME, "evil")), "guard"},
		{"an A no NS names added", deleg(zonetest.A(ns1, 1), zonetest.A(ns1shop, 1), zonetest.A(zonerec.Name{"ns9"}, 66)), ""},
		{"ordinary A and AAAA changed", with(zonetest.Leaves(2), nsIn(nil, "ns1"), nsIn(shop, "ns1", "shop"), dsAt(shop, 1), zonetest.A(ns1, 1), zonetest.A(ns1shop, 1)), ""},
	})
}

// Whatever two leaf sets: a change of any NS or DS leaf is a protected
// change, so is a change of an A or AAAA leaf at a name an NS record of
// either set gives relative to the origin (glue), and a change that leaves
// every protected leaf alone is not.
func FuzzChangesProtectedDelegation(f *testing.F) {
	enc := func(ls []*zonerec.Leaf) []byte {
		b, err := zonerec.EncodeLeaves(ls, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	shop := zonerec.Name{"shop"}
	base := with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1"), dsAt(shop, 1))
	f.Add(enc(base), enc(with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"), nsAt(shop, "evil"), dsAt(shop, 1))))
	f.Add(enc(base), enc(with(zonetest.Leaves(2), caa(300), nsAt(nil, "ns1"), nsAt(shop, "ns1"), dsAt(shop, 1))))
	f.Add(enc(base), enc(with(zonetest.Leaves(1), caa(300), nsAt(nil, "ns1"))))
	glue := with(zonetest.Leaves(1), nsIn(nil, "ns1"), nsIn(shop, "ns1", "shop"), zonetest.A(zonerec.Name{"ns1"}, 1), zonetest.A(zonerec.Name{"ns1", "shop"}, 1))
	f.Add(enc(glue), enc(with(zonetest.Leaves(1), nsIn(nil, "ns1"), nsIn(shop, "ns1", "shop"), zonetest.A(zonerec.Name{"ns1"}, 1), zonetest.A(zonerec.Name{"ns1", "shop"}, 9))))
	f.Add(enc(glue), enc(with(zonetest.Leaves(1), nsIn(nil, "ns1"), nsIn(shop, "ns1", "shop"), zonetest.A(zonerec.Name{"ns1"}, 1))))
	f.Add(enc(glue), enc(with(glue, zonetest.A(zonerec.Name{"ns9"}, 1))))
	f.Fuzz(func(t *testing.T, x, y []byte) {
		a, err1 := zonerec.DecodeLeaves(x, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		b, err2 := zonerec.DecodeLeaves(y, zonerec.MaxOriginCount, zonerec.MaxOriginSize)
		if err1 != nil || err2 != nil {
			return
		}
		pick := func(ls []*zonerec.Leaf, keep func(*zonerec.Leaf) bool) [][]byte {
			var out [][]byte
			for _, l := range ls {
				if keep(l) {
					e, _ := l.Encode()
					out = append(out, e)
				}
			}
			return out
		}
		deleg := func(l *zonerec.Leaf) bool {
			return l.Type == zonerec.TypeNS || l.Type == zonerec.TypeDS || l.Type == zonerec.TypeDNSKEY
		}
		g := []byte{2}
		got := zonerec.ChangesProtected(g, a, g, b)
		if !slices.EqualFunc(pick(a, deleg), pick(b, deleg), bytes.Equal) && !got {
			t.Fatal("an NS, DS or DNSKEY change is not a protected change")
		}
		targets := map[string]bool{}
		for _, ls := range [][]*zonerec.Leaf{a, b} {
			for _, l := range ls {
				for _, d := range l.Data {
					if l.Type == zonerec.TypeNS && len(d) == 1 && d[0].IsName && !d[0].Absolute {
						targets[d[0].Name.String()] = true
					}
				}
			}
		}
		glue := func(l *zonerec.Leaf) bool {
			return (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA) && targets[l.Name.String()]
		}
		if !slices.EqualFunc(pick(a, glue), pick(b, glue), bytes.Equal) && !got {
			t.Fatal("a glue change is not a protected change")
		}
		p := zonerec.ProtectedIn(a, b)
		if slices.EqualFunc(pick(a, p), pick(b, p), bytes.Equal) && got {
			t.Fatal("no protected leaf changed, and the change is protected")
		}
	})
}
