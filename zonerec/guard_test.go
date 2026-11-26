package zonerec_test

import (
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"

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
