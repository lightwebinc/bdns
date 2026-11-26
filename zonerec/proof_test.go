package zonerec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/rand"
	"testing"
)

// The functions below with the ind prefix are a second implementation of
// what a verifier does, written from the specification and RFC 9162 alone:
// they call nothing of this package but the leaf's fields, so the proofs are
// held to the specification and not to the package's own verifier.

func indHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{major<<5 | 27}, n)
}

func indName(n Name) []byte {
	out := indHead(4, uint64(len(n)))
	for _, l := range n {
		out = append(append(out, indHead(3, uint64(len(l)))...), l...)
	}
	return out
}

func indLeaf(l *Leaf) []byte {
	out := append(indHead(4, 5), indName(l.Name)...)
	out = append(out, indHead(0, uint64(l.Type))...)
	out = append(out, indHead(0, uint64(l.TTL))...)
	out = append(out, indHead(4, uint64(len(l.Data)))...)
	for _, d := range l.Data {
		out = append(out, indHead(4, uint64(len(d)))...)
		for _, p := range d {
			if !p.IsName {
				out = append(append(out, indHead(2, uint64(len(p.Bytes)))...), p.Bytes...)
				continue
			}
			form := uint64(0)
			if p.Absolute {
				form = 1
			}
			out = append(append(append(out, indHead(4, 2)...), indHead(0, form)...), indName(p.Name)...)
		}
	}
	return append(append(out, indHead(2, uint64(len(l.Scope)))...), l.Scope...)
}

func indKey(l *Leaf) []byte {
	var k []byte
	for i := len(l.Name) - 1; i >= 0; i-- {
		k = append(append(k, l.Name[i]...), 0)
	}
	k = append(k, 0, byte(l.Type>>8), byte(l.Type))
	if len(l.Scope) == 0 {
		return append(k, make([]byte, 32)...)
	}
	return append(k, l.Scope...)
}

func indNode(a, b [32]byte) [32]byte {
	return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...))
}

// indRoot is RFC 6962's MTH over leaf encodings.
func indRoot(leaves [][]byte) [32]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return sha256.Sum256(append([]byte{0}, leaves[0]...))
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return indNode(indRoot(leaves[:k]), indRoot(leaves[k:]))
}

// indInclusion is RFC 9162 section 2.1.3.2.
func indInclusion(p *Presence, root [32]byte, count uint64) bool {
	if p == nil || p.Leaf == nil || p.Index >= count {
		return false
	}
	fn, sn := p.Index, count-1
	r := sha256.Sum256(append([]byte{0}, indLeaf(p.Leaf)...))
	for _, s := range p.Path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = indNode(s, r)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = indNode(r, s)
		}
		fn, sn = fn>>1, sn>>1
	}
	return sn == 0 && r == root
}

// indAbsent is the proof of absence of spec section 4, for one key or, with
// prefix, for every key that starts with key.
func indAbsent(a *Absence, root [32]byte, count uint64, key []byte, prefix bool) bool {
	in := func(k []byte) bool {
		if prefix {
			return bytes.HasPrefix(k, key)
		}
		return bytes.Equal(k, key)
	}
	if count == 0 {
		return a.Before == nil && a.After == nil && root == sha256.Sum256(nil)
	}
	if a.Before == nil && a.After == nil {
		return false
	}
	if a.Before != nil {
		k := indKey(a.Before.Leaf)
		if !indInclusion(a.Before, root, count) || in(k) || bytes.Compare(k, key) >= 0 {
			return false
		}
		if a.After == nil && a.Before.Index != count-1 {
			return false
		}
	}
	if a.After != nil {
		k := indKey(a.After.Leaf)
		if !indInclusion(a.After, root, count) || in(k) || bytes.Compare(k, key) <= 0 {
			return false
		}
		if a.Before == nil && a.After.Index != 0 {
			return false
		}
	}
	if a.Before != nil && a.After != nil && a.After.Index != a.Before.Index+1 {
		return false
	}
	return true
}

func tree(t testing.TB, leaves []*Leaf) *Tree {
	t.Helper()
	tr, err := NewTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestRoot(t *testing.T) {
	if EmptyRoot != sha256.Sum256(nil) {
		t.Fatal("the empty root is not SHA-256 of the empty string")
	}
	if r, err := Root(nil); err != nil || r != EmptyRoot {
		t.Fatalf("no leaves: %v", err)
	}
	r := rand.New(rand.NewSource(2))
	for n := 1; n < 40; n++ {
		leaves := randomLeaves(r, n)
		var enc [][]byte
		for _, l := range leaves {
			e := indLeaf(l)
			if own, err := l.Encode(); err != nil || !bytes.Equal(own, e) {
				t.Fatalf("the two encoders differ: %v", err)
			}
			if !bytes.Equal(l.Key(), indKey(l)) {
				t.Fatal("the two keys differ")
			}
			enc = append(enc, e)
		}
		got, err := Root(leaves)
		if err != nil || got != indRoot(enc) {
			t.Fatalf("%d leaves: %v", n, err)
		}
	}
	leaves := setLeaves()
	leaves[0], leaves[1] = leaves[1], leaves[0]
	if _, err := Root(leaves); Reason(err) != "order" {
		t.Fatalf("out of order: %v", err)
	}
	leaves[1] = leaves[0]
	if _, err := Root(leaves); Reason(err) != "duplicate" {
		t.Fatalf("a key twice: %v", err)
	}
	leaves = setLeaves()
	leaves[3].Type = 0
	if _, err := Root(leaves); Reason(err) != "range" {
		t.Fatalf("a refused leaf: %v", err)
	}
}

func TestPresence(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for n := 1; n < 34; n++ {
		tr := tree(t, randomLeaves(r, n))
		root, count := tr.Root(), tr.Count()
		for i := 0; i < n; i++ {
			p, err := tr.Prove(i)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Verify(root, count); err != nil || !indInclusion(p, root, count) {
				t.Fatalf("leaf %d of %d: %v", i, n, err)
			}
			if j, ok := tr.Find(p.Leaf.Key()); !ok || j != i {
				t.Fatalf("find: %d %v", j, ok)
			}
			bad := *p
			bad.Index = (p.Index + 1) % count
			if n > 1 && (bad.Verify(root, count) == nil || indInclusion(&bad, root, count)) {
				t.Fatalf("leaf %d of %d holds at another index", i, n)
			}
			if Reason(p.Verify(h32(1), count)) != "proof" || Reason(p.Verify(root, uint64(i))) != "proof" {
				t.Fatal("another root, or a count at or below the index, holds")
			}
			changed := *p.Leaf
			changed.TTL++
			bad = *p
			bad.Leaf = &changed
			if Reason(bad.Verify(root, count)) != "proof" {
				t.Fatal("a changed leaf holds")
			}
			if len(p.Path) > 0 {
				bad = *p
				bad.Path = append([][32]byte{}, p.Path[:len(p.Path)-1]...)
				if Reason(bad.Verify(root, count)) != "proof" {
					t.Fatal("a short path holds")
				}
			}
		}
		if _, err := tr.Prove(n); err == nil {
			t.Fatal("a proof past the last leaf")
		}
	}
	var none *Presence
	if Reason(none.Verify(EmptyRoot, 0)) != "proof" || Reason((&Presence{}).Verify(EmptyRoot, 0)) != "proof" {
		t.Fatal("no leaf holds")
	}
}

// Every key that is not in a state has a proof both verifiers hold, in each
// of the four cases of the specification's table, and no key that is in it
// has one.
func TestAbsence(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	cases := map[string]int{}
	for round := 0; round < 60; round++ {
		n := r.Intn(18)
		tr := tree(t, randomLeaves(r, n))
		root, count := tr.Root(), tr.Count()
		for _, l := range tr.leaves {
			if _, err := tr.ProveAbsent(l.Key()); Reason(err) != "present" {
				t.Fatalf("a key that is present: %v", err)
			}
			if _, err := tr.ProveAbsentName(l.Name); Reason(err) != "present" {
				t.Fatalf("a name that is present: %v", err)
			}
		}
		keys := [][]byte{{}, {0}, bytes.Repeat([]byte{0xff}, 40)}
		for _, l := range randomLeaves(r, 40) {
			keys = append(keys, l.Key())
		}
		for _, k := range keys {
			if _, ok := tr.Find(k); ok {
				continue
			}
			a, err := tr.ProveAbsent(k)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Verify(root, count, k); err != nil || !indAbsent(a, root, count, k, false) {
				t.Fatalf("%d leaves, key %x: %v", n, k, err)
			}
			switch {
			case count == 0:
				cases["empty"]++
			case a.Before == nil:
				cases["before"]++
			case a.After == nil:
				cases["after"]++
			default:
				cases["between"]++
			}
		}
	names:
		for _, l := range randomLeaves(r, 40) {
			for _, have := range tr.leaves {
				if have.Name.Equal(l.Name) {
					continue names
				}
			}
			a, err := tr.ProveAbsentName(l.Name)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.VerifyName(root, count, l.Name); err != nil || !indAbsent(a, root, count, l.Name.KeyPrefix(), true) {
				t.Fatalf("%d leaves, name %s: %v", n, l.Name, err)
			}
			switch {
			case count == 0:
				cases["name empty"]++
			case a.Before == nil:
				cases["name before"]++
			case a.After == nil:
				cases["name after"]++
			default:
				cases["name between"]++
			}
		}
	}
	for _, c := range []string{"empty", "before", "after", "between", "name empty", "name before", "name after", "name between"} {
		if cases[c] == 0 {
			t.Errorf("case %q was never proven", c)
		}
	}
}

// absent is whether either verifier holds the proof: a tampered proof must
// fail both.
func absent(a *Absence, root [32]byte, count uint64, key []byte) bool {
	return a.Verify(root, count, key) == nil || indAbsent(a, root, count, key, false)
}

func TestAbsenceTampered(t *testing.T) {
	leaves := setLeaves()
	tr := tree(t, leaves)
	root, count := tr.Root(), tr.Count()
	prove := func(i int) *Presence {
		p, err := tr.Prove(i)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	last := len(leaves) - 1
	// A key strictly between leaves 3 and 4, and its honest proof.
	between := append(append([]byte{}, leaves[3].Key()...), 0)
	honest, err := tr.ProveAbsent(between)
	if err != nil || honest.Before.Index != 3 || honest.After.Index != 4 || !absent(honest, root, count, between) {
		t.Fatalf("the honest proof: %v", err)
	}
	first := []byte{}                                  // sorts before every leaf
	after := bytes.Repeat([]byte{0xff}, 40)            // sorts after every leaf
	other := tree(t, append([]*Leaf{}, leaves[:6]...)) // another state
	otherProof := func(i int) *Presence {
		p, err := other.Prove(i)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	changed := *leaves[4]
	changed.TTL++
	changedProof := *prove(4)
	changedProof.Leaf = &changed
	lied := *prove(5)
	lied.Index = 4

	for _, tc := range []struct {
		name  string
		a     *Absence
		count uint64
		key   []byte
	}{
		{"a present key, its neighbors on either side", &Absence{Before: prove(3), After: prove(5)}, count, leaves[4].Key()},
		{"neighbors that are not adjacent", &Absence{Before: prove(2), After: prove(4)}, count, between},
		{"neighbors in the wrong order", &Absence{Before: prove(4), After: prove(3)}, count, between},
		{"the same leaf on both sides", &Absence{Before: prove(3), After: prove(3)}, count, between},
		{"an index that lies about adjacency", &Absence{Before: prove(3), After: &lied}, count, between},
		{"a neighbor from another state", &Absence{Before: prove(3), After: otherProof(4)}, count, between},
		{"both neighbors from another state", &Absence{Before: otherProof(3), After: otherProof(4)}, count, between},
		{"a neighbor that was changed", &Absence{Before: prove(3), After: &changedProof}, count, between},
		{"a key before both neighbors", honest, count, leaves[2].Key()},
		{"a key after both neighbors", honest, count, leaves[5].Key()},
		{"a key that is the leaf before", honest, count, leaves[3].Key()},
		{"a key that is the leaf after", honest, count, leaves[4].Key()},
		{"only a leaf before that is not the last", &Absence{Before: prove(3)}, count, between},
		{"only a leaf after that is not the first", &Absence{After: prove(4)}, count, between},
		{"the last leaf alone for a key before it", &Absence{Before: prove(last)}, count, between},
		{"the first leaf alone for a key after it", &Absence{After: prove(0)}, count, between},
		{"the last leaf alone, said to be after", &Absence{After: prove(last)}, count, after},
		{"the first leaf alone, said to be before", &Absence{Before: prove(0)}, count, first},
		{"no neighbors in a state with leaves", &Absence{}, count, between},
		{"a count of zero under a root of leaves", &Absence{}, 0, between},
		{"a count that makes the leaf before the last", &Absence{Before: prove(3)}, 4, after},
	} {
		if absent(tc.a, root, tc.count, tc.key) {
			t.Errorf("%s: the proof holds", tc.name)
		}
		if err := tc.a.Verify(root, tc.count, tc.key); Reason(err) != "proof" {
			t.Errorf("%s: %v (%s), want proof", tc.name, err, Reason(err))
		}
	}
	if absent(honest, h32(1), count, between) {
		t.Error("another root: the proof holds")
	}
	if absent(&Absence{Before: prove(0)}, EmptyRoot, 0, between) {
		t.Error("a neighbor in a state of no leaves: the proof holds")
	}
	// An RFC 6962 root does not commit to the number of leaves: a path
	// holds under every count that gives its index the same sides. The count
	// is the state's, which its owner signs.
	if !absent(honest, root, count+1, between) || absent(honest, root, 2*count, between) {
		t.Error("the fixture's proof under another count")
	}
	var none *Absence
	if Reason(none.Verify(root, count, between)) != "proof" {
		t.Error("no proof holds")
	}
	// The honest edge proofs do hold.
	if a, err := tr.ProveAbsent(first); err != nil || a.Before != nil || !absent(a, root, count, first) {
		t.Errorf("before every leaf: %v", err)
	}
	if a, err := tr.ProveAbsent(after); err != nil || a.After != nil || !absent(a, root, count, after) {
		t.Errorf("after every leaf: %v", err)
	}
}

// A name's proof of absence fails when a neighbor is at the name.
func TestAbsenceNameTampered(t *testing.T) {
	leaves := setLeaves()
	tr := tree(t, leaves)
	root, count := tr.Root(), tr.Count()
	// www holds two leaves, next to each other.
	i, _ := tr.Find(LeafKey(Name{"www"}, TypeA, nil))
	if !leaves[i+1].Name.Equal(Name{"www"}) {
		t.Fatal("the fixture changed")
	}
	p := func(i int) *Presence {
		x, err := tr.Prove(i)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	www := Name{"www"}
	for name, a := range map[string]*Absence{
		"the leaf after is at the name":   {Before: p(i - 1), After: p(i)},
		"the leaf before is at the name":  {Before: p(i + 1), After: p(i + 2)},
		"both neighbors are at the name":  {Before: p(i), After: p(i + 1)},
		"neighbors around the whole name": {Before: p(i - 1), After: p(i + 2)},
	} {
		if err := a.VerifyName(root, count, www); Reason(err) != "proof" || indAbsent(a, root, count, www.KeyPrefix(), true) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A name below www is not www: it has its own honest proof.
	sub := Name{"a", "www"}
	a, err := tr.ProveAbsentName(sub)
	if err != nil || a.VerifyName(root, count, sub) != nil || !indAbsent(a, root, count, sub.KeyPrefix(), true) {
		t.Fatalf("a name below one that is present: %v", err)
	}
	if Reason(a.VerifyName(root, count, Name{"A"})) != "label" {
		t.Error("a refused name is verified")
	}
	if _, err := tr.ProveAbsentName(Name{"a", "*"}); Reason(err) != "name" {
		t.Error("a refused name is proven")
	}
}
