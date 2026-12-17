package zonerec

import (
	"bytes"
	"testing"

	"github.com/lightwebinc/bdns/internal/indverify"
)

func seed(f *testing.F, rs ...interface{ Encode() ([]byte, error) }) {
	for _, r := range rs {
		b, err := r.Encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
}

// No input panics a decoder, and whatever one accepts encodes back to the
// same bytes: one record, one encoding.
func FuzzDecodeRecordSet(f *testing.F) {
	s, _ := recordSet(f)
	o, _ := origin(f)
	seed(f, s, o, guardedSet(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := DecodeRecordSet(b); err == nil {
			if again, err := s.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
			s.UnknownCritical(nil)
		}
	})
}

func FuzzDecodeOrigin(f *testing.F) {
	s, _ := recordSet(f)
	o, _ := origin(f)
	so, _ := signedOrigin(f)
	seed(f, s, o, guardedOrigin(f), so)
	f.Fuzz(func(t *testing.T, b []byte) {
		o, err := DecodeOrigin(b)
		if err != nil {
			if Reason(err) == "other" {
				t.Fatalf("a refusal with no label: %v", err)
			}
			return
		}
		if again, err := o.Encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
		}
		// Signed exactly when the signed extension is there (spec 6.1).
		kind1 := false
		for _, e := range o.Extensions {
			kind1 = kind1 || e.Kind == ExtSigned
		}
		if o.Signed() != kind1 {
			t.Fatalf("signed %v with kind 1 %v", o.Signed(), kind1)
		}
	})
}

func FuzzDecodeAttached(f *testing.F) {
	seed(f, attached(), host(), member(), finding(), challenge())
	f.Fuzz(func(t *testing.T, b []byte) {
		if a, err := DecodeAttached(b); err == nil {
			if again, err := a.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
		}
	})
}

func FuzzDecodeMember(f *testing.F) {
	seed(f, attached(), member())
	f.Fuzz(func(t *testing.T, b []byte) {
		if m, err := DecodeMember(b); err == nil {
			if again, err := m.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
		}
	})
}

func FuzzDecodeHost(f *testing.F) {
	seed(f, attached(), host())
	f.Fuzz(func(t *testing.T, b []byte) {
		if h, err := DecodeHost(b); err == nil {
			if again, err := h.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
		}
	})
}

func FuzzDecodeName(f *testing.F) {
	for _, n := range []Name{nil, {"www"}, {"*", "a-1", "_b"}} {
		b, err := EncodeName(n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, err := DecodeName(b); err == nil {
			if again, err := EncodeName(n); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
			if w := n.WireLen(); w > MaxNameWire || len(n.KeyPrefix()) != w+1 {
				t.Fatalf("a name of %d bytes", w)
			}
		}
	})
}

func FuzzDecodeData(f *testing.F) {
	for _, l := range setLeaves() {
		for _, d := range l.Data {
			seed(f, d)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if d, err := DecodeData(b); err == nil {
			if again, err := d.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
			if d.Wire([]string{"example", "com"}) == nil {
				t.Fatal("accepted data has no wire form under a short origin")
			}
		}
	})
}

func FuzzDecodeLeaf(f *testing.F) {
	for _, l := range append(setLeaves(), ownLeaves()...) {
		seed(f, l)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if l, err := DecodeLeaf(b); err == nil {
			again, err := l.Encode()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
			if !bytes.Equal(l.Key(), indKey(l)) || !bytes.Equal(again, indLeaf(l)) {
				t.Fatal("the two implementations differ")
			}
		}
	})
}

// A leaves object that decodes is in key order, encodes back to itself, has
// the root the second implementation gives, and proves each of its leaves.
func FuzzDecodeLeaves(f *testing.F) {
	_, set := recordSet(f)
	_, own := origin(f)
	f.Add(set)
	f.Add(own)
	f.Add([]byte{0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		leaves, err := DecodeLeaves(b, MaxOriginCount, MaxOriginSize)
		if err != nil {
			return
		}
		if again, err := EncodeLeaves(leaves, MaxOriginCount, MaxOriginSize); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
		}
		tr, err := NewTree(leaves)
		if err != nil {
			t.Fatal(err)
		}
		var enc [][]byte
		for _, l := range leaves {
			enc = append(enc, indLeaf(l))
		}
		root, count := tr.Root(), tr.Count()
		if root != indRoot(enc) {
			t.Fatal("the two roots differ")
		}
		for i := range leaves {
			p, err := tr.Prove(i)
			if err != nil || p.Verify(root, count) != nil || !indInclusion(p, root, count) {
				t.Fatalf("leaf %d: %v", i, err)
			}
			// A key just after this leaf's is absent unless it is the next leaf's.
			k := append(append([]byte{}, leaves[i].Key()...), 0)
			a, err := tr.ProveAbsent(k)
			if err != nil || a.Verify(root, count, k) != nil || !indAbsent(a, root, count, k, false) {
				t.Fatalf("absence after leaf %d: %v", i, err)
			}
		}
		// What the leaves answer alone is refused only by a check.
		if _, err := Answer(leaves, nil, [32]byte{}); err != nil && Reason(err) == "other" {
			t.Fatalf("answer: %v", err)
		}
		_ = CheckLeaves(leaves)
	})
}

func FuzzDecodePiece(f *testing.F) {
	s, object := recordSet(f)
	st, err := NewState(s, nil)
	if err != nil {
		f.Fatal(err)
	}
	seed(f, Cut(st, s.Owner, object)[0])
	o, own := origin(f)
	if st, err = NewState(nil, o); err != nil {
		f.Fatal(err)
	}
	seed(f, Cut(st, o.Owner, own)[0])
	so, _, _, sigs := sigsOrigin(f)
	if st, err = NewState(nil, so); err != nil {
		f.Fatal(err)
	}
	seed(f, CutSigs(st, so.Owner, sigs)[0])
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := DecodePiece(b); err == nil {
			if again, err := p.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
		} else if Reason(err) == "other" {
			t.Fatalf("a refusal with no label: %v", err)
		}
	})
}

// No input panics the proof decoder or a verifier, what it accepts encodes
// back to the same bytes, and the two verifiers agree on it.
func FuzzDecodeProof(f *testing.F) {
	leaves := setLeaves()
	tr, err := NewTree(leaves)
	if err != nil {
		f.Fatal(err)
	}
	root, count := tr.Root(), tr.Count()
	for _, name := range []Name{nil, {"www"}, {"nope"}, {"zz"}} {
		p, err := tr.ProveName(name)
		if err != nil {
			f.Fatal(err)
		}
		seed(f, p)
	}
	for _, typ := range []uint16{TypeA, TypeMX} {
		p, err := tr.ProveKey(Name{"www"}, typ, nil)
		if err != nil {
			f.Fatal(err)
		}
		seed(f, p)
	}
	f.Add([]byte{0x87, 0, 0x80, 1, 0x40, 0x80, 0xf6, 0xf6})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := DecodeProof(b)
		if err != nil {
			if Reason(err) == "other" {
				t.Fatalf("a refusal with no label: %v", err)
			}
			return
		}
		if again, err := p.Encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
		}
		for _, n := range []uint64{count, 0, 1, count + 1} {
			own, other := p.Verify(root, n) == nil, indverify.Holds(indProof(p), root, n)
			if own != other {
				t.Fatalf("the verifiers differ at count %d: %v and %v", n, own, other)
			}
		}
		_ = p.Verify(EmptyRoot, 0)
	})
}
