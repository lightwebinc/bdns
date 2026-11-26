package zonerec

import (
	"bytes"
	"testing"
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
	seed(f, s, o)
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
	seed(f, s, o)
	f.Fuzz(func(t *testing.T, b []byte) {
		if o, err := DecodeOrigin(b); err == nil {
			if again, err := o.Encode(); err != nil || !bytes.Equal(again, b) {
				t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
			}
		}
	})
}

func FuzzDecodeAttached(f *testing.F) {
	seed(f, attached(), host(), member())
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
