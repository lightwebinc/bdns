// Package indverify is a second implementation of what a verifier of bdns
// proofs does, written from the specification (docs/spec.md sections 4 and
// 13) and RFC 9162 alone. It imports nothing of bdns, so a test that holds
// a proof to it holds the proof to the specification and not to the
// codec's own verifier. It is for tests.
package indverify

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// Part is one part of a record's data: bytes, or a name.
type Part struct {
	IsName   bool
	Absolute bool
	Name     []string
	Bytes    []byte
}

// Leaf is a leaf's five items.
type Leaf struct {
	Name  []string
	Type  uint16
	TTL   uint32
	Data  [][]Part
	Scope []byte
}

// Presence is a leaf, its index and its audit path.
type Presence struct {
	Leaf  *Leaf
	Index uint64
	Path  [][32]byte
}

func head(major byte, n uint64) []byte {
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

func name(n []string) []byte {
	out := head(4, uint64(len(n)))
	for _, l := range n {
		out = append(append(out, head(3, uint64(len(l)))...), l...)
	}
	return out
}

// Encode is the leaf's canonical CBOR array.
func Encode(l *Leaf) []byte {
	out := append(head(4, 5), name(l.Name)...)
	out = append(out, head(0, uint64(l.Type))...)
	out = append(out, head(0, uint64(l.TTL))...)
	out = append(out, head(4, uint64(len(l.Data)))...)
	for _, d := range l.Data {
		out = append(out, head(4, uint64(len(d)))...)
		for _, p := range d {
			if !p.IsName {
				out = append(append(out, head(2, uint64(len(p.Bytes)))...), p.Bytes...)
				continue
			}
			form := uint64(0)
			if p.Absolute {
				form = 1
			}
			out = append(append(append(out, head(4, 2)...), head(0, form)...), name(p.Name)...)
		}
	}
	return append(append(out, head(2, uint64(len(l.Scope)))...), l.Scope...)
}

// NamePrefix is what the key of every leaf at a name starts with.
func NamePrefix(n []string) []byte {
	var k []byte
	for i := len(n) - 1; i >= 0; i-- {
		k = append(append(k, n[i]...), 0)
	}
	return append(k, 0)
}

// KeyOf is the key of a name, a type and a scope.
func KeyOf(n []string, typ uint16, scope []byte) []byte {
	k := append(NamePrefix(n), byte(typ>>8), byte(typ))
	if len(scope) == 0 {
		return append(k, make([]byte, 32)...)
	}
	return append(k, scope...)
}

// Key is the leaf's key.
func Key(l *Leaf) []byte { return KeyOf(l.Name, l.Type, l.Scope) }

func node(a, b [32]byte) [32]byte {
	return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...))
}

// Root is RFC 6962's MTH over leaf encodings.
func Root(leaves [][]byte) [32]byte {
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
	return node(Root(leaves[:k]), Root(leaves[k:]))
}

// Inclusion is RFC 9162 section 2.1.3.2.
func Inclusion(p *Presence, root [32]byte, count uint64) bool {
	if p == nil || p.Leaf == nil || p.Index >= count {
		return false
	}
	fn, sn := p.Index, count-1
	r := sha256.Sum256(append([]byte{0}, Encode(p.Leaf)...))
	for _, s := range p.Path {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			r = node(s, r)
			for fn&1 == 0 && fn != 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = node(r, s)
		}
		fn, sn = fn>>1, sn>>1
	}
	return sn == 0 && r == root
}

// Absent is the proof of absence of spec section 4, for one key or, with
// prefix, for every key that starts with key.
func Absent(before, after *Presence, root [32]byte, count uint64, key []byte, prefix bool) bool {
	in := func(k []byte) bool {
		if prefix {
			return bytes.HasPrefix(k, key)
		}
		return bytes.Equal(k, key)
	}
	if count == 0 {
		return before == nil && after == nil && root == sha256.Sum256(nil)
	}
	if before == nil && after == nil {
		return false
	}
	if before != nil {
		k := Key(before.Leaf)
		if !Inclusion(before, root, count) || in(k) || bytes.Compare(k, key) >= 0 {
			return false
		}
		if after == nil && before.Index != count-1 {
			return false
		}
	}
	if after != nil {
		k := Key(after.Leaf)
		if !Inclusion(after, root, count) || in(k) || bytes.Compare(k, key) <= 0 {
			return false
		}
		if before == nil && after.Index != 0 {
			return false
		}
	}
	if before != nil && after != nil && after.Index != before.Index+1 {
		return false
	}
	return true
}

// Proof is a proof of spec section 13, decoded: what it is about, the
// leaves there and the neighbors.
type Proof struct {
	Whole         bool
	Name          []string
	Type          uint16
	Scope         []byte
	Present       []*Presence
	Before, After *Presence
}

// Holds is section 13's rule: with no leaf present, section 4's absence;
// one key present is that leaf under the root and no neighbor; a whole
// name present is its leaves, adjacent, and on either side a leaf outside
// the name or the end of the state.
func Holds(p *Proof, root [32]byte, count uint64) bool {
	key := KeyOf(p.Name, p.Type, p.Scope)
	if p.Whole {
		key = NamePrefix(p.Name)
	}
	if len(p.Present) == 0 {
		return Absent(p.Before, p.After, root, count, key, p.Whole)
	}
	for i, x := range p.Present {
		if !Inclusion(x, root, count) {
			return false
		}
		k := Key(x.Leaf)
		if p.Whole && !bytes.HasPrefix(k, key) || !p.Whole && !bytes.Equal(k, key) {
			return false
		}
		if i > 0 && x.Index != p.Present[i-1].Index+1 {
			return false
		}
	}
	if !p.Whole {
		return len(p.Present) == 1 && p.Before == nil && p.After == nil
	}
	first, last := p.Present[0].Index, p.Present[len(p.Present)-1].Index
	if first == 0 != (p.Before == nil) || last == count-1 != (p.After == nil) {
		return false
	}
	if b := p.Before; b != nil {
		if k := Key(b.Leaf); b.Index != first-1 || !Inclusion(b, root, count) || bytes.Compare(k, key) >= 0 {
			return false
		}
	}
	if a := p.After; a != nil {
		if k := Key(a.Leaf); a.Index != last+1 || !Inclusion(a, root, count) || bytes.Compare(k, key) <= 0 || bytes.HasPrefix(k, key) {
			return false
		}
	}
	return true
}
