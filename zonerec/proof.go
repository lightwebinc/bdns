package zonerec

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/lightwebinc/bcommon/commit"
)

// Tree is a state's leaves in key order with their keys and hashes: what a
// holder of the leaves object proves from.
type Tree struct {
	leaves []*Leaf
	keys   [][]byte
	hashes [][32]byte
}

// NewTree hashes leaves, which are in key order with no key twice. It
// refuses a leaf DecodeLeaf refuses.
func NewTree(leaves []*Leaf) (*Tree, error) {
	t := &Tree{leaves: leaves, keys: make([][]byte, len(leaves)), hashes: make([][32]byte, len(leaves))}
	for i, l := range leaves {
		enc, err := l.Encode()
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		t.keys[i], t.hashes[i] = l.Key(), commit.HashLeaf(enc)
		if i > 0 {
			switch c := bytes.Compare(t.keys[i-1], t.keys[i]); {
			case c == 0:
				return nil, fmt.Errorf("%w: leaves %d and %d", ErrDuplicate, i-1, i)
			case c > 0:
				return nil, fmt.Errorf("%w: leaf %d", ErrOrder, i)
			}
		}
	}
	return t, nil
}

// Root is the RFC 6962 root over the leaves.
func (t *Tree) Root() [32]byte { return commit.RootOfLeafHashes(t.hashes) }

// Count is the number of leaves.
func (t *Tree) Count() uint64 { return uint64(len(t.leaves)) }

// Presence proves one leaf of a state: the leaf, its index, and its RFC
// 6962 audit path, leaf to root. The state's count and root are the
// verifier's own, from the state.
type Presence struct {
	Leaf  *Leaf
	Index uint64
	Path  [][32]byte
}

// Prove proves the leaf at index.
func (t *Tree) Prove(index int) (*Presence, error) {
	p, err := commit.ProveLeafHashes(t.hashes, index)
	if err != nil {
		return nil, err
	}
	return &Presence{Leaf: t.leaves[index], Index: uint64(index), Path: p.Siblings()}, nil
}

// Find is the index of the leaf with key, and whether there is one.
func (t *Tree) Find(key []byte) (int, bool) {
	i := sort.Search(len(t.keys), func(i int) bool { return bytes.Compare(t.keys[i], key) >= 0 })
	return i, i < len(t.keys) && bytes.Equal(t.keys[i], key)
}

// Verify recomputes the root from the leaf and its path and holds it to
// root, in a state of count leaves.
func (p *Presence) Verify(root [32]byte, count uint64) error {
	if p == nil || p.Leaf == nil {
		return fmt.Errorf("%w: no leaf", ErrProof)
	}
	enc, err := p.Leaf.Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProof, err)
	}
	if !commit.VerifyAt(commit.HashLeaf(enc), p.Index, count, p.Path, root) {
		return fmt.Errorf("%w: leaf %d of %d is not under the root", ErrProof, p.Index, count)
	}
	return nil
}

// Absence proves that a state holds no leaf in a range of keys: the leaf
// before the range and the leaf after it, adjacent in the state. Before is
// nil when the range sorts before every leaf, After when it sorts after
// every leaf, and both when the state has no leaves.
type Absence struct {
	Before *Presence
	After  *Presence
}

// keyRange is one key, or every key with a prefix.
type keyRange struct {
	key    []byte
	prefix bool
}

// below reports whether k sorts before every key of the range.
func (r keyRange) below(k []byte) bool { return bytes.Compare(k, r.key) < 0 }

// above reports whether k sorts after every key of the range.
func (r keyRange) above(k []byte) bool {
	return bytes.Compare(k, r.key) > 0 && (!r.prefix || !bytes.HasPrefix(k, r.key))
}

// ProveAbsent proves that no leaf has key, or returns ErrPresent.
func (t *Tree) ProveAbsent(key []byte) (*Absence, error) { return t.proveAbsent(keyRange{key: key}) }

// ProveAbsentName proves that no leaf of any type or scope is at name, or
// returns ErrPresent.
func (t *Tree) ProveAbsentName(name Name) (*Absence, error) {
	if err := name.Check(); err != nil {
		return nil, err
	}
	return t.proveAbsent(keyRange{key: name.KeyPrefix(), prefix: true})
}

func (t *Tree) proveAbsent(r keyRange) (*Absence, error) {
	// The first leaf that is not below the range is above it, or in it.
	i := sort.Search(len(t.keys), func(i int) bool { return !r.below(t.keys[i]) })
	if i < len(t.keys) && !r.above(t.keys[i]) {
		return nil, ErrPresent
	}
	a := &Absence{}
	var err error
	if i > 0 {
		if a.Before, err = t.Prove(i - 1); err != nil {
			return nil, err
		}
	}
	if i < len(t.keys) {
		if a.After, err = t.Prove(i); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// Verify holds the proof that no leaf has key in a state of count leaves
// under root. It trusts nothing of the prover: the neighbors are adjacent by
// index, or the first or the last leaf; each is under the root at its index;
// and key sorts strictly between their keys.
func (a *Absence) Verify(root [32]byte, count uint64, key []byte) error {
	return a.verify(root, count, keyRange{key: key})
}

// VerifyName holds the proof that no leaf of any type or scope is at name.
func (a *Absence) VerifyName(root [32]byte, count uint64, name Name) error {
	if err := name.Check(); err != nil {
		return err
	}
	return a.verify(root, count, keyRange{key: name.KeyPrefix(), prefix: true})
}

func (a *Absence) verify(root [32]byte, count uint64, r keyRange) error {
	if a == nil {
		return fmt.Errorf("%w: no proof", ErrProof)
	}
	if count == 0 {
		if a.Before != nil || a.After != nil || root != EmptyRoot {
			return fmt.Errorf("%w: a state of no leaves has the empty root and no neighbors", ErrProof)
		}
		return nil
	}
	switch {
	case a.Before == nil && a.After == nil:
		return fmt.Errorf("%w: no neighbors in a state of %d leaves", ErrProof, count)
	case a.Before == nil:
		if a.After.Index != 0 {
			return fmt.Errorf("%w: the only neighbor is not the first leaf", ErrProof)
		}
	case a.After == nil:
		if a.Before.Index != count-1 {
			return fmt.Errorf("%w: the only neighbor is not the last leaf", ErrProof)
		}
	default:
		if a.Before.Index >= count-1 || a.After.Index != a.Before.Index+1 {
			return fmt.Errorf("%w: the neighbors are not adjacent", ErrProof)
		}
	}
	if a.Before != nil {
		if err := a.Before.Verify(root, count); err != nil {
			return err
		}
		if !r.below(a.Before.Leaf.Key()) {
			return fmt.Errorf("%w: the leaf before is not before", ErrProof)
		}
	}
	if a.After != nil {
		if err := a.After.Verify(root, count); err != nil {
			return err
		}
		if !r.above(a.After.Leaf.Key()) {
			return fmt.Errorf("%w: the leaf after is not after", ErrProof)
		}
	}
	return nil
}
