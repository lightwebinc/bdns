package zonerec

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// Bounds of a proof's byte form (docs/spec.md section 13).
const (
	MaxProofLeaves = 64      // leaves at one name a proof carries
	MaxProof       = 2 << 20 // a proof, encoded
	maxPath        = 20      // an audit path's hashes: 2^20 leaves
	proofItems     = 7
	presenceItems  = 3
	formKey        = 0
	formName       = 1
)

// Proof is the byte form of a proof against one state (spec section 13):
// for one key (a name, a type and a scope) or for a whole name, the leaves
// there, each with its path, and the neighbors that show there is no other.
// It answers both ways: Present holds what is there, and when it is empty
// the neighbors prove absence (section 4).
type Proof struct {
	// Whole is every leaf at Name, whatever its type and scope; else the
	// one leaf of Name, Type and Scope.
	Whole bool
	Name  Name
	Type  uint16
	Scope []byte
	// Present are the leaves there, in key order.
	Present []*Presence
	// Before and After are the leaves next to the key or the name's leaves:
	// nil at either end of the state, and both nil for one leaf proven
	// present, which needs no neighbor.
	Before, After *Presence
}

func (p *Presence) value() cbor.Value {
	path := make([]cbor.Value, len(p.Path))
	for i, h := range p.Path {
		path[i] = b32(h)
	}
	return []cbor.Value{p.Leaf.value(), p.Index, path}
}

func neighbor(p *Presence) cbor.Value {
	if p == nil {
		return nil
	}
	return p.value()
}

// Encode writes the proof as its canonical CBOR array
// [form, name, type, scope, present, before, after], refusing what
// DecodeProof refuses.
func (p *Proof) Encode() ([]byte, error) {
	form := uint64(formKey)
	if p.Whole {
		form = formName
	}
	present := make([]cbor.Value, len(p.Present))
	for i, x := range p.Present {
		if x == nil || x.Leaf == nil {
			return nil, fmt.Errorf("%w: no leaf", ErrProof)
		}
		present[i] = x.value()
	}
	for _, x := range []*Presence{p.Before, p.After} {
		if x != nil && x.Leaf == nil {
			return nil, fmt.Errorf("%w: no leaf", ErrProof)
		}
	}
	out, err := cbor.Encode([]cbor.Value{form, p.Name.value(), uint64(p.Type), append([]byte{}, p.Scope...), present,
		neighbor(p.Before), neighbor(p.After)})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	if _, err := DecodeProof(out); err != nil {
		return nil, err
	}
	return out, nil
}

func presenceOf(v cbor.Value) (*Presence, error) {
	a, ok := v.([]cbor.Value)
	if !ok || len(a) != presenceItems {
		return nil, fmt.Errorf("%w: a proven leaf is [leaf, index, path]", ErrProof)
	}
	enc, err := cbor.Encode(a[0])
	if err != nil || len(enc) > MaxLeaf {
		return nil, fmt.Errorf("%w: a leaf over its bound", record.ErrTooLarge)
	}
	leaf, err := leafOf(a[0])
	if err != nil {
		return nil, err
	}
	index, ok1 := a[1].(uint64)
	path, ok2 := a[2].([]cbor.Value)
	if !ok1 || !ok2 || index >= MaxSetCount || len(path) > maxPath {
		return nil, fmt.Errorf("%w: an index or a path out of range", ErrProof)
	}
	p := &Presence{Leaf: leaf, Index: index}
	for _, h := range path {
		b, ok := h.([]byte)
		if !ok || len(b) != 32 {
			return nil, fmt.Errorf("%w: a path is 32-byte hashes", ErrProof)
		}
		p.Path = append(p.Path, [32]byte(b))
	}
	return p, nil
}

// DecodeProof reads a proof's byte form: the bound, canonical CBOR, the
// seven items, each of its type and within its rule. It decides nothing
// about whether the proof holds: Verify does, against a state.
func DecodeProof(raw []byte) (*Proof, error) {
	if len(raw) > MaxProof {
		return nil, record.ErrTooLarge
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	a, ok := v.([]cbor.Value)
	if !ok || len(a) != proofItems {
		return nil, fmt.Errorf("%w: a proof is seven items", ErrProof)
	}
	form, ok := a[0].(uint64)
	if !ok || form > formName {
		return nil, fmt.Errorf("%w: form", ErrProof)
	}
	p := &Proof{Whole: form == formName}
	if p.Name, err = nameOf(a[1], MaxNameWire); err != nil {
		return nil, err
	}
	typ, ok1 := a[2].(uint64)
	scope, ok2 := a[3].([]byte)
	present, ok3 := a[4].([]cbor.Value)
	if !ok1 || !ok2 || !ok3 {
		return nil, fmt.Errorf("%w: a type, a scope or the leaves", record.ErrType)
	}
	switch {
	case p.Whole && (typ != 0 || len(scope) != 0):
		return nil, fmt.Errorf("%w: a whole name has no type and no scope", ErrProof)
	case !p.Whole && (typ < 1 || typ > MaxType):
		return nil, fmt.Errorf("%w: type %d", ErrProof, typ)
	case len(scope) != 0 && (len(scope) != scopeLen || bytes.Equal(scope, make([]byte, scopeLen))):
		return nil, ErrScope
	case len(present) > MaxProofLeaves || (!p.Whole && len(present) > 1):
		return nil, fmt.Errorf("%w: %d leaves", ErrProof, len(present))
	}
	p.Type = uint16(typ)
	if len(scope) != 0 {
		p.Scope = scope
	}
	for _, x := range present {
		pr, err := presenceOf(x)
		if err != nil {
			return nil, err
		}
		p.Present = append(p.Present, pr)
	}
	for i, at := range []**Presence{&p.Before, &p.After} {
		if a[5+i] == nil {
			continue
		}
		if *at, err = presenceOf(a[5+i]); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *Proof) span() keyRange {
	if p.Whole {
		return keyRange{key: p.Name.KeyPrefix(), prefix: true}
	}
	return keyRange{key: LeafKey(p.Name, p.Type, p.Scope)}
}

// Verify holds the proof against a state of count leaves under root. It
// trusts nothing of the prover. With no leaf present it is section 4's
// proof of absence. One key present is the leaf under the root, with that
// key and no neighbor. A whole name present is its leaves, adjacent by
// index, each under the root with the name's prefix, and on either side a
// neighbor outside the name, or the end of the state.
func (p *Proof) Verify(root [32]byte, count uint64) error {
	if p == nil {
		return fmt.Errorf("%w: no proof", ErrProof)
	}
	if err := p.Name.Check(); err != nil {
		return err
	}
	r := p.span()
	if len(p.Present) == 0 {
		return (&Absence{Before: p.Before, After: p.After}).verify(root, count, r)
	}
	for i, x := range p.Present {
		if err := x.Verify(root, count); err != nil {
			return err
		}
		if k := x.Leaf.Key(); r.below(k) || r.above(k) {
			return fmt.Errorf("%w: leaf %d is not at the name", ErrProof, x.Index)
		}
		if i > 0 && x.Index != p.Present[i-1].Index+1 {
			return fmt.Errorf("%w: the leaves are not adjacent", ErrProof)
		}
	}
	if !p.Whole {
		if len(p.Present) != 1 || p.Before != nil || p.After != nil {
			return fmt.Errorf("%w: one key is one leaf and no neighbor", ErrProof)
		}
		return nil
	}
	first, last := p.Present[0].Index, p.Present[len(p.Present)-1].Index
	switch {
	case first == 0 && p.Before != nil, first > 0 && (p.Before == nil || p.Before.Index != first-1):
		return fmt.Errorf("%w: the leaf before is not the one before", ErrProof)
	case last == count-1 && p.After != nil, last < count-1 && (p.After == nil || p.After.Index != last+1):
		return fmt.Errorf("%w: the leaf after is not the one after", ErrProof)
	}
	if p.Before != nil {
		if err := p.Before.Verify(root, count); err != nil {
			return err
		}
		if !r.below(p.Before.Leaf.Key()) {
			return fmt.Errorf("%w: the leaf before is not before", ErrProof)
		}
	}
	if p.After != nil {
		if err := p.After.Verify(root, count); err != nil {
			return err
		}
		if !r.above(p.After.Leaf.Key()) {
			return fmt.Errorf("%w: the leaf after is not after", ErrProof)
		}
	}
	return nil
}

// ProveKey proves the leaf of a name, a type and a scope, or that there is
// none.
func (t *Tree) ProveKey(name Name, typ uint16, scope []byte) (*Proof, error) {
	if err := name.Check(); err != nil {
		return nil, err
	}
	p := &Proof{Name: name, Type: typ, Scope: scope}
	return p, t.fill(p)
}

// ProveName proves every leaf at a name, or that there is none. A name of
// more than MaxProofLeaves leaves is refused (too-large): its leaves are
// asked for one key at a time.
func (t *Tree) ProveName(name Name) (*Proof, error) {
	if err := name.Check(); err != nil {
		return nil, err
	}
	p := &Proof{Whole: true, Name: name}
	return p, t.fill(p)
}

func (t *Tree) fill(p *Proof) error {
	r := p.span()
	first := sort.Search(len(t.keys), func(i int) bool { return !r.below(t.keys[i]) })
	end := first
	for end < len(t.keys) && !r.above(t.keys[end]) {
		end++
	}
	if end-first > MaxProofLeaves {
		return fmt.Errorf("%w: %d leaves at one name", record.ErrTooLarge, end-first)
	}
	var err error
	for i := first; i < end; i++ {
		x, err := t.Prove(i)
		if err != nil {
			return err
		}
		p.Present = append(p.Present, x)
	}
	if end > first && !p.Whole {
		return nil
	}
	if first > 0 {
		if p.Before, err = t.Prove(first - 1); err != nil {
			return err
		}
	}
	if end < len(t.keys) {
		if p.After, err = t.Prove(end); err != nil {
			return err
		}
	}
	return nil
}
