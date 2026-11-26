package zonerec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/commit"
	"github.com/lightwebinc/bcommon/record"
)

// Leaf is one record set in the DNS sense: every record of one name and
// type (spec section 4). It is the canonical CBOR array
// [name, type, ttl, data, scope].
type Leaf struct {
	Name Name
	Type uint16 // 1 to 65,535
	TTL  uint32 // 0 to 2,147,483,647
	// Data is 1 to 64 records' data, distinct, ascending by encoded bytes.
	Data []Data
	// Scope is empty, or the 32-byte identifier of the one origin this leaf
	// stands under.
	Scope []byte
}

func (l *Leaf) value() []cbor.Value {
	data := make([]cbor.Value, len(l.Data))
	for i, d := range l.Data {
		data[i] = d.value()
	}
	return []cbor.Value{l.Name.value(), uint64(l.Type), uint64(l.TTL), data, append([]byte{}, l.Scope...)}
}

// Encode writes the leaf canonically. It refuses what DecodeLeaf refuses,
// so a leaf this package writes is one it reads.
func (l *Leaf) Encode() ([]byte, error) {
	// A part that is both bytes and a name would be written as one of them.
	for _, d := range l.Data {
		if err := d.Check(); err != nil {
			return nil, err
		}
	}
	out, err := cbor.Encode(l.value())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	if _, err := DecodeLeaf(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeLeaf reads a leaf, refusing it for the first rule it breaks: the
// bound, canonical CBOR, an array of five items, then item by item.
func DecodeLeaf(raw []byte) (*Leaf, error) {
	if len(raw) > MaxLeaf {
		return nil, record.ErrTooLarge
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	return leafOf(v)
}

// leafOf reads a decoded item as a leaf. It does not hold the leaf to
// MaxLeaf: the caller knows its encoded length.
func leafOf(v cbor.Value) (*Leaf, error) {
	a, ok := v.([]cbor.Value)
	if !ok || len(a) != leafItems {
		return nil, ErrLeaf
	}
	l := &Leaf{}
	var err error
	if l.Name, err = nameOf(a[0], MaxNameWire); err != nil {
		return nil, err
	}
	typ, ok := a[1].(uint64)
	if !ok {
		return nil, itemErr(record.ErrType, 1)
	}
	if typ < 1 || typ > MaxType {
		return nil, itemErr(record.ErrRange, 1)
	}
	l.Type = uint16(typ)
	ttl, ok := a[2].(uint64)
	if !ok {
		return nil, itemErr(record.ErrType, 2)
	}
	if ttl > MaxTTL {
		return nil, itemErr(record.ErrRange, 2)
	}
	l.TTL = uint32(ttl)
	vals, ok := a[3].([]cbor.Value)
	if !ok {
		return nil, itemErr(record.ErrType, 3)
	}
	if len(vals) == 0 || len(vals) > MaxValues {
		return nil, fmt.Errorf("%w: %d records", ErrData, len(vals))
	}
	l.Data = make([]Data, len(vals))
	var prev []byte
	for i, e := range vals {
		if l.Data[i], err = dataOf(e); err != nil {
			return nil, err
		}
		enc, err := cbor.Encode(e)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
		}
		if i > 0 && bytes.Compare(prev, enc) >= 0 {
			return nil, fmt.Errorf("%w: records %d and %d", ErrData, i-1, i)
		}
		prev = enc
	}
	scope, ok := a[4].([]byte)
	if !ok {
		return nil, itemErr(record.ErrType, 4)
	}
	if len(scope) != 0 && len(scope) != scopeLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrScope, len(scope))
	}
	if len(scope) != 0 {
		if [scopeLen]byte(scope) == [scopeLen]byte{} {
			return nil, fmt.Errorf("%w: all zero", ErrScope)
		}
		l.Scope = scope
	}
	return l, nil
}

// SortData puts a leaf's records in the order a leaf carries them and drops
// repeats. It returns the first refusal of a record's data.
func (l *Leaf) SortData() error {
	type rec struct {
		d   Data
		enc []byte
	}
	recs := make([]rec, len(l.Data))
	for i, d := range l.Data {
		enc, err := d.Encode()
		if err != nil {
			return err
		}
		recs[i] = rec{d, enc}
	}
	sort.Slice(recs, func(i, j int) bool { return bytes.Compare(recs[i].enc, recs[j].enc) < 0 })
	l.Data = l.Data[:0]
	for i, r := range recs {
		if i > 0 && bytes.Equal(recs[i-1].enc, r.enc) {
			continue
		}
		l.Data = append(l.Data, r.d)
	}
	return nil
}

// Key is the leaf's key: for each label from the last to the first, the
// label then one zero byte; then one more zero byte; then the type as two
// big-endian bytes; then the scope, or 32 zero bytes when it is empty.
// Leaves are ordered by their keys as byte strings, which orders their
// names as RFC 4034 section 6.1 does.
func (l *Leaf) Key() []byte { return LeafKey(l.Name, l.Type, l.Scope) }

// LeafKey is the key of the leaf of a name, type and scope.
func LeafKey(name Name, typ uint16, scope []byte) []byte {
	k := make([]byte, 0, name.WireLen()+3+scopeLen)
	k = append(name.appendKey(k), 0)
	k = binary.BigEndian.AppendUint16(k, typ)
	if len(scope) == 0 {
		return append(k, make([]byte, scopeLen)...)
	}
	return append(k, scope...)
}

// SortLeaves puts leaves in key order.
func SortLeaves(leaves []*Leaf) {
	sort.SliceStable(leaves, func(i, j int) bool { return bytes.Compare(leaves[i].Key(), leaves[j].Key()) < 0 })
}

// CheckOrder holds leaves to key order with no key twice: ErrDuplicate for
// two leaves of one key, ErrOrder for a leaf before its place.
func CheckOrder(leaves []*Leaf) error {
	var prev []byte
	for i, l := range leaves {
		k := l.Key()
		if i > 0 {
			switch c := bytes.Compare(prev, k); {
			case c == 0:
				return fmt.Errorf("%w: leaves %d and %d", ErrDuplicate, i-1, i)
			case c > 0:
				return fmt.Errorf("%w: leaf %d", ErrOrder, i)
			}
		}
		prev = k
	}
	return nil
}

// EncodeLeaves writes the leaves object: the canonical CBOR array of the
// leaves in key order. It refuses a leaf DecodeLeaf refuses, leaves out of
// order, a key twice, more than maxCount leaves and more than maxSize bytes.
func EncodeLeaves(leaves []*Leaf, maxCount, maxSize int) ([]byte, error) {
	if len(leaves) > maxCount {
		return nil, fmt.Errorf("%w: %d leaves", record.ErrTooLarge, len(leaves))
	}
	out := arrayHead(len(leaves))
	var prev []byte
	for i, l := range leaves {
		enc, err := l.Encode()
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		k := l.Key()
		if i > 0 {
			switch c := bytes.Compare(prev, k); {
			case c == 0:
				return nil, fmt.Errorf("%w: leaves %d and %d", ErrDuplicate, i-1, i)
			case c > 0:
				return nil, fmt.Errorf("%w: leaf %d", ErrOrder, i)
			}
		}
		prev = k
		if out = append(out, enc...); len(out) > maxSize {
			return nil, fmt.Errorf("%w: the leaves object", record.ErrTooLarge)
		}
	}
	return out, nil
}

// arrayHead is the canonical CBOR head of an array of n items.
func arrayHead(n int) []byte {
	switch {
	case n < 24:
		return []byte{0x80 | byte(n)}
	case n < 1<<8:
		return []byte{0x98, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{0x99}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{0x9a}, uint32(n))
	}
}

// DecodeLeaves reads a leaves object of at most maxSize bytes and maxCount
// leaves: the bound, canonical CBOR, an array, then leaf by leaf, each
// within MaxLeaf and after the one before it in key order.
func DecodeLeaves(raw []byte, maxCount, maxSize int) ([]*Leaf, error) {
	if len(raw) > maxSize {
		return nil, record.ErrTooLarge
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	a, ok := v.([]cbor.Value)
	if !ok {
		return nil, fmt.Errorf("%w: the leaves object is an array", record.ErrType)
	}
	if len(a) > maxCount {
		return nil, fmt.Errorf("%w: %d leaves", record.ErrTooLarge, len(a))
	}
	var out []*Leaf
	var prev []byte
	for i, e := range a {
		enc, err := cbor.Encode(e)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
		}
		if len(enc) > MaxLeaf {
			return nil, fmt.Errorf("leaf %d: %w", i, record.ErrTooLarge)
		}
		l, err := leafOf(e)
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		k := l.Key()
		if i > 0 {
			switch c := bytes.Compare(prev, k); {
			case c == 0:
				return nil, fmt.Errorf("%w: leaves %d and %d", ErrDuplicate, i-1, i)
			case c > 0:
				return nil, fmt.Errorf("%w: leaf %d", ErrOrder, i)
			}
		}
		prev = k
		out = append(out, l)
	}
	return out, nil
}

// EmptyRoot is the root of no leaves: SHA-256 of the empty string.
var EmptyRoot = commit.RootOfLeafHashes(nil)

// Root is the RFC 6962 root over leaves, which are in key order: each
// leaf's hash is commit.HashLeaf of its encoding.
func Root(leaves []*Leaf) ([32]byte, error) {
	t, err := NewTree(leaves)
	if err != nil {
		return [32]byte{}, err
	}
	return t.Root(), nil
}
