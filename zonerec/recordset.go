package zonerec

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The record set state's keys (docs/spec.md section 5).
const (
	RKMagic      = 0
	RKID         = 1  // the record set's identifier: 32 bytes, the same in every state
	RKSeq        = 2  // 0 for the first state, then one more each state
	RKGenesis    = 3  // the owner at seq 0, 33 bytes; the same in every state
	RKOwner      = 4  // who signs this state; the genesis key at seq 0
	RKAnchor     = 5  // the outpoint the first state spent: txid || uint32be(vout)
	RKRoot       = 6  // the RFC 6962 root over the leaves
	RKCount      = 7  // the number of leaves
	RKData       = 8  // SHA-256 of the leaves object
	RKSize       = 9  // bytes of the leaves object
	RKAccepts    = 10 // commitments to origins: distinct, ascending
	RKExtensions = 11 // extensions: distinct and ascending by kind
	RKLapse      = 12 // Unix seconds after which an unmined state is not believed
	RKGuard      = 13 // optional: the second key from this state on (section 5.1)
	RKGuardSig   = 14 // optional: the previous state's guard's field signature
	RKLast       = RKGuardSig
)

// Extension is one extension of a state: a kind, whether a reader that does
// not know the kind must stop, and a body of at most 1,024 bytes.
type Extension struct {
	Kind     uint64
	Critical bool
	Body     []byte
}

// RecordSet is one state of a record set: the leaves it commits to and the
// origins it answers for.
type RecordSet struct {
	ID      [32]byte
	Seq     uint64
	Genesis []byte
	Owner   []byte
	// AnchorTxid and AnchorVout are the outpoint the chain's seq 0 token
	// spent (key 5): the txid in hash byte order. With Genesis it is hashed
	// into ID.
	AnchorTxid [32]byte
	AnchorVout uint32
	Root       [32]byte
	Count      uint64
	Data       [32]byte
	Size       uint64
	Accepts    [][32]byte
	Extensions []Extension
	Lapse      uint64
	// Guard and GuardSig are keys 13 and 14, nil when absent: a version 1
	// state has neither.
	Guard    []byte
	GuardSig []byte
	// Extra holds keys above RKLast, verbatim.
	Extra cbor.Map
}

func extensionValues(x []Extension) []cbor.Value {
	out := make([]cbor.Value, len(x))
	for i, e := range x {
		out[i] = []cbor.Value{e.Kind, e.Critical, append([]byte{}, e.Body...)}
	}
	return out
}

func (s *RecordSet) fields() cbor.Map {
	m := cbor.Map{
		{Key: uint64(RKMagic), Val: MagicRecordSet},
		{Key: uint64(RKID), Val: b32(s.ID)},
		{Key: uint64(RKSeq), Val: s.Seq},
		{Key: uint64(RKGenesis), Val: append([]byte{}, s.Genesis...)},
		{Key: uint64(RKOwner), Val: append([]byte{}, s.Owner...)},
		{Key: uint64(RKAnchor), Val: outpoint(s.AnchorTxid, s.AnchorVout)},
		{Key: uint64(RKRoot), Val: b32(s.Root)},
		{Key: uint64(RKCount), Val: s.Count},
		{Key: uint64(RKData), Val: b32(s.Data)},
		{Key: uint64(RKSize), Val: s.Size},
		{Key: uint64(RKAccepts), Val: record.Values32(s.Accepts)},
		{Key: uint64(RKExtensions), Val: extensionValues(s.Extensions)},
		{Key: uint64(RKLapse), Val: s.Lapse},
	}
	return appendGuard(m, RKGuard, RKGuardSig, s.Guard, s.GuardSig)
}

// appendGuard writes the two optional guard keys, each only when present.
func appendGuard(m cbor.Map, kg, ks uint64, guard, sig []byte) cbor.Map {
	if guard != nil {
		m = append(m, cbor.Pair{Key: kg, Val: append([]byte{}, guard...)})
	}
	if sig != nil {
		m = append(m, cbor.Pair{Key: ks, Val: append([]byte{}, sig...)})
	}
	return m
}

// readGuard reads the two optional guard keys: a key, and a byte string of
// 1 to MaxGuardSig bytes. Strict DER is the guard check's.
func readGuard(f *record.Fields, kg, ks uint64) (guard, sig []byte, err error) {
	if f.Has(kg) {
		if guard, err = readKey33(f, kg); err != nil {
			return nil, nil, err
		}
	}
	if f.Has(ks) {
		if sig, err = f.BytesRange(ks, 1, MaxGuardSig); err != nil {
			return nil, nil, err
		}
	}
	return guard, sig, nil
}

// Encode writes the record canonically. It refuses what DecodeRecordSet
// refuses, so a record this package writes is one it reads.
func (s *RecordSet) Encode() ([]byte, error) {
	out, err := encode(s.fields(), s.Extra)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeRecordSet(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeRecordSet reads a record set state, refusing it for the first rule
// it breaks: the record rules (too-large, cbor, key-type, magic), then key
// by key in key order (missing, type, the key's own rule), then the rules
// that join keys, in this order: at seq 0 the owner is the genesis key
// (genesis), and the identifier is the one the genesis key and the anchor
// give (id).
func DecodeRecordSet(raw []byte) (*RecordSet, error) {
	f, err := record.Decode(raw, MaxRecord, RKLast, MagicRecordSet)
	if err != nil {
		return nil, err
	}
	s := &RecordSet{Extra: f.Extra}
	if s.ID, err = read32(f, RKID); err != nil {
		return nil, err
	}
	if s.Seq, err = f.Uint(RKSeq, 0, MaxSafe); err != nil {
		return nil, err
	}
	if s.Genesis, err = readKey33(f, RKGenesis); err != nil {
		return nil, err
	}
	if s.Owner, err = readKey33(f, RKOwner); err != nil {
		return nil, err
	}
	o, err := f.BytesN(RKAnchor, 36)
	if err != nil {
		return nil, err
	}
	s.AnchorTxid, s.AnchorVout = [32]byte(o[:32]), binary.BigEndian.Uint32(o[32:])
	if s.Root, err = read32(f, RKRoot); err != nil {
		return nil, err
	}
	if s.Count, err = f.Uint(RKCount, 0, MaxSetCount); err != nil {
		return nil, err
	}
	if s.Data, err = read32(f, RKData); err != nil {
		return nil, err
	}
	if s.Size, err = f.Uint(RKSize, 1, MaxSetSize); err != nil {
		return nil, err
	}
	if s.Accepts, err = readList32(f, RKAccepts, MaxAccepts); err != nil {
		return nil, err
	}
	if s.Extensions, err = readExtensions(f, RKExtensions); err != nil {
		return nil, err
	}
	if s.Lapse, err = f.Uint(RKLapse, 1, MaxSafe); err != nil {
		return nil, err
	}
	if s.Guard, s.GuardSig, err = readGuard(f, RKGuard, RKGuardSig); err != nil {
		return nil, err
	}
	if s.Seq == 0 && !bytes.Equal(s.Owner, s.Genesis) {
		return nil, fieldErr(ErrGenesis, RKOwner)
	}
	if s.ID != RecordSetID(s.Genesis, s.AnchorTxid, s.AnchorVout) {
		return nil, fieldErr(ErrID, RKID)
	}
	return s, nil
}

// readList32 is record's List32 with no values read as nil.
func readList32(f *record.Fields, k uint64, limit int) ([][32]byte, error) {
	a, err := f.List32(k, limit)
	if err != nil || len(a) == 0 {
		return nil, err
	}
	return a, nil
}

func readExtensions(f *record.Fields, k uint64) ([]Extension, error) {
	a, err := f.Array(k, MaxExtensions)
	if err != nil || len(a) == 0 {
		return nil, err
	}
	out := make([]Extension, len(a))
	for i, v := range a {
		e, ok := v.([]cbor.Value)
		if !ok || len(e) != extensionItems {
			return nil, fmt.Errorf("%w: extension %d", ErrExtension, i)
		}
		kind, ok1 := e[0].(uint64)
		critical, ok2 := e[1].(bool)
		body, ok3 := e[2].([]byte)
		if !ok1 || !ok2 || !ok3 || kind > MaxSafe || len(body) > MaxExtension {
			return nil, fmt.Errorf("%w: extension %d", ErrExtension, i)
		}
		if i > 0 && kind <= out[i-1].Kind {
			return nil, fmt.Errorf("%w: extension %d", ErrExtension, i)
		}
		out[i] = Extension{Kind: kind, Critical: critical}
		if len(body) > 0 {
			out[i].Body = body
		}
	}
	return out, nil
}

// unknownCritical is the first extension, in kind order, that is critical
// and of a kind known does not report. A nil known knows no kind.
func unknownCritical(x []Extension, known func(kind uint64) bool) (uint64, bool) {
	for _, e := range x {
		if e.Critical && (known == nil || !known(e.Kind)) {
			return e.Kind, true
		}
	}
	return 0, false
}

// UnknownCritical reports the first critical extension of a kind the reader
// does not know. When it reports one, the reader stops rendering the chain
// at this state and says so. Version 1 defines no kind.
func (s *RecordSet) UnknownCritical(known func(kind uint64) bool) (uint64, bool) {
	return unknownCritical(s.Extensions, known)
}

// Lists reports whether the state lists commitment c.
func (s *RecordSet) Lists(c [32]byte) bool {
	for _, a := range s.Accepts {
		if a == c {
			return true
		}
	}
	return false
}

// Precedes reports whether next may follow s in one record set's chain:
// the same identifier, genesis key and outpoint, one more seq. The token
// transactions' own link, and who signs a change of owner, are the module's
// to check.
func (s *RecordSet) Precedes(next *RecordSet) bool {
	return s.ID == next.ID && bytes.Equal(s.Genesis, next.Genesis) &&
		s.AnchorTxid == next.AnchorTxid && s.AnchorVout == next.AnchorVout && next.Seq == s.Seq+1
}
