package zonerec

import (
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The attached record's keys (docs/spec.md section 9). It is the payload
// of a PushDrop signed by its writer. Version 1 admits no kind.
const (
	AKMagic  = 0
	AKZone   = 1 // the identifier of the record set or origin it attaches to
	AKKind   = 2 // what it is, 1 to 65,535
	AKWriter = 3 // who signs it, 33 bytes
	AKName   = 4 // the name it is about; no labels for the zone
	AKExpiry = 5 // Unix seconds after which it is not believed
	AKBody   = 6 // at most 8,192 bytes; its form is the kind's
	AKLast   = AKBody
)

// The assigned kinds of an attached record. Only a member's body has a form
// in this version.
const (
	KindMember     = 1
	KindNameserver = 2 // a nameserver advertisement
	KindReceipt    = 3 // a render receipt
	KindObjection  = 4
	KindFinding    = 5
	KindReport     = 6
	KindOutcome    = 7
)

// Attached is a record attached to a record set or an origin.
type Attached struct {
	Zone   [32]byte
	Kind   uint64
	Writer []byte
	Name   Name
	Expiry uint64
	Body   []byte
	Extra  cbor.Map
}

func (a *Attached) fields() cbor.Map {
	return cbor.Map{
		{Key: uint64(AKMagic), Val: MagicAttached},
		{Key: uint64(AKZone), Val: b32(a.Zone)},
		{Key: uint64(AKKind), Val: a.Kind},
		{Key: uint64(AKWriter), Val: append([]byte{}, a.Writer...)},
		{Key: uint64(AKName), Val: a.Name.value()},
		{Key: uint64(AKExpiry), Val: a.Expiry},
		{Key: uint64(AKBody), Val: append([]byte{}, a.Body...)},
	}
}

// Encode writes the payload canonically, refusing what DecodeAttached
// refuses.
func (a *Attached) Encode() ([]byte, error) {
	out, err := encode(a.fields(), a.Extra)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeAttached(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeAttached reads an attached record's payload, key by key. A member's
// body is held to the member form; every other kind's body is opaque to
// this version and only bounded.
func DecodeAttached(raw []byte) (*Attached, error) {
	f, err := record.Decode(raw, MaxRecord, AKLast, MagicAttached)
	if err != nil {
		return nil, err
	}
	a := &Attached{Extra: f.Extra}
	if a.Zone, err = read32(f, AKZone); err != nil {
		return nil, err
	}
	if a.Kind, err = f.Uint(AKKind, KindMember, maxAttachedKind); err != nil {
		return nil, err
	}
	if a.Writer, err = readKey33(f, AKWriter); err != nil {
		return nil, err
	}
	n, err := f.Need(AKName)
	if err != nil {
		return nil, err
	}
	if a.Name, err = nameOf(n, MaxNameWire); err != nil {
		return nil, fmt.Errorf("%w: key %d", err, AKName)
	}
	if a.Expiry, err = f.Uint(AKExpiry, 1, MaxSafe); err != nil {
		return nil, err
	}
	body, err := f.BytesRange(AKBody, 0, MaxBody)
	if err != nil {
		return nil, err
	}
	if len(body) != 0 {
		a.Body = body
	}
	if a.Kind == KindMember {
		if _, err := DecodeMember(a.Body); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// The member body's keys and rules.
const (
	MKHost = 1 // the host's key, 33 bytes
	MKRule = 2 // RuleGrant or RuleAdvert

	RuleGrant  = 1
	RuleAdvert = 2
)

// Member is the body of an attached record of kind member: the canonical
// CBOR map {1: host key, 2: rule}, and no other key. A different body is a
// different kind.
type Member struct {
	Host []byte
	Rule uint64
}

// Encode writes the body canonically, refusing what DecodeMember refuses.
func (m *Member) Encode() ([]byte, error) {
	out, err := cbor.Encode(cbor.Map{
		{Key: uint64(MKHost), Val: append([]byte{}, m.Host...)},
		{Key: uint64(MKRule), Val: m.Rule},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMember, err)
	}
	if _, err := DecodeMember(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeMember reads a member body.
func DecodeMember(raw []byte) (*Member, error) {
	if len(raw) > MaxBody {
		return nil, fmt.Errorf("%w: %d bytes", ErrMember, len(raw))
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMember, err)
	}
	m, ok := v.(cbor.Map)
	if !ok || len(m) != 2 {
		return nil, fmt.Errorf("%w: not a map of two keys", ErrMember)
	}
	k1, ok1 := m[0].Key.(uint64)
	k2, ok2 := m[1].Key.(uint64)
	host, ok3 := m[0].Val.([]byte)
	rule, ok4 := m[1].Val.(uint64)
	if !ok1 || !ok2 || !ok3 || !ok4 || k1 != MKHost || k2 != MKRule {
		return nil, fmt.Errorf("%w: not {1: host key, 2: rule}", ErrMember)
	}
	if CheckKey(host) != nil {
		return nil, fieldErr(ErrKey, MKHost)
	}
	if rule != RuleGrant && rule != RuleAdvert {
		return nil, fmt.Errorf("%w: no rule %d", ErrMember, rule)
	}
	return &Member{Host: host, Rule: rule}, nil
}
