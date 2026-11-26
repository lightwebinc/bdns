package zonerec

import (
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The attached record's keys (docs/spec.md section 9). It rides a carrier
// signed by its writer (section 12.7).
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

// The assigned kinds of an attached record. A member's, a finding's and a
// challenge text's bodies have a form; every other kind's is opaque.
const (
	KindMember     = 1
	KindNameserver = 2 // a nameserver advertisement
	KindReceipt    = 3 // a render receipt
	KindObjection  = 4
	KindFinding    = 5
	KindReport     = 6
	KindOutcome    = 7
	KindChallenge  = 8 // texts for _acme-challenge.<name>
)

// How far ahead of a host's clock a record's expiry may be (spec sections 9
// and 10): a host refuses one further ahead (section 12.7).
const (
	AheadMember    = 3600  // a member: one hour
	AheadFinding   = 3600  // a finding: one hour
	AheadChallenge = 600   // a challenge text: ten minutes
	AheadHost      = 86400 // a host record: one day
)

// Ahead is how far ahead of a host's clock an attached record of kind may
// expire, in seconds, and false for a kind version 2 does not admit.
func Ahead(kind uint64) (uint64, bool) {
	switch kind {
	case KindMember:
		return AheadMember, true
	case KindFinding:
		return AheadFinding, true
	case KindChallenge:
		return AheadChallenge, true
	}
	return 0, false
}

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

// DecodeAttached reads an attached record's payload, key by key. A member's,
// a finding's and a challenge text's bodies are held to their forms; every
// other kind's body is opaque and only bounded.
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
	switch a.Kind {
	case KindMember:
		_, err = DecodeMember(a.Body)
	case KindFinding:
		_, err = DecodeFinding(a.Body)
	case KindChallenge:
		_, err = DecodeChallenge(a.Body)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}
