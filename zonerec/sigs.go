package zonerec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// MagicSigs is the signatures object's magic (docs/spec.md section 6.1).
var MagicSigs = []byte("bds\x01")

// The signatures object's keys.
const (
	SKMagic  = 0
	SKSerial = 1 // the rendered SOA serial the signatures were made for
	SKSOA    = 2 // [mname, rname, refresh, retry, expire, minimum, ttl]
	SKSets   = 3 // the signed record sets, [name, type, rrsigs], canonical order
	SKDenial = 4 // the NSEC records, [name, NSEC RDATA, rrsigs], canonical order
	SKLast   = SKDenial
)

// Bounds and fields of a signatures object.
const (
	// MaxSigPieces is how many pieces a signatures object of MaxSigSize
	// bytes is cut into: 16,777,216 / 131,072, a record set's 128.
	MaxSigPieces = MaxSigSize / MaxPiece
	MaxRRSIGs    = 4  // RRSIGs of one set or one NSEC record
	P384SigLen   = 96 // an algorithm 14 signature: r then s, 48 bytes each
	rrsigFixed   = 18 // type covered to key tag: RFC 4034 section 3.1
	soaItems     = 7
	setItems     = 3
	denialItems  = 3
	maxWireLabel = 63
	maxBitmap    = 32 // bytes of one NSEC type bitmap window
)

// The signatures object's refusals beyond the record, name and order ones.
var (
	ErrSOA    = errors.New("zonerec: the signatures object's SOA is not two absolute names and five 32-bit numbers")
	ErrSet    = errors.New("zonerec: a signed set is not [name, type, rrsigs], or is of type RRSIG or NSEC")
	ErrNSEC   = errors.New("zonerec: a denial entry is not [name, NSEC RDATA, rrsigs], or its NSEC RDATA is malformed")
	ErrRRSIG  = errors.New("zonerec: RRSIGs are not 1 to 4 distinct and ascending, or one is not RFC 4034 RDATA of algorithm 14 over its set's type")
	ErrKeyTag = errors.New("zonerec: an RRSIG's key tag names no DNSKEY of the origin state")
)

// SOA is the SOA a renderer writes for a signed state: its names absolute,
// its numbers with their RFC 1035 meaning.
type SOA struct {
	MName, RName                         Name
	Refresh, Retry, Expire, Minimum, TTL uint32
}

// SignedSet is one signed record set: its relative name and type, and 1 to
// 4 RRSIG RDATA, distinct and ascending.
type SignedSet struct {
	Name   Name
	Type   uint16
	RRSIGs [][]byte
}

// Denial is one NSEC record: its relative name, its RDATA, and 1 to 4
// RRSIG RDATA over it, distinct and ascending.
type Denial struct {
	Name   Name
	NSEC   []byte
	RRSIGs [][]byte
}

// Sigs is the signatures object of a signed origin state (spec section
// 6.1): carried in leaves pieces, committed to by keys 20 and 21.
type Sigs struct {
	Serial uint32
	SOA    SOA
	Sets   []SignedSet
	Denial []Denial
	// Extra holds keys above SKLast, verbatim.
	Extra cbor.Map
}

func byteList(a [][]byte) []cbor.Value {
	out := make([]cbor.Value, len(a))
	for i, b := range a {
		out[i] = append([]byte{}, b...)
	}
	return out
}

func (s *Sigs) fields() cbor.Map {
	sets := make([]cbor.Value, len(s.Sets))
	for i, x := range s.Sets {
		sets[i] = []cbor.Value{x.Name.value(), uint64(x.Type), byteList(x.RRSIGs)}
	}
	denial := make([]cbor.Value, len(s.Denial))
	for i, x := range s.Denial {
		denial[i] = []cbor.Value{x.Name.value(), append([]byte{}, x.NSEC...), byteList(x.RRSIGs)}
	}
	a := s.SOA
	return cbor.Map{
		{Key: uint64(SKMagic), Val: MagicSigs},
		{Key: uint64(SKSerial), Val: uint64(s.Serial)},
		{Key: uint64(SKSOA), Val: []cbor.Value{a.MName.value(), a.RName.value(),
			uint64(a.Refresh), uint64(a.Retry), uint64(a.Expire), uint64(a.Minimum), uint64(a.TTL)}},
		{Key: uint64(SKSets), Val: sets},
		{Key: uint64(SKDenial), Val: denial},
	}
}

// Encode writes the object canonically, refusing what DecodeSigs refuses.
func (s *Sigs) Encode() ([]byte, error) {
	out, err := record.Encode(s.fields(), s.Extra, MaxSigSize)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeSigs(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeSigs reads a signatures object: the record rules with a bound of
// MaxSigSize, then key by key. Names in sets and denial are relative names,
// as a leaf's; sets ascend by name in RFC 4034 canonical order, then by
// type, and denial by name, with no two alike. Each RRSIG is held to its
// form: algorithm 14, the type of what it signs, a signer's name and a
// 96-byte signature. Whether its key tag names a key of the state is
// Origin.CheckSigs's.
func DecodeSigs(raw []byte) (*Sigs, error) {
	f, err := record.Decode(raw, MaxSigSize, SKLast, MagicSigs)
	if err != nil {
		return nil, err
	}
	s := &Sigs{Extra: f.Extra}
	serial, err := f.Uint(SKSerial, 1, MaxSerial)
	if err != nil {
		return nil, err
	}
	s.Serial = uint32(serial)
	if s.SOA, err = readSOA(f); err != nil {
		return nil, err
	}
	sets, err := f.Array(SKSets, MaxSigSize)
	if err != nil {
		return nil, err
	}
	var prev []byte
	for i, v := range sets {
		x, err := setOf(v)
		if err != nil {
			return nil, fmt.Errorf("%w: set %d", err, i)
		}
		key := binary.BigEndian.AppendUint16(x.Name.KeyPrefix(), x.Type)
		if err := ascending(prev, key, i); err != nil {
			return nil, fmt.Errorf("%w: sets", err)
		}
		prev = key
		s.Sets = append(s.Sets, x)
	}
	denial, err := f.Array(SKDenial, MaxSigSize)
	if err != nil {
		return nil, err
	}
	prev = nil
	for i, v := range denial {
		x, err := denialOf(v)
		if err != nil {
			return nil, fmt.Errorf("%w: denial %d", err, i)
		}
		key := x.Name.KeyPrefix()
		if err := ascending(prev, key, i); err != nil {
			return nil, fmt.Errorf("%w: denial", err)
		}
		prev = key
		s.Denial = append(s.Denial, x)
	}
	return s, nil
}

// ascending holds entry i's key to be above the one before it: ErrOrder
// below, ErrDuplicate equal.
func ascending(prev, key []byte, i int) error {
	if i == 0 {
		return nil
	}
	switch c := bytes.Compare(prev, key); {
	case c == 0:
		return fmt.Errorf("%w: entries %d and %d", ErrDuplicate, i-1, i)
	case c > 0:
		return fmt.Errorf("%w: entries %d and %d", ErrOrder, i-1, i)
	}
	return nil
}

func readSOA(f *record.Fields) (SOA, error) {
	var a SOA
	v, err := f.Array(SKSOA, MaxSigSize)
	if err != nil {
		return a, err
	}
	if len(v) != soaItems {
		return a, fmt.Errorf("%w: %d items", ErrSOA, len(v))
	}
	if a.MName, err = nameOf(v[0], MaxDNSName-1); err != nil {
		return a, fmt.Errorf("%w: mname", err)
	}
	if a.RName, err = nameOf(v[1], MaxDNSName-1); err != nil {
		return a, fmt.Errorf("%w: rname", err)
	}
	nums := []*uint32{&a.Refresh, &a.Retry, &a.Expire, &a.Minimum, &a.TTL}
	for i, p := range nums {
		n, ok := v[2+i].(uint64)
		if !ok {
			return a, fmt.Errorf("%w: item %d is not unsigned", ErrSOA, 2+i)
		}
		if n > MaxSerial {
			return a, fmt.Errorf("%w: item %d over 32 bits", ErrSOA, 2+i)
		}
		*p = uint32(n)
	}
	return a, nil
}

func setOf(v cbor.Value) (SignedSet, error) {
	var x SignedSet
	a, ok := v.([]cbor.Value)
	if !ok || len(a) != setItems {
		return x, ErrSet
	}
	var err error
	if x.Name, err = nameOf(a[0], MaxNameWire); err != nil {
		return x, err
	}
	typ, ok := a[1].(uint64)
	if !ok || typ < 1 || typ > MaxType {
		return x, fmt.Errorf("%w: type", ErrSet)
	}
	// An RRSIG set is never signed, and NSEC records are the denial's.
	if typ == TypeRRSIG || typ == TypeNSEC {
		return x, fmt.Errorf("%w: type %d", ErrSet, typ)
	}
	x.Type = uint16(typ)
	x.RRSIGs, err = rrsigsOf(a[2], x.Type)
	return x, err
}

func denialOf(v cbor.Value) (Denial, error) {
	var x Denial
	a, ok := v.([]cbor.Value)
	if !ok || len(a) != denialItems {
		return x, ErrNSEC
	}
	var err error
	if x.Name, err = nameOf(a[0], MaxNameWire); err != nil {
		return x, err
	}
	rdata, ok := a[1].([]byte)
	if !ok {
		return x, fmt.Errorf("%w: the RDATA is not a byte string", ErrNSEC)
	}
	if err := CheckNSEC(rdata); err != nil {
		return x, err
	}
	x.NSEC = rdata
	x.RRSIGs, err = rrsigsOf(a[2], TypeNSEC)
	return x, err
}

// rrsigsOf reads 1 to 4 RRSIG RDATA over a set of type covered, distinct
// and ascending.
func rrsigsOf(v cbor.Value, covered uint16) ([][]byte, error) {
	a, ok := v.([]cbor.Value)
	if !ok || len(a) == 0 || len(a) > MaxRRSIGs {
		return nil, fmt.Errorf("%w: not 1 to %d", ErrRRSIG, MaxRRSIGs)
	}
	out := make([][]byte, len(a))
	for i, e := range a {
		b, ok := e.([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: RRSIG %d is not a byte string", ErrRRSIG, i)
		}
		if err := CheckRRSIG(b, covered); err != nil {
			return nil, fmt.Errorf("%w: RRSIG %d", err, i)
		}
		if i > 0 && bytes.Compare(out[i-1], b) >= 0 {
			return nil, fmt.Errorf("%w: RRSIGs %d and %d are not distinct and ascending", ErrRRSIG, i-1, i)
		}
		out[i] = b
	}
	return out, nil
}

// wireName is the length of the uncompressed wire-format name at the start
// of b, its root byte included: labels of 1 to 63 bytes, at most 255 bytes
// in all. It reads label lengths only, not the labels' bytes.
func wireName(b []byte) (int, bool) {
	n := 0
	for n < len(b) && n < MaxDNSName {
		l := int(b[n])
		if l == 0 {
			return n + 1, true
		}
		if l > maxWireLabel {
			return 0, false
		}
		n += 1 + l
	}
	return 0, false
}

// CheckRRSIG holds RRSIG RDATA (RFC 4034 section 3.1) to its form for a set
// of type covered: the type covered, algorithm 14, an uncompressed signer's
// name, then a P-384 signature of 96 bytes. That it verifies is the
// renderer's to find.
func CheckRRSIG(b []byte, covered uint16) error {
	if len(b) < rrsigFixed+1+P384SigLen {
		return fmt.Errorf("%w: %d bytes", ErrRRSIG, len(b))
	}
	if t := binary.BigEndian.Uint16(b); t != covered {
		return fmt.Errorf("%w: covers type %d, not %d", ErrRRSIG, t, covered)
	}
	if b[2] != AlgP384 {
		return fmt.Errorf("%w: algorithm %d", ErrRRSIG, b[2])
	}
	n, ok := wireName(b[rrsigFixed:])
	if !ok {
		return fmt.Errorf("%w: the signer's name", ErrRRSIG)
	}
	if len(b)-rrsigFixed-n != P384SigLen {
		return fmt.Errorf("%w: a signature of %d bytes", ErrRRSIG, len(b)-rrsigFixed-n)
	}
	return nil
}

// RRSIGKeyTag is an RRSIG's key tag. b is RDATA CheckRRSIG passed.
func RRSIGKeyTag(b []byte) uint16 { return binary.BigEndian.Uint16(b[16:18]) }

// CheckNSEC holds NSEC RDATA (RFC 4034 section 4.1) to its form: an
// uncompressed next domain name, then 1 or more type bitmap windows in
// ascending window order, each of 1 to 32 bytes with no trailing zero byte.
func CheckNSEC(b []byte) error {
	n, ok := wireName(b)
	if !ok {
		return fmt.Errorf("%w: the next domain name", ErrNSEC)
	}
	rest := b[n:]
	if len(rest) == 0 {
		return fmt.Errorf("%w: no type bitmap", ErrNSEC)
	}
	last := -1
	for len(rest) > 0 {
		if len(rest) < 2 {
			return fmt.Errorf("%w: a window's head", ErrNSEC)
		}
		w, l := int(rest[0]), int(rest[1])
		if w <= last {
			return fmt.Errorf("%w: window %d after %d", ErrNSEC, w, last)
		}
		if l < 1 || l > maxBitmap || len(rest) < 2+l {
			return fmt.Errorf("%w: window %d of %d bytes", ErrNSEC, w, l)
		}
		if rest[1+l] == 0 {
			return fmt.Errorf("%w: window %d ends in a zero byte", ErrNSEC, w)
		}
		last, rest = w, rest[2+l:]
	}
	return nil
}

// KeyTag is the key tag of DNSKEY RDATA (RFC 4034 appendix B).
func KeyTag(rdata []byte) uint16 {
	var ac uint32
	for i, c := range rdata {
		if i&1 == 1 {
			ac += uint32(c)
		} else {
			ac += uint32(c) << 8
		}
	}
	ac += ac >> 16 & 0xffff
	return uint16(ac)
}

// CheckSigs reads a signed origin state's signatures object and holds it to
// the state: it is SigSize bytes and hashes to Sigs (ErrMismatch), it
// decodes (DecodeSigs's labels), and every RRSIG's key tag is the tag of a
// key of key 19 (ErrKeyTag). Verifying the signatures is the renderer's.
func (o *Origin) CheckSigs(object []byte) (*Sigs, error) {
	if !o.Signed() {
		return nil, fmt.Errorf("%w: the origin state is not signed", ErrSigned)
	}
	d := o.DNSSEC
	if uint64(len(object)) != d.SigSize || sha256.Sum256(object) != d.Sigs {
		return nil, fmt.Errorf("%w: the signatures object's bytes", ErrMismatch)
	}
	s, err := DecodeSigs(object)
	if err != nil {
		return nil, err
	}
	tags := map[uint16]bool{}
	for _, k := range d.DNSKEYs {
		tags[KeyTag(k)] = true
	}
	check := func(what string, i int, rrsigs [][]byte) error {
		for j, r := range rrsigs {
			if t := RRSIGKeyTag(r); !tags[t] {
				return fmt.Errorf("%w: %s %d, RRSIG %d, key tag %d", ErrKeyTag, what, i, j, t)
			}
		}
		return nil
	}
	for i, x := range s.Sets {
		if err := check("set", i, x.RRSIGs); err != nil {
			return nil, err
		}
	}
	for i, x := range s.Denial {
		if err := check("denial", i, x.RRSIGs); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// CutSigs cuts a signed origin state's signatures object into its pieces
// for a writer: the leaves piece's form (spec section 12.1), under the
// object's own SHA-256 and size, which are the state's keys 20 and 21.
func CutSigs(s *State, writer, object []byte) []*Piece {
	return cut(s, writer, sha256.Sum256(object), uint64(len(object)), object)
}
