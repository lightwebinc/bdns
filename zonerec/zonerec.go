// Package zonerec is bdns's record codec: the four records a zone's topic
// carries, the leaves a state commits to, their root and their proofs
// (docs/spec.md). Each record is a canonical CBOR map with unsigned-integer
// keys, key 0 its four-byte magic, read with bcommon's record rules: a record
// is refused for the first rule it breaks, in key order, and keys above the
// last one a version defines are preserved verbatim.
//
// | Record                | Magic      | Carried as                            |
// | Record set state      | "bdr" 0x01 | a chain token under the set's owner   |
// | Origin state          | "bdo" 0x01 | a chain token under the origin's owner |
// | Attached record       | "bda" 0x01 | a carrier, signed by its writer       |
// | Host record           | "bdh" 0x01 | a carrier, signed by the host         |
// | Signatures object     | "bds" 0x01 | leaves pieces, beside a signed origin |
//
// A leaf is not a record: it is a canonical CBOR array, one per name and
// type, and a state commits to its leaves by an RFC 6962 root.
package zonerec

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/record"
)

// The records' magics: four bytes, the last the version.
var (
	MagicRecordSet = []byte("bdr\x01")
	MagicOrigin    = []byte("bdo\x01")
	MagicAttached  = []byte("bda\x01")
	MagicHost      = []byte("bdh\x01")
)

// Bounds on what a record, a leaf and a leaves object carry.
const (
	MaxRecord       = 16 << 10 // any record, encoded
	MaxLeaf         = 16 << 10 // a leaf, encoded
	MaxLabel        = 63       // a label's bytes
	MaxNameWire     = 200      // a relative name's labels with their length bytes
	MaxDNSName      = 255      // an absolute name on the wire, its root byte included
	MaxParts        = 16       // parts of one record's data
	MaxPartBytes    = 4096     // a byte-string part
	MaxValues       = 64       // records of one leaf
	MaxType         = 65535
	MaxTTL          = 1<<31 - 1
	MaxSetCount     = 1 << 20  // leaves of a record set
	MaxSetSize      = 16 << 20 // a record set's leaves object, bytes
	MaxOriginCount  = 4096     // an origin's own leaves
	MaxOriginSize   = 1 << 20  // an origin's leaves object, bytes
	MaxAccepts      = 64
	MaxExtensions   = 8
	MaxExtension    = 1024 // an extension's body
	MaxSerial       = 1<<32 - 1
	MaxBody         = 8192 // an attached record's body
	MaxAddresses    = 32
	MaxProtocols    = 8
	MaxProtocol     = 32
	MaxAccount      = 512
	MaxCADomain     = 253
	MaxSafe         = 1<<53 - 1
	MaxGuardSig     = 72 // a guard's strict DER signature
	scopeLen        = 32
	wildcard        = "*"
	leafItems       = 5
	extensionItems  = 3
	nameFormOrigin  = 0
	nameFormAbs     = 1
	maxAttachedKind = 65535
)

// Refusals beyond bcommon's record ones. Reason gives each a fixed label.
var (
	ErrLabel     = errors.New("zonerec: not a label")
	ErrName      = errors.New("zonerec: a name is over its bound, or has a wildcard label that is not first")
	ErrPart      = errors.New("zonerec: a data part is malformed, or two byte parts are adjacent")
	ErrData      = errors.New("zonerec: record data is missing, over the bound, or not distinct and ascending")
	ErrLeaf      = errors.New("zonerec: a leaf is not its five items")
	ErrScope     = errors.New("zonerec: a scope is not empty or 32 bytes that are not all zero, or an origin's own leaf has one")
	ErrOrder     = errors.New("zonerec: leaves, or a signatures object's sets or denial, are not in key order")
	ErrDuplicate = errors.New("zonerec: two leaves share a key, or two signed sets or denial entries one name and type")
	ErrKey       = errors.New("zonerec: not a canonical compressed public key, or the anyone key")
	ErrGenesis   = errors.New("zonerec: the owner at seq 0 is not the genesis key")
	ErrID        = errors.New("zonerec: the identifier is not the one its genesis key and outpoint give")
	ErrExtension = errors.New("zonerec: an extension is malformed, or kinds are not distinct and ascending")
	ErrMember    = errors.New("zonerec: not a member body")
	ErrFinding   = errors.New("zonerec: not a finding body")
	ErrChallenge = errors.New("zonerec: not a challenge body")
	ErrMethods   = errors.New("zonerec: validation methods are malformed, not distinct and ascending, or have no certificate authority")
	ErrAddress   = errors.New("zonerec: addresses are missing, not 4 or 16 bytes, IPv4-mapped, or not distinct and ascending")
	ErrProtocol  = errors.New("zonerec: protocols are over the bound, not ALPN identifiers of the allowed characters, or not distinct and ascending")
	ErrCA        = errors.New("zonerec: not a certificate authority's domain")
	ErrAccount   = errors.New("zonerec: an account with no certificate authority, or not of URI characters without \";\"")
	ErrLocation  = errors.New("zonerec: not an IATA metro code")
	ErrTLS       = errors.New("zonerec: TLS key hashes are present but not 1 to 4 32-byte strings, distinct and ascending")
	ErrProof     = errors.New("zonerec: the proof does not hold")
	ErrPresent   = errors.New("zonerec: the key is present")
)

// The refusals of the checks of spec section 8: C1 ErrMismatch, C2 ErrScope,
// then C3 to C7 in order.
var (
	ErrMismatch     = errors.New("zonerec: the leaves object does not match the state")
	ErrRendererType = errors.New("zonerec: a leaf of a type the renderer writes, or of a type that is not data")
	ErrCNAME        = errors.New("zonerec: a CNAME at the apex, beside another type, or of more than one record")
	ErrCut          = errors.New("zonerec: a leaf at or below a delegation")
	ErrNoName       = errors.New("zonerec: data of a type that names a host holds no name part")
	ErrMemberRule   = errors.New("zonerec: a member rule leaf is malformed, at a wildcard, or beside fixed addresses")
)

// ErrGuard is the guard check's refusal (spec section 5.1): a state that
// changes a protected name without the previous state's guard's signature.
var ErrGuard = errors.New("zonerec: a protected name changed without the guard's signature")

// reasons labels this package's refusals, in the order Reason tries them.
var reasons = []struct {
	err error
	s   string
}{
	{ErrLabel, "label"}, {ErrName, "name"}, {ErrPart, "part"}, {ErrData, "data"}, {ErrLeaf, "leaf"},
	{ErrScope, "scope"}, {ErrOrder, "order"}, {ErrDuplicate, "duplicate"}, {ErrKey, "key"},
	{ErrGenesis, "genesis"}, {ErrID, "id"}, {ErrExtension, "extension"}, {ErrMember, "member"},
	{ErrFinding, "finding"}, {ErrChallenge, "challenge"}, {ErrMethods, "methods"}, {ErrTLS, "tls"},
	{ErrAddress, "address"}, {ErrProtocol, "protocol"}, {ErrCA, "ca"}, {ErrAccount, "account"},
	{ErrLocation, "location"}, {ErrProof, "proof"}, {ErrPresent, "present"},
	{ErrMismatch, "mismatch"}, {ErrRendererType, "renderer-type"}, {ErrCNAME, "cname"}, {ErrCut, "cut"},
	{ErrNoName, "no-name"}, {ErrMemberRule, "member-rule"}, {ErrGuard, "guard"}, {ErrSigned, "signed"},
	// The signatures object (spec section 6.1).
	{ErrSOA, "soa"}, {ErrSet, "set"}, {ErrNSEC, "nsec"}, {ErrRRSIG, "rrsig"}, {ErrKeyTag, "key-tag"},
	// Admission (spec section 12).
	{ErrShape, "shape"}, {ErrBEEF, "beef"}, {ErrZone, "zone"}, {ErrLock, "lock"}, {ErrTokenInput, "token-input"},
	{ErrAnchor, "anchor"}, {ErrContinuity, "continuity"}, {ErrSerial, "serial"}, {ErrRecovery, "recovery"},
	{ErrFieldSig, "signature"}, {ErrUnmined, "unmined"}, {ErrScript, "script"}, {ErrLapsed, "lapsed"}, {ErrOrphan, "orphan"},
	{ErrFork, "fork"}, {ErrNoLeaves, "no-leaves"}, {ErrPiece, "piece"}, {ErrMineable, "mineable"},
	{ErrUnlock, "unlock"}, {ErrFunding, "funding"}, {ErrWriter, "writer"}, {ErrHeld, "held"}, {ErrFull, "full"}, {ErrUnsupported, "unsupported"},
	{ErrExpiry, "expiry"}, {ErrUnnamed, "unnamed"},
	{ErrNotBdns, "not-bdns"}, {ErrHostConfig, "host-config"},
}

// Reasons are every label Reason gives but "other": bcommon's record
// labels, then this package's. A host presets a counter for each.
func Reasons() []string {
	out := []string{"too-large", "cbor", "key-type", "magic", "missing", "type", "range", "list"}
	for _, r := range reasons {
		out = append(out, r.s)
	}
	return out
}

// Reason is the fixed label of a refusal: bcommon's record labels, then
// this package's, else "other".
func Reason(err error) string {
	if s, ok := record.Reason(err); ok {
		return s
	}
	for _, e := range reasons {
		if errors.Is(err, e.err) {
			return e.s
		}
	}
	return "other"
}

func fieldErr(base error, k uint64) error { return fmt.Errorf("%w: key %d", base, k) }
func itemErr(base error, i int) error     { return fmt.Errorf("%w: item %d", base, i) }

// AnyoneKey is BRC-43's anyone counterparty: the generator point, whose
// private key is 1. No record names it.
var AnyoneKey = []byte{
	0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
	0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
}

// CheckKey holds b to the key rule of spec section 1: a canonical compressed
// point (bcommon guard.ParsePubKey) that is not the anyone key.
func CheckKey(b []byte) error {
	if _, err := guard.ParsePubKey(b); err != nil {
		return fmt.Errorf("%w: %v", ErrKey, err)
	}
	if bytes.Equal(b, AnyoneKey) {
		return fmt.Errorf("%w: the anyone key", ErrKey)
	}
	return nil
}

func b32(x [32]byte) []byte { return append([]byte(nil), x[:]...) }

func readKey33(f *record.Fields, k uint64) ([]byte, error) {
	b, err := f.Bytes(k)
	if err != nil {
		return nil, err
	}
	if CheckKey(b) != nil {
		return nil, fieldErr(ErrKey, k)
	}
	return b, nil
}

func read32(f *record.Fields, k uint64) ([32]byte, error) {
	b, err := f.BytesN(k, 32)
	if err != nil {
		return [32]byte{}, err
	}
	return [32]byte(b), nil
}

func encode(m cbor.Map, extra cbor.Map) ([]byte, error) { return record.Encode(m, extra, MaxRecord) }
