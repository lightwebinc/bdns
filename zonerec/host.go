package zonerec

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The host record's keys (docs/spec.md section 10). It rides a carrier
// signed by the host's key (section 12.7), on the topic of the zone whose
// member names it.
const (
	HKMagic     = 0
	HKHost      = 1 // the host's key, 33 bytes
	HKAddresses = 2 // 1 to 32 addresses of 4 or 16 bytes, distinct, ascending; none IPv4-mapped
	HKPort      = 3 // 1 to 65,535
	HKProtocols = 4 // 0 to 8 ALPN identifiers of 1 to 32 bytes, distinct, ascending
	HKCA        = 5 // the certificate authority's CAA domain, or ""
	HKAccount   = 6 // the account URI at that authority, at most 512 bytes; "" when there is no authority
	HKLocation  = 7 // an IATA metro code, three upper-case letters, or ""
	HKExpiry    = 8 // Unix seconds after which it is not believed
	HKMethods   = 9 // 0 to 8 ACME validation methods (RFC 8657), distinct, ascending; none when there is no authority
	// HKTLS is optional, added in version 4 of the spec (section 10): 1 to
	// 4 SHA-256 hashes of the SubjectPublicKeyInfo of a TLS key the host may
	// present, distinct, ascending. Absent when the host lists none, so a
	// record written before it re-encodes to its own bytes.
	HKTLS  = 10
	HKLast = HKTLS

	// MaxTLS is the most TLS key hashes a host record lists: the key in
	// use, and the next ones listed before they are used.
	MaxTLS = 4

	MaxMethods = 8
	MaxMethod  = 32
)

// Host is a host's claim of where it answers.
type Host struct {
	Host      []byte
	Addresses [][]byte
	Port      uint16
	Protocols []string
	CA        string
	Account   string
	Location  string
	Expiry    uint64
	Methods   []string
	// TLS is the hashes of the TLS keys the host may present (key 10).
	TLS   [][32]byte
	Extra cbor.Map
}

var (
	iata        = regexp.MustCompile(`^[A-Z]{3}$`)
	domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// method is RFC 8657's label in lower case: a letter or digit, then
	// letters, digits and hyphens, never ending in a hyphen.
	method = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	// alpn is an ALPN identifier a renderer can write in an HTTPS record's
	// alpn list as it is: no space, quote, comma, backslash, "=" or control.
	alpn = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,32}$`)
	// account is an account URI a renderer can write in a CAA value as it
	// is: URI characters (RFC 3986) but ";", which ends a CAA parameter.
	account = regexp.MustCompile(`^[A-Za-z0-9._~:/?#\[\]@!$&'()*+,=%-]+$`)
)

// mapped starts an IPv4-mapped IPv6 address, ::ffff:0:0/96.
var mapped = []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}

// ValidDomain reports a lower-case DNS name in dotted form: at least two
// letter-digit-hyphen labels, 253 bytes at most, no trailing dot, and a last
// label that is not all digits.
func ValidDomain(d string) bool {
	if len(d) == 0 || len(d) > MaxCADomain {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !domainLabel.MatchString(l) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func (h *Host) fields() cbor.Map {
	m := h.fields9()
	if len(h.TLS) > 0 {
		m = append(m, cbor.Pair{Key: uint64(HKTLS), Val: record.Values32(h.TLS)})
	}
	return m
}

func (h *Host) fields9() cbor.Map {
	addrs := make([]cbor.Value, len(h.Addresses))
	for i, a := range h.Addresses {
		addrs[i] = append([]byte{}, a...)
	}
	protos := texts(h.Protocols)
	return cbor.Map{
		{Key: uint64(HKMagic), Val: MagicHost},
		{Key: uint64(HKHost), Val: append([]byte{}, h.Host...)},
		{Key: uint64(HKAddresses), Val: addrs},
		{Key: uint64(HKPort), Val: uint64(h.Port)},
		{Key: uint64(HKProtocols), Val: protos},
		{Key: uint64(HKCA), Val: h.CA},
		{Key: uint64(HKAccount), Val: h.Account},
		{Key: uint64(HKLocation), Val: h.Location},
		{Key: uint64(HKExpiry), Val: h.Expiry},
		{Key: uint64(HKMethods), Val: texts(h.Methods)},
	}
}

func texts(a []string) []cbor.Value {
	out := make([]cbor.Value, len(a))
	for i, t := range a {
		out[i] = t
	}
	return out
}

// Encode writes the payload canonically, refusing what DecodeHost refuses.
func (h *Host) Encode() ([]byte, error) {
	out, err := encode(h.fields(), h.Extra)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeHost(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeHost reads a host record's payload, key by key. Addresses and
// protocols ascend by their own bytes.
func DecodeHost(raw []byte) (*Host, error) {
	f, err := record.Decode(raw, MaxRecord, HKLast, MagicHost)
	if err != nil {
		return nil, err
	}
	h := &Host{Extra: f.Extra}
	if h.Host, err = readKey33(f, HKHost); err != nil {
		return nil, err
	}
	addrs, err := f.Array(HKAddresses, MaxAddresses)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fieldErr(ErrAddress, HKAddresses)
	}
	h.Addresses = make([][]byte, len(addrs))
	for i, v := range addrs {
		a, ok := v.([]byte)
		if !ok {
			return nil, fieldErr(record.ErrType, HKAddresses)
		}
		if len(a) != 4 && len(a) != 16 || len(a) == 16 && bytes.HasPrefix(a, mapped) {
			return nil, fieldErr(ErrAddress, HKAddresses)
		}
		if i > 0 && bytes.Compare(h.Addresses[i-1], a) >= 0 {
			return nil, fieldErr(ErrAddress, HKAddresses)
		}
		h.Addresses[i] = a
	}
	port, err := f.Uint(HKPort, 1, 65535)
	if err != nil {
		return nil, err
	}
	h.Port = uint16(port)
	protos, err := f.Array(HKProtocols, MaxProtocols)
	if err != nil {
		return nil, err
	}
	for i, v := range protos {
		p, ok := v.(string)
		if !ok {
			return nil, fieldErr(record.ErrType, HKProtocols)
		}
		if len(p) == 0 || len(p) > MaxProtocol || !alpn.MatchString(p) {
			return nil, fieldErr(ErrProtocol, HKProtocols)
		}
		if i > 0 && h.Protocols[i-1] >= p {
			return nil, fieldErr(ErrProtocol, HKProtocols)
		}
		h.Protocols = append(h.Protocols, p)
	}
	if h.CA, err = f.Text(HKCA); err != nil {
		return nil, err
	}
	if h.CA != "" && !ValidDomain(h.CA) {
		return nil, fieldErr(ErrCA, HKCA)
	}
	if h.Account, err = f.Text(HKAccount); err != nil {
		return nil, err
	}
	if len(h.Account) > MaxAccount {
		return nil, fieldErr(record.ErrRange, HKAccount)
	}
	if h.Account != "" && !account.MatchString(h.Account) {
		return nil, fieldErr(ErrAccount, HKAccount)
	}
	if h.Account != "" && h.CA == "" {
		return nil, fieldErr(ErrAccount, HKAccount)
	}
	if h.Location, err = f.Text(HKLocation); err != nil {
		return nil, err
	}
	if h.Location != "" && !iata.MatchString(h.Location) {
		return nil, fieldErr(ErrLocation, HKLocation)
	}
	if h.Expiry, err = f.Uint(HKExpiry, 1, MaxSafe); err != nil {
		return nil, err
	}
	methods, err := f.Array(HKMethods, MaxMethods)
	if err != nil {
		return nil, err
	}
	for i, v := range methods {
		m, ok := v.(string)
		if !ok {
			return nil, fieldErr(record.ErrType, HKMethods)
		}
		if !method.MatchString(m) || i > 0 && h.Methods[i-1] >= m {
			return nil, fieldErr(ErrMethods, HKMethods)
		}
		h.Methods = append(h.Methods, m)
	}
	if len(h.Methods) != 0 && h.CA == "" {
		return nil, fieldErr(ErrMethods, HKMethods)
	}
	if f.Has(HKTLS) {
		if h.TLS, err = f.List32(HKTLS, MaxTLS); err != nil || len(h.TLS) == 0 {
			return nil, fieldErr(ErrTLS, HKTLS)
		}
	}
	return h, nil
}

// HasTLS reports whether the host lists the TLS key hash k.
func (h *Host) HasTLS(k [32]byte) bool {
	for _, t := range h.TLS {
		if t == k {
			return true
		}
	}
	return false
}
