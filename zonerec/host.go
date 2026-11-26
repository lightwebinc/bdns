package zonerec

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The host record's keys (docs/spec.md section 10). It is the payload of a
// PushDrop signed by the host's key. Version 1 admits none.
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
	HKLast      = HKExpiry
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
	Extra     cbor.Map
}

var (
	iata        = regexp.MustCompile(`^[A-Z]{3}$`)
	domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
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
	addrs := make([]cbor.Value, len(h.Addresses))
	for i, a := range h.Addresses {
		addrs[i] = append([]byte{}, a...)
	}
	protos := make([]cbor.Value, len(h.Protocols))
	for i, p := range h.Protocols {
		protos[i] = p
	}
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
	}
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
		if len(p) == 0 || len(p) > MaxProtocol {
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
	return h, nil
}
