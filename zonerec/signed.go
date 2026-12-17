package zonerec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// A signed origin state's keys (docs/spec.md section 6.1): optional, above
// the version 2 keys, present together or not at all. Key 14 stays empty.
const (
	OKDNSKEYs = 19 // 1 to 4 DNSKEY RDATA, algorithm 14, at least one KSK
	OKSigs    = 20 // SHA-256 of the signatures object
	OKSigSize = 21 // bytes of the signatures object
	OKCovers  = 22 // the outpoint of the record set state whose answer was signed
)

// ExtSigned is the kind of the extension a signed origin state carries:
// critical, with an empty body, so a reader that does not know it stops
// rendering the chain instead of serving the zone unsigned under a DS. It
// is an origin's kind; in a record set state no version defines it.
const ExtSigned = 1

// Bounds and fields of a signed origin state's keys.
const (
	MaxDNSKEYs  = 4
	MaxSigSize  = MaxSetSize // a signatures object, bytes: a record set's leaves object's bound
	DNSKEYLen   = 100        // flags, protocol, algorithm, a 96-byte P-384 key
	FlagsZSK    = 256
	FlagsKSK    = 257
	DNSProtocol = 3
	AlgP384     = 14 // ECDSA P-384 with SHA-384 (RFC 6605)
)

// ErrSigned refuses a signed origin state's keys: a DNSKEY not of section
// 6.1's form, keys 19 to 22 not present together, or the signed extension
// without them, with them missing, not critical, or with a body.
var ErrSigned = errors.New("zonerec: the signed origin keys are malformed, not present together, or disagree with the signed extension")

// DNSSEC is a signed origin state's keys 19 to 22.
type DNSSEC struct {
	// DNSKEYs are the zone's DNSKEY RDATA, distinct and ascending.
	DNSKEYs [][]byte
	// Sigs and SigSize commit to the signatures object.
	Sigs    [32]byte
	SigSize uint64
	// CoversTxid and CoversVout are the outpoint of the record set state
	// whose answer was signed.
	CoversTxid [32]byte
	CoversVout uint32
}

// CheckDNSKEY holds one DNSKEY RDATA to section 6.1: 100 bytes, flags 256
// or 257, protocol 3, algorithm 14.
func CheckDNSKEY(b []byte) error {
	if len(b) != DNSKEYLen {
		return fmt.Errorf("%w: a DNSKEY of %d bytes", ErrSigned, len(b))
	}
	if f := binary.BigEndian.Uint16(b); f != FlagsZSK && f != FlagsKSK {
		return fmt.Errorf("%w: DNSKEY flags %d", ErrSigned, f)
	}
	if b[2] != DNSProtocol || b[3] != AlgP384 {
		return fmt.Errorf("%w: DNSKEY protocol %d, algorithm %d", ErrSigned, b[2], b[3])
	}
	return nil
}

// checkDNSKEYs holds key 19's list: 1 to 4 keys of CheckDNSKEY's form,
// distinct and ascending, at least one with flags 257.
func checkDNSKEYs(keys [][]byte) error {
	if len(keys) == 0 || len(keys) > MaxDNSKEYs {
		return fmt.Errorf("%w: %d DNSKEYs", ErrSigned, len(keys))
	}
	ksk := false
	for i, k := range keys {
		if err := CheckDNSKEY(k); err != nil {
			return fmt.Errorf("%w: DNSKEY %d", err, i)
		}
		if i > 0 && bytes.Compare(keys[i-1], k) >= 0 {
			return fmt.Errorf("%w: DNSKEYs are not distinct and ascending", ErrSigned)
		}
		ksk = ksk || binary.BigEndian.Uint16(k) == FlagsKSK
	}
	if !ksk {
		return fmt.Errorf("%w: no DNSKEY with flags 257", ErrSigned)
	}
	return nil
}

// Signed reports whether the origin state is signed: it carries keys 19 to
// 22 and the signed extension.
func (o *Origin) Signed() bool { return o.DNSSEC != nil }

// SetDNSSEC makes the state signed with d, or unsigned when d is nil: it
// sets keys 19 to 22 and adds or removes the signed extension, keeping the
// extensions in kind order. It does not check d: Encode does.
func (o *Origin) SetDNSSEC(d *DNSSEC) {
	o.DNSSEC = d
	var x []Extension
	for _, e := range o.Extensions {
		if e.Kind != ExtSigned {
			x = append(x, e)
		}
	}
	if d != nil {
		ext := Extension{Kind: ExtSigned, Critical: true}
		i := 0
		for i < len(x) && x[i].Kind < ExtSigned {
			i++
		}
		x = append(x[:i], append([]Extension{ext}, x[i:]...)...)
	}
	o.Extensions = x
}

// appendDNSSEC writes keys 19 to 22 when d is set.
func appendDNSSEC(m cbor.Map, d *DNSSEC) cbor.Map {
	if d == nil {
		return m
	}
	keys := make([]cbor.Value, len(d.DNSKEYs))
	for i, k := range d.DNSKEYs {
		keys[i] = append([]byte{}, k...)
	}
	return append(m,
		cbor.Pair{Key: uint64(OKDNSKEYs), Val: keys},
		cbor.Pair{Key: uint64(OKSigs), Val: b32(d.Sigs)},
		cbor.Pair{Key: uint64(OKSigSize), Val: d.SigSize},
		cbor.Pair{Key: uint64(OKCovers), Val: outpoint(d.CoversTxid, d.CoversVout)},
	)
}

// readDNSSEC reads keys 19 to 22 in key order, each when present. That they
// are present together is checkSigned's.
func readDNSSEC(f *record.Fields) (d *DNSSEC, n int, err error) {
	d = &DNSSEC{}
	if f.Has(OKDNSKEYs) {
		n++
		a, err := f.Array(OKDNSKEYs, MaxDNSKEYs)
		if err != nil {
			return nil, 0, err
		}
		for i, v := range a {
			b, ok := v.([]byte)
			if !ok {
				return nil, 0, fmt.Errorf("%w: DNSKEY %d is not a byte string", ErrSigned, i)
			}
			d.DNSKEYs = append(d.DNSKEYs, b)
		}
		if err := checkDNSKEYs(d.DNSKEYs); err != nil {
			return nil, 0, fieldErr(err, OKDNSKEYs)
		}
	}
	if f.Has(OKSigs) {
		n++
		if d.Sigs, err = read32(f, OKSigs); err != nil {
			return nil, 0, err
		}
	}
	if f.Has(OKSigSize) {
		n++
		if d.SigSize, err = f.Uint(OKSigSize, 1, MaxSigSize); err != nil {
			return nil, 0, err
		}
	}
	if f.Has(OKCovers) {
		n++
		op, err := f.BytesN(OKCovers, 36)
		if err != nil {
			return nil, 0, err
		}
		d.CoversTxid, d.CoversVout = [32]byte(op[:32]), binary.BigEndian.Uint32(op[32:])
	}
	return d, n, nil
}

// checkSigned is the rule that joins a signed state's keys (label signed):
// keys 19 to 22 are present together or not at all, and a state has them
// exactly when it has the signed extension, which is critical with an
// empty body.
func checkSigned(n int, x []Extension) error {
	if n != 0 && n != 4 {
		return fmt.Errorf("%w: %d of keys 19 to 22", ErrSigned, n)
	}
	var ext *Extension
	for i := range x {
		if x[i].Kind == ExtSigned {
			ext = &x[i]
		}
	}
	switch {
	case ext == nil && n == 4:
		return fmt.Errorf("%w: keys 19 to 22 with no signed extension", ErrSigned)
	case ext != nil && n == 0:
		return fmt.Errorf("%w: the signed extension with no keys 19 to 22", ErrSigned)
	case ext != nil && (!ext.Critical || len(ext.Body) != 0):
		return fmt.Errorf("%w: the signed extension is not critical with an empty body", ErrSigned)
	}
	return nil
}
