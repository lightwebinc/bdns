// Package dnskey makes a home's DNSSEC signing keys from its wallet.
//
// A key is ECDSA P-384 (DNSSEC algorithm 14), made again from an HMAC the
// wallet computes under its own root, so the wallet stays the one thing to
// back up: nothing of the key is written anywhere. It is held in memory
// while it signs and is used through crypto.Signer, so another holder of a
// key (a PKCS#11 module, for one) can take its place without a change to
// what signs. docs/command.md, "DNSSEC signing keys", is the derivation.
package dnskey

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"

	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/lightwebinc/bcommon/contextkey"
	"github.com/miekg/dns"
)

// The HMAC a key is made from: protocol, key id and the message's prefix.
// The message names the home's context, the key's role and its generation,
// as bcommon's context keys name their label (docs/command.md).
var Protocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "bdns dnssec key"}

const (
	KeyID  = "1"
	Prefix = "bdns dnssec key v1\n"

	// Info is HKDF's info; the salt is empty.
	Info = "bdns dnssec key v1 p-384"
	// ExpandLen is the bytes HKDF gives: the order's 384 bits and 64 more
	// (FIPS 186-5 A.2.1), so the reduction's bias is below 2^-64.
	ExpandLen = 56
	// MaxGeneration bounds a generation, which starts at 1.
	MaxGeneration = 1<<32 - 1
)

// Role is what a key signs: a KSK the DNSKEY set (its DS is at the parent),
// a ZSK every other set.
type Role string

const (
	KSK Role = "ksk"
	ZSK Role = "zsk"
)

// Flags is the DNSKEY flags field of the role: 257 for a KSK (zone key and
// secure entry point), 256 for a ZSK.
func (r Role) Flags() (uint16, error) {
	switch r {
	case KSK:
		return 257, nil
	case ZSK:
		return 256, nil
	}
	return 0, fmt.Errorf("%w: role %q, want ksk or zsk", ErrName, string(r))
}

var (
	// ErrName is a context, role or generation the derivation does not take.
	ErrName = errors.New("dnskey: not a key name")
	// ErrHash is a Sign call for another hash than SHA-384.
	ErrHash = errors.New("dnskey: algorithm 14 signs a SHA-384 digest only")
)

// Message is the HMAC's message for a home's key: the prefix, then the
// context, the role and the generation in decimal, separated by line
// feeds. context is the home's context, "" for a home with none.
func Message(context string, role Role, generation uint64) ([]byte, error) {
	if context != "" {
		// The same rule as the home's context key label, bdns/zone/<context>.
		if _, err := contextkey.Label("bdns", "zone", context); err != nil {
			return nil, fmt.Errorf("%w: context %q: %v", ErrName, context, err)
		}
	}
	if _, err := role.Flags(); err != nil {
		return nil, err
	}
	if generation < 1 || generation > MaxGeneration {
		return nil, fmt.Errorf("%w: generation %d, want 1 to %d", ErrName, generation, uint64(MaxGeneration))
	}
	return []byte(Prefix + context + "\n" + string(role) + "\n" + strconv.FormatUint(generation, 10)), nil
}

var (
	order    = elliptic.P384().Params().N
	orderLs1 = new(big.Int).Sub(order, big.NewInt(1))
)

// Reduce is FIPS 186-5 A.2.1's step: d = (c mod (n-1)) + 1, c read
// big-endian, d 48 bytes big-endian, always in [1, n-1].
func Reduce(c []byte) []byte {
	d := new(big.Int).SetBytes(c)
	d.Mod(d, orderLs1)
	d.Add(d, big.NewInt(1))
	return d.FillBytes(make([]byte, 48))
}

// Scalar is the private scalar an HMAC gives: HKDF-SHA-384 with an empty
// salt and Info, ExpandLen bytes, then Reduce.
func Scalar(mac [32]byte) ([]byte, error) {
	c, err := hkdf.Key(sha512.New384, mac[:], nil, Info, ExpandLen)
	if err != nil {
		return nil, err
	}
	return Reduce(c), nil
}

// Key is one signing key. Its private half never leaves it: no method
// returns or prints it.
type Key struct {
	Role       Role
	Generation uint64
	priv       *ecdsa.PrivateKey
}

// FromHMAC is the key an HMAC gives.
func FromHMAC(mac [32]byte, role Role, generation uint64) (*Key, error) {
	d, err := Scalar(mac)
	if err != nil {
		return nil, err
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d)
	if err != nil {
		return nil, fmt.Errorf("dnskey: %w", err)
	}
	return &Key{Role: role, Generation: generation, priv: priv}, nil
}

// Wallet computes the HMAC: a BRC-100 wallet, embedded or over the wire.
type Wallet interface {
	CreateHMAC(ctx context.Context, args wallet.CreateHMACArgs, originator string) (*wallet.CreateHMACResult, error)
}

// Derive makes the home's key of a role and generation from its wallet.
func Derive(ctx context.Context, w Wallet, originator, context string, role Role, generation uint64) (*Key, error) {
	msg, err := Message(context, role, generation)
	if err != nil {
		return nil, err
	}
	if w == nil {
		return nil, errors.New("dnskey: no wallet")
	}
	res, err := w.CreateHMAC(ctx, wallet.CreateHMACArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: Protocol, KeyID: KeyID,
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf}},
		Data: msg,
	}, originator)
	if err != nil {
		return nil, fmt.Errorf("dnskey: an HMAC from the wallet: %w", err)
	}
	if res == nil {
		return nil, errors.New("dnskey: the wallet answered no HMAC")
	}
	return FromHMAC(res.HMAC, role, generation)
}

// Public is the public key, an *ecdsa.PublicKey on P-384.
func (k *Key) Public() crypto.PublicKey { return &k.priv.PublicKey }

// Sign signs a SHA-384 digest; the signature is ASN.1 DER, as
// ecdsa.PrivateKey.Sign gives and DNS libraries expect of a crypto.Signer.
func (k *Key) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA384 || len(digest) != sha512.Size384 {
		return nil, ErrHash
	}
	return k.priv.Sign(rand, digest, opts)
}

// String names the key and its public half, never the private.
func (k *Key) String() string {
	return fmt.Sprintf("dnskey.Key{%s %d %s}", k.Role, k.Generation, base64.StdEncoding.EncodeToString(PublicBytes(&k.priv.PublicKey)))
}

// GoString is String.
func (k *Key) GoString() string { return k.String() }

// PublicBytes is the DNSKEY public key field of a P-384 key, X then Y, 48
// bytes each (RFC 6605 section 4). Nil for a key on another curve.
func PublicBytes(pub *ecdsa.PublicKey) []byte {
	if pub == nil || pub.Curve != elliptic.P384() {
		return nil
	}
	b, err := pub.Bytes()
	if err != nil {
		return nil
	}
	return b[1:] // drop the uncompressed form's 0x04
}

// DNSKEY is the key's DNSKEY record at the zone's apex: flags by role,
// protocol 3, algorithm 14.
func (k *Key) DNSKEY(zone string, ttl uint32) *dns.DNSKEY {
	flags, _ := k.Role.Flags()
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: ttl},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECDSAP384SHA384,
		PublicKey: base64.StdEncoding.EncodeToString(PublicBytes(&k.priv.PublicKey)),
	}
}

// RDATA is the key's DNSKEY RDATA (RFC 4034 section 2.1), 100 bytes: the
// form an origin's dnskeys field holds (docs/spec.md section 6.1).
func (k *Key) RDATA() []byte {
	flags, _ := k.Role.Flags()
	b := binary.BigEndian.AppendUint16(make([]byte, 0, 100), flags)
	b = append(b, 3, dns.ECDSAP384SHA384)
	return append(b, PublicBytes(&k.priv.PublicKey)...)
}
