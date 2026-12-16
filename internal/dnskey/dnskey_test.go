package dnskey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/miekg/dns"
)

// The vector: HMAC bytes 00 01 .. 1f, zone example.com. The values were
// computed apart from this package, from RFC 5869, FIPS 186-5 A.2.1, RFC
// 4034 appendix B and RFC 4509 / RFC 6605 directly.
const (
	vecScalar = "7d098e8bddda1aea9956170e9211893430a0a429cb2f32a44f33a7dfd626b6846fc2263e77e4157382c537b84792f811"
	vecPublic = "30xgZCWWuwcq8t9rgLTadOR9Zh80Kk8F7JygsbBJg5nzPBlIEq3/ptqt24CqBbme1G263EMWdVe5b2OrDqoVNH7zuWEbX+L3Xp4T+od1Gw53VWeg4sFrXmWgmjP2O7Nm"
)

func vecMAC() (m [32]byte) {
	for i := range m {
		m[i] = byte(i)
	}
	return m
}

func TestVector(t *testing.T) {
	d, err := Scalar(vecMAC())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(d); got != vecScalar {
		t.Fatalf("scalar %s, want %s", got, vecScalar)
	}
	for _, c := range []struct {
		role     Role
		flags    uint16
		tag      uint16
		ds2, ds4 string
	}{
		{KSK, 257, 64662, "959448665082d4428e603362e88948d23cefa8b3e216bdc24f34efef6e62de35",
			"270ccf7ca61e252349975e2ecd64c3cb6fc3ad5b089b1a54804525bac6ab086309ac05b95047143d3d6be7cb0e8f45e0"},
		{ZSK, 256, 64661, "825db7ea185f77b33514f2c7450e31439c072bbce881d63550acdbc7d2e61e81",
			"44e99ffd199979c12f6cf472be94f71ed3514aac3db639020f01b43f2c9d78d2d7b979dac72766b4e2cb63182cd057c5"},
	} {
		k, err := FromHMAC(vecMAC(), c.role, 1)
		if err != nil {
			t.Fatal(err)
		}
		rr := mustDNSKEY(t, k, "example.com", 3600)
		if rr.PublicKey != vecPublic || rr.Flags != c.flags || rr.Protocol != 3 || rr.Algorithm != 14 || rr.Hdr.Name != "example.com." {
			t.Fatalf("%s: %v", c.role, rr)
		}
		if tag := rr.KeyTag(); tag != c.tag {
			t.Fatalf("%s: key tag %d, want %d", c.role, tag, c.tag)
		}
		ds2, ds4 := rr.ToDS(dns.SHA256), rr.ToDS(dns.SHA384)
		if ds2.Digest != c.ds2 || ds2.KeyTag != c.tag || ds2.Algorithm != 14 {
			t.Fatalf("%s: DS 2 %v", c.role, ds2)
		}
		if ds4.Digest != c.ds4 {
			t.Fatalf("%s: DS 4 %v", c.role, ds4)
		}
		// RDATA by hand equals the library's wire form.
		wire := make([]byte, 512)
		off, err := dns.PackRR(rr, wire, 0, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := mustRDATA(t, k); len(got) != 100 || !bytes.Equal(got, wire[off-100:off]) {
			t.Fatalf("%s: RDATA %x", c.role, got)
		}
		// DS 2 by hand: SHA-256 of the owner name in wire form and the RDATA.
		sum := sha256.Sum256(append([]byte("\x07example\x03com\x00"), mustRDATA(t, k)...))
		if hex.EncodeToString(sum[:]) != c.ds2 {
			t.Fatalf("%s: DS by hand differs", c.role)
		}
	}
}

func TestMessage(t *testing.T) {
	m, err := Message("example.com", KSK, 1)
	if err != nil || string(m) != "bdns dnssec key v1\nexample.com\nksk\n1" {
		t.Fatalf("%q %v", m, err)
	}
	if m, err = Message("", ZSK, 4294967295); err != nil || string(m) != "bdns dnssec key v1\n\nzsk\n4294967295" {
		t.Fatalf("%q %v", m, err)
	}
	for _, c := range []struct {
		ctx  string
		role Role
		gen  uint64
	}{
		{"example.com", KSK, 0}, {"example.com", KSK, 1 << 32}, {"example.com", "csk", 1}, {"example.com", "", 1},
		{"Example.com", KSK, 1}, {"a\nb", KSK, 1}, {"-a", KSK, 1}, {strings.Repeat("a", 256), KSK, 1},
	} {
		if _, err := Message(c.ctx, c.role, c.gen); !errors.Is(err, ErrName) {
			t.Errorf("Message(%q, %q, %d): %v, want ErrName", c.ctx, c.role, c.gen, err)
		}
	}
}

// Reduce's edges: c = 0, n-2, n-1, n, 2(n-1)-1, 2(n-1) and all ones.
func TestReduce(t *testing.T) {
	n := elliptic.P384().Params().N
	nm1 := new(big.Int).Sub(n, big.NewInt(1))
	b := func(x *big.Int) []byte { return x.FillBytes(make([]byte, ExpandLen)) }
	add := func(x *big.Int, d int64) *big.Int { return new(big.Int).Add(x, big.NewInt(d)) }
	two := new(big.Int).Lsh(nm1, 1)
	ones := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 8*ExpandLen), big.NewInt(1))
	for _, c := range []struct {
		in, want *big.Int
	}{
		{big.NewInt(0), big.NewInt(1)},
		{add(n, -2), nm1},
		{nm1, big.NewInt(1)},
		{n, big.NewInt(2)},
		{add(two, -1), nm1},
		{two, big.NewInt(1)},
		{ones, add(new(big.Int).Mod(ones, nm1), 1)},
	} {
		got := Reduce(b(c.in))
		if len(got) != 48 || new(big.Int).SetBytes(got).Cmp(c.want) != 0 {
			t.Errorf("Reduce(%x) = %x, want %x", c.in, got, c.want)
		}
		if _, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), got); err != nil {
			t.Errorf("Reduce(%x): %v", c.in, err)
		}
	}
}

func FuzzReduce(f *testing.F) {
	f.Add(make([]byte, ExpandLen))
	f.Add(bytes.Repeat([]byte{0xff}, ExpandLen))
	f.Fuzz(func(t *testing.T, c []byte) {
		d := Reduce(c)
		x := new(big.Int).SetBytes(d)
		if len(d) != 48 || x.Sign() <= 0 || x.Cmp(elliptic.P384().Params().N) >= 0 {
			t.Fatalf("Reduce(%x) = %x", c, d)
		}
		if _, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), d); err != nil {
			t.Fatal(err)
		}
	})
}

// A signature verifies with the standard library, and an RRSIG made by the
// key through a DNS library verifies under its DNSKEY.
func TestSign(t *testing.T) {
	k, err := FromHMAC(vecMAC(), ZSK, 1)
	if err != nil {
		t.Fatal(err)
	}
	var s crypto.Signer = k
	digest := sha512.Sum384([]byte("bdns"))
	sig, err := s.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.Public().(*ecdsa.PublicKey)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatal("the signature does not verify")
	}
	if _, err := s.Sign(rand.Reader, digest[:32], crypto.SHA256); !errors.Is(err, ErrHash) {
		t.Fatalf("SHA-256: %v", err)
	}

	key := mustDNSKEY(t, k, "example.com.", 3600)
	a, _ := dns.NewRR("www.example.com. 3600 IN A 192.0.2.1")
	now := uint32(time.Now().Unix())
	rrsig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 3600},
		Algorithm: dns.ECDSAP384SHA384, KeyTag: key.KeyTag(), SignerName: "example.com.", Inception: now - 3600, Expiration: now + 3600}
	if err := rrsig.Sign(k, []dns.RR{a}); err != nil {
		t.Fatal(err)
	}
	if err := rrsig.Verify(key, []dns.RR{a}); err != nil {
		t.Fatalf("RRSIG: %v", err)
	}
	if !rrsig.ValidityPeriod(time.Now()) {
		t.Fatal("RRSIG out of its period")
	}
}

func TestStringHidesPrivate(t *testing.T) {
	k, err := FromHMAC(vecMAC(), KSK, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{k.String(), fmt.Sprintf("%v %+v %#v %s", k, k, k, k)} {
		if strings.Contains(s, vecScalar) || strings.Contains(strings.ToLower(s), "7d098e8b") {
			t.Fatalf("the private key is printed: %s", s)
		}
	}
}

// hmacWallet records what it was asked and answers a ProtoWallet's HMAC.
type hmacWallet struct {
	pw   *wallet.ProtoWallet
	args []wallet.CreateHMACArgs
}

func (w *hmacWallet) CreateHMAC(ctx context.Context, args wallet.CreateHMACArgs, originator string) (*wallet.CreateHMACResult, error) {
	w.args = append(w.args, args)
	return w.pw.CreateHMAC(ctx, args, originator)
}

func newWallet(t *testing.T, seed byte) *hmacWallet {
	t.Helper()
	root, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: root})
	if err != nil {
		t.Fatal(err)
	}
	return &hmacWallet{pw: pw}
}

func TestDerive(t *testing.T) {
	ctx := context.Background()
	w := newWallet(t, 1)
	k, err := Derive(ctx, w, "bdns", "example.com", KSK, 1)
	if err != nil {
		t.Fatal(err)
	}
	a := w.args[0]
	if a.ProtocolID != Protocol || a.ProtocolID.SecurityLevel != 2 || a.ProtocolID.Protocol != "bdns dnssec key" || a.KeyID != "1" ||
		a.Counterparty.Type != wallet.CounterpartyTypeSelf || string(a.Data) != "bdns dnssec key v1\nexample.com\nksk\n1" {
		t.Fatalf("asked %+v", a)
	}
	// The whole path from a fixed wallet root: a regression vector.
	if tag := mustDNSKEY(t, k, "example.com", 3600).KeyTag(); tag != vecDeriveTag {
		t.Fatalf("key tag %d, want %d", tag, vecDeriveTag)
	}

	// The same name gives the same key; every other name another.
	again, _ := Derive(ctx, w, "bdns", "example.com", KSK, 1)
	if mustDNSKEY(t, again, "example.com", 0).PublicKey != mustDNSKEY(t, k, "example.com", 0).PublicKey {
		t.Fatal("not deterministic")
	}
	seen := map[string]string{}
	for _, c := range []struct {
		w    *hmacWallet
		ctx  string
		role Role
		gen  uint64
	}{
		{w, "example.com", KSK, 1}, {w, "example.com", ZSK, 1}, {w, "example.com", KSK, 2}, {w, "example.org", KSK, 1},
		{w, "", KSK, 1}, {newWallet(t, 2), "example.com", KSK, 1},
	} {
		k, err := Derive(ctx, c.w, "bdns", c.ctx, c.role, c.gen)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%p %s %s %d", c.w, c.ctx, c.role, c.gen)
		pub := mustDNSKEY(t, k, "example.com", 0).PublicKey
		if was, ok := seen[pub]; ok {
			t.Fatalf("%s and %s give one key", was, name)
		}
		seen[pub] = name
	}
	if _, err := Derive(ctx, w, "bdns", "example.com", KSK, 0); !errors.Is(err, ErrName) {
		t.Fatalf("generation 0: %v", err)
	}
}

// vecDeriveTag is the KSK of context example.com, generation 1, from the
// wallet whose root key is 32 bytes of 01.
const vecDeriveTag = 27176

func mustDNSKEY(t *testing.T, k *Key, zone string, ttl uint32) *dns.DNSKEY {
	t.Helper()
	rr, err := k.DNSKEY(zone, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func mustRDATA(t *testing.T, k *Key) []byte {
	t.Helper()
	b, err := k.RDATA()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// FromHMAC refuses what Message refuses, and a Key not made here does
// nothing: no record, no signature, no public key.
func TestInvalidKey(t *testing.T) {
	for _, c := range []struct {
		role Role
		gen  uint64
	}{{"csk", 1}, {"", 1}, {KSK, 0}, {ZSK, 1 << 32}} {
		if _, err := FromHMAC(vecMAC(), c.role, c.gen); !errors.Is(err, ErrName) {
			t.Errorf("FromHMAC(%q, %d): %v, want ErrName", c.role, c.gen, err)
		}
	}
	for _, k := range []*Key{nil, {}, {role: KSK, gen: 1}} {
		if _, err := k.DNSKEY("example.com", 0); !errors.Is(err, ErrKey) {
			t.Errorf("DNSKEY of %#v: %v", k, err)
		}
		if _, err := k.RDATA(); !errors.Is(err, ErrKey) {
			t.Errorf("RDATA of %#v: %v", k, err)
		}
		digest := sha512.Sum384(nil)
		if _, err := k.Sign(rand.Reader, digest[:], crypto.SHA384); !errors.Is(err, ErrKey) {
			t.Errorf("Sign of %#v: %v", k, err)
		}
		if k.Public() != nil {
			t.Errorf("Public of %#v", k)
		}
	}
}

// Public is a copy: changing it changes neither the key nor its records.
func TestPublicIsACopy(t *testing.T) {
	k, err := FromHMAC(vecMAC(), KSK, 1)
	if err != nil {
		t.Fatal(err)
	}
	if k.Role() != KSK || k.Generation() != 1 {
		t.Fatalf("%s %d", k.Role(), k.Generation())
	}
	pub := k.Public().(*ecdsa.PublicKey)
	pub.X.SetInt64(1)                                                        //nolint:staticcheck // the deprecated field is the one a caller could change
	if got := k.Public().(*ecdsa.PublicKey); got.X.Cmp(big.NewInt(1)) == 0 { //nolint:staticcheck // as above
		t.Fatal("Public shares the key's point")
	}
	if mustDNSKEY(t, k, "example.com", 0).PublicKey != vecPublic {
		t.Fatal("the DNSKEY changed")
	}
}

// NewDNSKEY takes a P-384 point and nothing else, and gives what the key
// itself gives.
func TestNewDNSKEY(t *testing.T) {
	k, err := FromHMAC(vecMAC(), KSK, 1)
	if err != nil {
		t.Fatal(err)
	}
	pub := PublicBytes(k.Public().(*ecdsa.PublicKey))
	rr, err := NewDNSKEY("example.com", 3600, KSK, pub)
	if err != nil || rr.String() != mustDNSKEY(t, k, "example.com", 3600).String() {
		t.Fatalf("%v %v", rr, err)
	}
	bad := bytes.Clone(pub)
	bad[95] ^= 1
	for _, p := range [][]byte{nil, pub[:95], append(bytes.Clone(pub), 0), bad, make([]byte, 96)} {
		if _, err := NewDNSKEY("example.com", 0, KSK, p); !errors.Is(err, ErrPublic) {
			t.Errorf("%x: %v", p, err)
		}
	}
	if _, err := NewDNSKEY("example.com", 0, "csk", pub); !errors.Is(err, ErrName) {
		t.Errorf("role csk: %v", err)
	}
}
