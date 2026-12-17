package zonesign

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

const domain = "example.com"

var now = time.Unix(1_800_000_000, 0)

// testKey is a key made from a fixed HMAC, as a wallet would give one.
func testKey(t *testing.T, mac byte, role dnskey.Role, gen uint64) Key {
	t.Helper()
	k, err := dnskey.FromHMAC([32]byte{mac}, role, gen)
	if err != nil {
		t.Fatal(err)
	}
	rr, err := k.DNSKEY(domain, 3600)
	if err != nil {
		t.Fatal(err)
	}
	return Key{DNSKEY: rr, Signer: k}
}

func leaf(t *testing.T, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, ttl, typ, records, domain)
	if err != nil {
		t.Fatalf("%s %s: %v", name, typ, err)
	}
	return l
}

// answer is a signed origin's answer: apex records, a wildcard, a cut with
// glue and a DS, and a cut that carries a member rule.
func answer(t *testing.T) []*zonerec.Leaf {
	t.Helper()
	rule, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{key33(2)}}).Leaf(zonerec.Name{"www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ls := []*zonerec.Leaf{
		leaf(t, "@", "3600", "NS", "ns1.example.net.", "ns1"),
		leaf(t, "@", "300", "A", "192.0.2.1"),
		leaf(t, "@", "300", "MX", "10 mail"),
		leaf(t, "@", "300", "TXT", `"v=spf1 -all"`),
		leaf(t, "ns1", "300", "A", "192.0.2.53"),
		leaf(t, "mail", "300", "AAAA", "2001:db8::25"),
		leaf(t, "*.wild", "60", "TXT", `"any"`),
		leaf(t, "_443._tcp.api", "300", "TLSA", "3 1 1 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
		leaf(t, "sub", "3600", "NS", "ns.sub"),
		leaf(t, "ns.sub", "3600", "A", "192.0.2.80"),
		leaf(t, "sub", "3600", "DS", "12345 14 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
		leaf(t, "www", "300", "NS", "ns1.example.net."),
		leaf(t, "www", "300", "DS", "54321 14 2 2102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
		rule,
	}
	zonerec.SortLeaves(ls)
	if err := zonerec.CheckSignedAnswer(ls); err != nil {
		t.Fatal(err)
	}
	return ls
}

func key33(b byte) []byte {
	k := make([]byte, 33)
	k[0] = 2
	k[32] = b
	return k
}

func soa(t *testing.T) zonerec.SOA {
	t.Helper()
	m, err := Absolute("ns1.example.com")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := Absolute("hostmaster.example.com")
	return zonerec.SOA{MName: m, RName: r, Refresh: 3600, Retry: 600, Expire: 2419200, Minimum: 300, TTL: 3600}
}

// zone is the answer signed by the ZSK, the DNSKEY set by the KSK.
func zone(t *testing.T, ls []*zonerec.Leaf, ksk, zsk Key, more ...*dns.DNSKEY) *Zone {
	t.Helper()
	kept, ruled, skipped := render.Written(ls, domain)
	if len(skipped) > 0 {
		t.Fatalf("left out: %v", skipped)
	}
	return &Zone{Domain: domain, Leaves: kept, Ruled: ruled, Serial: 7, SOA: soa(t),
		DNSKEYs: append([]*dns.DNSKEY{ksk.DNSKEY, zsk.DNSKEY}, more...), ZSK: zsk, KSKs: []Key{ksk},
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(56 * 24 * time.Hour).Unix()), Now: now}
}

func rdatas(t *testing.T, keys []*dns.DNSKEY) [][]byte {
	t.Helper()
	var out [][]byte
	for _, k := range keys {
		b, err := RDATA(k)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	sortBytes(out)
	return out
}

// validate checks the object against the state's keys (zonerec) and as a
// resolver would, apart from the signer (dnssectest), trusting the KSK's DS.
func validate(t *testing.T, z *Zone, s *zonerec.Sigs, at time.Time) error {
	t.Helper()
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	keys := rdatas(t, z.DNSKEYs)
	o := &zonerec.Origin{}
	o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: sha256.Sum256(raw), SigSize: uint64(len(raw))})
	if _, err := o.CheckSigs(raw); err != nil {
		t.Fatalf("CheckSigs: %v", err)
	}
	rrs, err := dnssectest.Zone(domain, z.Leaves, s, keys)
	if err != nil {
		t.Fatal(err)
	}
	var ds []*dns.DS
	for _, k := range z.DNSKEYs {
		if k.Flags == 257 {
			ds = append(ds, k.ToDS(dns.SHA256))
		}
	}
	return dnssectest.Validate(rrs, rrs, domain, ds, at)
}

// The whole zone signs and validates: every set it is authoritative for
// verifies under the DNSKEY set, the DNSKEY set under the KSK the DS
// names, the NSEC chain is complete, and the delegations' NS and glue are
// not signed.
func TestSignValidates(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	z := zone(t, answer(t), ksk, zsk)
	s, err := Sign(z)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, z, s, now); err != nil {
		t.Fatal(err)
	}
	// What is signed, and what is not.
	signed := map[string]bool{}
	for _, x := range s.Sets {
		signed[x.Name.String()+" "+dns.TypeToString[x.Type]] = true
	}
	for _, want := range []string{"@ SOA", "@ DNSKEY", "@ NS", "@ A", "@ MX", "ns1 A", "*.wild TXT", "sub DS", "www DS", "_443._tcp.api TLSA"} {
		if !signed[want] {
			t.Errorf("%s not signed", want)
		}
	}
	for _, not := range []string{"sub NS", "ns.sub A", "www NS", "www TYPE65534"} {
		if signed[not] {
			t.Errorf("%s signed", not)
		}
	}
	// @, *.wild, _443._tcp.api, mail, ns1, sub, www: no glue, no name
	// that only stands above another.
	if len(s.Denial) != 7 {
		t.Fatalf("%d NSEC names", len(s.Denial))
	}
	// The DNSKEY set by the KSK alone, every other set by the ZSK.
	for _, x := range s.Sets {
		want := zsk.DNSKEY.KeyTag()
		if x.Type == dns.TypeDNSKEY {
			want = ksk.DNSKEY.KeyTag()
		}
		if len(x.RRSIGs) != 1 || zonerec.RRSIGKeyTag(x.RRSIGs[0]) != want {
			t.Fatalf("%s %d: signed by %v", x.Name, x.Type, x.RRSIGs)
		}
	}
	// Past its expiration it no longer validates; a tampered RRSIG does
	// not either.
	if err := validate(t, z, s, now.Add(57*24*time.Hour)); err == nil {
		t.Fatal("valid after the expiration")
	}
	s.Sets[2].RRSIGs[0][len(s.Sets[2].RRSIGs[0])-1] ^= 1
	if err := validate(t, z, s, now); err == nil {
		t.Fatal("a tampered RRSIG validates")
	}
}

// A member rule off a cut is refused: its name's records are made at the
// renderer and cannot be signed ahead.
func TestMemberRuleOffCut(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	rule, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{key33(2)}}).Leaf(zonerec.Name{"shop"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ls := append(answer(t), rule)
	zonerec.SortLeaves(ls)
	if _, err := Sign(zone(t, ls, ksk, zsk)); !errors.Is(err, ErrMemberRule) {
		t.Fatalf("%v", err)
	}
}

// The binding of a cut's name, _bweb.<cut> TXT, passes the signed C5 (rule
// 7) and is the child zone's: neither the renderer's Written nor Sign
// gives it a set in the parent, and the zone validates. Another TXT below
// the cut is refused.
func TestCutBinding(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	binding := leaf(t, "_bweb.www", "300", "TXT", `"v=bweb1 site=`+strings.Repeat("b3", 32)+`"`)
	ls := append(answer(t), binding)
	zonerec.SortLeaves(ls)
	if err := zonerec.CheckSignedAnswer(ls); err != nil {
		t.Fatal(err)
	}
	z := zone(t, ls, ksk, zsk)
	for _, l := range z.Leaves {
		if l.Name.String() == "_bweb.www" {
			t.Fatal("Written keeps the binding below the cut")
		}
	}
	// Sign skips it too when it is given it.
	direct := zone(t, answer(t), ksk, zsk)
	direct.Leaves = append(append([]*zonerec.Leaf{}, direct.Leaves...), binding)
	zonerec.SortLeaves(direct.Leaves)
	for _, z := range []*Zone{z, direct} {
		s, err := Sign(z)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range s.Sets {
			if x.Name.String() == "_bweb.www" {
				t.Fatal("the binding below the cut is signed")
			}
		}
		for _, d := range s.Denial {
			if d.Name.String() == "_bweb.www" {
				t.Fatal("the binding below the cut has an NSEC")
			}
		}
	}
	if err := validate(t, z, mustSign(t, z), now); err != nil {
		t.Fatal(err)
	}
	direct.Leaves = append(direct.Leaves, leaf(t, "x.www", "300", "TXT", `"x"`))
	zonerec.SortLeaves(direct.Leaves)
	if _, err := Sign(direct); !errors.Is(err, ErrZone) {
		t.Fatalf("%v", err)
	}
}

// A cut's keys (spec C5 rule 8), a DNSKEY leaf at the cut's own name, are
// the child zone's: Written leaves them out and Sign, given them, skips
// them, so the parent signs no DNSKEY at the cut and its NSEC there names
// NS and DS alone.
func TestCutKeys(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	other := testKey(t, 3, dnskey.ZSK, 1)
	keys := leaf(t, "www", "3600", "DNSKEY", fmt.Sprintf("256 3 14 %s", other.DNSKEY.PublicKey))
	ls := append(answer(t), keys)
	zonerec.SortLeaves(ls)
	if err := zonerec.CheckSignedAnswer(ls); err != nil {
		t.Fatal(err)
	}
	z := zone(t, ls, ksk, zsk)
	for _, l := range z.Leaves {
		if l.Type == zonerec.TypeDNSKEY {
			t.Fatal("Written keeps the cut's keys")
		}
	}
	direct := zone(t, answer(t), ksk, zsk)
	direct.Leaves = append(append([]*zonerec.Leaf{}, direct.Leaves...), keys)
	zonerec.SortLeaves(direct.Leaves)
	for _, z := range []*Zone{z, direct} {
		s := mustSign(t, z)
		for _, x := range s.Sets {
			if x.Name.String() == "www" && x.Type == zonerec.TypeDNSKEY {
				t.Fatal("the cut's keys are signed")
			}
		}
		for _, d := range s.Denial {
			if d.Name.String() != "www" {
				continue
			}
			h := dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Rdlength: uint16(len(d.NSEC))} //nolint:gosec // short
			rr, _, err := dns.UnpackRRWithHeader(h, d.NSEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			if nsec := rr.(*dns.NSEC); fmt.Sprint(nsec.TypeBitMap) != fmt.Sprint([]uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC}) {
				t.Fatalf("the NSEC at the cut: %s", nsec)
			}
		}
	}
	if err := validate(t, z, mustSign(t, z), now); err != nil {
		t.Fatal(err)
	}
}

func mustSign(t *testing.T, z *Zone) *zonerec.Sigs {
	t.Helper()
	s, err := Sign(z)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Without the KSK, the DNSKEY set's signature is carried from an earlier
// object while the set is the same and the signature is valid; a changed
// set, or a lapsed signature, needs the KSK.
func TestCarriedDNSKEYSignature(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	ls := answer(t)
	first, err := Sign(zone(t, ls, ksk, zsk))
	if err != nil {
		t.Fatal(err)
	}
	carried, ttl := DNSKEYSet(first)
	if len(carried) != 1 || ttl != 3600 {
		t.Fatalf("%d signatures, TTL %d", len(carried), ttl)
	}

	again := zone(t, ls, ksk, zsk)
	again.KSKs, again.Carried, again.Serial = nil, carried, 8
	again.Now = now.Add(24 * time.Hour)
	s, err := Sign(again)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, again, s, again.Now); err != nil {
		t.Fatal(err)
	}

	// Another ZSK in the set: the carried signature is over another set.
	next := testKey(t, 3, dnskey.ZSK, 2)
	changed := zone(t, ls, ksk, zsk, next.DNSKEY)
	changed.KSKs, changed.Carried = nil, carried
	if _, err := Sign(changed); !errors.Is(err, ErrCarried) {
		t.Fatalf("%v", err)
	}
	// Past the signature's expiration.
	late := zone(t, ls, ksk, zsk)
	late.KSKs, late.Carried, late.Now = nil, carried, now.Add(60*24*time.Hour)
	if _, err := Sign(late); !errors.Is(err, ErrCarried) {
		t.Fatalf("%v", err)
	}
	// Nothing to sign the DNSKEY set with at all.
	none := zone(t, ls, ksk, zsk)
	none.KSKs = nil
	if _, err := Sign(none); !errors.Is(err, ErrKeys) {
		t.Fatalf("%v", err)
	}
}

// A key not in the DNSKEY set, or a KSK without flags 257, signs nothing.
func TestKeysRefused(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	other := testKey(t, 9, dnskey.ZSK, 1)
	z := zone(t, answer(t), ksk, zsk)
	z.ZSK = other
	if _, err := Sign(z); !errors.Is(err, ErrKeys) {
		t.Fatalf("%v", err)
	}
	z = zone(t, answer(t), ksk, zsk)
	z.KSKs = []Key{zsk}
	if _, err := Sign(z); !errors.Is(err, ErrKeys) {
		t.Fatalf("%v", err)
	}
}
