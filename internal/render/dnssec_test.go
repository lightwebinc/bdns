package render_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/internal/zonesign"
	"github.com/lightwebinc/bdns/zonerec"
)

const sdomain = "example.com"

var snow = time.Unix(1_800_000_000, 0)

func skey(t testing.TB, mac byte, role dnskey.Role) zonesign.Key {
	return skeyAt(t, sdomain, mac, role)
}

func skeyAt(t testing.TB, domain string, mac byte, role dnskey.Role) zonesign.Key {
	t.Helper()
	k, err := dnskey.FromHMAC([32]byte{mac}, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	rr, err := k.DNSKEY(domain, 3600)
	if err != nil {
		t.Fatal(err)
	}
	return zonesign.Key{DNSKEY: rr, Signer: k}
}

func sleaf(t testing.TB, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	return sleafAt(t, sdomain, name, ttl, typ, records...)
}

func sleafAt(t testing.TB, domain, name, ttl, typ string, records ...string) *zonerec.Leaf {
	t.Helper()
	l, err := present.Leaf(name, ttl, typ, records, domain)
	if err != nil {
		t.Fatalf("%s %s: %v", name, typ, err)
	}
	return l
}

// sanswer is what a signed origin answers: apex records, a wildcard, a
// delegation with glue and a DS, and a cut with a member rule.
func sanswer(t testing.TB) []*zonerec.Leaf {
	t.Helper()
	k := make([]byte, 33)
	k[0], k[32] = 2, 2
	rule, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{k}}).Leaf(zonerec.Name{"www"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ls := []*zonerec.Leaf{
		sleaf(t, "@", "3600", "NS", "ns1.example.net.", "ns1"),
		sleaf(t, "@", "300", "A", "192.0.2.1"),
		sleaf(t, "ns1", "300", "A", "192.0.2.53"),
		sleaf(t, "*.wild", "60", "TXT", `"any"`),
		sleaf(t, "sub", "3600", "NS", "ns.sub"),
		sleaf(t, "ns.sub", "3600", "A", "192.0.2.80"),
		sleaf(t, "sub", "3600", "DS", "12345 14 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
		sleaf(t, "www", "300", "NS", "ns1.example.net."),
		sleaf(t, "www", "300", "DS", "54321 14 2 2102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
		rule,
	}
	zonerec.SortLeaves(ls)
	return ls
}

// fixture is a signed zone: the leaves written, the state's key 19, the
// signatures object, and the DS of its KSK.
type fixture struct {
	kept []*zonerec.Leaf
	keys [][]byte
	sigs *zonerec.Sigs
	ds   []*dns.DS
	ksk  *dns.DNSKEY
}

func sign(t testing.TB, kept []*zonerec.Leaf, ruled []zonerec.Name) *fixture {
	t.Helper()
	return signAt(t, sdomain, kept, ruled, snow)
}

// signAt signs kept under domain with signatures valid an hour before
// now to 56 days after it.
func signAt(t testing.TB, domain string, kept []*zonerec.Leaf, ruled []zonerec.Name, snow time.Time) *fixture {
	t.Helper()
	ksk, zsk := skeyAt(t, domain, 1, dnskey.KSK), skeyAt(t, domain, 2, dnskey.ZSK)
	m, _ := zonesign.Absolute("ns1.example.net")
	rn, _ := zonesign.Absolute("hostmaster." + domain)
	z := &zonesign.Zone{Domain: domain, Leaves: kept, Ruled: ruled, Serial: 7,
		SOA:     zonerec.SOA{MName: m, RName: rn, Refresh: 3600, Retry: 600, Expire: 2419200, Minimum: 300, TTL: 3600},
		DNSKEYs: []*dns.DNSKEY{ksk.DNSKEY, zsk.DNSKEY}, ZSK: zsk, KSKs: []zonesign.Key{ksk},
		Inception: uint32(snow.Add(-time.Hour).Unix()), Expiration: uint32(snow.Add(56 * 24 * time.Hour).Unix()), Now: snow}
	s, err := zonesign.Sign(z)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{kept: kept, sigs: s, ds: []*dns.DS{ksk.DNSKEY.ToDS(dns.SHA256)}, ksk: ksk.DNSKEY}
	for _, k := range z.DNSKEYs {
		b, err := zonesign.RDATA(k)
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, b)
	}
	sort.Slice(f.keys, func(i, j int) bool { return bytes.Compare(f.keys[i], f.keys[j]) < 0 })
	return f
}

func written(t testing.TB) ([]*zonerec.Leaf, []zonerec.Name) {
	t.Helper()
	kept, ruled, skipped := render.Written(sanswer(t), sdomain)
	if len(skipped) > 0 {
		t.Fatal(skipped)
	}
	return kept, ruled
}

// clone is a deep copy of the object, so a test can change one part.
func clone(t testing.TB, s *zonerec.Sigs) *zonerec.Sigs {
	t.Helper()
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c, err := zonerec.DecodeSigs(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The renderer verifies the publisher's object over what it writes, and
// the master file it writes validates as a resolver would validate it
// from the DS, by a path apart from both (dnssectest).
func TestVerifySigned(t *testing.T) {
	kept, ruled := written(t)
	f := sign(t, kept, ruled)
	signed, err := render.VerifySigned(sdomain, f.keys, f.sigs, kept, 7)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Expires != uint32(snow.Add(56*24*time.Hour).Unix()) {
		t.Fatalf("expires %d", signed.Expires)
	}
	// The operator's SOA is ignored: the object's is written.
	file, _ := render.MasterFile(&render.Zone{Domain: sdomain, Serial: 7, SOA: render.SOAConfig{MName: "other.example.org", Expire: 1}, Leaves: kept, DNSSEC: signed})
	if !strings.Contains(string(file), "@ 3600 IN SOA ns1.example.net. hostmaster.example.com. 7 3600 600 2419200 300") {
		t.Fatalf("the object's SOA is not written:\n%s", file)
	}
	zp := dns.NewZoneParser(bytes.NewReader(file), dns.Fqdn(sdomain), "")
	var rrs []dns.RR
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrs = append(rrs, rr)
	}
	if err := zp.Err(); err != nil {
		t.Fatal(err)
	}
	if err := dnssectest.Validate(rrs, rrs, sdomain, f.ds, snow); err != nil {
		t.Fatalf("the written zone does not validate: %v\n%s", err, file)
	}
	// Same inputs, same bytes.
	again, _ := render.MasterFile(&render.Zone{Domain: sdomain, Serial: 7, Leaves: kept, DNSSEC: signed})
	if !bytes.Equal(file, again) {
		t.Fatal("not the same bytes")
	}
}

// Every way an object can fail to sign what is written is refused as
// ErrDNSSEC, and nothing is rendered of it.
func TestVerifySignedRefuses(t *testing.T) {
	kept, ruled := written(t)
	f := sign(t, kept, ruled)
	index := func(s *zonerec.Sigs, name string, typ uint16) int {
		for i, x := range s.Sets {
			if x.Name.String() == name && x.Type == typ {
				return i
			}
		}
		t.Fatalf("%s %d not signed", name, typ)
		return -1
	}
	other := skey(t, 3, dnskey.ZSK)
	otherRaw, _ := zonesign.RDATA(other.DNSKEY)
	changed := append(append([]*zonerec.Leaf{}, kept...), sleaf(t, "new", "300", "A", "192.0.2.9"))
	zonerec.SortLeaves(changed)
	var fewer []*zonerec.Leaf
	for _, l := range kept {
		if l.Name.String() != "ns1" || l.Type != dns.TypeA {
			fewer = append(fewer, l)
		}
	}
	retimed := append([]*zonerec.Leaf{}, kept...)
	for i, l := range retimed {
		if len(l.Name) == 0 && l.Type == dns.TypeA {
			c := *l
			c.TTL = 301
			retimed[i] = &c
		}
	}
	cases := []struct {
		name   string
		keys   [][]byte
		kept   []*zonerec.Leaf
		serial uint32
		change func(s *zonerec.Sigs)
		want   string
	}{
		{name: "a tampered RRSIG", change: func(s *zonerec.Sigs) {
			r := s.Sets[index(s, "@", dns.TypeA)].RRSIGs[0]
			r[len(r)-1] ^= 1
		}, want: "does not verify"},
		{name: "a tampered DNSKEY set RRSIG", change: func(s *zonerec.Sigs) {
			r := s.Sets[index(s, "@", dns.TypeDNSKEY)].RRSIGs[0]
			r[len(r)-5] ^= 1
		}, want: "does not verify"},
		{name: "a key tag of no key of key 19", keys: [][]byte{f.keys[0], otherRaw}, want: "does not verify"},
		{name: "no SOA set", change: func(s *zonerec.Sigs) {
			i := index(s, "@", dns.TypeSOA)
			s.Sets = append(s.Sets[:i], s.Sets[i+1:]...)
		}, want: "the SOA set is not among"},
		{name: "no DNSKEY set", change: func(s *zonerec.Sigs) {
			i := index(s, "@", dns.TypeDNSKEY)
			s.Sets = append(s.Sets[:i], s.Sets[i+1:]...)
		}, want: "the DNSKEY set is not among"},
		{name: "a set written with no RRSIG", change: func(s *zonerec.Sigs) {
			i := index(s, "ns1", dns.TypeA)
			s.Sets = append(s.Sets[:i], s.Sets[i+1:]...)
		}, want: "has no RRSIG"},
		{name: "another state's answer: a set added", kept: changed, want: "has no RRSIG"},
		{name: "another state's answer: a set gone", kept: fewer, want: "does not render it"},
		{name: "another TTL", kept: retimed, want: "names TTL"},
		{name: "another serial", serial: 8, want: "made for serial 7"},
		{name: "an NSEC record gone", change: func(s *zonerec.Sigs) { s.Denial = s.Denial[1:] }, want: "NSEC records for"},
		{name: "a tampered NSEC RRSIG", change: func(s *zonerec.Sigs) {
			r := s.Denial[0].RRSIGs[0]
			r[len(r)-1] ^= 1
		}, want: "does not verify"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := clone(t, f.sigs)
			if c.change != nil {
				c.change(s)
			}
			keys, kp, serial := f.keys, kept, uint32(7)
			if c.keys != nil {
				keys = c.keys
			}
			if c.kept != nil {
				kp = c.kept
			}
			if c.serial != 0 {
				serial = c.serial
			}
			_, err := render.VerifySigned(sdomain, keys, s, kp, serial)
			if !errors.Is(err, render.ErrDNSSEC) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// The state's form check (zonerec) refuses an RRSIG whose key tag names no
// key of key 19 before the renderer verifies anything.
func TestCheckSigsKeyTag(t *testing.T) {
	kept, ruled := written(t)
	f := sign(t, kept, ruled)
	raw, err := f.sigs.Encode()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := zonesign.RDATA(skey(t, 3, dnskey.KSK).DNSKEY)
	o := &zonerec.Origin{}
	o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: [][]byte{other}, Sigs: sha(raw), SigSize: uint64(len(raw))})
	if _, err := o.CheckSigs(raw); !errors.Is(err, zonerec.ErrKeyTag) {
		t.Fatalf("got %v", err)
	}
}

func sha(b []byte) [32]byte { return sha256.Sum256(b) }

// FuzzVerifySigned: any signatures object that decodes is verified or
// refused as ErrDNSSEC, never a panic, and one that verifies is written.
func FuzzVerifySigned(f *testing.F) {
	kept, ruled := written(f)
	fx := sign(f, kept, ruled)
	raw, err := fx.sigs.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := zonerec.DecodeSigs(raw)
		if err != nil {
			return
		}
		signed, err := render.VerifySigned(sdomain, fx.keys, s, kept, s.Serial)
		if err != nil {
			if !errors.Is(err, render.ErrDNSSEC) {
				t.Fatalf("not ErrDNSSEC: %v", err)
			}
			return
		}
		render.MasterFile(&render.Zone{Domain: sdomain, Serial: s.Serial, Leaves: kept, DNSSEC: signed})
	})
}

// FuzzVerifySignedTamper changes one byte of one RRSIG or NSEC record of a
// good object: what still decodes is refused as ErrDNSSEC or, when the
// byte changed nothing that is checked, verified; never a panic.
func FuzzVerifySignedTamper(f *testing.F) {
	kept, ruled := written(f)
	fx := sign(f, kept, ruled)
	f.Add(uint16(0), uint16(10), byte(1))
	f.Add(uint16(30), uint16(3), byte(0x80))
	f.Fuzz(func(t *testing.T, which, pos uint16, x byte) {
		s := clone(t, fx.sigs)
		var parts [][]byte
		for _, set := range s.Sets {
			parts = append(parts, set.RRSIGs...)
		}
		for _, d := range s.Denial {
			parts = append(parts, d.NSEC)
			parts = append(parts, d.RRSIGs...)
		}
		p := parts[int(which)%len(parts)]
		p[int(pos)%len(p)] ^= x
		if _, err := render.VerifySigned(sdomain, fx.keys, s, kept, 7); err != nil && !errors.Is(err, render.ErrDNSSEC) {
			t.Fatalf("not ErrDNSSEC: %v", err)
		}
	})
}
