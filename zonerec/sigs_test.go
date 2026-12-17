package zonerec

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"io"
	"reflect"
	"sort"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// The signatures object's fixture: example.com, signed with the keys of
// testDNSKEYs (bdns's own derivation from fixed HMACs), over the apex SOA,
// NS and DNSKEY sets and the DS of www, with the two NSEC records of the
// zone. RRSIGs are deterministic (RFC 6979), so the vectors are fixed.

const (
	sigsZone       = "example.com."
	sigsInception  = 1798761600 // 2027-01-01
	sigsExpiration = 1801440000 // 2027-02-01
)

func testKey(t testing.TB, role dnskey.Role, b byte) *dnskey.Key {
	var mac [32]byte
	for i := range mac {
		mac[i] = b + byte(i)
	}
	k, err := dnskey.FromHMAC(mac, role, 1)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rfc6979 signs deterministically: crypto/ecdsa does when no randomness is
// given, and miekg/dns passes its own.
type rfc6979 struct{ k *dnskey.Key }

func (s rfc6979) Public() crypto.PublicKey { return s.k.Public() }
func (s rfc6979) Sign(_ io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.k.Sign(nil, d, o)
}

func mustRR(t testing.TB, s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// rdata is an RR's RDATA, uncompressed.
func rdata(t testing.TB, rr dns.RR) []byte {
	buf := make([]byte, dns.Len(rr)+64)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{}, buf[off-int(rr.Header().Rdlength):off]...)
}

func sign(t testing.TB, k *dnskey.Key, rrset []dns.RR) *dns.RRSIG {
	key, err := k.DNSKEY(sigsZone, 3600)
	if err != nil {
		t.Fatal(err)
	}
	sig := &dns.RRSIG{
		Hdr:       dns.RR_Header{Name: rrset[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrset[0].Header().Ttl},
		Algorithm: dns.ECDSAP384SHA384, KeyTag: key.KeyTag(), SignerName: sigsZone,
		Inception: sigsInception, Expiration: sigsExpiration,
	}
	if err := sig.Sign(rfc6979{k}, rrset); err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(key, rrset); err != nil {
		t.Fatalf("an RRSIG made here does not verify: %v", err)
	}
	return sig
}

func rrsigs(t testing.TB, rrset []dns.RR, keys ...*dnskey.Key) [][]byte {
	var out [][]byte
	for _, k := range keys {
		out = append(out, rdata(t, sign(t, k, rrset)))
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// testSigs is the fixture's object for an origin of serial, the covered
// record set state being at seq 0.
func testSigs(t testing.TB, serial uint32) *Sigs {
	ksk, zsk := testKey(t, dnskey.KSK, 0), testKey(t, dnskey.ZSK, 0x20)
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: sigsZone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns: "ns1.example.net.", Mbox: "hostmaster.example.com.", Serial: serial,
		Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300}
	var keys []dns.RR
	for _, k := range []*dnskey.Key{ksk, zsk} {
		r, err := k.DNSKEY(sigsZone, 3600)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, r)
	}
	ns := mustRR(t, "example.com. 3600 IN NS ns1.example.net.")
	ds := mustRR(t, "www.example.com. 300 IN DS 64662 14 2 "+string(bytes.Repeat([]byte("5a"), 32)))
	nsecApex := mustRR(t, "example.com. 300 IN NSEC www.example.com. NS SOA RRSIG NSEC DNSKEY")
	nsecWWW := mustRR(t, "www.example.com. 300 IN NSEC example.com. NS DS RRSIG NSEC")
	return &Sigs{
		Serial: serial,
		SOA: SOA{MName: Name{"ns1", "example", "net"}, RName: Name{"hostmaster", "example", "com"},
			Refresh: 7200, Retry: 900, Expire: 1209600, Minimum: 300, TTL: 3600},
		Sets: []SignedSet{
			{Type: TypeNS, RRSIGs: rrsigs(t, []dns.RR{ns}, zsk)},
			{Type: TypeSOA, RRSIGs: rrsigs(t, []dns.RR{soa}, zsk)},
			{Type: TypeDNSKEY, RRSIGs: rrsigs(t, keys, ksk, zsk)},
			{Name: Name{"www"}, Type: TypeDS, RRSIGs: rrsigs(t, []dns.RR{ds}, zsk)},
		},
		Denial: []Denial{
			{NSEC: rdata(t, nsecApex), RRSIGs: rrsigs(t, []dns.RR{nsecApex}, zsk)},
			{Name: Name{"www"}, NSEC: rdata(t, nsecWWW), RRSIGs: rrsigs(t, []dns.RR{nsecWWW}, zsk)},
		},
	}
}

// sigsOrigin is a signed origin state whose keys 20 and 21 commit to the
// fixture's object, with its own leaves and the object's bytes.
func sigsOrigin(t testing.TB) (*Origin, []byte, *Sigs, []byte) {
	o, _ := origin(t)
	s := testSigs(t, o.Serial)
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	o.SetDNSSEC(&DNSSEC{DNSKEYs: testDNSKEYs(t), Sigs: sha256.Sum256(raw), SigSize: uint64(len(raw)), CoversTxid: h32(0x52)})
	leaves, err := o.Commit(cutLeaves(t))
	if err != nil {
		t.Fatal(err)
	}
	return o, leaves, s, raw
}

func TestSigsRoundTrip(t *testing.T) {
	o, _, s, raw := sigsOrigin(t)
	got, err := DecodeSigs(raw)
	if err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("signatures object: %v\n got %+v\nwant %+v", err, got, s)
	}
	if c, err := o.CheckSigs(raw); err != nil || !reflect.DeepEqual(c, s) {
		t.Fatalf("the object does not hold to its state: %v", err)
	}
	// Keys above 4 are kept and ignored.
	s.Extra = cbor.Map{{Key: uint64(9), Val: "kept"}}
	more, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeSigs(more); err != nil || !reflect.DeepEqual(got, s) {
		t.Fatalf("an extra key: %v", err)
	}
	// Every RRSIG is RFC 4034 RDATA a DNS library reads back as packed.
	for _, x := range s.Sets {
		for _, r := range x.RRSIGs {
			sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: sigsZone, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Rdlength: uint16(len(r))}}
			if _, _, err := dns.UnpackRRWithHeader(sig.Hdr, r, 0); err != nil {
				t.Fatalf("an RRSIG that does not unpack: %v", err)
			}
		}
	}
}

// The key tag is RFC 4034 appendix B's, as a DNS library computes it.
func TestKeyTag(t *testing.T) {
	for _, k := range []*dnskey.Key{testKey(t, dnskey.KSK, 0), testKey(t, dnskey.ZSK, 0x20), testKey(t, dnskey.ZSK, 0x77)} {
		r, err := k.RDATA()
		if err != nil {
			t.Fatal(err)
		}
		d, _ := k.DNSKEY(sigsZone, 0)
		if KeyTag(r) != d.KeyTag() {
			t.Fatalf("key tag %d, want %d", KeyTag(r), d.KeyTag())
		}
	}
}

// rawSigs writes s with no check, and changes the map first.
func rawSigs(t testing.TB, s *Sigs, change func(cbor.Map)) []byte {
	m := s.fields()
	if change != nil {
		change(m)
	}
	out, err := record.Encode(m, nil, 2*MaxSigSize)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func clone(t testing.TB, s *Sigs) *Sigs {
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c, err := DecodeSigs(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Each rule refuses with its label, for the first rule broken.
func TestSigsRefusals(t *testing.T) {
	o, _, base, _ := sigsOrigin(t)
	nsec := base.Denial[0].NSEC
	sig := base.Sets[0].RRSIGs[0] // over NS
	withSig := func(f func(b []byte) []byte) []byte { return f(append([]byte{}, sig...)) }
	signer := 18 + len("\x07example\x03com\x00")
	setVal := func(i int, v cbor.Value) func(cbor.Map) {
		return func(m cbor.Map) { m[SKSets].Val.([]cbor.Value)[0].([]cbor.Value)[i] = v }
	}
	cases := []struct {
		name   string
		change func(*Sigs)
		raw    func(cbor.Map)
		want   string
	}{
		{"magic", nil, func(m cbor.Map) { m[0].Val = []byte("bdl\x01") }, "magic"},
		{"no serial", nil, func(m cbor.Map) { m[SKSerial].Key = uint64(30) }, "missing"},
		{"serial 0", func(s *Sigs) { s.Serial = 0 }, nil, "range"},
		{"serial over 32 bits", nil, func(m cbor.Map) { m[SKSerial].Val = uint64(1 << 32) }, "range"},
		{"serial as text", nil, func(m cbor.Map) { m[SKSerial].Val = "1" }, "type"},
		{"soa of six", nil, func(m cbor.Map) { m[SKSOA].Val = m[SKSOA].Val.([]cbor.Value)[:6] }, "soa"},
		{"soa of eight", nil, func(m cbor.Map) { m[SKSOA].Val = append(m[SKSOA].Val.([]cbor.Value), uint64(1)) }, "soa"},
		{"soa refresh over 32 bits", nil, func(m cbor.Map) { m[SKSOA].Val.([]cbor.Value)[2] = uint64(1 << 32) }, "soa"},
		{"soa ttl as text", nil, func(m cbor.Map) { m[SKSOA].Val.([]cbor.Value)[6] = "1" }, "soa"},
		{"soa mname bad label", func(s *Sigs) { s.SOA.MName = Name{"NS1", "example"} }, nil, "label"},
		{"soa rname wildcard not first", func(s *Sigs) { s.SOA.RName = Name{"a", "*"} }, nil, "name"},
		{"sets not an array", nil, func(m cbor.Map) { m[SKSets].Val = uint64(1) }, "type"},
		{"a set of two", nil, func(m cbor.Map) {
			m[SKSets].Val.([]cbor.Value)[0] = m[SKSets].Val.([]cbor.Value)[0].([]cbor.Value)[:2]
		}, "set"},
		{"a set's name is text", nil, setVal(0, "www"), "type"},
		{"a set's name bad label", func(s *Sigs) { s.Sets[3].Name = Name{"w w"} }, nil, "label"},
		{"a set's name over 200 bytes", func(s *Sigs) {
			s.Sets[3].Name = Name{string(bytes.Repeat([]byte("a"), 63)), string(bytes.Repeat([]byte("b"), 63)), string(bytes.Repeat([]byte("c"), 63)), "dddddddd"}
		}, nil, "name"},
		{"type 0", nil, setVal(1, uint64(0)), "set"},
		{"type 65536", nil, setVal(1, uint64(65536)), "set"},
		{"type RRSIG", func(s *Sigs) { s.Sets[3].Type = TypeRRSIG }, nil, "set"},
		{"type NSEC", func(s *Sigs) { s.Sets[3].Type = TypeNSEC }, nil, "set"},
		{"sets out of order", func(s *Sigs) { s.Sets[0], s.Sets[3] = s.Sets[3], s.Sets[0] }, nil, "order"},
		{"types out of order", func(s *Sigs) { s.Sets[0], s.Sets[1] = s.Sets[1], s.Sets[0] }, nil, "order"},
		{"a set twice", func(s *Sigs) { s.Sets = append([]SignedSet{s.Sets[0]}, s.Sets...) }, nil, "duplicate"},
		{"no RRSIG", func(s *Sigs) { s.Sets[0].RRSIGs = nil }, nil, "rrsig"},
		{"five RRSIGs", func(s *Sigs) {
			for i := range 4 {
				r := append([]byte{}, sig...)
				r[len(r)-1] ^= byte(i + 1)
				s.Sets[0].RRSIGs = append(s.Sets[0].RRSIGs, r)
			}
			sort.Slice(s.Sets[0].RRSIGs, func(i, j int) bool { return bytes.Compare(s.Sets[0].RRSIGs[i], s.Sets[0].RRSIGs[j]) < 0 })
		}, nil, "rrsig"},
		{"RRSIGs not ascending", func(s *Sigs) { r := s.Sets[2].RRSIGs; r[0], r[1] = r[1], r[0] }, nil, "rrsig"},
		{"an RRSIG twice", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{sig, sig} }, nil, "rrsig"},
		{"an RRSIG is text", nil, setVal(2, []cbor.Value{"x"}), "rrsig"},
		{"an RRSIG over another type", func(s *Sigs) { s.Sets[1].RRSIGs = [][]byte{sig} }, nil, "rrsig"},
		{"algorithm 13 (P-256)", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{withSig(func(b []byte) []byte { b[2] = 13; return b })} }, nil, "rrsig"},
		{"algorithm 15 (Ed25519)", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{withSig(func(b []byte) []byte { b[2] = 15; return b })} }, nil, "rrsig"},
		{"a signature of 95 bytes", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{sig[:len(sig)-1]} }, nil, "rrsig"},
		{"a signature of 97 bytes", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{append(append([]byte{}, sig...), 0)} }, nil, "rrsig"},
		{"a compressed signer's name", func(s *Sigs) {
			s.Sets[0].RRSIGs = [][]byte{withSig(func(b []byte) []byte { return append(append(b[:18:18], 0xc0, 0x0c), b[signer:]...) })}
		}, nil, "rrsig"},
		{"a short RRSIG", func(s *Sigs) { s.Sets[0].RRSIGs = [][]byte{sig[:20]} }, nil, "rrsig"},
		{"denial not an array", nil, func(m cbor.Map) { m[SKDenial].Val = []byte{1} }, "type"},
		{"a denial entry of two", nil, func(m cbor.Map) {
			m[SKDenial].Val.([]cbor.Value)[0] = m[SKDenial].Val.([]cbor.Value)[0].([]cbor.Value)[:2]
		}, "nsec"},
		{"NSEC RDATA is text", nil, func(m cbor.Map) { m[SKDenial].Val.([]cbor.Value)[0].([]cbor.Value)[1] = "x" }, "nsec"},
		{"a denial name bad label", func(s *Sigs) { s.Denial[1].Name = Name{"WWW"} }, nil, "label"},
		{"NSEC with no bitmap", func(s *Sigs) { s.Denial[0].NSEC = nsec[:len("\x03www\x07example\x03com\x00")] }, nil, "nsec"},
		{"NSEC with a compressed name", func(s *Sigs) { s.Denial[0].NSEC = []byte{0xc0, 0x0c, 0, 1, 0x40} }, nil, "nsec"},
		{"NSEC with an unended name", func(s *Sigs) { s.Denial[0].NSEC = []byte{3, 'w', 'w', 'w'} }, nil, "nsec"},
		{"NSEC window of 0 bytes", func(s *Sigs) { s.Denial[0].NSEC = []byte{0, 0, 0} }, nil, "nsec"},
		{"NSEC window of 33 bytes", func(s *Sigs) { s.Denial[0].NSEC = append([]byte{0, 0, 33}, bytes.Repeat([]byte{1}, 33)...) }, nil, "nsec"},
		{"NSEC window cut short", func(s *Sigs) { s.Denial[0].NSEC = []byte{0, 0, 2, 0x40} }, nil, "nsec"},
		{"NSEC window ends in zero", func(s *Sigs) { s.Denial[0].NSEC = []byte{0, 0, 2, 0x40, 0} }, nil, "nsec"},
		{"NSEC windows out of order", func(s *Sigs) { s.Denial[0].NSEC = []byte{0, 1, 1, 0x40, 0, 1, 0x40} }, nil, "nsec"},
		{"NSEC window head cut", func(s *Sigs) { s.Denial[0].NSEC = []byte{0, 0, 1, 0x40, 1} }, nil, "nsec"},
		{"an NSEC's RRSIG over NS", func(s *Sigs) { s.Denial[0].RRSIGs = [][]byte{sig} }, nil, "rrsig"},
		{"denial out of order", func(s *Sigs) { s.Denial[0], s.Denial[1] = s.Denial[1], s.Denial[0] }, nil, "order"},
		{"denial twice at a name", func(s *Sigs) { s.Denial = append(s.Denial, s.Denial[1]) }, nil, "duplicate"},
	}
	for _, c := range cases {
		s := clone(t, base)
		if c.change != nil {
			c.change(s)
		}
		_, err := DecodeSigs(rawSigs(t, s, c.raw))
		if got := Reason(err); got != c.want {
			t.Errorf("%s: label %q, want %q: %v", c.name, got, c.want, err)
		}
		if c.raw == nil {
			if _, err := s.Encode(); Reason(err) != c.want {
				t.Errorf("%s: Encode writes what DecodeSigs refuses: %v", c.name, err)
			}
		}
	}

	// The bound is checked before anything is decoded.
	if _, err := DecodeSigs(make([]byte, MaxSigSize+1)); Reason(err) != "too-large" {
		t.Errorf("over 16 MiB: %v", err)
	}
	huge := clone(t, base)
	huge.Extra = cbor.Map{{Key: uint64(9), Val: make([]byte, MaxSigSize)}}
	if _, err := huge.Encode(); Reason(err) != "too-large" {
		t.Errorf("Encode over 16 MiB: %v", err)
	}

	// Against the state: its bytes, and the key tags.
	raw, _ := base.Encode()
	plain, _ := origin(t)
	if _, err := plain.CheckSigs(raw); Reason(err) != "signed" {
		t.Errorf("an unsigned state: %v", err)
	}
	if _, err := o.CheckSigs(append(append([]byte{}, raw...), 0)); Reason(err) != "mismatch" {
		t.Errorf("a byte more: %v", err)
	}
	other := append([]byte{}, raw...)
	other[len(other)-1] ^= 1
	if _, err := o.CheckSigs(other); Reason(err) != "mismatch" {
		t.Errorf("other bytes: %v", err)
	}
	for _, where := range []string{"set", "denial"} {
		s := clone(t, base)
		r := s.Sets[0].RRSIGs
		if where == "denial" {
			r = s.Denial[1].RRSIGs
		}
		r[0][16] ^= 0xff
		raw, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		so := *o
		d := *o.DNSSEC
		d.Sigs, d.SigSize = sha256.Sum256(raw), uint64(len(raw))
		so.DNSSEC = &d
		if _, err := so.CheckSigs(raw); Reason(err) != "key-tag" {
			t.Errorf("a %s's RRSIG of another key: %v", where, err)
		}
		// A malformed object under the state's hash is the decoder's label.
		bad := rawSigs(t, s, func(m cbor.Map) { m[SKSerial].Val = uint64(0) })
		d.Sigs, d.SigSize = sha256.Sum256(bad), uint64(len(bad))
		if _, err := so.CheckSigs(bad); Reason(err) != "range" {
			t.Errorf("a malformed object: %v", err)
		}
	}
}

// An origin's pieces carry up to 16 MiB in 128 pieces: the signatures
// object's bound, a record set's leaves object's, beside the origin's
// leaves object's 1 MiB. A record set's bound is unchanged.
func TestSigsPieces(t *testing.T) {
	o, _ := origin(t)
	st := &State{Chain: ChainOrigin, Origin: o}
	big := make([]byte, MaxSigSize)
	ps := CutSigs(st, o.Owner, big)
	if len(ps) != MaxSigPieces || MaxSigPieces != 128 || MaxSigSize != 16777216 {
		t.Fatalf("%d pieces", len(ps))
	}
	for _, i := range []int{0, 127} {
		raw, err := ps[i].Encode()
		if err != nil {
			t.Fatalf("piece %d: %v", i, err)
		}
		p, err := DecodePiece(raw)
		if err != nil || p.Size != MaxSigSize || p.Data != sha256.Sum256(big) {
			t.Fatalf("piece %d: %v", i, err)
		}
	}
	over := CutSigs(st, o.Owner, make([]byte, MaxSigSize+1))
	// Over the bound, key 6 is out of range, as for a record set's object.
	if _, err := over[128].Encode(); Reason(err) != "range" {
		t.Fatalf("an origin's object over 16 MiB: %v", err)
	}
	if _, err := over[0].Encode(); Reason(err) != "range" {
		t.Fatalf("an origin's object over 16 MiB, piece 0: %v", err)
	}
	// The fixture's object, cut, joins to the state's keys 20 and 21.
	so, _, _, raw := sigsOrigin(t)
	sst := &State{Chain: ChainOrigin, Origin: so}
	var joined []byte
	for _, p := range CutSigs(sst, so.Owner, raw) {
		if p.Data != so.DNSSEC.Sigs || p.Size != so.DNSSEC.SigSize {
			t.Fatal("a piece does not name the state's signatures object")
		}
		joined = append(joined, p.Bytes...)
	}
	if _, err := so.CheckSigs(joined); err != nil {
		t.Fatal(err)
	}
}
