package render

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// ErrDNSSEC is a signed origin state whose signatures object does not sign
// what the renderer writes for it (spec section 6.1, "What a renderer
// checks"): the state is marked dnssec and not rendered.
var ErrDNSSEC = errors.New("the signatures do not sign what is rendered")

// Signed is what a signed zone writes beside its records: the SOA its
// signatures object names, and the DNSKEY set, every RRSIG and every NSEC
// record exactly as signed, each a record of the DNS library with its TTL.
type Signed struct {
	// SOA is the object's SOA (spec section 6.1, key 2): the renderer writes
	// it and not its operator's.
	SOA zonerec.SOA
	// Records are the DNSKEY set, then each signed set's RRSIGs in the
	// object's order, then each NSEC record followed by its RRSIGs.
	Records []dns.RR
	// Expires is the earliest expiration of the RRSIGs, seconds since the
	// epoch (RFC 4034 section 3.1.5).
	Expires uint32
}

func dnssecErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrDNSSEC, fmt.Sprintf(format, args...))
}

// setKey names one record set: its name's key prefix (spec section 4),
// then its type.
func setKey(n zonerec.Name, t uint16) string { return string(n.KeyPrefix()) + "\x00" + fmt.Sprint(t) }

// ownerOf is a relative name under domain as an absolute name with its dot.
func ownerOf(n zonerec.Name, domain string) string {
	return dns.Fqdn(strings.Join(append(append([]string{}, n...), domain), "."))
}

// signedSets are the sets a signed zone is authoritative for among the
// leaves written, with their records, and the cuts with their types: a
// delegation's NS and its glue are the child zone's, not signed here; its
// DS is signed (RFC 4035 section 2.2). The SOA and the DNSKEY set are not
// among the leaves: the caller adds them.
func signedSets(kept []*zonerec.Leaf, domain string) (sets map[string][]dns.RR, names map[string]zonerec.Name, types map[string][]uint16, err error) {
	sets, names, types = map[string][]dns.RR{}, map[string]zonerec.Name{}, map[string][]uint16{}
	cuts := map[string]bool{}
	for _, l := range kept {
		if l.Type == zonerec.TypeNS && len(l.Name) > 0 {
			cuts[string(l.Name.KeyPrefix())] = true
		}
	}
	for _, l := range kept {
		at, below := false, false
		for j := len(l.Name) - 1; j >= 0; j-- {
			if cuts[string(l.Name[j:].KeyPrefix())] {
				at, below = j == 0, j > 0
				break
			}
		}
		k := string(l.Name.KeyPrefix())
		switch {
		case at && l.Type == zonerec.TypeNS:
			names[k], types[k] = l.Name, append(types[k], l.Type)
			continue
		case (at || below) && (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA):
			continue // glue
		}
		rrs, err := present.RRs(l, domain)
		if err != nil {
			return nil, nil, nil, err
		}
		sets[setKey(l.Name, l.Type)] = rrs
		names[k], types[k] = l.Name, append(types[k], l.Type)
	}
	return sets, names, types, nil
}

// unpackRR reads RDATA of typ as a record at owner with ttl.
func unpackRR(owner string, typ uint16, ttl uint32, rdata []byte) (dns.RR, error) {
	if len(rdata) > 0xffff {
		return nil, errors.New("RDATA over 65,535 bytes")
	}
	h := dns.RR_Header{Name: owner, Rrtype: typ, Class: dns.ClassINET, Ttl: ttl, Rdlength: uint16(len(rdata))}
	rr, off, err := dns.UnpackRRWithHeader(h, rdata, 0)
	if err != nil {
		return nil, err
	}
	if off != len(rdata) {
		return nil, errors.New("trailing bytes")
	}
	return rr, nil
}

// origTTL is an RRSIG's original TTL from its RDATA (RFC 4034 section
// 3.1), which zonerec.CheckRRSIG passed.
func origTTL(rdata []byte) uint32 {
	return uint32(rdata[4])<<24 | uint32(rdata[5])<<16 | uint32(rdata[6])<<8 | uint32(rdata[7])
}

// verifier verifies RRSIGs under a DNSKEY set.
type verifier struct {
	apex    string
	keys    []*dns.DNSKEY
	expires uint32
}

// verify holds every RRSIG of rrsigs to rrs, a set at owner of the type
// it covers: each is algorithm 14, by the zone's apex, of the set's type,
// labels and TTL, and verifies under a key of the DNSKEY set whose tag it
// names. It returns the RRSIGs as records with the set's TTL.
func (v *verifier) verify(what string, rrsigs [][]byte, rrs []dns.RR) ([]dns.RR, error) {
	owner, ttl, typ := rrs[0].Header().Name, rrs[0].Header().Ttl, rrs[0].Header().Rrtype
	labels := uint8(dns.CountLabel(owner)) //nolint:gosec // at most 127
	if strings.HasPrefix(owner, "*.") {
		labels--
	}
	var out []dns.RR
	for i, raw := range rrsigs {
		rr, err := unpackRR(owner, dns.TypeRRSIG, ttl, raw)
		if err != nil {
			return nil, dnssecErr("%s: RRSIG %d does not read: %v", what, i, err)
		}
		sig := rr.(*dns.RRSIG)
		switch {
		case sig.TypeCovered != typ || sig.Algorithm != dns.ECDSAP384SHA384:
			return nil, dnssecErr("%s: RRSIG %d covers type %d with algorithm %d", what, i, sig.TypeCovered, sig.Algorithm)
		case !strings.EqualFold(sig.SignerName, v.apex):
			return nil, dnssecErr("%s: RRSIG %d is by %s, not the zone's apex", what, i, sig.SignerName)
		case sig.OrigTtl != ttl:
			return nil, dnssecErr("%s: RRSIG %d names TTL %d, and the set is written with %d", what, i, sig.OrigTtl, ttl)
		case sig.Labels != labels:
			return nil, dnssecErr("%s: RRSIG %d names %d labels, the owner has %d", what, i, sig.Labels, labels)
		}
		ok := false
		for _, k := range v.keys {
			if k.KeyTag() == sig.KeyTag && sig.Verify(k, rrs) == nil {
				ok = true
				break
			}
		}
		if !ok {
			return nil, dnssecErr("%s: RRSIG %d (key tag %d) does not verify under a key of the state's DNSKEY set", what, i, sig.KeyTag)
		}
		if v.expires == 0 || sig.Expiration < v.expires {
			v.expires = sig.Expiration
		}
		out = append(out, sig)
	}
	return out, nil
}

// VerifySigned holds a signed origin state's signatures object to what the
// renderer writes for the record set state the origin state covers (spec
// section 6.1, "What a renderer checks"): kept are the leaves written
// (Written's), domain the zone, serial the rendered serial. Every set the
// zone is authoritative for (every set written but a delegation's NS and
// glue, and the SOA and the DNSKEY set) is signed in the object and no
// other; every RRSIG verifies under a key of the state's key 19 over that
// set as written; the object's serial is the rendered one; and the NSEC
// chain runs over exactly the names of those sets and the cuts, each with
// its name's types, each signed. Any failure is an ErrDNSSEC.
//
// keys are the state's DNSKEY RDATA (key 19). Verifying is a function of
// these inputs alone, so its result may be kept for as long as they are
// the same.
func VerifySigned(domain string, keys [][]byte, s *zonerec.Sigs, kept []*zonerec.Leaf, serial uint32) (*Signed, error) {
	if s.Serial != serial {
		return nil, dnssecErr("the signatures object was made for serial %d, and the covered state renders serial %d", s.Serial, serial)
	}
	apex := dns.Fqdn(domain)
	sets, names, types, err := signedSets(kept, domain)
	if err != nil {
		return nil, dnssecErr("%v", err)
	}
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: apex, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: s.SOA.TTL},
		Ns: dns.Fqdn(strings.Join(s.SOA.MName, ".")), Mbox: dns.Fqdn(strings.Join(s.SOA.RName, ".")), Serial: serial,
		Refresh: s.SOA.Refresh, Retry: s.SOA.Retry, Expire: s.SOA.Expire, Minttl: s.SOA.Minimum}
	sets[setKey(nil, dns.TypeSOA)] = []dns.RR{soa}
	apexKey := string(zonerec.Name(nil).KeyPrefix())
	names[apexKey], types[apexKey] = nil, append(types[apexKey], dns.TypeSOA, dns.TypeDNSKEY)

	// The DNSKEY set: key 19, at the TTL its RRSIGs name.
	var keySigs [][]byte
	found := map[string]bool{}
	for _, x := range s.Sets {
		k := setKey(x.Name, x.Type)
		if found[k] {
			return nil, dnssecErr("%s type %d is signed twice", x.Name, x.Type)
		}
		found[k] = true
		if len(x.Name) == 0 && x.Type == dns.TypeDNSKEY {
			keySigs = x.RRSIGs
		}
	}
	switch {
	case !found[setKey(nil, dns.TypeSOA)]:
		return nil, dnssecErr("the SOA set is not among the signed sets")
	case keySigs == nil:
		return nil, dnssecErr("the DNSKEY set is not among the signed sets")
	}
	dnskeyTTL := origTTL(keySigs[0])
	v := &verifier{apex: apex}
	var dnskeys []dns.RR
	for i, raw := range keys {
		rr, err := unpackRR(apex, dns.TypeDNSKEY, dnskeyTTL, raw)
		if err != nil {
			return nil, dnssecErr("DNSKEY %d does not read: %v", i, err)
		}
		v.keys = append(v.keys, rr.(*dns.DNSKEY))
		dnskeys = append(dnskeys, rr)
	}
	sets[setKey(nil, dns.TypeDNSKEY)] = dnskeys

	out := &Signed{SOA: s.SOA, Records: append([]dns.RR{}, dnskeys...)}
	for _, x := range s.Sets {
		k := setKey(x.Name, x.Type)
		rrs := sets[k]
		if rrs == nil {
			return nil, dnssecErr("%s type %d is signed, and the covered state does not render it: the object signs another answer", x.Name, x.Type)
		}
		sigs, err := v.verify(fmt.Sprintf("%s type %d", x.Name, x.Type), x.RRSIGs, rrs)
		if err != nil {
			return nil, err
		}
		out.Records = append(out.Records, sigs...)
	}
	for k := range sets {
		if !found[k] {
			name, typ, _ := strings.Cut(k, "\x00")
			return nil, dnssecErr("a set written has no RRSIG: %s type %s", names[name], typ)
		}
	}

	// The NSEC chain: one NSEC for each name with a signed set and each
	// cut, in canonical order, the last naming the apex.
	order := make([]string, 0, len(names))
	for k := range names {
		order = append(order, k)
	}
	sort.Strings(order)
	if len(s.Denial) != len(order) {
		return nil, dnssecErr("%d NSEC records for %d names", len(s.Denial), len(order))
	}
	for i, x := range s.Denial {
		k := string(x.Name.KeyPrefix())
		if k != order[i] {
			return nil, dnssecErr("the NSEC record of %s is not the zone's name %s", x.Name, names[order[i]])
		}
		owner := ownerOf(x.Name, domain)
		rr, err := unpackRR(owner, dns.TypeNSEC, origTTL(x.RRSIGs[0]), x.NSEC)
		if err != nil {
			return nil, dnssecErr("the NSEC record of %s does not read: %v", x.Name, err)
		}
		nsec := rr.(*dns.NSEC)
		want := append(append([]uint16{}, types[k]...), dns.TypeRRSIG, dns.TypeNSEC)
		sort.Slice(want, func(a, b int) bool { return want[a] < want[b] })
		want = uniq(want)
		next := ownerOf(names[order[(i+1)%len(order)]], domain)
		if !strings.EqualFold(nsec.NextDomain, next) || !equal16(nsec.TypeBitMap, want) {
			return nil, dnssecErr("the NSEC record of %s names %s %v, and the zone has %s %v", x.Name, nsec.NextDomain, nsec.TypeBitMap, next, want)
		}
		sigs, err := v.verify(fmt.Sprintf("the NSEC record of %s", x.Name), x.RRSIGs, []dns.RR{nsec})
		if err != nil {
			return nil, err
		}
		out.Records = append(out.Records, nsec)
		out.Records = append(out.Records, sigs...)
	}
	for _, rr := range out.Records {
		if _, err := signedLine(rr); err != nil {
			return nil, dnssecErr("%s type %d cannot be written: %v", rr.Header().Name, rr.Header().Rrtype, err)
		}
	}
	out.Expires = v.expires
	return out, nil
}

func uniq(t []uint16) []uint16 {
	out := t[:0]
	for i, x := range t {
		if i == 0 || x != t[i-1] {
			out = append(out, x)
		}
	}
	return out
}

func equal16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// signedLine is one DNSSEC record as a line of a master file: its
// presentation form when that reads back as the same record on the wire,
// else RFC 3597's generic form. The owner is absolute.
func signedLine(rr dns.RR) (string, error) {
	text := rr.String()
	if back, err := dns.NewRR(text); err == nil && back != nil && sameRR(rr, back) {
		return text, nil
	}
	g := new(dns.RFC3597)
	if err := g.ToRFC3597(rr); err != nil {
		return "", err
	}
	return g.String(), nil
}

func sameRR(a, b dns.RR) bool {
	pa, pb := make([]byte, dns.Len(a)+64), make([]byte, dns.Len(b)+64)
	na, ea := dns.PackRR(a, pa, 0, nil, false)
	nb, eb := dns.PackRR(b, pb, 0, nil, false)
	return ea == nil && eb == nil && a.Header().Ttl == b.Header().Ttl && bytes.Equal(pa[:na], pb[:nb])
}
