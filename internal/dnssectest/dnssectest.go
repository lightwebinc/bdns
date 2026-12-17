// Package dnssectest validates a signed zone as a resolver would, for
// tests, by a path apart from the signer's (internal/zonesign): the
// records come from the renderer's master file (render.MasterFile) read
// back by the DNS library's zone parser, the DNSSEC records from the
// signatures object's bytes, and every signature is verified by the DNS
// library's own code.
package dnssectest

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

// Zone is what a renderer would serve for a signed origin: the records it
// writes, with the object's SOA, then the DNSKEY set of dnskeys (key 19),
// each RRSIG and each NSEC of the object.
func Zone(domain string, kept []*zonerec.Leaf, s *zonerec.Sigs, dnskeys [][]byte) ([]dns.RR, error) {
	apex := dns.Fqdn(domain)
	soa := render.SOAConfig{MName: strings.Join(s.SOA.MName, "."), RName: strings.Join(s.SOA.RName, "."), TTL: s.SOA.TTL,
		Refresh: s.SOA.Refresh, Retry: s.SOA.Retry, Expire: s.SOA.Expire, Minimum: s.SOA.Minimum}
	file, _ := render.MasterFile(&render.Zone{Domain: domain, Serial: s.Serial, SOA: soa, Leaves: kept})
	zp := dns.NewZoneParser(bytes.NewReader(file), apex, "")
	var out []dns.RR
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		out = append(out, rr)
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	unpack := func(owner string, typ uint16, ttl uint32, rdata []byte) (dns.RR, error) {
		h := dns.RR_Header{Name: owner, Rrtype: typ, Class: dns.ClassINET, Ttl: ttl, Rdlength: uint16(len(rdata))} //nolint:gosec // short
		rr, _, err := dns.UnpackRRWithHeader(h, rdata, 0)
		return rr, err
	}
	owner := func(n zonerec.Name) string {
		if len(n) == 0 {
			return apex
		}
		return strings.Join(n, ".") + "." + apex
	}
	ttlOf := func(rrsig []byte) uint32 {
		return uint32(rrsig[4])<<24 | uint32(rrsig[5])<<16 | uint32(rrsig[6])<<8 | uint32(rrsig[7])
	}
	for _, x := range s.Sets {
		ttl := ttlOf(x.RRSIGs[0])
		if len(x.Name) == 0 && x.Type == dns.TypeDNSKEY {
			for _, k := range dnskeys {
				rr, err := unpack(apex, dns.TypeDNSKEY, ttl, k)
				if err != nil {
					return nil, err
				}
				out = append(out, rr)
			}
		}
		for _, r := range x.RRSIGs {
			rr, err := unpack(owner(x.Name), dns.TypeRRSIG, ttl, r)
			if err != nil {
				return nil, err
			}
			out = append(out, rr)
		}
	}
	for _, x := range s.Denial {
		ttl := ttlOf(x.RRSIGs[0])
		rr, err := unpack(owner(x.Name), dns.TypeNSEC, ttl, x.NSEC)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
		for _, r := range x.RRSIGs {
			rr, err := unpack(owner(x.Name), dns.TypeRRSIG, ttl, r)
			if err != nil {
				return nil, err
			}
			out = append(out, rr)
		}
	}
	return out, nil
}

type key struct {
	name string
	typ  uint16
}

func group(rrs []dns.RR) (sets map[key][]dns.RR, sigs map[key][]*dns.RRSIG) {
	sets, sigs = map[key][]dns.RR{}, map[key][]*dns.RRSIG{}
	for _, rr := range rrs {
		h := rr.Header()
		if s, ok := rr.(*dns.RRSIG); ok {
			k := key{strings.ToLower(h.Name), s.TypeCovered}
			sigs[k] = append(sigs[k], s)
			continue
		}
		k := key{strings.ToLower(h.Name), h.Rrtype}
		sets[k] = append(sets[k], rr)
	}
	return sets, sigs
}

// canonical orders names as RFC 4034 section 6.1 does.
func canonical(a, b string) int {
	la, lb := dns.SplitDomainName(a), dns.SplitDomainName(b)
	for i := 1; i <= len(la) && i <= len(lb); i++ {
		if c := bytes.Compare([]byte(strings.ToLower(la[len(la)-i])), []byte(strings.ToLower(lb[len(lb)-i]))); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

// Validate validates zone at apex as a resolver that holds the DNSKEY set
// of keys (a zone's records, of which only the apex DNSKEY set and its
// RRSIGs are read: the set a resolver may have cached) and trusts the KSKs
// of that set that a DS of ds names (with ds empty, every KSK of it):
//
//   - the DNSKEY set of keys is signed by a trusted KSK, valid at now;
//   - every set zone is authoritative for has an RRSIG that verifies under
//     a key of that DNSKEY set, valid at now, of the set's TTL: every set
//     but the DNSKEY set, a delegation's NS and glue at or below a cut;
//   - the NSEC chain is complete: one NSEC for each name with an
//     authoritative set and each cut, in canonical order, each naming the
//     next and the last the apex, each with exactly its name's types.
func Validate(zone, keys []dns.RR, apex string, ds []*dns.DS, now time.Time) error {
	apex = dns.Fqdn(strings.ToLower(apex))
	ksets, ksigs := group(keys)
	dnskeys := ksets[key{apex, dns.TypeDNSKEY}]
	if len(dnskeys) == 0 {
		return errors.New("no DNSKEY set")
	}
	trusted := false
	for _, s := range ksigs[key{apex, dns.TypeDNSKEY}] {
		for _, rr := range dnskeys {
			k := rr.(*dns.DNSKEY)
			if k.Flags != 257 || k.KeyTag() != s.KeyTag || !named(k, ds) {
				continue
			}
			if s.Verify(k, dnskeys) == nil && s.ValidityPeriod(now) && s.OrigTtl == k.Hdr.Ttl {
				trusted = true
			}
		}
	}
	if !trusted {
		return errors.New("the DNSKEY set is signed by no trusted KSK, valid now")
	}

	sets, sigs := group(zone)
	cuts := map[string]bool{}
	for k := range sets {
		if k.typ == dns.TypeNS && k.name != apex {
			cuts[k.name] = true
		}
	}
	// cutAt is the cut at or above a name, "" when none.
	cutAt := func(name string) string {
		for n := name; n != apex && dns.IsSubDomain(apex, n); {
			if cuts[n] {
				return n
			}
			i, end := dns.NextLabel(n, 0)
			if end {
				break
			}
			n = n[i:]
		}
		return ""
	}
	types := map[string][]uint16{}
	for k, rrs := range sets {
		c := cutAt(k.name)
		switch {
		case k.typ == dns.TypeNSEC:
		case c == k.name && k.typ == dns.TypeNS:
			types[k.name] = append(types[k.name], k.typ)
			if len(sigs[k]) > 0 {
				return fmt.Errorf("%s NS: a delegation's NS is signed", k.name)
			}
			continue
		case c != "" && (k.typ == dns.TypeA || k.typ == dns.TypeAAAA):
			if len(sigs[k]) > 0 {
				return fmt.Errorf("%s %s: glue is signed", k.name, dns.TypeToString[k.typ])
			}
			continue
		case c != "" && (c != k.name || k.typ != dns.TypeDS):
			return fmt.Errorf("%s %s: below the cut %s", k.name, dns.TypeToString[k.typ], c)
		default:
			types[k.name] = append(types[k.name], k.typ)
		}
		if k.typ == dns.TypeDNSKEY {
			continue
		}
		ok := false
		for _, s := range sigs[k] {
			for _, rr := range dnskeys {
				dk := rr.(*dns.DNSKEY)
				if dk.KeyTag() == s.KeyTag && s.Verify(dk, rrs) == nil && s.ValidityPeriod(now) && s.OrigTtl == rrs[0].Header().Ttl {
					ok = true
				}
			}
		}
		if !ok {
			return fmt.Errorf("%s %s: no RRSIG verifies under the DNSKEY set, valid now", k.name, dns.TypeToString[k.typ])
		}
	}

	// The NSEC chain.
	names := make([]string, 0, len(types))
	for n := range types {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return canonical(names[i], names[j]) < 0 })
	nsecs := 0
	for k := range sets {
		if k.typ == dns.TypeNSEC {
			nsecs++
		}
	}
	if nsecs != len(names) {
		return fmt.Errorf("%d NSEC records for %d names", nsecs, len(names))
	}
	for i, n := range names {
		set := sets[key{n, dns.TypeNSEC}]
		if len(set) != 1 {
			return fmt.Errorf("%s: %d NSEC records", n, len(set))
		}
		nsec := set[0].(*dns.NSEC)
		if want := names[(i+1)%len(names)]; !strings.EqualFold(nsec.NextDomain, want) {
			return fmt.Errorf("%s: NSEC names %s next, not %s", n, nsec.NextDomain, want)
		}
		want := append(append([]uint16{}, types[n]...), dns.TypeRRSIG, dns.TypeNSEC)
		sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
		if fmt.Sprint(want) != fmt.Sprint(nsec.TypeBitMap) {
			return fmt.Errorf("%s: NSEC types %v, the name has %v", n, nsec.TypeBitMap, want)
		}
	}
	return nil
}

// named reports whether a DS of ds names k, or ds is empty.
func named(k *dns.DNSKEY, ds []*dns.DS) bool {
	if len(ds) == 0 {
		return true
	}
	for _, d := range ds {
		if mine := k.ToDS(d.DigestType); mine != nil && mine.KeyTag == d.KeyTag && strings.EqualFold(mine.Digest, d.Digest) {
			return true
		}
	}
	return false
}
