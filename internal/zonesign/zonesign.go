// Package zonesign signs a zone as a renderer writes it: the publisher's
// half of a signed origin state (docs/spec.md section 6.1). It takes the
// records the renderer writes (render.Written), the SOA, the DNSKEY set and
// the keys, and makes the signatures object: an RRSIG over every set the
// zone is authoritative for and the NSEC chain over its names, ECDSA P-384
// (algorithm 14) only.
//
// A key signs through crypto.Signer, so a key made from a wallet
// (internal/dnskey) or one in a hardware module signs alike. Nothing here
// keeps a key or writes one.
package zonesign

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// Key is one signing key: its DNSKEY record at the apex, which names it by
// key tag, and what signs for it.
type Key struct {
	DNSKEY *dns.DNSKEY
	Signer crypto.Signer
}

// Zone is what Sign signs.
type Zone struct {
	// Domain is the zone's name, lower case, no trailing dot.
	Domain string
	// Leaves are the records the renderer writes (render.Written's kept
	// leaves), in key order.
	Leaves []*zonerec.Leaf
	// Ruled are the names that carry a member rule. Their records change
	// at the renderer, so a signed zone answers them only below a cut:
	// each must be a cut's own name (spec section 6.1, "At a cut").
	Ruled []zonerec.Name
	// Serial and SOA are the SOA the object names (spec section 6.1).
	Serial uint32
	SOA    zonerec.SOA
	// DNSKEYs are the DNSKEY set, each with the set's TTL.
	DNSKEYs []*dns.DNSKEY
	// ZSK signs every set but the DNSKEY set, and the NSEC records.
	ZSK Key
	// KSKs sign the DNSKEY set. With none, Carried are RRSIG RDATA over
	// the same DNSKEY set made earlier, each held to the set and to Now.
	KSKs    []Key
	Carried [][]byte
	// Inception and Expiration are every new RRSIG's (RFC 4034 section
	// 3.1.5), seconds since the epoch.
	Inception, Expiration uint32
	// Now is when the zone is signed: a carried RRSIG must still be valid.
	Now time.Time
}

var (
	// ErrMemberRule is a member rule off a cut: a renderer makes that
	// name's records at each pass, and nobody but the publisher signs.
	ErrMemberRule = errors.New("zonesign: a member rule off a cut: its records are made by the renderer at each pass and cannot be signed ahead; in a signed origin a member name is a cut (bdns cut)")
	// ErrKeys is a key set Sign cannot sign with.
	ErrKeys = errors.New("zonesign: the keys")
	// ErrCarried is a carried DNSKEY signature that does not hold.
	ErrCarried = errors.New("zonesign: the DNSKEY set's carried signature does not verify over this DNSKEY set, or is no longer valid: the KSK must sign it")
	// ErrZone is a leaf at or below a cut that a zone cannot hold there.
	ErrZone = errors.New("zonesign: a record at or below a cut that is neither the delegation nor glue")
)

// set is one record set of the zone and what it is.
type set struct {
	name zonerec.Name
	typ  uint16
	rrs  []dns.RR
}

// fqdn is a relative name under domain, as the DNS library writes it.
func fqdn(n zonerec.Name, domain string) string {
	labels := append(append([]string{}, n...), strings.Split(domain, ".")...)
	return dns.Fqdn(strings.Join(labels, "."))
}

// Absolute is a full name (no trailing dot) as an absolute name of spec
// section 2, the form a signatures object's SOA holds.
func Absolute(name string) (zonerec.Name, error) {
	n := zonerec.Name(dns.SplitDomainName(strings.ToLower(name)))
	if err := n.CheckAbsolute(); err != nil {
		return nil, err
	}
	return n, nil
}

// RDATA is a record's data on the wire, uncompressed.
func RDATA(rr dns.RR) ([]byte, error) {
	buf := make([]byte, dns.Len(rr)+256)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	n := int(rr.Header().Rdlength)
	if n > off {
		return nil, errors.New("zonesign: short record")
	}
	return append([]byte(nil), buf[off-n:off]...), nil
}

// RRSIG reads RRSIG RDATA as a record at owner (a full name with its dot)
// of ttl.
func RRSIG(rdata []byte, owner string, ttl uint32) (*dns.RRSIG, error) {
	h := dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: ttl, Rdlength: uint16(len(rdata))} //nolint:gosec // an RRSIG of a P-384 key is short
	rr, _, err := dns.UnpackRRWithHeader(h, rdata, 0)
	if err != nil {
		return nil, err
	}
	sig, ok := rr.(*dns.RRSIG)
	if !ok {
		return nil, errors.New("zonesign: not an RRSIG")
	}
	return sig, nil
}

// soaRR is the zone's SOA record.
func (z *Zone) soaRR() *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: dns.Fqdn(z.Domain), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: z.SOA.TTL},
		Ns: dns.Fqdn(strings.Join(z.SOA.MName, ".")), Mbox: dns.Fqdn(strings.Join(z.SOA.RName, ".")), Serial: z.Serial,
		Refresh: z.SOA.Refresh, Retry: z.SOA.Retry, Expire: z.SOA.Expire, Minttl: z.SOA.Minimum}
}

// NSECTTL is an NSEC record's TTL: the SOA's minimum or its own TTL,
// whichever is less (RFC 9077).
func NSECTTL(soa zonerec.SOA) uint32 { return min(soa.Minimum, soa.TTL) }

// checkKeys holds the keys to algorithm 14 and to the DNSKEY set: the ZSK
// and each KSK in it, each KSK a secure entry point.
func (z *Zone) checkKeys() error {
	if len(z.DNSKEYs) == 0 {
		return fmt.Errorf("%w: no DNSKEY", ErrKeys)
	}
	in := map[string]bool{}
	for _, k := range z.DNSKEYs {
		if k.Hdr.Ttl != z.DNSKEYs[0].Hdr.Ttl {
			return fmt.Errorf("%w: DNSKEYs of different TTLs", ErrKeys)
		}
		if k.Algorithm != dns.ECDSAP384SHA384 || k.Protocol != 3 {
			return fmt.Errorf("%w: a DNSKEY not of algorithm 14", ErrKeys)
		}
		in[k.PublicKey+"/"+fmt.Sprint(k.Flags)] = true
	}
	if z.ZSK.DNSKEY == nil || z.ZSK.Signer == nil || !in[z.ZSK.DNSKEY.PublicKey+"/"+fmt.Sprint(z.ZSK.DNSKEY.Flags)] {
		return fmt.Errorf("%w: the ZSK is not in the DNSKEY set", ErrKeys)
	}
	for _, k := range z.KSKs {
		if k.DNSKEY == nil || k.Signer == nil || k.DNSKEY.Flags != zonerec.FlagsKSK || !in[k.DNSKEY.PublicKey+"/"+fmt.Sprint(k.DNSKEY.Flags)] {
			return fmt.Errorf("%w: a KSK is not in the DNSKEY set with flags 257", ErrKeys)
		}
	}
	if len(z.KSKs) == 0 && len(z.Carried) == 0 {
		return fmt.Errorf("%w: nothing signs the DNSKEY set: no KSK and no carried signature", ErrKeys)
	}
	return nil
}

// sets splits the leaves into the sets the zone signs, the cuts with
// their delegation types, and refuses what a signed zone cannot hold.
func (z *Zone) sets() (signed []*set, cuts map[string][]uint16, names map[string]zonerec.Name, err error) {
	cuts, names = map[string][]uint16{}, map[string]zonerec.Name{}
	for _, l := range z.Leaves {
		if l.Type == zonerec.TypeNS && len(l.Name) > 0 {
			k := string(l.Name.KeyPrefix())
			cuts[k], names[k] = append(cuts[k], zonerec.TypeNS), l.Name
		}
	}
	for _, n := range z.Ruled {
		if cuts[string(n.KeyPrefix())] == nil {
			return nil, nil, nil, fmt.Errorf("%w: %s", ErrMemberRule, n)
		}
	}
	for _, l := range z.Leaves {
		// The nearest cut at or above the leaf's name, if any.
		at, below, cut := false, false, 0
		for j := len(l.Name) - 1; j >= 0; j-- {
			if cuts[string(l.Name[j:].KeyPrefix())] != nil {
				at, below, cut = j == 0, j > 0, j
				break
			}
		}
		switch {
		case below && l.IsCutBinding(cut):
			continue // the binding of the cut's name: the child zone's (spec C5 rule 7)
		case at && l.Type == zonerec.TypeNS:
			continue // the delegation is the child's to sign
		case at && l.Type == zonerec.TypeDNSKEY:
			continue // the cut's keys: the child zone's (spec C5 rule 8)
		case at && l.Type == zonerec.TypeDS:
			k := string(l.Name.KeyPrefix())
			cuts[k] = append(cuts[k], zonerec.TypeDS)
		case (at || below) && (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA):
			continue // glue: not the zone's data
		case at || below:
			return nil, nil, nil, fmt.Errorf("%w: %s type %d", ErrZone, l.Name, l.Type)
		}
		rrs, err := present.RRs(l, z.Domain)
		if err != nil {
			return nil, nil, nil, err
		}
		signed = append(signed, &set{name: l.Name, typ: l.Type, rrs: rrs})
	}
	return signed, cuts, names, nil
}

// Sign signs the zone: an RRSIG by the ZSK over every set it is
// authoritative for (the SOA, every record set but a delegation's NS and
// its glue), an RRSIG by each KSK over the DNSKEY set (or the carried
// ones), and the NSEC chain over the names it is authoritative for and
// its cuts, each NSEC signed by the ZSK. The result encodes (Sigs.Encode).
func Sign(z *Zone) (*zonerec.Sigs, error) {
	if err := z.checkKeys(); err != nil {
		return nil, err
	}
	sets, cuts, cutNames, err := z.sets()
	if err != nil {
		return nil, err
	}
	sets = append(sets, &set{typ: zonerec.TypeSOA, rrs: []dns.RR{z.soaRR()}})
	keys := z.keyRRs()
	sort.SliceStable(sets, func(i, j int) bool { return less(sets[i].name, sets[i].typ, sets[j].name, sets[j].typ) })

	out := &zonerec.Sigs{Serial: z.Serial, SOA: z.SOA}
	byName := map[string][]uint16{}
	for _, s := range sets {
		sig, err := z.sign(z.ZSK, s.rrs)
		if err != nil {
			return nil, fmt.Errorf("zonesign: %s type %d: %w", s.name, s.typ, err)
		}
		out.Sets = append(out.Sets, zonerec.SignedSet{Name: s.name, Type: s.typ, RRSIGs: [][]byte{sig}})
		byName[string(s.name.KeyPrefix())] = append(byName[string(s.name.KeyPrefix())], s.typ)
	}
	// The DNSKEY set, by the KSKs or carried.
	var dnskeySigs [][]byte
	if len(z.KSKs) > 0 {
		for _, k := range z.KSKs {
			sig, err := z.sign(k, keys)
			if err != nil {
				return nil, fmt.Errorf("zonesign: the DNSKEY set: %w", err)
			}
			dnskeySigs = append(dnskeySigs, sig)
		}
	} else {
		if err := z.CheckCarried(z.Carried); err != nil {
			return nil, err
		}
		dnskeySigs = append(dnskeySigs, z.Carried...)
	}
	sortBytes(dnskeySigs)
	out.Sets = insertSet(out.Sets, zonerec.SignedSet{Type: zonerec.TypeDNSKEY, RRSIGs: dnskeySigs})
	byName[string(zonerec.Name(nil).KeyPrefix())] = append(byName[string(zonerec.Name(nil).KeyPrefix())], zonerec.TypeDNSKEY)

	// The NSEC chain: every name with a signed set, and every cut.
	all := map[string]zonerec.Name{}
	for _, s := range sets {
		all[string(s.name.KeyPrefix())] = s.name
	}
	for k, n := range cutNames {
		all[k] = n
		byName[k] = append(byName[k], cuts[k]...)
	}
	order := make([]string, 0, len(all))
	for k := range all {
		order = append(order, k)
	}
	sort.Strings(order)
	ttl := NSECTTL(z.SOA)
	for i, k := range order {
		next := all[order[(i+1)%len(order)]]
		types := append(append([]uint16{}, byName[k]...), dns.TypeRRSIG, dns.TypeNSEC)
		sort.Slice(types, func(a, b int) bool { return types[a] < types[b] })
		types = dedupe(types)
		nsec := &dns.NSEC{Hdr: dns.RR_Header{Name: fqdn(all[k], z.Domain), Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: ttl},
			NextDomain: fqdn(next, z.Domain), TypeBitMap: types}
		rdata, err := RDATA(nsec)
		if err != nil {
			return nil, err
		}
		sig, err := z.sign(z.ZSK, []dns.RR{nsec})
		if err != nil {
			return nil, fmt.Errorf("zonesign: the NSEC of %s: %w", all[k], err)
		}
		out.Denial = append(out.Denial, zonerec.Denial{Name: all[k], NSEC: rdata, RRSIGs: [][]byte{sig}})
	}
	if _, err := out.Encode(); err != nil {
		return nil, err
	}
	return out, nil
}

// sign is one RRSIG by k over rrs, as RDATA.
func (z *Zone) sign(k Key, rrs []dns.RR) ([]byte, error) {
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: rrs[0].Header().Ttl}, Algorithm: dns.ECDSAP384SHA384, KeyTag: k.DNSKEY.KeyTag(),
		SignerName: dns.Fqdn(z.Domain), Inception: z.Inception, Expiration: z.Expiration}
	if err := sig.Sign(k.Signer, rrs); err != nil {
		return nil, err
	}
	return RDATA(sig)
}

// SignKeys is one RRSIG by the KSK k over the zone's DNSKEY set, valid
// from the zone's Inception to its Expiration, as RDATA: a signature made
// ahead, to be carried (Carried) once it is valid.
func (z *Zone) SignKeys(k Key) ([]byte, error) {
	if k.DNSKEY == nil || k.DNSKEY.Flags != zonerec.FlagsKSK || k.Signer == nil {
		return nil, fmt.Errorf("%w: the DNSKEY set is signed by a KSK", ErrKeys)
	}
	if len(z.DNSKEYs) == 0 {
		return nil, fmt.Errorf("%w: no DNSKEY set", ErrKeys)
	}
	return z.sign(k, z.keyRRs())
}

// keyRRs is the DNSKEY set as records at the apex.
func (z *Zone) keyRRs() []dns.RR {
	keys := make([]dns.RR, len(z.DNSKEYs))
	for i, k := range z.DNSKEYs {
		c := *k
		c.Hdr.Name, c.Hdr.Class, c.Hdr.Rrtype = dns.Fqdn(z.Domain), dns.ClassINET, dns.TypeDNSKEY
		keys[i] = &c
	}
	return keys
}

// CheckCarried holds RRSIG RDATA made earlier over the DNSKEY set to this
// zone's DNSKEY set (ErrCarried): each verifies under a KSK of the set,
// with the set's TTL, and is valid at Now.
func (z *Zone) CheckCarried(carried [][]byte) error {
	keys := z.keyRRs()
	if len(keys) == 0 || len(carried) == 0 {
		return fmt.Errorf("%w: none", ErrCarried)
	}
	for i, raw := range carried {
		sig, err := RRSIG(raw, dns.Fqdn(z.Domain), keys[0].Header().Ttl)
		if err != nil {
			return fmt.Errorf("%w: %d: %v", ErrCarried, i, err)
		}
		ok := false
		for _, k := range keys {
			dk := k.(*dns.DNSKEY)
			if dk.Flags == zonerec.FlagsKSK && dk.KeyTag() == sig.KeyTag && sig.Verify(dk, keys) == nil {
				ok = true
			}
		}
		if !ok || !sig.ValidityPeriod(z.Now) || sig.OrigTtl != keys[0].Header().Ttl {
			return fmt.Errorf("%w (signature %d, key tag %d)", ErrCarried, i, sig.KeyTag)
		}
	}
	return nil
}

func less(a zonerec.Name, at uint16, b zonerec.Name, bt uint16) bool {
	if c := bytes.Compare(a.KeyPrefix(), b.KeyPrefix()); c != 0 {
		return c < 0
	}
	return at < bt
}

func insertSet(sets []zonerec.SignedSet, s zonerec.SignedSet) []zonerec.SignedSet {
	i := sort.Search(len(sets), func(i int) bool { return !less(sets[i].Name, sets[i].Type, s.Name, s.Type) })
	return append(sets[:i], append([]zonerec.SignedSet{s}, sets[i:]...)...)
}

func sortBytes(a [][]byte) {
	sort.Slice(a, func(i, j int) bool { return bytes.Compare(a[i], a[j]) < 0 })
}

func dedupe(t []uint16) []uint16 {
	out := t[:0]
	for i, x := range t {
		if i == 0 || x != t[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// DNSKEYSet is the RRSIG RDATA over the DNSKEY set in a signatures
// object, and the set's TTL as the first of them names it (0 with none).
func DNSKEYSet(s *zonerec.Sigs) (rrsigs [][]byte, ttl uint32) {
	for _, x := range s.Sets {
		if len(x.Name) == 0 && x.Type == zonerec.TypeDNSKEY {
			if len(x.RRSIGs) > 0 {
				// The original TTL, RFC 4034 section 3.1: after type,
				// algorithm and labels.
				r := x.RRSIGs[0]
				ttl = uint32(r[4])<<24 | uint32(r[5])<<16 | uint32(r[6])<<8 | uint32(r[7])
			}
			return x.RRSIGs, ttl
		}
	}
	return nil, 0
}

// Expiration is an RRSIG's expiration (RFC 4034 section 3.1.5) from its
// RDATA, which zonerec.CheckRRSIG passed.
func Expiration(rdata []byte) uint32 {
	return uint32(rdata[8])<<24 | uint32(rdata[9])<<16 | uint32(rdata[10])<<8 | uint32(rdata[11])
}

// Expires is the earliest expiration of the RRSIGs in s over the DNSKEY
// set, which the KSK makes, and of every other RRSIG, which the ZSK makes:
// each 0 when there is none.
func Expires(s *zonerec.Sigs) (dnskeySet, rest uint32) {
	note := func(p *uint32, rrsigs [][]byte) {
		for _, r := range rrsigs {
			if e := Expiration(r); *p == 0 || e < *p {
				*p = e
			}
		}
	}
	for _, x := range s.Sets {
		if len(x.Name) == 0 && x.Type == zonerec.TypeDNSKEY {
			note(&dnskeySet, x.RRSIGs)
		} else {
			note(&rest, x.RRSIGs)
		}
	}
	for _, x := range s.Denial {
		note(&rest, x.RRSIGs)
	}
	return dnskeySet, rest
}

// MaxTTL is the greatest original TTL (RFC 4034 section 3.1.4) of the
// RRSIGs in s: the longest a resolver holds a set of the zone.
func MaxTTL(s *zonerec.Sigs) uint32 {
	var m uint32
	note := func(rrsigs [][]byte) {
		for _, r := range rrsigs {
			m = max(m, uint32(r[4])<<24|uint32(r[5])<<16|uint32(r[6])<<8|uint32(r[7]))
		}
	}
	for _, x := range s.Sets {
		note(x.RRSIGs)
	}
	for _, x := range s.Denial {
		note(x.RRSIGs)
	}
	return m
}
