package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

const cutSynopsis = `cut [-origin ID] [-wait D] [-guard KEY] [-ttl N] [-ds RECORD]... [-digest 2|4] [-dnskey RECORD|none]... NAME NS...
cut -drop [-origin ID] [-wait D] [-guard KEY] NAME

Delegate NAME to a child zone: its NS records and, for a signed child, its
DS records, in one new state of an origin's own leaves (spec section 6.1,
"At a cut"). It replaces the NS and DS records NAME had. -ds takes a DS
record's data ("TAG ALG TYPE DIGEST") or a whole DS, CDS, DNSKEY or CDNSKEY
record of the child's apex; a DNSKEY gives its DS of digest type -digest
(2, SHA-256, by default; or 4, SHA-384). With no -ds the delegation is
insecure. -dnskey names the cut's keys, for a child signed by several
operators (RFC 8901): each operator's ZSK, as DNSKEY data ("256 3 14 KEY")
or a whole DNSKEY or CDNSKEY record of the child's apex, and replaces the
keys NAME had; without -dnskey they are kept, and -dnskey none clears them.
The cut's keys need the cut's member rule (bdns grant -origin), DS of
algorithm 14 only, and are of TTL 3600 whatever -ttl is. Glue is written
with bdns set -origin, and the cut's member rule with bdns grant -origin.
-drop removes the delegation, its keys and its glue.`

// cutAlgorithms are the DNSSEC algorithms a child's DS may name: those RFC
// 8624 has a signer use or a validator support (RSASHA256, RSASHA512,
// ECDSAP256SHA256, ECDSAP384SHA384, ED25519, ED448). The P-384 rule is for
// the keys bdns makes; a child zone is its operator's, and a resolver that
// cannot validate its algorithm treats it as insecure rather than bogus.
var cutAlgorithms = map[uint8]bool{dns.RSASHA256: true, dns.RSASHA512: true, dns.ECDSAP256SHA256: true,
	dns.ECDSAP384SHA384: true, dns.ED25519: true, dns.ED448: true}

// cutDigests are the DS digest types taken, with their digest's length:
// SHA-256 and SHA-384. SHA-1 (1) is refused, RFC 8624; GOST (3) too.
var cutDigests = map[uint8]int{dns.SHA256: 32, dns.SHA384: 48}

// cutDS reads one -ds value as DS data in zone file form: the data of a DS
// record, its digest in one or more groups of hexadecimal digits, or a
// whole DS, CDS, DNSKEY or CDNSKEY record whose owner is fqdn. A DNSKEY
// gives its DS of digest type digest.
func cutDS(v, fqdn string, digest uint8) (string, error) {
	var ds *dns.DS
	if f := strings.Fields(v); len(f) >= 4 && !strings.Contains(v, " IN ") && !strings.HasSuffix(f[0], ".") {
		ds = &dns.DS{Digest: strings.Join(f[3:], "")}
		var tag, alg, typ uint64
		for i, x := range []*uint64{&tag, &alg, &typ} {
			if _, err := fmt.Sscan(f[i], x); err != nil {
				return "", fmt.Errorf("-ds %q: not DS data (TAG ALG TYPE DIGEST)", v)
			}
		}
		if tag > 65535 || alg > 255 || typ > 255 {
			return "", fmt.Errorf("-ds %q: not DS data (TAG ALG TYPE DIGEST)", v)
		}
		ds.KeyTag, ds.Algorithm, ds.DigestType = uint16(tag), uint8(alg), uint8(typ)
	} else {
		rr, err := dns.NewRR(v)
		if err != nil || rr == nil {
			return "", fmt.Errorf("-ds %q: neither DS data nor a record", v)
		}
		if !strings.EqualFold(rr.Header().Name, fqdn) {
			return "", fmt.Errorf("-ds %q: a record of %s, not of %s", v, rr.Header().Name, fqdn)
		}
		key := func(k *dns.DNSKEY) error {
			switch {
			case k.Algorithm == 0:
				return fmt.Errorf("-ds %q: algorithm 0, the delete form (RFC 8078): cut with no -ds makes the delegation insecure", v)
			case k.Protocol != 3:
				return fmt.Errorf("-ds %q: protocol %d, not 3", v, k.Protocol)
			case k.Flags&dns.REVOKE != 0:
				return fmt.Errorf("-ds %q: a revoked key (RFC 5011)", v)
			case k.Flags&dns.ZONE == 0 || k.Flags&dns.SEP == 0:
				return fmt.Errorf("-ds %q: flags %d: a DS names a key-signing key, flags 257", v, k.Flags)
			}
			ds = k.ToDS(digest)
			if ds == nil {
				return fmt.Errorf("-ds %q: the DNSKEY gives no DS", v)
			}
			return nil
		}
		switch x := rr.(type) {
		case *dns.DS:
			ds = x
		case *dns.CDS:
			ds = &x.DS
		case *dns.DNSKEY:
			err = key(x)
		case *dns.CDNSKEY:
			err = key(&x.DNSKEY)
		default:
			return "", fmt.Errorf("-ds %q: a %s record, not DS, CDS, DNSKEY or CDNSKEY", v, dns.TypeToString[rr.Header().Rrtype])
		}
		if err != nil {
			return "", err
		}
	}
	if ds.Algorithm == 0 {
		// RFC 8078: algorithm 0 asks for the DS to go.
		return "", fmt.Errorf("-ds %q: algorithm 0, the delete form (RFC 8078): cut with no -ds makes the delegation insecure", v)
	}
	if !cutAlgorithms[ds.Algorithm] {
		return "", fmt.Errorf("-ds %q: algorithm %d: a child's DS names 8, 10, 13, 14, 15 or 16 (RFC 8624)", v, ds.Algorithm)
	}
	n, ok := cutDigests[ds.DigestType]
	if !ok {
		return "", fmt.Errorf("-ds %q: digest type %d: 2 (SHA-256) or 4 (SHA-384)", v, ds.DigestType)
	}
	raw, err := hex.DecodeString(ds.Digest)
	if err != nil || len(raw) != n {
		return "", fmt.Errorf("-ds %q: digest type %d takes %d bytes of hexadecimal digits", v, ds.DigestType, n)
	}
	return fmt.Sprintf("%d %d %d %X", ds.KeyTag, ds.Algorithm, ds.DigestType, raw), nil
}

// cutDNSKEY reads one -dnskey value as DNSKEY data in zone file form: the
// data of a DNSKEY record or a whole DNSKEY or CDNSKEY record whose owner
// is fqdn. The key is held to spec section 6.1's key 19 form, the one form
// a cut's keys take (check C3): flags 256 or 257, protocol 3, algorithm 14,
// a 96-byte P-384 key. Every operator signs with one algorithm (RFC 4035
// section 2.2, RFC 8901 section 4), and bdns's is 14.
func cutDNSKEY(v, fqdn string) (string, error) {
	var k *dns.DNSKEY
	if f := strings.Fields(v); len(f) >= 4 && !strings.Contains(v, " IN ") && !strings.HasSuffix(f[0], ".") {
		rr, err := dns.NewRR(fqdn + " 3600 IN DNSKEY " + v)
		if err != nil || rr == nil {
			return "", fmt.Errorf("-dnskey %q: not DNSKEY data (FLAGS 3 14 KEY)", v)
		}
		k = rr.(*dns.DNSKEY)
	} else {
		rr, err := dns.NewRR(v)
		if err != nil || rr == nil {
			return "", fmt.Errorf("-dnskey %q: neither DNSKEY data nor a record", v)
		}
		if !strings.EqualFold(rr.Header().Name, fqdn) {
			return "", fmt.Errorf("-dnskey %q: a record of %s, not of %s", v, rr.Header().Name, fqdn)
		}
		switch x := rr.(type) {
		case *dns.DNSKEY:
			k = x
		case *dns.CDNSKEY:
			k = &x.DNSKEY
		default:
			return "", fmt.Errorf("-dnskey %q: a %s record, not DNSKEY or CDNSKEY", v, dns.TypeToString[rr.Header().Rrtype])
		}
	}
	raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
	switch {
	case k.Flags != zonerec.FlagsZSK:
		return "", fmt.Errorf("-dnskey %q: flags %d: the cut's keys are ZSKs, flags 256; a KSK is named by its DS", v, k.Flags)
	case k.Protocol != zonerec.DNSProtocol:
		return "", fmt.Errorf("-dnskey %q: protocol %d, not 3", v, k.Protocol)
	case k.Algorithm != zonerec.AlgP384:
		return "", fmt.Errorf("-dnskey %q: algorithm %d: every operator signs with ECDSA P-384, 14 (RFC 4035 section 2.2)", v, k.Algorithm)
	case err != nil || len(raw) != zonerec.DNSKEYLen-4:
		return "", fmt.Errorf("-dnskey %q: a P-384 key is %d bytes", v, zonerec.DNSKEYLen-4)
	}
	return fmt.Sprintf("%d %d %d %s", k.Flags, k.Protocol, k.Algorithm, base64.StdEncoding.EncodeToString(raw)), nil
}

// cutKeysTTL is the TTL of the cut's keys, whatever -ttl is: the
// bdns-multi policy's dnskey-ttl (docs/render.md section 10.1), since the
// server's own keys and the cut's are one DNSKEY set of one TTL.
const cutKeysTTL = "3600"

// below reports whether name is at or below cut.
func below(name, cut zonerec.Name) bool {
	return len(name) >= len(cut) && name[len(name)-len(cut):].Equal(cut)
}

func (c *cli) cmdCut(ctx context.Context, args []string) error {
	fs := c.flagSet("cut", cutSynopsis)
	t := targetFlags(fs, false)
	t.own = true
	ttl := fs.Uint64("ttl", 3600, "the TTL of the NS and DS records (the cut's keys are of TTL 3600)")
	drop := fs.Bool("drop", false, "remove NAME's delegation, its keys and its glue")
	digest := fs.Uint("digest", 2, "the digest type of a DS made from a DNSKEY: 2 (SHA-256) or 4 (SHA-384)")
	var dsArgs, keyArgs []string
	fs.Func("ds", "a DS record of the child zone, its data or a whole DS, CDS, DNSKEY or CDNSKEY record (repeat for more)", func(v string) error {
		dsArgs = append(dsArgs, v)
		return nil
	})
	fs.Func("dnskey", "an operator's ZSK that every operator's copy of the child zone carries, its DNSKEY data or a whole DNSKEY or CDNSKEY record (repeat for more); none clears the cut's keys", func(v string) error {
		keyArgs = append(keyArgs, v)
		return nil
	})
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	switch {
	case *drop && (len(rest) != 1 || len(dsArgs) > 0 || len(keyArgs) > 0):
		return usagef("cut -drop NAME takes no NS, no -ds and no -dnskey")
	case len(keyArgs) > 1 && slices.Contains(keyArgs, "none"):
		return usagef("-dnskey none clears the cut's keys and takes no other -dnskey")
	case !*drop && len(rest) < 2:
		return usagef("cut NAME NS...")
	case *t.zone != "":
		return usagef("cut writes an origin's own leaves: -origin, not -zone")
	case *ttl > 1<<31-1:
		return usagef("-ttl is 0 to 2147483647")
	case *digest != 2 && *digest != 4:
		return usagef("-digest is 2 (SHA-256) or 4 (SHA-384)")
	}
	// What is said once the state is written, not before a later refusal.
	var said []string
	hadGlue := false
	err = c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		if len(name) == 0 {
			return nil, false, usagef("the apex is no cut: its NS records are written with bdns set")
		}
		// What the cut has: its member rule, and its keys, which a cut
		// without -dnskey keeps.
		rule := false
		var oldKeys *zonerec.Leaf
		for _, l := range leaves {
			if l.Name.Equal(name) && l.Type == zonerec.TypeMemberRule {
				rule = true
			}
			if l.Name.Equal(name) && l.Type == zonerec.TypeDNSKEY {
				oldKeys = l
			}
		}
		clearKeys := len(keyArgs) == 1 && keyArgs[0] == "none"
		ttlText := fmt.Sprint(*ttl)
		var add []*zonerec.Leaf
		if !*drop {
			ns, err := present.Leaf(rest[0], ttlText, "NS", rest[1:], p.domain)
			if err != nil {
				return nil, false, usagef("%v", err)
			}
			add = append(add, ns)
			fqdn := dns.Fqdn(rest[0])
			if !strings.HasSuffix(rest[0], ".") && p.domain != "" {
				fqdn = dns.Fqdn(rest[0] + "." + p.domain)
			}
			keys := oldKeys
			switch {
			case clearKeys:
				keys = nil
			case len(keyArgs) > 0:
				if !rule {
					return nil, false, usagef("%s has no member rule, so no child zone is written for its keys to reach: bdns grant -origin %s first, then cut -dnskey", rest[0], rest[0])
				}
				var data []string
				for _, v := range keyArgs {
					k, err := cutDNSKEY(v, fqdn)
					if err != nil {
						return nil, false, usagef("%v", err)
					}
					data = append(data, k)
				}
				// The cut's keys are always of TTL 3600, the bdns-multi
				// policy's dnskey-ttl: one record set has one TTL.
				if keys, err = present.Leaf(rest[0], cutKeysTTL, "DNSKEY", data, p.domain); err != nil {
					return nil, false, usagef("%v", err)
				}
			}
			if keys != nil && len(dsArgs) == 0 {
				return nil, false, usagef("%s has keys for several operators: name their DS with -ds, or clear the keys with -dnskey none", rest[0])
			}
			if len(dsArgs) > 0 {
				var data []string
				for _, v := range dsArgs {
					d, err := cutDS(v, fqdn, uint8(*digest))
					if err != nil {
						return nil, false, usagef("%v", err)
					}
					if keys != nil && strings.Fields(d)[1] != "14" {
						return nil, false, usagef("-ds %q: a cut with keys for several operators takes DS of algorithm 14 only: every operator signs with ECDSA P-384 (RFC 4035 section 2.2)", v)
					}
					data = append(data, d)
				}
				ds, err := present.Leaf(rest[0], ttlText, "DS", data, p.domain)
				if err != nil {
					return nil, false, usagef("%v", err)
				}
				add = append(add, ds)
			}
			if keys != nil {
				add = append(add, keys)
			}
		}
		var kept, removed, glue []*zonerec.Leaf
		for _, l := range leaves {
			switch {
			case !below(l.Name, name):
			case l.Name.Equal(name) && (l.Type == zonerec.TypeNS || l.Type == zonerec.TypeDS || l.Type == zonerec.TypeDNSKEY):
				removed = append(removed, l)
				continue
			case l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA:
				hadGlue = true
				if !*drop {
					break
				}
				// Glue: the only A and AAAA C5 lets under a cut. Without
				// the cut it would be served as the parent's own data.
				glue = append(glue, l)
				continue
			}
			kept = append(kept, l)
		}
		if *drop {
			switch {
			case len(removed) == 0:
				return nil, false, fmt.Errorf("nothing to drop: %s is no cut in this origin's own leaves", rest[0])
			case rule:
				return nil, false, usagef("%s has a member rule, which only a cut may hold in a signed origin: bdns grant -origin -drop %s first", rest[0], rest[0])
			}
			said = append(said, rest[0]+": delegation removed")
			for _, l := range glue {
				said = append(said, fmt.Sprintf("%s: glue %s removed", rest[0], present.TypeName(l.Type)+" "+l.Name.String()))
			}
			return kept, true, nil
		}
		if len(removed) == len(add) && sameLeaves(removed, add) {
			return leaves, false, nil
		}
		if len(dsArgs) == 0 {
			said = append(said, rest[0]+": no DS: the child zone is delegated insecure")
		}
		if oldKeys != nil && len(keyArgs) == 0 {
			said = append(said, rest[0]+": the cut's keys are kept (-dnskey none clears them)")
		}
		return append(kept, add...), true, nil
	})
	var e *exitError
	if err != nil && hadGlue && !*drop && errors.As(err, &e) && e.code == exitCheck && strings.Contains(err.Error(), "C5 (cut)") {
		// Glue of the cut before that the new NS records do not name.
		return failf(exitCheck, "%v\n%s has glue that the new NS records may not name: bdns cut -drop %s removes the cut and its glue, then bdns cut writes the new one", err, rest[0], rest[0])
	}
	if err != nil {
		return err
	}
	for _, s := range said {
		c.printf("%s", s)
	}
	return nil
}

// sameLeaves reports whether a and b hold the same leaves, by type.
func sameLeaves(a, b []*zonerec.Leaf) bool {
	for _, x := range a {
		found := false
		for _, y := range b {
			if x.Type == y.Type && bytes.Equal(x.Key(), y.Key()) && sameLeaf(x, y) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
