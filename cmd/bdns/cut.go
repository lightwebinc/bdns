package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

const cutSynopsis = `cut [-origin ID] [-wait D] [-guard KEY] [-ttl N] [-ds RECORD]... NAME NS...
cut -drop [-origin ID] [-wait D] [-guard KEY] NAME

Delegate NAME to a child zone: its NS records and, for a signed child, its
DS records, in one new state of an origin's own leaves (spec section 6.1,
"At a cut"). It replaces the NS and DS records NAME had. -ds takes a DS
record's data ("TAG ALG TYPE DIGEST") or a whole DS, CDS, DNSKEY or CDNSKEY
record of the child's apex, a DNSKEY made into its SHA-256 DS; with no -ds
the delegation is insecure. Glue is written with bdns set -origin, and the
cut's member rule with bdns grant -origin. -drop removes the delegation.`

// cutDS reads one -ds value as DS data in zone file form: the data of a DS
// record, or a whole DS, CDS, DNSKEY or CDNSKEY record whose owner is fqdn.
func cutDS(v, fqdn string) (string, error) {
	if f := strings.Fields(v); len(f) == 4 {
		return v, nil
	}
	rr, err := dns.NewRR(v)
	if err != nil || rr == nil {
		return "", fmt.Errorf("-ds %q: neither DS data nor a record", v)
	}
	if !strings.EqualFold(rr.Header().Name, fqdn) {
		return "", fmt.Errorf("-ds %q: a record of %s, not of %s", v, rr.Header().Name, fqdn)
	}
	var ds *dns.DS
	switch x := rr.(type) {
	case *dns.DS:
		ds = x
	case *dns.CDS:
		ds = &x.DS
	case *dns.DNSKEY:
		ds = x.ToDS(dns.SHA256)
	case *dns.CDNSKEY:
		ds = x.ToDS(dns.SHA256)
	}
	if ds == nil {
		return "", fmt.Errorf("-ds %q: a %s record, not DS, CDS, DNSKEY or CDNSKEY", v, dns.TypeToString[rr.Header().Rrtype])
	}
	if ds.Algorithm == 0 && ds.DigestType == 0 && ds.KeyTag == 0 {
		// RFC 8078: a CDS of algorithm 0 asks for the DS to go.
		return "", fmt.Errorf("-ds %q: the delete form; cut with no -ds makes the delegation insecure", v)
	}
	return fmt.Sprintf("%d %d %d %s", ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToUpper(ds.Digest)), nil
}

func (c *cli) cmdCut(ctx context.Context, args []string) error {
	fs := c.flagSet("cut", cutSynopsis)
	t := targetFlags(fs, false)
	t.own = true
	ttl := fs.Uint64("ttl", 3600, "the TTL of the NS and DS records")
	drop := fs.Bool("drop", false, "remove NAME's delegation")
	var dsArgs []string
	fs.Func("ds", "a DS record of the child zone, its data or a whole DS, CDS, DNSKEY or CDNSKEY record (repeat for more)", func(v string) error {
		dsArgs = append(dsArgs, v)
		return nil
	})
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	switch {
	case *drop && (len(rest) != 1 || len(dsArgs) > 0):
		return usagef("cut -drop NAME takes no NS and no -ds")
	case !*drop && len(rest) < 2:
		return usagef("cut NAME NS...")
	case *t.zone != "":
		return usagef("cut writes an origin's own leaves: -origin, not -zone")
	case *ttl > 1<<31-1:
		return usagef("-ttl is 0 to 2147483647")
	}
	return c.write(ctx, t, nil, func(h *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		if len(name) == 0 {
			return nil, false, usagef("the apex is no cut: its NS records are written with bdns set")
		}
		ttlText := fmt.Sprint(*ttl)
		var add []*zonerec.Leaf
		if !*drop {
			ns, err := present.Leaf(rest[0], ttlText, "NS", rest[1:], p.domain)
			if err != nil {
				return nil, false, usagef("%v", err)
			}
			add = append(add, ns)
			if len(dsArgs) > 0 {
				fqdn := dns.Fqdn(rest[0])
				if !strings.HasSuffix(rest[0], ".") && p.domain != "" {
					fqdn = dns.Fqdn(rest[0] + "." + p.domain)
				}
				var data []string
				for _, v := range dsArgs {
					d, err := cutDS(v, fqdn)
					if err != nil {
						return nil, false, usagef("%v", err)
					}
					data = append(data, d)
				}
				ds, err := present.Leaf(rest[0], ttlText, "DS", data, p.domain)
				if err != nil {
					return nil, false, usagef("%v", err)
				}
				add = append(add, ds)
			}
		}
		var kept []*zonerec.Leaf
		var removed []*zonerec.Leaf
		rule := false
		for _, l := range leaves {
			switch {
			case !l.Name.Equal(name):
			case l.Type == zonerec.TypeNS || l.Type == zonerec.TypeDS:
				removed = append(removed, l)
				continue
			case l.Type == zonerec.TypeMemberRule:
				rule = true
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
			h.c.printf("%s: delegation removed", rest[0])
			return kept, true, nil
		}
		if len(removed) == len(add) && sameLeaves(removed, add) {
			return leaves, false, nil
		}
		if len(dsArgs) == 0 {
			h.c.printf("%s: no DS: the child zone is delegated insecure", rest[0])
		}
		return append(kept, add...), true, nil
	})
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
