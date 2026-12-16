package main

import (
	"context"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

const keySynopsis = `key show [-zone DOMAIN] [-ksk N] [-zsk N] [-ttl N]
  the home's DNSSEC keys (ECDSA P-384, algorithm 14), made from its wallet:
  the KSK's and the ZSK's DNSKEY records and the KSK's DS records, digest
  types 2 and 4, for the parent. Nothing of the keys is written anywhere.`

func (c *cli) cmdKey(ctx context.Context, args []string) error {
	fs := c.flagSet("key show", keySynopsis)
	zone := fs.String("zone", "", "the zone's apex (default the home's context)")
	ksk := fs.Uint64("ksk", 1, "the KSK's generation, from 1")
	zsk := fs.Uint64("zsk", 1, "the ZSK's generation, from 1")
	ttl := fs.Uint("ttl", 3600, "the TTL the records are printed with")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("key show takes flags only")
	}
	if *ttl > 1<<31-1 {
		return usagef("-ttl: at most %d", 1<<31-1)
	}
	for _, g := range []uint64{*ksk, *zsk} {
		if g < 1 || g > dnskey.MaxGeneration {
			return usagef("a generation is 1 to %d", uint64(dnskey.MaxGeneration))
		}
	}
	dom, err := domainFlag(*zone)
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if dom == "" {
		if dom, err = domainFlag(h.st.Context); err != nil || dom == "" {
			return usagef("-zone: this home's context names no domain")
		}
	}
	var keys []*dnskey.Key
	for _, k := range []struct {
		role dnskey.Role
		gen  uint64
	}{{dnskey.KSK, *ksk}, {dnskey.ZSK, *zsk}} {
		key, err := dnskey.Derive(ctx, h.w, Originator, h.st.Context, k.role, k.gen)
		if err != nil {
			return err
		}
		keys = append(keys, key)
		rr := key.DNSKEY(dom, uint32(*ttl))
		c.printf("%s ; %s generation %d, key tag %d", rr, k.role, k.gen, rr.KeyTag())
	}
	rr := keys[0].DNSKEY(dom, uint32(*ttl))
	for _, t := range []uint8{dns.SHA256, dns.SHA384} {
		c.printf("%s", rr.ToDS(t))
	}
	return nil
}
