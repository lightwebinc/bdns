package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"time"

	"github.com/lightwebinc/bdns/internal/zonesign"
	"github.com/lightwebinc/bdns/zonerec"
)

// Pre-signed bundles. In one session with the KSK source, the KSK signs the
// DNSKEY set of each signed origin several times ahead, each signature
// valid for the signing lifetime and each taking over from the one before
// as that one falls due, as the root zone's KSK ceremonies do. The hot side
// (bdns sign, keep -sign, every write of a signed origin) carries the next
// valid one when the DNSKEY set's signature falls due, so the KSK source is
// needed once a bundle's span, or when the DNSKEY set changes. The
// signatures are ordinary RRSIGs, carried in the signatures object as any
// other; the bundle is public data and is kept in state.json.

// Bundle is the signatures made ahead over one domain's DNSKEY set.
type Bundle struct {
	Domain string `json:"domain"`
	// KSK is the generation that signed; Keys the DNSKEY set signed, each
	// key's RDATA in base64, in byte order (key 19's order), and TTL its
	// TTL. A bundle over another set or TTL is of no use.
	KSK  uint64   `json:"ksk"`
	Keys []string `json:"keys"`
	TTL  uint32   `json:"ttl"`
	// RRSIGs are the signatures' RDATA in base64, by inception.
	RRSIGs []string `json:"rrsigs"`
}

const (
	// defaultBundleSpan is how long a bundle serves by default: a quarter.
	defaultBundleSpan = 90 * 24 * time.Hour
	// maxBundle bounds the signatures in one bundle.
	maxBundle = 64
	// bundleWarn is how long before a bundle runs out keep -sign warns:
	// time to bring the KSK source to a session.
	bundleWarn = 30 * 24 * time.Hour
)

// bundleFor is the home's bundle for a domain, or nil.
func (h *home) bundleFor(domain string) *Bundle {
	for _, b := range h.st.Bundles {
		if b.Domain == domain {
			return b
		}
	}
	return nil
}

// over reports whether the bundle is over this DNSKEY set (RDATA, in byte
// order) with this TTL.
func (b *Bundle) over(keys [][]byte, ttl uint32) bool {
	if b.TTL != ttl || len(b.Keys) != len(keys) {
		return false
	}
	for i, k := range keys {
		if b.Keys[i] != base64.StdEncoding.EncodeToString(k) {
			return false
		}
	}
	return true
}

// last is the latest expiration in the bundle.
func (b *Bundle) last() uint32 {
	var e uint32
	for _, r := range b.RRSIGs {
		if raw, err := base64.StdEncoding.DecodeString(r); err == nil && len(raw) >= 12 {
			e = max(e, zonesign.Expiration(raw))
		}
	}
	return e
}

// fromBundle is the bundle's signature that holds over z's DNSKEY set at
// z.Now with the latest expiration, or nil.
func (h *home) fromBundle(z *zonesign.Zone) ([]byte, uint32) {
	b := h.bundleFor(z.Domain)
	if b == nil {
		return nil, 0
	}
	var best []byte
	var until uint32
	for _, r := range b.RRSIGs {
		raw, err := base64.StdEncoding.DecodeString(r)
		if err != nil || len(raw) < 12 || z.CheckCarried([][]byte{raw}) != nil {
			continue
		}
		if e := zonesign.Expiration(raw); e > until {
			best, until = raw, e
		}
	}
	return best, until
}

// keyRDATA is a zone's DNSKEY set as key 19 holds it: RDATA in byte order.
func keyRDATA(z *zonesign.Zone) ([][]byte, error) {
	var keys [][]byte
	for _, k := range z.DNSKEYs {
		b, err := zonesign.RDATA(k)
		if err != nil {
			return nil, err
		}
		keys = append(keys, b)
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	return keys, nil
}

const bundleSynopsis = `key bundle [-origin ID] [-ksk-wallet SRC] [-span D]
  have the KSK sign each signed origin's DNSKEY set ahead, a signature for
  each refresh period of -span (default 90 days), each valid for the
  signing lifetime, and keep them in the home: the hot side carries the
  next one as each falls due, so the KSK source is needed once a span, or
  when the DNSKEY set changes.`

func (c *cli) cmdKeyBundle(ctx context.Context, args []string) error {
	fs := c.flagSet("key bundle", bundleSynopsis)
	origin := fs.String("origin", "", "one origin: its identifier or its domain (default every signed origin of the home)")
	source := fs.String("ksk-wallet", "", "the KSK source: a key file or a wallet URL (default ksk_wallet)")
	span := fs.Duration("span", defaultBundleSpan, "how long the bundle serves")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("key bundle takes flags only")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if h.st.DNSSEC == nil {
		return usagef("no origin of this home is signed yet: bdns sign first")
	}
	ks, err := h.keySet()
	if err != nil {
		return err
	}
	inception, lifetime, refresh := h.cfg.Signing.times()
	step := lifetime - refresh
	switch {
	case *span <= 0:
		return usagef("-span is more than 0")
	case *span > maxBundle*step:
		return usagef("-span %v is over %d signatures of %v each, the most a bundle holds", *span, maxBundle, step)
	}
	// Rounded up, with no sum that could pass the duration's range.
	n := int(*span / step)
	if *span%step != 0 {
		n++
	}
	var ids []string
	if *origin != "" {
		id, _, err := h.resolve(*origin, zonerec.ChainOrigin)
		if err != nil {
			return err
		}
		ids = []string{id}
	} else {
		ids = h.chainIDs(zonerec.ChainOrigin)
	}
	domains := map[string]bool{}
	for _, id := range ids {
		oc := h.st.Chains[id]
		if st, _, err := h.tipState(oc); err == nil && st.Origin.Signed() && oc.Domain != "" {
			domains[oc.Domain] = true
		} else if *origin != "" {
			return usagef("origin %s is not signed: bdns sign first", short(id))
		}
	}
	if len(domains) == 0 {
		return usagef("no origin of this home is signed yet: bdns sign first")
	}
	key, err := h.ksk(ctx, ks.KSK, *source)
	if err != nil {
		return err
	}
	now := h.c.now()
	names := make([]string, 0, len(domains))
	for d := range domains {
		names = append(names, d)
	}
	sort.Strings(names)
	for _, domain := range names {
		z := &zonesign.Zone{Domain: domain, Now: now}
		kskRR, err := h.keyZone(ctx, z, ks)
		if err != nil {
			return err
		}
		keys, err := keyRDATA(z)
		if err != nil {
			return err
		}
		b := &Bundle{Domain: domain, KSK: ks.KSK, TTL: h.cfg.Signing.dnskeyTTL()}
		for _, k := range keys {
			b.Keys = append(b.Keys, base64.StdEncoding.EncodeToString(k))
		}
		for i := range n {
			from := now.Add(time.Duration(i) * step)
			z.Inception, z.Expiration = uint32(from.Add(-inception).Unix()), uint32(from.Add(lifetime).Unix()) //nolint:gosec // before 2106
			sig, err := z.SignKeys(zonesign.Key{DNSKEY: kskRR, Signer: key})
			if err != nil {
				return err
			}
			b.RRSIGs = append(b.RRSIGs, base64.StdEncoding.EncodeToString(sig))
		}
		if len(b.RRSIGs) == 0 {
			// Never in place of a bundle that has signatures.
			return fmt.Errorf("%s: the bundle came out empty: nothing was kept", domain)
		}
		kept := h.st.Bundles[:0]
		for _, x := range h.st.Bundles {
			if x.Domain != domain {
				kept = append(kept, x)
			}
		}
		h.st.Bundles = append(kept, b)
		end := time.Unix(int64(b.last()), 0).Add(-refresh)
		h.c.printf("%s: %d signature(s) over the DNSKEY set by KSK %d (key tag %d), each valid %v, one taking over every %v; the bundle serves until %s: the next session before then",
			domain, n, ks.KSK, kskRR.KeyTag(), lifetime, step, end.UTC().Format(time.RFC3339))
	}
	return h.save()
}

// bundleNote is what keep -sign says of a signed origin's bundle: that it is
// over another DNSKEY set than the one served, or runs out within
// bundleWarn. Empty when there is nothing to say.
func (h *home) bundleNote(domain string, keys [][]byte, ttl uint32, refresh time.Duration) string {
	b := h.bundleFor(domain)
	if b == nil {
		return ""
	}
	if !b.over(keys, ttl) {
		return "the pre-signed bundle is over another DNSKEY set than the one served: bdns key bundle -ksk-wallet SRC makes one over this set"
	}
	end := time.Unix(int64(b.last()), 0).Add(-refresh)
	if left := end.Sub(h.c.now()); left < bundleWarn {
		what := "runs out at " + end.UTC().Format(time.RFC3339)
		if left <= 0 {
			what = "has run out"
		}
		return fmt.Sprintf("the pre-signed bundle %s: bdns key bundle -ksk-wallet SRC makes the next", what)
	}
	return ""
}
