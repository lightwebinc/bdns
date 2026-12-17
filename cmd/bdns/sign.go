package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/internal/zonesign"
	"github.com/lightwebinc/bdns/zonerec"
)

// Signing a zone (docs/spec.md section 6.1): the publisher signs what each
// of its origins answers, as a renderer writes it, and publishes the
// signatures in a signed origin state. The ZSK is made from the home's
// wallet at each signing; the KSK from the KSK source, only when the
// DNSKEY set needs a new signature. Neither is ever written anywhere.

// KeySet is the home's DNSSEC keys in use: the generations the DNSKEY set
// holds, and which of them sign. A roll changes it (roll.go).
type KeySet struct {
	// ZSKs are the ZSK generations in the DNSKEY set, ascending; ZSK is
	// the one that signs every set but the DNSKEY set.
	ZSKs []uint64 `json:"zsks"`
	ZSK  uint64   `json:"zsk"`
	// KSKs are the KSK generations in the DNSKEY set, ascending, each on
	// record (State.KSKs); KSK is the one that signs the DNSKEY set.
	KSKs []uint64 `json:"ksks"`
	KSK  uint64   `json:"ksk"`
	// Roll is a key roll under way (roll.go).
	Roll *Roll `json:"roll,omitempty"`
}

func (k *KeySet) check(records []*KSKRecord) error {
	if len(k.ZSKs) == 0 || len(k.KSKs) == 0 || len(k.ZSKs)+len(k.KSKs) > zonerec.MaxDNSKEYs {
		return fmt.Errorf("dnssec: %d ZSKs and %d KSKs: 1 or more of each, %d at most", len(k.ZSKs), len(k.KSKs), zonerec.MaxDNSKEYs)
	}
	for _, l := range [][]uint64{k.ZSKs, k.KSKs} {
		for i, g := range l {
			if g < 1 || g > dnskey.MaxGeneration || (i > 0 && g <= l[i-1]) {
				return fmt.Errorf("dnssec: generations %v are not ascending and distinct, 1 to %d", l, uint64(dnskey.MaxGeneration))
			}
		}
	}
	if !hasGen(k.ZSKs, k.ZSK) || !hasGen(k.KSKs, k.KSK) {
		return fmt.Errorf("dnssec: the signing ZSK %d or KSK %d is not in the DNSKEY set", k.ZSK, k.KSK)
	}
	for _, g := range k.KSKs {
		if kskRecord(records, g) == nil {
			return fmt.Errorf("dnssec: KSK generation %d is not on record (bdns key ksk)", g)
		}
	}
	return nil
}

func hasGen(l []uint64, g uint64) bool {
	for _, x := range l {
		if x == g {
			return true
		}
	}
	return false
}

func kskRecord(records []*KSKRecord, g uint64) *KSKRecord {
	for _, r := range records {
		if r.Generation == g {
			return r
		}
	}
	return nil
}

// SigningConfig is config.json's signing block. A zero field takes its
// default: the lifetimes ruled for the bd zones (D9: 56 days, a new
// signature when 35 are left, inception an hour back), DNSKEY TTL 3600.
type SigningConfig struct {
	// DNSKEYTTL is the DNSKEY set's TTL.
	DNSKEYTTL uint32 `json:"dnskey_ttl,omitempty"`
	// InceptionSeconds is how far before the signing a signature's
	// inception is put, for clocks that run behind.
	InceptionSeconds uint64 `json:"inception_seconds,omitempty"`
	// LifetimeSeconds is how long a signature is valid from the signing.
	LifetimeSeconds uint64 `json:"lifetime_seconds,omitempty"`
	// RefreshSeconds: bdns keep -sign signs again when less than this is
	// left of a signature.
	RefreshSeconds uint64 `json:"refresh_seconds,omitempty"`
}

// The signing defaults.
const (
	defaultDNSKEYTTL = 3600
	defaultInception = time.Hour
	defaultLifetime  = 56 * 24 * time.Hour
	defaultRefresh   = 35 * 24 * time.Hour
	// maxLifetime bounds a lifetime well inside RFC 4034's serial
	// arithmetic on 32-bit times (2^31 seconds).
	maxLifetime = 366 * 24 * time.Hour
)

func secondsOr(s uint64, def time.Duration) time.Duration {
	if s == 0 {
		return def
	}
	return time.Duration(s) * time.Second //nolint:gosec // bounded by check
}

func (c *SigningConfig) dnskeyTTL() uint32 {
	if c == nil || c.DNSKEYTTL == 0 {
		return defaultDNSKEYTTL
	}
	return c.DNSKEYTTL
}

func (c *SigningConfig) times() (inception, lifetime, refresh time.Duration) {
	if c == nil {
		return defaultInception, defaultLifetime, defaultRefresh
	}
	return secondsOr(c.InceptionSeconds, defaultInception), secondsOr(c.LifetimeSeconds, defaultLifetime), secondsOr(c.RefreshSeconds, defaultRefresh)
}

func (c *SigningConfig) check() error {
	if c == nil {
		return nil
	}
	for _, s := range []uint64{c.InceptionSeconds, c.LifetimeSeconds, c.RefreshSeconds} {
		if s > uint64(maxLifetime/time.Second) {
			return fmt.Errorf("a time over %d seconds", uint64(maxLifetime/time.Second))
		}
	}
	if c.DNSKEYTTL > 1<<31-1 {
		return fmt.Errorf("dnskey_ttl over %d", 1<<31-1)
	}
	if _, life, refresh := c.times(); refresh >= life {
		return fmt.Errorf("refresh_seconds (%v) is not less than lifetime_seconds (%v)", refresh, life)
	}
	return nil
}

// signOpts are what a command passes to signDraft.
type signOpts struct {
	// source is the KSK source named on the command line; useKSK has the
	// KSK sign the DNSKEY set even when an earlier signature would do.
	source string
	useKSK bool
	// soa holds the SOA fields named on the command line (a zero number,
	// or an empty name, keeps the earlier one).
	soa render.SOAConfig
	// quiet keeps the summary line from being printed.
	quiet bool
	// renew is a signing whose only reason is the DNSKEY set's signature
	// falling due: one that cannot have the KSK sign returns errCarriedDue
	// and publishes nothing, since carrying the old signature again would
	// change nothing a resolver sees.
	renew bool
	// keys is the key set to sign with, in place of the home's: a roll's
	// next step. The home takes it once a state signed with it is recorded.
	keys *KeySet
}

// errCarriedDue is a renewal of the DNSKEY set's signature that the KSK
// could not make: nothing was signed.
var errCarriedDue = errors.New("the DNSKEY set's signature is due and the KSK did not sign")

// sigsObject is the signatures object of the chain's latest state, when it
// is a signed state whose object the home keeps.
func (h *home) sigsObject(c *Chain) (*zonerec.Sigs, error) {
	if c.Tip == nil || c.Tip.Sigs == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(h.objectPath(c.Tip.Sigs))
	if err != nil {
		return nil, fmt.Errorf("the signatures object of the latest state: %w", err)
	}
	return zonerec.DecodeSigs(raw)
}

// sigsPieces are a draft's signatures pieces, none for an unsigned state.
func (h *home) sigsPieces(d *draft) []*zonerec.Piece {
	if d.sigs == nil || d.state == nil {
		return nil
	}
	return zonerec.CutSigs(d.state, h.genesis(), d.sigs)
}

// keySet is the home's key set, made at the first signing: ZSK 1 and the
// latest KSK on record.
func (h *home) keySet() (*KeySet, error) {
	if h.st.DNSSEC != nil {
		if err := h.st.DNSSEC.check(h.st.KSKs); err != nil {
			return nil, fmt.Errorf("%s: %w", statePath(h.dir), err)
		}
		return h.st.DNSSEC, nil
	}
	if err := checkKSKs(h.st.KSKs); err != nil {
		return nil, fmt.Errorf("%s: %w", statePath(h.dir), err)
	}
	if len(h.st.KSKs) == 0 {
		return nil, usagef("no KSK on record: bdns key ksk makes one from the KSK source, and its DS goes to the parent zone")
	}
	g := h.st.KSKs[len(h.st.KSKs)-1].Generation
	return &KeySet{ZSKs: []uint64{1}, ZSK: 1, KSKs: []uint64{g}, KSK: g}, nil
}

// zsk is the home's ZSK of a generation, made from its wallet.
func (h *home) zsk(ctx context.Context, gen uint64) (*dnskey.Key, error) {
	return dnskey.Derive(ctx, h.w, Originator, h.st.Context, dnskey.ZSK, gen)
}

// ksk is the KSK of a generation, made from the KSK source: source when
// named, else ksk_wallet, else the home's own wallet for a KSK recorded
// from it (-hot-ksk). It must give the key on record.
func (h *home) ksk(ctx context.Context, gen uint64, source string) (*dnskey.Key, error) {
	rec := kskRecord(h.st.KSKs, gen)
	if rec == nil {
		return nil, usagef("KSK generation %d is not on record: bdns key ksk -generation %d makes it", gen, gen)
	}
	if source == "" {
		source = h.cfg.KSKWallet
	}
	w := dnskey.Wallet(h.w)
	if source != "" {
		kw, _, err := h.c.openKey(ctx, "KSK source", source, h.dir)
		if err != nil {
			return nil, err
		}
		w = kw
	} else if !rec.Hot {
		return nil, usagef("the KSK must sign the DNSKEY set, and no KSK source is named: -ksk-wallet SRC, or ksk_wallet in config.json")
	}
	key, err := dnskey.Derive(ctx, w, Originator, h.st.Context, dnskey.KSK, gen)
	if err != nil {
		return nil, err
	}
	pub, _ := key.Public().(*ecdsa.PublicKey)
	if got := base64.StdEncoding.EncodeToString(dnskey.PublicBytes(pub)); got != rec.Public {
		return nil, fmt.Errorf("the KSK source makes another key for generation %d than the one on record (from source %s): name that source", gen, rec.Source)
	}
	return key, nil
}

// signDraft signs what the draft's origin state answers with its record
// set's latest state, and makes the draft a signed state: keys 19 to 22
// and the signatures object (spec section 6.1). The draft's leaves are in
// key order. The DNSKEY set is signed by the KSK when opts asks for it, or
// when no earlier signature over the same set has more than the refresh
// time left and a KSK source is at hand; otherwise the earlier signature
// is carried while it is valid, with a warning once it is due.
func (h *home) signDraft(ctx context.Context, d *draft, opts signOpts) error {
	c := d.chain
	if c.Domain == "" {
		return usagef("origin %s has no domain in this home: name it, bdns sign -domain NAME", short(d.id))
	}
	base := h.st.Chains[c.Base]
	if base == nil {
		return usagef("this home does not hold origin %s's record set %s: it signs only what it can read", short(d.id), short(c.Base))
	}
	bst, _, err := h.tipState(base)
	if err != nil {
		return err
	}
	if !d.origin.AnswersWith(bst.Set) {
		return fmt.Errorf("record set %s seq %d does not list origin %s's commitment: there is nothing it answers", short(c.Base), bst.Set.Seq, short(d.id))
	}
	set, err := h.leavesOf(base)
	if err != nil {
		return err
	}
	probe := *d.origin
	probe.DNSSEC = &zonerec.DNSSEC{}
	answer, err := probe.Answer(set, d.leaves)
	if err != nil {
		return checkRefusal(err, " over what the origin answers with its record set")
	}
	kept, ruled, skipped := render.Written(answer, c.Domain)
	if len(skipped) > 0 {
		var why []string
		for _, s := range skipped {
			why = append(why, fmt.Sprintf("%s %s: %s", s.Leaf.Name, dns.TypeToString[s.Leaf.Type], s.Why))
		}
		return failf(exitCheck, "refused: a renderer leaves out %s, so it would be served unsigned; nothing was signed", strings.Join(why, "; "))
	}
	serial := uint64(d.origin.Serial) + bst.Set.Seq
	if serial > zonerec.MaxSerial {
		return fmt.Errorf("the origin's serial %d and the record set's seq %d pass %d: make a new origin", d.origin.Serial, bst.Set.Seq, uint64(zonerec.MaxSerial))
	}
	prev, err := h.sigsObject(c)
	if err != nil {
		return err
	}
	if prev != nil && uint64(prev.Serial) >= serial {
		return fmt.Errorf("the rendered serial would be %d, and the latest signed state names %d: a signed state never goes back", serial, prev.Serial)
	}

	// The keys: the DNSKEY set, the ZSK that signs, and what signs the
	// DNSKEY set.
	ks := opts.keys
	if ks == nil {
		if ks, err = h.keySet(); err != nil {
			return err
		}
	} else if err := ks.check(h.st.KSKs); err != nil {
		return err
	}
	z := &zonesign.Zone{Domain: c.Domain, Leaves: kept, Ruled: ruled, Serial: uint32(serial), Now: h.c.now()}
	kskRR, err := h.keyZone(ctx, z, ks)
	if err != nil {
		return err
	}
	inception, lifetime, refresh := h.cfg.Signing.times()
	now := h.c.now()
	z.Inception, z.Expiration = uint32(now.Add(-inception).Unix()), uint32(now.Add(lifetime).Unix()) //nolint:gosec // before 2106
	if err := h.dnskeySigner(ctx, z, prev, ks.KSK, kskRR, opts, refresh); err != nil {
		return err
	}

	// The SOA: the flags', else the latest signed state's, else what the
	// renderer writes by default.
	z.SOA, err = soaFor(c.Domain, kept, prev, opts.soa)
	if err != nil {
		return err
	}
	sigs, err := zonesign.Sign(z)
	if err != nil {
		if errors.Is(err, zonesign.ErrMemberRule) || errors.Is(err, zonesign.ErrZone) {
			return failf(exitCheck, "refused: %v; nothing was signed", err)
		}
		return err
	}
	raw, err := sigs.Encode()
	if err != nil {
		return err
	}
	var keys [][]byte
	for _, k := range z.DNSKEYs {
		b, err := zonesign.RDATA(k)
		if err != nil {
			return err
		}
		keys = append(keys, b)
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	covers, err := chainHash(base.Tip.Txid)
	if err != nil {
		return err
	}
	d.origin.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: sha256.Sum256(raw), SigSize: uint64(len(raw)), CoversTxid: [32]byte(covers)})
	if _, err := d.origin.CheckSigs(raw); err != nil {
		return fmt.Errorf("the signatures object does not hold to the state: %w", err)
	}
	sum := sha256.Sum256(raw)
	d.sigs, d.sigsData, d.keys = raw, hex.EncodeToString(sum[:]), ks
	if !opts.quiet {
		dk, rest := zonesign.Expires(sigs)
		h.c.printf("%s: signed serial %d, covering record set %s seq %d: %d set(s), %d NSEC, ZSK %d (key tag %d), DNSKEY set by KSK %d (key tag %d)%s; valid until %s, the DNSKEY set until %s",
			d.what(), serial, short(c.Base), bst.Set.Seq, len(sigs.Sets), len(sigs.Denial), ks.ZSK, z.ZSK.DNSKEY.KeyTag(), ks.KSK, kskRR.KeyTag(),
			map[bool]string{true: ", carried", false: ""}[len(z.KSKs) == 0], stamp(rest), stamp(dk))
	}
	return nil
}

// keyZone puts the key set's DNSKEY set in z, for z's domain, and the ZSK
// that signs; it returns the DNSKEY of the KSK that signs the set.
func (h *home) keyZone(ctx context.Context, z *zonesign.Zone, ks *KeySet) (*dns.DNSKEY, error) {
	ttl := h.cfg.Signing.dnskeyTTL()
	for _, g := range ks.ZSKs {
		k, err := h.zsk(ctx, g)
		if err != nil {
			return nil, err
		}
		rr, err := k.DNSKEY(z.Domain, ttl)
		if err != nil {
			return nil, err
		}
		z.DNSKEYs = append(z.DNSKEYs, rr)
		if g == ks.ZSK {
			z.ZSK = zonesign.Key{DNSKEY: rr, Signer: k}
		}
	}
	var kskRR *dns.DNSKEY
	for _, g := range ks.KSKs {
		pub, _ := base64.StdEncoding.DecodeString(kskRecord(h.st.KSKs, g).Public)
		rr, err := dnskey.NewDNSKEY(z.Domain, ttl, dnskey.KSK, pub)
		if err != nil {
			return nil, err
		}
		z.DNSKEYs = append(z.DNSKEYs, rr)
		if g == ks.KSK {
			kskRR = rr
		}
	}
	return kskRR, nil
}

// stamp is an RRSIG time as a person reads it.
func stamp(t uint32) string { return time.Unix(int64(t), 0).UTC().Format(time.RFC3339) }

// dnskeySigner decides what signs the DNSKEY set: the KSK, or the latest
// signed state's signature over the same set, carried.
func (h *home) dnskeySigner(ctx context.Context, z *zonesign.Zone, prev *zonerec.Sigs, gen uint64, rr *dns.DNSKEY, opts signOpts, refresh time.Duration) error {
	var carried [][]byte
	if prev != nil {
		carried, _ = zonesign.DNSKEYSet(prev)
	}
	// Whether the carried signatures hold over this set, and until when.
	holds, until := false, uint32(0)
	if len(carried) > 0 {
		if err := z.CheckCarried(carried); err == nil {
			holds = true
			for _, r := range carried {
				if e := zonesign.Expiration(r); until == 0 || e < until {
					until = e
				}
			}
		}
	}
	due := !holds || time.Unix(int64(until), 0).Sub(z.Now) < refresh
	kskAtHand := opts.source != "" || h.cfg.KSKWallet != "" || kskRecord(h.st.KSKs, gen).Hot
	if due && !opts.useKSK {
		// A signature the KSK made ahead (bdns key bundle), valid now
		// and later than the one carried, takes over with no KSK source;
		// the KSK signs only when the bundle has none that is not due.
		if sig, exp := h.fromBundle(z); sig != nil && (!holds || exp > until) &&
			(time.Unix(int64(exp), 0).Sub(z.Now) >= refresh || !kskAtHand) {
			z.Carried = [][]byte{sig}
			if !opts.quiet {
				h.c.printf("the DNSKEY set's signature is the pre-signed bundle's next, valid until %s", stamp(exp))
			}
			return nil
		}
	}
	if opts.useKSK || (due && (kskAtHand || !holds)) {
		k, err := h.ksk(ctx, gen, opts.source)
		switch {
		case err == nil:
			z.KSKs = []zonesign.Key{{DNSKEY: rr, Signer: k}}
			return nil
		case opts.useKSK || !holds:
			return err
		case opts.renew:
			return fmt.Errorf("%w: the KSK source did not answer (%v); the signature is valid until %s", errCarriedDue, err, stamp(until))
		}
		h.c.notef("warning: the KSK source did not answer (%v): the DNSKEY set keeps its signature, valid until %s", err, stamp(until))
	} else if due && opts.renew {
		return fmt.Errorf("%w: no KSK source is at hand (ksk_wallet); the signature is valid until %s: bdns sign -ksk-wallet SRC renews it", errCarriedDue, stamp(until))
	} else if due {
		h.c.notef("warning: the DNSKEY set's signature runs out at %s: bdns sign -ksk-wallet SRC renews it with the KSK", stamp(until))
	}
	z.Carried = carried
	return nil
}

// soaFor is the SOA a signed state names.
func soaFor(domain string, kept []*zonerec.Leaf, prev *zonerec.Sigs, flags render.SOAConfig) (zonerec.SOA, error) {
	def, _ := render.SOAOf(&render.Zone{Domain: domain, Leaves: kept})
	soa := def
	if prev != nil {
		p := prev.SOA
		soa = render.SOAConfig{MName: strings.Join(p.MName, "."), RName: strings.Join(p.RName, "."), TTL: p.TTL,
			Refresh: p.Refresh, Retry: p.Retry, Expire: p.Expire, Minimum: p.Minimum}
	}
	if flags.MName != "" {
		soa.MName = flags.MName
	}
	if flags.RName != "" {
		soa.RName = flags.RName
	}
	for _, f := range []struct{ to, from *uint32 }{{&soa.TTL, &flags.TTL}, {&soa.Refresh, &flags.Refresh}, {&soa.Retry, &flags.Retry},
		{&soa.Expire, &flags.Expire}, {&soa.Minimum, &flags.Minimum}} {
		if *f.from != 0 {
			*f.to = *f.from
		}
	}
	m, err := zonesign.Absolute(soa.MName)
	if err != nil {
		return zonerec.SOA{}, usagef("-mname %q: %v", soa.MName, err)
	}
	r, err := zonesign.Absolute(soa.RName)
	if err != nil {
		return zonerec.SOA{}, usagef("-rname %q: %v", soa.RName, err)
	}
	return zonerec.SOA{MName: m, RName: r, TTL: soa.TTL, Refresh: soa.Refresh, Retry: soa.Retry, Expire: soa.Expire, Minimum: soa.Minimum}, nil
}

const signSynopsis = `sign [-origin ID] [-domain NAME] [-wait D] [-ksk-wallet SRC] [-ksk]
     [-mname NAME] [-rname NAME] [-soa-ttl N] [-refresh N] [-retry N] [-expire N] [-minimum N]

Sign what the origin answers with its record set's latest state, as a
renderer writes it, and publish it as a signed origin state (spec section
6.1): the DNSKEY set, the SOA, an RRSIG over every set and the NSEC chain.
The ZSK is made from the home's wallet; the KSK, from the KSK source, signs
the DNSKEY set when that set changed, when its signature is due, or with
-ksk. The SOA fields are kept from the latest signed state unless named.`

func (c *cli) cmdSign(ctx context.Context, args []string) error {
	fs := c.flagSet("sign", signSynopsis)
	origin := fs.String("origin", "", "the origin: its identifier or its domain (default the home's one origin)")
	domain := fs.String("domain", "", "the origin's domain, kept in the home, when the home keeps none for it")
	wait := fs.Duration("wait", 0, "wait this long for the origin's latest state to mine (default: do not wait)")
	source := fs.String("ksk-wallet", "", "the KSK source: a key file or a wallet URL (default ksk_wallet)")
	useKSK := fs.Bool("ksk", false, "have the KSK sign the DNSKEY set even when its signature is not due")
	var soa render.SOAConfig
	fs.StringVar(&soa.MName, "mname", "", "the SOA's primary nameserver, a full name")
	fs.StringVar(&soa.RName, "rname", "", "the SOA's mailbox, a full name (hostmaster.example.com)")
	soaTTL := fs.Uint("soa-ttl", 0, "the SOA record's TTL")
	refresh := fs.Uint("refresh", 0, "the SOA refresh")
	retry := fs.Uint("retry", 0, "the SOA retry")
	expire := fs.Uint("expire", 0, "the SOA expire")
	minimum := fs.Uint("minimum", 0, "the SOA minimum, also the NSEC TTL's bound")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("sign takes flags only")
	}
	for _, f := range []struct {
		v  uint
		to *uint32
	}{{*soaTTL, &soa.TTL}, {*refresh, &soa.Refresh}, {*retry, &soa.Retry}, {*expire, &soa.Expire}, {*minimum, &soa.Minimum}} {
		if f.v > 1<<31-1 {
			return usagef("an SOA number is at most %d", 1<<31-1)
		}
		*f.to = uint32(f.v)
	}
	dom, err := domainFlag(*domain)
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	id, oc, err := h.resolve(*origin, zonerec.ChainOrigin)
	if err != nil {
		return err
	}
	switch {
	case dom != "" && oc.Domain != "" && dom != oc.Domain:
		return usagef("origin %s is kept under %s here, not %s", short(id), oc.Domain, dom)
	case dom != "":
		oc.Domain = dom
	}
	return h.signAndPublish(ctx, id, *wait, signOpts{source: *source, useKSK: *useKSK, soa: soa})
}

// signAndPublish writes the origin's next state, its own leaves unchanged,
// signed.
func (h *home) signAndPublish(ctx context.Context, id string, wait time.Duration, opts signOpts) error {
	oc := h.st.Chains[id]
	if err := h.settled(ctx, id, oc, wait); err != nil {
		return err
	}
	if oc = h.st.Chains[id]; oc == nil {
		return fmt.Errorf("chain %s is no longer held", id)
	}
	leaves, err := h.leavesOf(oc)
	if err != nil {
		return err
	}
	d, err := h.next(id, oc, leaves, nil)
	if err != nil {
		return err
	}
	zonerec.SortLeaves(d.leaves)
	if err := h.signDraft(ctx, d, opts); err != nil {
		return err
	}
	if err := h.prepare(d); err != nil {
		return err
	}
	return h.publish(ctx, []*draft{d})
}

// keepSign is bdns keep -sign's step: each signed origin of the home is
// signed again when its record set has a later state than the one it
// covers, or when less than the refresh time is left of the signatures the
// ZSK makes. A KSK whose signature is due signs only when its source is at
// hand (ksk_wallet, or a KSK from the home's wallet). An origin whose
// latest state waits for its block waits for the next pass.
func (c *cli) keepSign(ctx context.Context, dir string) error {
	h, err := c.open(ctx, dir)
	if errors.Is(err, errInUse) {
		c.notef("the home is in use: this pass signs nothing")
		return nil
	}
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	_, _, refresh := h.cfg.Signing.times()
	var errs []error
	for _, id := range h.chainIDs(zonerec.ChainOrigin) {
		oc := h.st.Chains[id]
		st, _, err := h.tipState(oc)
		if err != nil || !st.Origin.Signed() {
			continue
		}
		base := h.st.Chains[oc.Base]
		prev, err := h.sigsObject(oc)
		if err != nil || prev == nil || base == nil {
			why := "its record set is not held"
			switch {
			case err != nil:
				why = err.Error()
			case prev == nil:
				why = "its signatures object is not kept"
			}
			errs = append(errs, fmt.Errorf("origin %s: signed, and the home cannot read what it signed: %s", short(id), why))
			continue
		}
		if _, ttl := zonesign.DNSKEYSet(prev); oc.Domain != "" {
			if note := h.bundleNote(oc.Domain, st.Origin.DNSSEC.DNSKEYs, ttl, refresh); note != "" {
				c.warnEvery("bundle "+id, time.Hour, "warning: origin %s: %s", short(id), note)
			}
		}
		why, renew := "", false
		dk, rest := zonesign.Expires(prev)
		covered := st.Origin.DNSSEC.CoversTxid
		switch txid, _ := chainHash(base.Tip.Txid); {
		case [32]byte(txid) != covered:
			why = fmt.Sprintf("record set %s has seq %d", short(oc.Base), base.Tip.Seq)
		case time.Unix(int64(rest), 0).Sub(h.c.now()) < refresh:
			why = "its signatures run out at " + stamp(rest)
		case time.Unix(int64(dk), 0).Sub(h.c.now()) < refresh:
			why, renew = "the DNSKEY set's signature runs out at "+stamp(dk), true
		}
		if why == "" {
			continue
		}
		if !renew {
			c.printf("origin %s: signing again: %s", short(id), why)
		}
		if err := h.signAndPublish(ctx, id, 0, signOpts{renew: renew}); err != nil {
			if errors.Is(err, errCarriedDue) {
				// Nothing to publish: said once an hour, not every pass.
				c.warnEvery("dnskey "+id, time.Hour, "warning: origin %s: %v", short(id), err)
				continue
			}
			var e *exitError
			if errors.As(err, &e) && e.code == exitUnmined {
				c.notef("origin %s: %v", short(id), err)
				continue
			}
			errs = append(errs, fmt.Errorf("origin %s: %w", short(id), err))
		} else if renew {
			c.printf("origin %s: signed again: %s", short(id), why)
		}
	}
	return errors.Join(errs...)
}
