package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/zonesign"
	"github.com/lightwebinc/bdns/zonerec"
)

// Key rolls (RFC 7583). A roll is staged: each run of bdns roll does the
// next step once the wait the step before set has passed, signs every
// signed origin of the home with the key set the step leaves, and says
// how long the next step waits. The waits are what keep every resolver,
// whatever it holds in its cache, able to validate throughout:
//
//	ZSK, pre-publish (section 3.2.1)
//	  1 publish  the new ZSK joins the DNSKEY set; the old one signs
//	             wait: propagation + the DNSKEY TTL
//	  2 active   the new ZSK signs; the old one stays published
//	             wait: propagation + the zone's greatest TTL
//	  3 retire   the old ZSK leaves the DNSKEY set
//
//	KSK, double-DS (section 3.3.2)
//	  1 ds       the new KSK's DS goes to the parent beside the old one
//	             wait: propagation + the parent's DS TTL
//	  2 swap     the new KSK replaces the old in the DNSKEY set and signs it
//	             wait: propagation + the DNSKEY TTL
//	  3 done     the old DS leaves the parent
//
// A step that changes the DNSKEY set (ZSK 1 and 3, KSK 2) needs the KSK
// source: the KSK signs the new set.

// Roll is a key roll under way.
type Roll struct {
	// Role is zsk or ksk; From is the generation rolled out, To the one
	// rolled in.
	Role string `json:"role"`
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
	// Step is the last step done, 1 or 2; At when it was done and Wait
	// how long the next step waits after it, in seconds.
	Step int    `json:"step"`
	At   int64  `json:"at"`
	Wait uint64 `json:"wait"`
	// TTL is the greatest TTL of a signed set seen served since step 1:
	// data the old ZSK signed may be cached that long.
	TTL uint32 `json:"ttl,omitempty"`
}

// due is when the roll's next step may run.
func (r *Roll) due() time.Time {
	return time.Unix(r.At, 0).Add(time.Duration(r.Wait) * time.Second) //nolint:gosec // a wait in seconds
}

const rollSynopsis = `roll zsk [-propagation D] [-ksk-wallet SRC] [-wait D]
roll ksk [-generation N] [-propagation D] [-ds-ttl D] [-ksk-wallet SRC] [-wait D]
roll status

Roll the home's ZSK (pre-publish) or KSK (double DS), RFC 7583: each run
does the next of three steps once the step before has waited long enough,
signs every signed origin of the home, and prints when the next step may
run. A step that changes the DNSKEY set needs the KSK source. A KSK roll
takes a KSK already on record (bdns key ksk -generation N) and prints the
DS records the parent must hold.`

func (c *cli) cmdRoll(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("roll takes a command: bdns roll zsk, bdns roll ksk, bdns roll status")
	}
	role := args[0]
	if role != "zsk" && role != "ksk" && role != "status" {
		return usagef("roll takes a command: bdns roll zsk, bdns roll ksk, bdns roll status")
	}
	fs := c.flagSet("roll "+role, rollSynopsis)
	var gen *uint64
	var dsTTL *time.Duration
	propagation, source, wait := new(time.Duration), new(string), new(time.Duration)
	if role != "status" {
		propagation = fs.Duration("propagation", time.Hour, "how long a signed state takes to reach every server and resolver's first fetch, beyond the TTLs")
		source = fs.String("ksk-wallet", "", "the KSK source: a key file or a wallet URL (default ksk_wallet)")
		wait = fs.Duration("wait", 0, "wait this long for each origin's latest state to mine (default: do not wait)")
	}
	if role == "ksk" {
		gen = fs.Uint64("generation", 0, "the KSK rolled in, on record (default the next one on record)")
		dsTTL = fs.Duration("ds-ttl", 24*time.Hour, "the DS TTL at the parent")
	}
	rest, err := fs.parse(args[1:])
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("roll %s takes flags only", role)
	}
	if *propagation < 0 || (dsTTL != nil && *dsTTL < 0) {
		return usagef("a wait is 0 or more")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if role == "status" {
		return h.rollStatus()
	}
	h.ready(ctx)
	ks, err := h.keySet()
	if err != nil {
		return err
	}
	if h.st.DNSSEC == nil {
		return usagef("no origin of this home is signed yet: bdns sign first")
	}
	r := ks.Roll
	switch {
	case r != nil && r.Role != role:
		return usagef("a %s roll is under way (step %d of 3): it ends first", r.Role, r.Step)
	case r != nil && h.c.now().Before(r.due()):
		return fmt.Errorf("the %s roll's step %d of 3 waits until %s (%s more): the keys a resolver may hold until then must still validate",
			role, r.Step+1, r.due().UTC().Format(time.RFC3339), r.due().Sub(h.c.now()).Round(time.Second))
	}
	if role == "zsk" {
		return h.rollZSK(ctx, ks, *propagation, *source, *wait)
	}
	return h.rollKSK(ctx, ks, *gen, *propagation, *dsTTL, *source, *wait)
}

// signedOrigins are the home's origins whose latest state is signed.
func (h *home) signedOrigins() []string {
	var out []string
	for _, id := range h.chainIDs(zonerec.ChainOrigin) {
		if st, _, err := h.tipState(h.st.Chains[id]); err == nil && st.Origin.Signed() {
			out = append(out, id)
		}
	}
	return out
}

// served is the greatest TTLs a resolver may hold from the signed
// origins, over the states served before a step and the states it
// publishes: of any signed set, and of the DNSKEY set.
type served struct{ maxTTL, dnskeyTTL uint32 }

func (s *served) note(x *zonerec.Sigs) {
	if x == nil {
		return
	}
	_, k := zonesign.DNSKEYSet(x)
	s.maxTTL, s.dnskeyTTL = max(s.maxTTL, zonesign.MaxTTL(x)), max(s.dnskeyTTL, k)
}

// prevSigs is the signatures object of the chain's state before its latest,
// when the home keeps it; nil otherwise.
func (h *home) prevSigs(c *Chain) *zonerec.Sigs {
	if c.Prev == nil || c.Prev.Sigs == "" {
		return nil
	}
	raw, err := os.ReadFile(h.objectPath(c.Prev.Sigs))
	if err != nil {
		return nil
	}
	s, err := zonerec.DecodeSigs(raw)
	if err != nil {
		return nil
	}
	return s
}

// rollSign signs every signed origin with the key set ks, the KSK signing
// the DNSKEY set when kskSigns. Every origin's latest state is mined first,
// or nothing is signed. It returns the TTLs served before and after.
func (h *home) rollSign(ctx context.Context, ks *KeySet, kskSigns bool, source string, wait time.Duration) (served, error) {
	var sv served
	ids := h.signedOrigins()
	if len(ids) == 0 {
		return sv, usagef("no origin of this home is signed: bdns sign first")
	}
	for _, id := range ids {
		if err := h.settled(ctx, id, h.st.Chains[id], wait); err != nil {
			return sv, err
		}
		s, err := h.sigsObject(h.st.Chains[id])
		if err != nil {
			return sv, fmt.Errorf("origin %s: reading what it serves: %w", short(id), err)
		}
		sv.note(s)
		// The state before it may still be cached, with its TTLs.
		sv.note(h.prevSigs(h.st.Chains[id]))
	}
	var errs []error
	var hosts error
	for _, id := range ids {
		// The home takes ks with the first state signed with it.
		if err := h.signAndPublish(ctx, id, 0, signOpts{source: source, useKSK: kskSigns, keys: ks}); hostsOnly(err) {
			hosts = err
		} else if err != nil {
			errs = append(errs, fmt.Errorf("origin %s: %w", short(id), err))
			continue
		}
		s, err := h.sigsObject(h.st.Chains[id])
		if err != nil || s == nil {
			errs = append(errs, fmt.Errorf("origin %s: reading what was signed: %v", short(id), err))
			continue
		}
		sv.note(s)
	}
	if len(errs) > 0 {
		return sv, errors.Join(errs...)
	}
	return sv, hosts
}

// hostsOnly reports an error that is only hosts not taking what was
// published (exit 7): the states are kept and signed, bdns confirm sends
// them again, and the roll's step is done.
func hostsOnly(err error) bool {
	var e *exitError
	return err != nil && errors.As(err, &e) && e.code == exitHosts
}

// stepDone records a step and prints when the next may run.
func (h *home) stepDone(r *Roll, step int, wait time.Duration, next string) error {
	r.Step, r.At, r.Wait = step, h.c.now().Unix(), uint64(wait/time.Second) //nolint:gosec // a wait
	if err := h.save(); err != nil {
		return err
	}
	h.c.printf("%s roll %d to %d: step %d of 3 done; step %d (%s) may run at %s, after %s",
		r.Role, r.From, r.To, step, step+1, next, r.due().UTC().Format(time.RFC3339), wait)
	return nil
}

func (h *home) rollZSK(ctx context.Context, ks *KeySet, propagation time.Duration, source string, wait time.Duration) error {
	next := *ks
	r := ks.Roll
	switch {
	case r == nil || r.Step == 0:
		// 1, publish: the new ZSK joins the DNSKEY set. Step 0 is a step 1
		// whose state was published and not recorded: done again.
		if r == nil {
			to := ks.ZSKs[len(ks.ZSKs)-1] + 1
			if to > dnskey.MaxGeneration {
				return usagef("the ZSK is at the greatest generation")
			}
			next.ZSKs = append(append([]uint64{}, ks.ZSKs...), to)
			next.Roll = &Roll{Role: "zsk", From: ks.ZSK, To: to}
		}
		r = next.Roll
		if err := next.check(h.st.KSKs); err != nil {
			return err
		}
		sv, err := h.rollSign(ctx, &next, true, source, wait)
		if err != nil && !hostsOnly(err) {
			return err
		}
		r.TTL = max(r.TTL, sv.maxTTL)
		return errors.Join(h.stepDone(r, 1, propagation+time.Duration(sv.dnskeyTTL)*time.Second, "the new ZSK signs"), err)
	case r.Step == 1:
		// 2, active: the new ZSK signs, the old stays published.
		// The roll stays at step 1 until step 2 is recorded: a run stopped
		// between the two does step 2 again.
		roll := *r
		next.ZSK, next.Roll = r.To, &roll
		sv, err := h.rollSign(ctx, &next, false, source, wait)
		if err != nil && !hostsOnly(err) {
			return err
		}
		// Data signed by the old ZSK may be cached until the greatest TTL
		// served since step 1: before step 1 and the state before it, and
		// before and after this step.
		next.Roll.TTL = max(next.Roll.TTL, sv.maxTTL)
		return errors.Join(h.stepDone(next.Roll, 2, propagation+time.Duration(next.Roll.TTL)*time.Second, "the old ZSK leaves"), err)
	default:
		// 3, retire: the old ZSK leaves the DNSKEY set. The roll stays at
		// step 2 until every origin is signed without the old ZSK: a run
		// stopped part way does step 3 again.
		var keep []uint64
		for _, g := range ks.ZSKs {
			if g != r.From {
				keep = append(keep, g)
			}
		}
		roll := *r
		next.ZSKs, next.Roll = keep, &roll
		_, err := h.rollSign(ctx, &next, true, source, wait)
		if err != nil && !hostsOnly(err) {
			return err
		}
		next.Roll = nil
		h.st.DNSSEC = &next
		if serr := h.save(); serr != nil {
			return serr
		}
		h.c.printf("zsk roll %d to %d: step 3 of 3 done; ZSK %d alone signs", r.From, r.To, r.To)
		return err
	}
}

// printDS prints a recorded KSK's DS records, digest types 2 and 4.
func (h *home) printDS(gen uint64, what string) error {
	rec := kskRecord(h.st.KSKs, gen)
	pub, _ := base64.StdEncoding.DecodeString(rec.Public)
	for _, id := range h.signedOrigins() {
		dom := h.st.Chains[id].Domain
		rr, err := dnskey.NewDNSKEY(dom, 3600, dnskey.KSK, pub)
		if err != nil {
			return err
		}
		for _, t := range []uint8{dns.SHA256, dns.SHA384} {
			h.c.printf("%s ; %s, ksk generation %d", rr.ToDS(t), what, gen)
		}
	}
	return nil
}

func (h *home) rollKSK(ctx context.Context, ks *KeySet, gen uint64, propagation, dsTTL time.Duration, source string, wait time.Duration) error {
	next := *ks
	r := ks.Roll
	switch {
	case r == nil:
		// 1, ds: the new KSK's DS goes to the parent beside the old one.
		// The zone does not change.
		if gen == 0 {
			for _, k := range h.st.KSKs {
				if k.Generation > ks.KSK {
					gen = k.Generation
					break
				}
			}
		}
		if gen == 0 || gen == ks.KSK || kskRecord(h.st.KSKs, gen) == nil {
			return usagef("roll ksk takes a KSK on record other than the one that signs (%d): bdns key ksk -generation %d makes the next", ks.KSK, ks.KSK+1)
		}
		if _, err := h.ksk(ctx, gen, source); err != nil {
			// The source must make the new KSK before the parent names it.
			return err
		}
		next.Roll = &Roll{Role: "ksk", From: ks.KSK, To: gen}
		h.st.DNSSEC = &next
		if err := h.printDS(gen, "add at the parent, beside the old"); err != nil {
			return err
		}
		return h.stepDone(next.Roll, 1, propagation+dsTTL, "the new KSK signs, once the parent serves the new DS")
	case r.Step == 1:
		// 2, swap: the new KSK replaces the old and signs the DNSKEY set.
		roll := *r
		next.KSKs, next.KSK, next.Roll = []uint64{r.To}, r.To, &roll
		sv, err := h.rollSign(ctx, &next, true, source, wait)
		if err != nil && !hostsOnly(err) {
			return err
		}
		return errors.Join(h.stepDone(next.Roll, 2, propagation+time.Duration(sv.dnskeyTTL)*time.Second, "the old DS leaves the parent"), err)
	default:
		// 3, done: the old DS leaves the parent.
		next.Roll = nil
		h.st.DNSSEC = &next
		if err := h.save(); err != nil {
			return err
		}
		if err := h.printDS(r.From, "remove at the parent"); err != nil {
			return err
		}
		h.c.printf("ksk roll %d to %d: step 3 of 3 done; remove the old DS at the parent: KSK %d alone signs", r.From, r.To, r.To)
		return nil
	}
}

func (h *home) rollStatus() error {
	ks := h.st.DNSSEC
	if ks == nil {
		h.c.printf("no key set: no origin of this home is signed")
		return nil
	}
	h.c.printf("zsk %v, signing %d", ks.ZSKs, ks.ZSK)
	h.c.printf("ksk %v, signing %d", ks.KSKs, ks.KSK)
	switch r := ks.Roll; {
	case r == nil:
	case r.At == 0:
		h.c.printf("%s roll %d to %d: step 1 of 3 began and is not done: bdns roll %s does it again", r.Role, r.From, r.To, r.Role)
	default:
		h.c.printf("%s roll %d to %d: step %d of 3 done; step %d may run at %s", r.Role, r.From, r.To, r.Step, r.Step+1, r.due().UTC().Format(time.RFC3339))
	}
	return nil
}
