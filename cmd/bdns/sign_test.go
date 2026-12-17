package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

// signedView is a signed origin's latest state as the home keeps it.
type signedView struct {
	origin *zonerec.Origin
	sigs   *zonerec.Sigs
	set    *zonerec.RecordSet
	kept   []*zonerec.Leaf
	zone   []dns.RR
}

// signed reads the home's origin's latest state, holds its signatures
// object to it, and builds what a renderer would serve, apart from the
// signer: the record set's and the origin's leaves objects joined as an
// origin answers, the renderer's master file and the object's records.
func signed(t *testing.T, r *rig) *signedView {
	t.Helper()
	st := r.state()
	oid := r.onlyChain(st, "origin")
	oc := st.Chains[oid]
	base := st.Chains[oc.Base]
	read := func(c *Chain) (*zonerec.State, []*zonerec.Leaf) {
		tx, err := c.Tip.tx()
		if err != nil {
			t.Fatal(err)
		}
		s, _, err := zonerec.ReadState(tx)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(r.home + "/objects/" + c.Tip.Data)
		if err != nil {
			t.Fatal(err)
		}
		count, size := bounds(c.kind())
		ls, err := zonerec.DecodeLeaves(raw, count, size)
		if err != nil {
			t.Fatal(err)
		}
		return s, ls
	}
	ost, own := read(oc)
	sst, setLeaves := read(base)
	v := &signedView{origin: ost.Origin, set: sst.Set}
	if !v.origin.Signed() {
		t.Fatalf("origin seq %d is not signed", v.origin.Seq)
	}
	raw, err := os.ReadFile(r.home + "/objects/" + oc.Tip.Sigs)
	if err != nil {
		t.Fatal(err)
	}
	if v.sigs, err = v.origin.CheckSigs(raw); err != nil {
		t.Fatal(err)
	}
	// Key 22 is the txid in hash order, the reverse of the hex a txid is
	// shown in, read here apart from the code that wrote it.
	shown, err := hex.DecodeString(base.Tip.Txid)
	if err != nil || len(shown) != 32 {
		t.Fatalf("txid %q", base.Tip.Txid)
	}
	var want [32]byte
	for i := range shown {
		want[31-i] = shown[i]
	}
	if v.origin.DNSSEC.CoversTxid != want || v.origin.DNSSEC.CoversVout != 0 {
		t.Fatal("the signed state does not cover the record set's latest state")
	}
	if v.sigs.Serial != v.origin.Serial+uint32(v.set.Seq) {
		t.Fatalf("serial %d, origin %d, record set seq %d", v.sigs.Serial, v.origin.Serial, v.set.Seq)
	}
	answer, err := v.origin.Answer(setLeaves, own)
	if err != nil {
		t.Fatal(err)
	}
	v.kept, _, _ = render.Written(answer, "example.com")
	if v.zone, err = dnssectest.Zone("example.com", v.kept, v.sigs, v.origin.DNSSEC.DNSKEYs); err != nil {
		t.Fatal(err)
	}
	return v
}

// The publisher signs its zone end to end: the first signing needs the
// KSK; a change of the record set is signed again by keep -sign with the
// KSK's signature carried; a change of the origin's own leaves is signed
// as it is written; due signatures are made again, and once the DNSKEY
// set's signature has run out only the KSK source signs.
func TestSignEndToEnd(t *testing.T) {
	r, hot, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.", "ns2.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	r.ok("set", "*.wild", "300", "TXT", `"any"`)

	if msg := r.exits(exitUsage, "sign"); !strings.Contains(msg, "no KSK on record") {
		t.Fatal(msg)
	}
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	if msg := r.exits(exitUsage, "sign"); !strings.Contains(msg, "no KSK source is named") {
		t.Fatal(msg)
	}
	other, _ := coldKey(t, r)
	if msg := r.exits(exitFailed, "sign", "-ksk-wallet", other); !strings.Contains(msg, "another key") {
		t.Fatal(msg)
	}

	ksk := derived(t, cold, dnskey.KSK, 1)
	zsk := derived(t, hot, dnskey.ZSK, 1)
	ds := []*dns.DS{ksk.ToDS(dns.SHA256)}
	check := func(what string) *signedView {
		t.Helper()
		v := signed(t, r)
		if err := dnssectest.Validate(v.zone, v.zone, "example.com", ds, r.now); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		// The DNSKEY set is the cold KSK and the hot wallet's ZSK.
		var tags []uint16
		for _, rr := range v.zone {
			if k, ok := rr.(*dns.DNSKEY); ok {
				tags = append(tags, k.KeyTag())
			}
		}
		if len(tags) != 2 || (tags[0] != ksk.KeyTag() && tags[1] != ksk.KeyTag()) || (tags[0] != zsk.KeyTag() && tags[1] != zsk.KeyTag()) {
			t.Fatalf("%s: DNSKEY tags %v", what, tags)
		}
		return v
	}

	out := r.ok("sign", "-ksk-wallet", file, "-rname", "hostmaster.example.com", "-expire", "2419200")
	if !strings.Contains(out, "signed serial") || strings.Contains(out, "carried") {
		t.Fatal(out)
	}
	v := check("first signing")
	if strings.Join(v.sigs.SOA.MName, ".") != "ns1.example.net" || v.sigs.SOA.Expire != 2419200 {
		t.Fatalf("SOA %+v", v.sigs.SOA)
	}
	life := time.Unix(int64(dnssecExpiry(v.sigs)), 0).Sub(r.now)
	if life < 55*24*time.Hour || life > 56*24*time.Hour {
		t.Fatalf("signatures valid for %v", life)
	}

	// Nothing due: keep -sign leaves it.
	before := v.origin.Seq
	if out := r.ok("keep", "-sign", "-once"); strings.Contains(out, "signing again") {
		t.Fatal(out)
	}
	// The record set moves on: keep -sign signs again, with the KSK's
	// signature carried and the SOA kept.
	r.ok("set", "www", "300", "A", "192.0.2.2")
	if out := r.afterSigned("keep", "-sign", "-once"); !strings.Contains(out, "signing again: record set") || !strings.Contains(out, "carried") {
		t.Fatal(out)
	}
	v = check("after the record set moved on")
	if v.origin.Seq != before+1 || v.sigs.SOA.Expire != 2419200 {
		t.Fatalf("seq %d, SOA %+v", v.origin.Seq, v.sigs.SOA)
	}
	// The origin's own leaves change: the state is signed as it is written.
	r.afterSigned("set", "-origin", "example.com", "api", "60", "A", "192.0.2.9")
	v = check("after an origin write")
	found := false
	for _, x := range v.sigs.Sets {
		found = found || (x.Name.String() == "api" && x.Type == dns.TypeA)
	}
	if !found {
		t.Fatal("the origin's own leaf is not signed")
	}

	// 22 days on, the ZSK's signatures are due (35 days left): signed
	// again; the DNSKEY set's is due too, and with no KSK source at hand
	// it is carried, with a warning.
	r.now = r.now.Add(22 * 24 * time.Hour)
	if out := r.afterSigned("keep", "-sign", "-once"); !strings.Contains(out, "signatures run out") || !strings.Contains(out, "DNSKEY set's signature runs out") {
		t.Fatal(out)
	}
	v = check("22 days on")

	// Now only the DNSKEY set's signature is due. With no KSK source at
	// hand, or one that does not answer, keep -sign publishes nothing: a
	// state carrying the same signature would change nothing but the fee.
	seq := v.origin.Seq
	if out := r.exits(0, "keep", "-sign", "-once"); !strings.Contains(out, "no KSK source is at hand") {
		t.Fatal(out)
	}
	cfg, err := loadConfig(r.home)
	if err != nil {
		t.Fatal(err)
	}
	cfg.KSKWallet = filepath.Join(t.TempDir(), "gone.key")
	if err := saveConfig(r.home, cfg); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if out := r.exits(0, "keep", "-sign", "-once"); !strings.Contains(out, "the KSK source did not answer") {
			t.Fatal(out)
		}
	}
	if v = signed(t, r); v.origin.Seq != seq {
		t.Fatalf("seq %d after passes with nothing to sign, was %d", v.origin.Seq, seq)
	}
	// The source answers again: the KSK signs.
	cfg.KSKWallet = file
	if err := saveConfig(r.home, cfg); err != nil {
		t.Fatal(err)
	}
	if out := r.afterSigned("keep", "-sign", "-once"); !strings.Contains(out, "DNSKEY set by KSK") || strings.Contains(out, "carried") {
		t.Fatal(out)
	}
	check("the DNSKEY set renewed")
	cfg.KSKWallet = ""
	if err := saveConfig(r.home, cfg); err != nil {
		t.Fatal(err)
	}

	// 60 days after that renewal, the DNSKEY set's signature has run out:
	// only the KSK signs.
	r.now = r.now.Add(60 * 24 * time.Hour)
	r.exits(exitUsage, "sign")
	r.afterSigned("sign", "-ksk-wallet", file)
	check("60 days on")
}

// afterSigned runs a command that writes a state on top of a signed origin
// state. A host refuses such a state while it is unmined (spec section
// 12.2, rule 10): the signed state's record is over 520 bytes, and a host
// runs an unmined token's scripts under the rules of an output made before
// the Genesis upgrade, by mainnet heights, which the test chain's are.
// The test chain mines what it is sent, so confirm then sends it mined.
func (r *rig) afterSigned(args ...string) string {
	r.t.Helper()
	out, errw, code := r.run(args...)
	switch {
	case code == 0:
	case code == exitHosts && strings.Contains(out+errw, "exceeds max allowed size 520"):
		r.ok("confirm")
	default:
		r.t.Fatalf("bdns %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errw)
	}
	return out + errw
}

// dnssecExpiry is the earliest expiration of the object's RRSIGs.
func dnssecExpiry(s *zonerec.Sigs) uint32 {
	e := uint32(0)
	for _, x := range s.Sets {
		for _, r := range x.RRSIGs {
			if v := uint32(r[8])<<24 | uint32(r[9])<<16 | uint32(r[10])<<8 | uint32(r[11]); e == 0 || v < e {
				e = v
			}
		}
	}
	return e
}

// The outpoint key 22 names, by a hand-written vector: the txid as shown
// (RPC and explorer order) is the hash's bytes reversed.
func TestCoversOrder(t *testing.T) {
	got, err := chainHash("1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100")
	if err != nil {
		t.Fatal(err)
	}
	want := [32]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31}
	if [32]byte(got) != want {
		t.Fatalf("%x", got)
	}
}

// A warning repeated by every pass of a loop is given once an hour.
func TestWarnEvery(t *testing.T) {
	var errw strings.Builder
	now := time.Unix(1e9, 0)
	c := &cli{errw: &errw, now: func() time.Time { return now }}
	for i := range 4 {
		c.warnEvery("a", time.Hour, "a %d", i)
		c.warnEvery("b", time.Hour, "b %d", i)
		now = now.Add(30 * time.Minute)
	}
	if got := errw.String(); got != "a 0\nb 0\na 2\nb 2\n" {
		t.Fatalf("%q", got)
	}
}
