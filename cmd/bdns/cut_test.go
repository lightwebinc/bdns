package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/zonerec"
)

// A signed origin delegates a child zone: the cut's NS and DS, its glue and
// its member rule, written in the origin's own leaves, pass C5 as a signed
// origin's leaves and answer, and the zone validates with the delegation's
// NS and glue unsigned and its DS signed. A leaf under the cut is refused.
func TestCutSigned(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)
	ds := []*dns.DS{derived(t, cold, dnskey.KSK, 1).ToDS(dns.SHA256)}

	child := derived(t, cold, dnskey.KSK, 7)
	child.Hdr.Name = "sub.example.com."
	childDS := child.ToDS(dns.SHA256)

	// Refusals before anything is written.
	r.exits(exitUsage, "cut", "@", "ns1.example.net.")
	r.exits(exitUsage, "cut", "sub")
	r.exits(exitUsage, "cut", "-zone", "example.com", "sub", "ns1.example.net.")
	if msg := r.exits(exitUsage, "cut", "-ds", child.String(), "other", "ns1.example.net."); !strings.Contains(msg, "not of other.example.com.") {
		t.Fatal(msg)
	}
	for _, bad := range []string{
		"sub.example.com. 3600 IN CDS 0 0 0 00",                              // RFC 8078 delete
		"sub.example.com. 3600 IN CDNSKEY 0 3 0 AA==",                        // delete, key form
		"sub.example.com. 3600 IN DNSKEY 0 3 0 AA==",                         // delete, key form
		"1 0 2 " + strings.Repeat("ab", 32),                                  // algorithm 0
		"1 5 2 " + strings.Repeat("ab", 32),                                  // RSASHA1, retired
		"1 14 1 " + strings.Repeat("ab", 20),                                 // SHA-1 digest
		"1 14 2 " + strings.Repeat("ab", 31),                                 // short digest
		"1 14 4 " + strings.Repeat("ab", 32),                                 // SHA-384 of SHA-256's length
		"1 14 2 " + strings.Repeat("zz", 32),                                 // not hexadecimal
		strings.Replace(child.String(), "DNSKEY\t257", "DNSKEY\t256", 1),     // a ZSK
		strings.Replace(child.String(), "DNSKEY\t257", "DNSKEY\t385", 1),     // revoked
		strings.Replace(child.String(), "DNSKEY\t257 3", "DNSKEY\t257 2", 1), // protocol 2
	} {
		r.exits(exitUsage, "cut", "-ds", bad, "sub", "ns1.example.net.")
	}
	r.exits(exitUsage, "cut", "-digest", "1", "-ds", child.String(), "sub", "ns1.example.net.")
	if msg := r.exits(exitFailed, "cut", "-drop", "sub"); !strings.Contains(msg, "nothing to drop") {
		t.Fatal(msg)
	}

	// A cut over a name the record set answers is refused.
	r.exits(exitCheck, "cut", "www", "ns1.example.net.")

	// The cut, from the child's DNSKEY; the same DS as data, its digest in
	// spaced groups, is no change. Nothing is said of a cut refused.
	if out := r.exits(exitCheck, "cut", "www", "ns1.example.net."); strings.Contains(out, "insecure") {
		t.Fatal(out)
	}
	r.exits(0, "cut", "-ds", child.String(), "sub", "ns1.sub", "ns2.example.net.")
	f := strings.Fields(childDS.String())
	spaced := strings.Join(f[4:7], " ") + " " + f[7][:32] + " " + f[7][32:]
	if out := r.ok("cut", "-ds", spaced, "sub", "ns1.sub", "ns2.example.net."); !strings.Contains(out, "no change") {
		t.Fatal(out)
	}
	r.exits(0, "set", "-origin", "example.com", "ns1.sub", "300", "A", "192.0.2.53")
	r.exits(0, "grant", "-origin", "example.com", "sub", "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	// A new cut whose NS records do not name the old glue is refused, and
	// says how to start over.
	if msg := r.exits(exitCheck, "cut", "-ds", child.String(), "sub", "ns2.example.net."); !strings.Contains(msg, "bdns cut -drop sub removes the cut and its glue") {
		t.Fatal(msg)
	}

	v := signed(t, r)
	own := r.ownLeaves()
	if err := zonerec.CheckSignedLeaves(own); err != nil {
		t.Fatalf("C5 over the origin's own leaves: %v", err)
	}
	if err := zonerec.CheckLeaves(own); err == nil {
		t.Fatal("a member rule at a cut passes the unsigned C5")
	}
	types := map[uint16]bool{}
	for _, l := range own {
		if l.Name.Equal(zonerec.Name{"sub"}) {
			types[l.Type] = true
		}
	}
	if !types[zonerec.TypeNS] || !types[zonerec.TypeDS] || !types[zonerec.TypeMemberRule] {
		t.Fatalf("the cut's own leaves: %v", types)
	}
	if err := dnssectest.Validate(v.zone, v.zone, "example.com", ds, r.now); err != nil {
		t.Fatal(err)
	}
	var signedDS, signedNS bool
	for _, rr := range v.zone {
		if s, ok := rr.(*dns.RRSIG); ok && s.Hdr.Name == "sub.example.com." {
			signedDS = signedDS || s.TypeCovered == dns.TypeDS
			signedNS = signedNS || s.TypeCovered == dns.TypeNS
		}
		if d, ok := rr.(*dns.DS); ok && !strings.EqualFold(d.Digest, childDS.Digest) {
			t.Fatalf("DS %s, want %s", d, childDS)
		}
	}
	if !signedDS || signedNS {
		t.Fatalf("at the cut: DS signed %v, NS signed %v", signedDS, signedNS)
	}

	// A leaf under the cut is refused, in the record set as in the
	// origin's own leaves.
	if msg := r.exits(exitCheck, "set", "www.sub", "300", "A", "192.0.2.2"); !strings.Contains(msg, "C5") {
		t.Fatal(msg)
	}
	r.exits(exitCheck, "set", "-origin", "example.com", "www.sub", "300", "A", "192.0.2.2")

	// The delegation goes only once its member rule has.
	if msg := r.exits(exitUsage, "cut", "-drop", "sub"); !strings.Contains(msg, "member rule") {
		t.Fatal(msg)
	}
	r.exits(0, "grant", "-origin", "example.com", "-drop", "sub")
	if out := r.exits(0, "cut", "-drop", "sub"); !strings.Contains(out, "glue A ns1.sub removed") {
		t.Fatal(out)
	}
	for _, l := range r.ownLeaves() {
		if below(l.Name, zonerec.Name{"sub"}) {
			t.Fatalf("type %d left at %s", l.Type, l.Name)
		}
	}
	v = signed(t, r)
	if err := dnssectest.Validate(v.zone, v.zone, "example.com", ds, r.now); err != nil {
		t.Fatal(err)
	}
}

// ownLeaves are the home's origin's own leaves at its latest state.
func (r *rig) ownLeaves() []*zonerec.Leaf {
	r.t.Helper()
	st := r.state()
	oc := st.Chains[r.onlyChain(st, "origin")]
	raw, err := os.ReadFile(r.home + "/objects/" + oc.Tip.Data)
	if err != nil {
		r.t.Fatal(err)
	}
	count, size := bounds(oc.kind())
	ls, err := zonerec.DecodeLeaves(raw, count, size)
	if err != nil {
		r.t.Fatal(err)
	}
	return ls
}

// A DNSKEY gives the DS of the digest type asked for.
func TestCutDSDigest(t *testing.T) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "sub.example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP384SHA384, PublicKey: strings.Repeat("A", 128)}
	for _, d := range []uint8{dns.SHA256, dns.SHA384} {
		got, err := cutDS(k.String(), "sub.example.com.", d)
		if err != nil {
			t.Fatal(err)
		}
		want := k.ToDS(d)
		if got != fmt.Sprintf("%d %d %d %s", want.KeyTag, want.Algorithm, want.DigestType, strings.ToUpper(want.Digest)) {
			t.Fatalf("digest %d: %s", d, got)
		}
	}
}

// A guarded origin's delegations (spec section 5.1): cut, cut -ds and cut
// -drop, and the apex NS, each need the guard's signature, unsigned and
// signed, and are refused by name without it; sign and keep -sign, which
// change no leaf, need none.
func TestCutGuarded(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fundIn(r.home, "-leaves-origin", "32")
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	guard := filepath.Join(t.TempDir(), "guard.key")
	r.ok("guard", "new", guard)
	r.ok("guard", "set", "-origin", "example.com", guard)
	refused := func(name string, args ...string) {
		t.Helper()
		got := r.exits(exitCheck, args...)
		if !strings.Contains(got, name) || !strings.Contains(got, "nothing was signed") {
			t.Fatalf("bdns %s: the refusal does not name %q:\n%s", strings.Join(args, " "), name, got)
		}
	}

	// Unsigned.
	refused("old.example.com NS", "cut", "old", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "old", "ns1.example.net.")
	refused("old.example.com NS", "cut", "old", "ns2.example.net.")
	r.ok("cut", "-guard", guard, "old", "ns2.example.net.")
	refused("example.com NS", "set", "-origin", "example.com", "@", "3600", "NS", "ns9.example.net.")

	// Signing changes no leaf: no guard.
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)

	// Signed.
	child := derived(t, cold, dnskey.KSK, 7)
	child.Hdr.Name = "sub.example.com."
	refused("sub.example.com NS", "cut", "-ds", child.String(), "sub", "ns1.example.net.")
	refused("old.example.com NS", "cut", "old", "ns3.example.net.")
	refused("old.example.com NS", "cut", "-drop", "old")
	if out := r.exits(0, "cut", "-guard", guard, "-ds", child.String(), "sub", "ns1.example.net."); !strings.Contains(out, "signed by the guard too: sub.example.com DS, sub.example.com NS") {
		t.Fatal(out)
	}
	// A new DS alone is a protected change too.
	other := derived(t, cold, dnskey.KSK, 8)
	other.Hdr.Name = "sub.example.com."
	refused("sub.example.com DS", "cut", "-ds", other.String(), "sub", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "-ds", other.String(), "sub", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "-drop", "old")

	// Signing again and keep -sign after a record set change need no guard,
	// nor an unprotected change of the signed origin.
	r.ok("grant", "-origin", "example.com", "-guard", guard, "sub", "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	// The cut's keys are protected: adding, changing and clearing them.
	zsk := derived(t, cold, dnskey.ZSK, 9)
	zsk.Hdr.Name = "sub.example.com."
	refused("sub.example.com DNSKEY", "cut", "-ds", other.String(), "-dnskey", zsk.String(), "sub", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "-ds", other.String(), "-dnskey", zsk.String(), "sub", "ns1.example.net.")
	zsk2 := derived(t, cold, dnskey.ZSK, 10)
	zsk2.Hdr.Name = "sub.example.com."
	refused("sub.example.com DNSKEY", "cut", "-ds", other.String(), "-dnskey", zsk2.String(), "sub", "ns1.example.net.")
	refused("sub.example.com DNSKEY", "cut", "-ds", other.String(), "-dnskey", "none", "sub", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "-ds", other.String(), "-dnskey", "none", "sub", "ns1.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	if out := r.exits(0, "keep", "-sign", "-once"); strings.Contains(out, "refused") {
		t.Fatal(out)
	}
	r.ok("sign", "-ksk-wallet", file)
	signed(t, r)
	r.ok("set", "-origin", "example.com", "api", "300", "A", "192.0.2.9")
}

// Glue under a guard (spec section 5.1): an A or AAAA record of a
// nameserver in the zone, at the apex's NS or a cut's, needs the guard's
// signature, in the record set and in the origin, signed or not, and is
// refused by name, marked glue, without it; an A record at a name no NS
// names needs none.
func TestGlueGuarded(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "-origin", "example.com", "@", "3600", "NS", "ns1")
	r.ok("set", "-origin", "example.com", "ns1", "300", "A", "192.0.2.53")
	r.ok("set", "ns", "3600", "NS", "ns1.ns")
	r.ok("set", "ns1.ns", "300", "A", "192.0.2.54")
	guard := filepath.Join(t.TempDir(), "guard.key")
	r.ok("guard", "new", guard)
	r.ok("guard", "set", "-origin", "example.com", guard)
	r.ok("guard", "set", guard)
	refused := func(name string, args ...string) {
		t.Helper()
		got := r.exits(exitCheck, args...)
		if !strings.Contains(got, name) || !strings.Contains(got, "nothing was signed") {
			t.Fatalf("bdns %s: the refusal does not name %q:\n%s", strings.Join(args, " "), name, got)
		}
	}

	// The apex's nameserver, and a cut's in the record set.
	refused("ns1.example.com A (glue)", "set", "-origin", "example.com", "ns1", "300", "A", "192.0.2.66")
	refused("ns1.example.com AAAA (glue)", "set", "-origin", "example.com", "ns1", "300", "AAAA", "2001:db8::66")
	refused("ns1.ns.example.com A (glue)", "set", "ns1.ns", "300", "A", "192.0.2.66")
	if out := r.exits(0, "set", "-guard", guard, "ns1.ns", "300", "A", "192.0.2.55"); !strings.Contains(out, "signed by the guard too: ns1.ns.example.com A (glue)") {
		t.Fatal(out)
	}
	r.ok("set", "-origin", "example.com", "ns9", "300", "A", "192.0.2.9")
	r.ok("set", "www", "300", "A", "192.0.2.1")

	// A cut of the signed origin, its glue written with the guard.
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)
	child := derived(t, cold, dnskey.KSK, 7)
	child.Hdr.Name = "sub.example.com."
	r.ok("cut", "-guard", guard, "-ds", child.String(), "sub", "ns1.sub")
	r.ok("set", "-origin", "example.com", "-guard", guard, "ns1.sub", "300", "A", "192.0.2.53")
	refused("ns1.sub.example.com A (glue)", "set", "-origin", "example.com", "ns1.sub", "300", "A", "192.0.2.66")
	refused("ns1.sub.example.com AAAA (glue)", "set", "-origin", "example.com", "ns1.sub", "300", "AAAA", "2001:db8::66")
	r.ok("set", "-origin", "example.com", "-guard", guard, "ns1.sub", "300", "AAAA", "2001:db8::53")
	r.ok("set", "-origin", "example.com", "api", "300", "A", "192.0.2.9")
}

// A cut's keys (spec section 8, C5 rule 8): -dnskey writes every operator's
// ZSK in a DNSKEY leaf at the cut, beside its NS and DS, of TTL 3600
// whatever -ttl is, once the cut has its member rule. The parent neither
// serves nor signs it, and its NSEC at the cut names NS and DS alone. A cut
// without -dnskey keeps the keys, -dnskey none clears them, and -drop
// removes them with the delegation.
func TestCutKeys(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fundIn(r.home, "-leaves-origin", "32")
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	file, cold := coldKey(t, r)
	ksk := derived(t, cold, dnskey.KSK, 7)
	ksk.Hdr.Name = "sub.example.com."
	zskA, zskB := derived(t, cold, dnskey.ZSK, 8), derived(t, cold, dnskey.ZSK, 9)
	zskA.Hdr.Name, zskB.Hdr.Name = "sub.example.com.", "sub.example.com."
	data := func(k *dns.DNSKEY) string {
		return fmt.Sprintf("%d %d %d %s", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)
	}
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)
	ds := []*dns.DS{derived(t, cold, dnskey.KSK, 1).ToDS(dns.SHA256)}

	// No child zone yet: no member rule at the cut.
	r.ok("cut", "-ds", ksk.String(), "sub", "ns1.example.net.")
	if msg := r.exits(exitUsage, "cut", "-ds", ksk.String(), "-dnskey", zskA.String(), "sub", "ns1.example.net."); !strings.Contains(msg, "no member rule") {
		t.Fatal(msg)
	}
	r.ok("grant", "-origin", "example.com", "sub", "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")

	// Refusals before anything is written.
	for _, bad := range []string{
		ksk.String(), // a KSK: named by its DS
		strings.Replace(zskA.String(), "DNSKEY\t256 3 14", "DNSKEY\t256 3 13", 1), // another algorithm
		strings.Replace(zskA.String(), "DNSKEY\t256", "DNSKEY\t384", 1),           // revoked
		strings.Replace(zskA.String(), "DNSKEY\t256 3", "DNSKEY\t256 2", 1),       // protocol 2
		"256 3 14 AAAA", // short
		"other.example.com. 3600 IN DNSKEY " + data(zskA), // another name
		"sub.example.com. 3600 IN DS 1 14 2 " + strings.Repeat("ab", 32),
	} {
		r.exits(exitUsage, "cut", "-ds", ksk.String(), "-dnskey", bad, "sub", "ns1.example.net.")
	}
	if msg := r.exits(exitUsage, "cut", "-ds", "1 13 2 "+strings.Repeat("ab", 32), "-dnskey", zskA.String(), "sub", "ns1.example.net."); !strings.Contains(msg, "algorithm 14") {
		t.Fatal(msg)
	}
	if msg := r.exits(exitUsage, "cut", "-dnskey", zskA.String(), "sub", "ns1.example.net."); !strings.Contains(msg, "-ds") {
		t.Fatal(msg)
	}
	r.exits(exitUsage, "cut", "-ds", ksk.String(), "-dnskey", "none", "-dnskey", zskA.String(), "sub", "ns1.example.net.")
	r.exits(exitUsage, "cut", "-drop", "-dnskey", zskA.String(), "sub")

	// The keys, TTL 3600 though -ttl says 600.
	r.ok("cut", "-ttl", "600", "-ds", ksk.String(), "-dnskey", zskA.String(), "-dnskey", data(zskB), "sub", "ns1.example.net.")
	keys := func() (out []string) {
		for _, l := range r.ownLeaves() {
			if l.Name.Equal(zonerec.Name{"sub"}) && l.Type == zonerec.TypeDNSKEY {
				if l.TTL != 3600 {
					t.Fatalf("the cut's keys of TTL %d", l.TTL)
				}
				for _, d := range l.Data {
					out = append(out, fmt.Sprintf("%x", d.Wire(nil)))
				}
			}
		}
		return out
	}
	if got := keys(); len(got) != 2 {
		t.Fatalf("the cut's keys: %v", got)
	}
	own := r.ownLeaves()
	if err := zonerec.CheckSignedLeaves(own); err != nil {
		t.Fatal(err)
	}
	if err := zonerec.CheckLeaves(own); err == nil || zonerec.Reason(err) != "renderer-type" {
		t.Fatalf("unsigned: %v", err)
	}
	v := signed(t, r)
	if err := dnssectest.Validate(v.zone, v.zone, "example.com", ds, r.now); err != nil {
		t.Fatal(err)
	}
	for _, rr := range v.zone {
		h := rr.Header()
		if h.Name == "sub.example.com." && (h.Rrtype == dns.TypeDNSKEY || isRRSIGOver(rr, dns.TypeDNSKEY)) {
			t.Fatalf("the parent serves the cut's keys: %s", rr)
		}
		if n, ok := rr.(*dns.NSEC); ok && n.Hdr.Name == "sub.example.com." && fmt.Sprint(n.TypeBitMap) != fmt.Sprint([]uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC}) {
			t.Fatalf("the NSEC at the cut: %s", n)
		}
	}

	// The same keys in another order are no change. A cut without -dnskey
	// keeps them, and needs -ds while they stand; a new set replaces them;
	// -dnskey none clears them.
	if out := r.ok("cut", "-ttl", "600", "-ds", ksk.String(), "-dnskey", data(zskB), "-dnskey", zskA.String(), "sub", "ns1.example.net."); !strings.Contains(out, "no change") {
		t.Fatal(out)
	}
	if out := r.ok("cut", "-ds", ksk.String(), "sub", "ns1.example.net.", "ns2.example.net."); !strings.Contains(out, "keys are kept") {
		t.Fatal(out)
	}
	if got := keys(); len(got) != 2 {
		t.Fatalf("the cut's keys after a cut without -dnskey: %v", got)
	}
	if msg := r.exits(exitUsage, "cut", "sub", "ns1.example.net."); !strings.Contains(msg, "-dnskey none") {
		t.Fatal(msg)
	}
	r.ok("cut", "-ds", ksk.String(), "-dnskey", zskA.String(), "sub", "ns1.example.net.")
	if got := keys(); len(got) != 1 {
		t.Fatalf("the cut's keys: %v", got)
	}
	r.ok("cut", "-ds", ksk.String(), "-dnskey", "none", "sub", "ns1.example.net.")
	if got := keys(); len(got) != 0 {
		t.Fatalf("the cut's keys after -dnskey none: %v", got)
	}
	r.ok("cut", "-ds", ksk.String(), "-dnskey", zskA.String(), "sub", "ns1.example.net.")
	r.ok("grant", "-origin", "example.com", "-drop", "sub")
	r.ok("cut", "-drop", "sub")
	for _, l := range r.ownLeaves() {
		if below(l.Name, zonerec.Name{"sub"}) {
			t.Fatalf("type %d left at %s", l.Type, l.Name)
		}
	}
	signed(t, r)
}

// isRRSIGOver reports whether rr is an RRSIG over typ.
func isRRSIGOver(rr dns.RR, typ uint16) bool {
	s, ok := rr.(*dns.RRSIG)
	return ok && s.TypeCovered == typ
}
