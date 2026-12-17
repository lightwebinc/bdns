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

// A guarded origin's cuts (spec section 5.1): unsigned, a cut's NS and DS
// are version 2's and need no guard; once the origin is signed, cut, cut
// -ds and cut -drop each need the guard's signature, and are refused by
// name without it, while sign and keep -sign, which change no leaf, need
// none.
func TestCutGuardedSigned(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	guard := filepath.Join(t.TempDir(), "guard.key")
	r.ok("guard", "new", guard)
	r.ok("guard", "set", "-origin", "example.com", guard)

	// Unsigned: a cut and its change need no guard, as in version 2.
	r.ok("cut", "old", "ns1.example.net.")
	r.ok("cut", "old", "ns2.example.net.")

	// Signing changes no leaf: no guard.
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)

	child := derived(t, cold, dnskey.KSK, 7)
	child.Hdr.Name = "sub.example.com."
	for _, c := range []struct {
		args []string
		name string
	}{
		{[]string{"cut", "-ds", child.String(), "sub", "ns1.example.net."}, "sub.example.com NS"},
		{[]string{"cut", "old", "ns3.example.net."}, "old.example.com NS"},
		{[]string{"cut", "-drop", "old"}, "old.example.com NS"},
	} {
		got := r.exits(exitCheck, c.args...)
		if !strings.Contains(got, c.name) || !strings.Contains(got, "nothing was signed") {
			t.Fatalf("bdns %s: the refusal does not name %q:\n%s", strings.Join(c.args, " "), c.name, got)
		}
	}
	if out := r.exits(0, "cut", "-guard", guard, "-ds", child.String(), "sub", "ns1.example.net."); !strings.Contains(out, "signed by the guard too: sub.example.com DS, sub.example.com NS") {
		t.Fatal(out)
	}
	// A new DS alone is a protected change too.
	other := derived(t, cold, dnskey.KSK, 8)
	other.Hdr.Name = "sub.example.com."
	if got := r.exits(exitCheck, "cut", "-ds", other.String(), "sub", "ns1.example.net."); !strings.Contains(got, "sub.example.com DS") {
		t.Fatal(got)
	}
	r.ok("cut", "-guard", guard, "-ds", other.String(), "sub", "ns1.example.net.")
	r.ok("cut", "-guard", guard, "-drop", "old")

	// The member rule at the cut was protected already; signing again and
	// keep -sign after a record set change need no guard.
	r.ok("grant", "-origin", "example.com", "-guard", guard, "sub", "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	if out := r.exits(0, "keep", "-sign", "-once"); strings.Contains(out, "refused") {
		t.Fatal(out)
	}
	r.ok("sign", "-ksk-wallet", file)
	signed(t, r)
	// An unprotected change of the signed origin needs none either.
	r.ok("set", "-origin", "example.com", "api", "300", "A", "192.0.2.9")
}
