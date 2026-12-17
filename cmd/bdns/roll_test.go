package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
)

// tags are the key tags of a served zone's DNSKEY set, and of the keys its
// RRSIGs other than the DNSKEY set's name.
func tags(zone []dns.RR) (keys, signers map[uint16]bool) {
	keys, signers = map[uint16]bool{}, map[uint16]bool{}
	for _, rr := range zone {
		switch x := rr.(type) {
		case *dns.DNSKEY:
			keys[x.KeyTag()] = true
		case *dns.RRSIG:
			if x.TypeCovered != dns.TypeDNSKEY {
				signers[x.KeyTag] = true
			}
		}
	}
	return keys, signers
}

func tagSet(ks ...*dns.DNSKEY) string {
	m := map[uint16]bool{}
	for _, k := range ks {
		m[k.KeyTag()] = true
	}
	return fmt.Sprint(m)
}

// Both keys roll end to end through the command, each step held to its
// wait, and at every step the zone validates as a resolver would: alone,
// and crossed with the step before (its DNSKEY set cached with the new
// data, and its data cached with the new DNSKEY set), under the DS records
// the parent serves at that step.
func TestRollEndToEnd(t *testing.T) {
	r, hot, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	r.ok("set", "www", "7200", "A", "192.0.2.1")
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)
	r.ok("sign", "-ksk-wallet", file)
	// A TTL lowered just before the roll: data the old ZSK signed with the
	// higher TTL may still be cached when step 2 is done.
	r.ok("set", "www", "300", "A", "192.0.2.1")
	r.exits(0, "keep", "-sign", "-once")

	ksk1 := derived(t, cold, dnskey.KSK, 1)
	zsk1, zsk2 := derived(t, hot, dnskey.ZSK, 1), derived(t, hot, dnskey.ZSK, 2)
	prev := signed(t, r).zone
	step := func(what string, ds []*dns.DS, keys string, signer *dns.DNSKEY) {
		t.Helper()
		z := signed(t, r).zone
		for _, pair := range [][2][]dns.RR{{z, z}, {z, prev}, {prev, z}} {
			if err := dnssectest.Validate(pair[0], pair[1], "example.com", ds, r.now); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
		k, s := tags(z)
		if fmt.Sprint(k) != keys || len(s) != 1 || !s[signer.KeyTag()] {
			t.Fatalf("%s: DNSKEY set %v, want %s; signed by %v", what, k, keys, s)
		}
		prev = z
	}
	ds1 := []*dns.DS{ksk1.ToDS(dns.SHA256)}
	step("signed", ds1, tagSet(ksk1, zsk1), zsk1)

	// The ZSK, pre-publish. Steps 1 and 3 change the DNSKEY set: the KSK.
	if msg := r.exits(exitUsage, "roll", "zsk"); !strings.Contains(msg, "no KSK source") {
		t.Fatal(msg)
	}
	out := r.exits(0, "roll", "zsk", "-ksk-wallet", file, "-propagation", "1h")
	if !strings.Contains(out, "step 1 of 3 done") {
		t.Fatal(out)
	}
	step("zsk 1, publish", ds1, tagSet(ksk1, zsk1, zsk2), zsk1)
	if msg := r.exits(exitFailed, "roll", "zsk"); !strings.Contains(msg, "waits until") {
		t.Fatal(msg)
	}
	if msg := r.exits(exitUsage, "roll", "ksk"); !strings.Contains(msg, "zsk roll is under way") {
		t.Fatal(msg)
	}
	r.now = r.now.Add(2*time.Hour + time.Second) // propagation + the DNSKEY TTL
	r.exits(0, "roll", "zsk", "-propagation", "1h")
	step("zsk 2, active", ds1, tagSet(ksk1, zsk1, zsk2), zsk2)
	r.now = r.now.Add(2*time.Hour + time.Second) // propagation + the greatest TTL now served, 3600: too soon
	if msg := r.exits(exitFailed, "roll", "zsk"); !strings.Contains(msg, "waits until") {
		t.Fatal(msg)
	}
	r.now = r.now.Add(time.Hour) // propagation + the 7200 served before the roll
	// As a step 3 leaves the home when one origin is signed and another
	// fails: the old ZSK is out of the key set, and the roll still at step
	// 2, so the next run does step 3 again rather than start a new roll.
	st := r.state()
	st.DNSSEC.ZSKs = []uint64{2}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(r.home), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := r.ok("roll", "status"); !strings.Contains(out, "zsk roll 1 to 2: step 2 of 3 done") {
		t.Fatal(out)
	}
	if out := r.exits(0, "roll", "zsk", "-ksk-wallet", file); !strings.Contains(out, "step 3 of 3 done") {
		t.Fatal(out)
	}
	step("zsk 3, retire", ds1, tagSet(ksk1, zsk2), zsk2)
	if st := r.state(); st.DNSSEC.Roll != nil || fmt.Sprint(st.DNSSEC.ZSKs) != "[2]" || st.DNSSEC.ZSK != 2 {
		t.Fatalf("%+v", st.DNSSEC)
	}

	// The KSK, double DS, to a KSK of another source.
	file2, cold2 := coldKey(t, r)
	if msg := r.exits(exitUsage, "roll", "ksk", "-ksk-wallet", file2); !strings.Contains(msg, "on record") {
		t.Fatal(msg)
	}
	r.ok("key", "ksk", "-ksk-wallet", file2, "-generation", "2")
	ksk2 := derived(t, cold2, dnskey.KSK, 2)
	out = r.ok("roll", "ksk", "-ksk-wallet", file2, "-ds-ttl", "1h", "-propagation", "1h")
	if !strings.Contains(out, ksk2.ToDS(dns.SHA256).String()+" ; add at the parent") || !strings.Contains(out, ksk2.ToDS(dns.SHA384).String()) {
		t.Fatal(out)
	}
	both := []*dns.DS{ksk1.ToDS(dns.SHA256), ksk2.ToDS(dns.SHA256)}
	step("ksk 1, ds", both, tagSet(ksk1, zsk2), zsk2)
	r.exits(exitFailed, "roll", "ksk")
	r.now = r.now.Add(2*time.Hour + time.Second) // propagation + the DS TTL
	r.exits(0, "roll", "ksk", "-ksk-wallet", file2, "-propagation", "1h")
	step("ksk 2, swap", both, tagSet(ksk2, zsk2), zsk2)
	r.exits(exitFailed, "roll", "ksk")
	r.now = r.now.Add(2*time.Hour + time.Second) // propagation + the DNSKEY TTL
	out = r.ok("roll", "ksk")
	if !strings.Contains(out, ksk1.ToDS(dns.SHA256).String()+" ; remove at the parent") || !strings.Contains(out, "step 3 of 3 done") {
		t.Fatal(out)
	}
	ds2 := []*dns.DS{ksk2.ToDS(dns.SHA256)}
	step("ksk 3, done", ds2, tagSet(ksk2, zsk2), zsk2)
	if err := dnssectest.Validate(prev, prev, "example.com", ds1, r.now); err == nil {
		t.Fatal("the zone validates under the old DS alone")
	}
	if out := r.ok("roll", "status"); !strings.Contains(out, "zsk [2], signing 2") || !strings.Contains(out, "ksk [2], signing 2") || strings.Contains(out, "roll ") {
		t.Fatal(out)
	}
}
