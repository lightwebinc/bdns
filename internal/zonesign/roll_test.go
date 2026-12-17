package zonesign

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/zonerec"
)

// served is a signed zone as a resolver is served it.
func served(t *testing.T, ls []*zonerec.Leaf, ksk Key, zsk Key, keys ...*dns.DNSKEY) []dns.RR {
	t.Helper()
	z := zone(t, ls, ksk, zsk)
	z.DNSKEYs = keys
	s, err := Sign(z)
	if err != nil {
		t.Fatal(err)
	}
	rrs, err := dnssectest.Zone(domain, z.Leaves, s, rdatas(t, keys))
	if err != nil {
		t.Fatal(err)
	}
	return rrs
}

func ds(keys ...Key) []*dns.DS {
	var out []*dns.DS
	for _, k := range keys {
		out = append(out, k.DNSKEY.ToDS(dns.SHA256))
	}
	return out
}

// A ZSK roll by pre-publish (RFC 7583 section 3.2.1) leaves no moment
// when a resolver cannot validate, whatever DNSKEY set it holds from the
// step before: the data of each step validates under the step before's
// DNSKEY set, and the step before's data under each step's. Skipping the
// publish step leaves a resolver that holds the old set unable to.
func TestZSKRollPrePublish(t *testing.T) {
	ksk := testKey(t, 1, dnskey.KSK, 1)
	old, next := testKey(t, 2, dnskey.ZSK, 1), testKey(t, 3, dnskey.ZSK, 2)
	ls := answer(t)
	steps := [][]dns.RR{
		served(t, ls, ksk, old, ksk.DNSKEY, old.DNSKEY),               // before
		served(t, ls, ksk, old, ksk.DNSKEY, old.DNSKEY, next.DNSKEY),  // 1, publish
		served(t, ls, ksk, next, ksk.DNSKEY, old.DNSKEY, next.DNSKEY), // 2, active
		served(t, ls, ksk, next, ksk.DNSKEY, next.DNSKEY),             // 3, retire
	}
	anchor := ds(ksk)
	for i, z := range steps {
		if err := dnssectest.Validate(z, z, domain, anchor, now); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if i == 0 {
			continue
		}
		if err := dnssectest.Validate(z, steps[i-1], domain, anchor, now); err != nil {
			t.Fatalf("step %d's data, step %d's DNSKEY set cached: %v", i, i-1, err)
		}
		if err := dnssectest.Validate(steps[i-1], z, domain, anchor, now); err != nil {
			t.Fatalf("step %d's data cached, step %d's DNSKEY set: %v", i-1, i, err)
		}
	}
	if err := dnssectest.Validate(steps[2], steps[0], domain, anchor, now); err == nil {
		t.Fatal("the new ZSK's data validates under a DNSKEY set that never held it")
	}
}

// A KSK roll by double DS (RFC 7583 section 3.3.2): the parent serves
// both DS records before the new KSK signs, and the old DS only after a
// resolver can hold nothing older than the new DNSKEY set. Every DNSKEY
// set validates under every DS set the parent serves while it is served;
// the swap without the new DS first, or the old DS removed while the old
// DNSKEY set may be cached, does not.
func TestKSKRollDoubleDS(t *testing.T) {
	old, next := testKey(t, 1, dnskey.KSK, 1), testKey(t, 4, dnskey.KSK, 2)
	zsk := testKey(t, 2, dnskey.ZSK, 1)
	ls := answer(t)
	before := served(t, ls, old, zsk, old.DNSKEY, zsk.DNSKEY)
	after := served(t, ls, next, zsk, next.DNSKEY, zsk.DNSKEY)
	both := ds(old, next)

	// 1: both DS at the parent; the zone as before.
	for _, anchor := range [][]*dns.DS{ds(old), both} {
		if err := dnssectest.Validate(before, before, domain, anchor, now); err != nil {
			t.Fatal(err)
		}
	}
	// 2: the swap, under both DS; data cached from before validates under
	// the new DNSKEY set and the other way round (the ZSK is the same).
	for _, pair := range [][2][]dns.RR{{after, after}, {before, after}, {after, before}} {
		anchor := both
		if err := dnssectest.Validate(pair[0], pair[1], domain, anchor, now); err != nil {
			t.Fatal(err)
		}
	}
	// 3: the old DS leaves; the new DNSKEY set validates alone.
	if err := dnssectest.Validate(after, after, domain, ds(next), now); err != nil {
		t.Fatal(err)
	}
	// The windows the waits close.
	if err := dnssectest.Validate(after, after, domain, ds(old), now); err == nil {
		t.Fatal("the new KSK validates under the old DS alone: a swap before the parent serves the new DS")
	}
	if err := dnssectest.Validate(before, before, domain, ds(next), now); err == nil {
		t.Fatal("the old DNSKEY set validates under the new DS alone: the old DS removed while the old set is cached")
	}
}

func TestMaxTTL(t *testing.T) {
	ksk, zsk := testKey(t, 1, dnskey.KSK, 1), testKey(t, 2, dnskey.ZSK, 1)
	s, err := Sign(zone(t, answer(t), ksk, zsk))
	if err != nil {
		t.Fatal(err)
	}
	if got := MaxTTL(s); got != 3600 {
		t.Fatalf("%d", got)
	}
}
