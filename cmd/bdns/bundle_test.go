package main

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/internal/zonesign"
)

// One session with the KSK source makes a quarter's DNSKEY set signatures;
// keep -sign then renews the DNSKEY set's signature from the bundle with no
// KSK source, every refresh period, the zone validating throughout; it
// warns well before the bundle runs out, and once the DNSKEY set changes
// the bundle is of no use and says so.
func TestKeyBundle(t *testing.T) {
	r, _, _ := keyRig(t)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "@", "3600", "NS", "ns1.example.net.")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	file, cold := coldKey(t, r)
	r.ok("key", "ksk", "-ksk-wallet", file)

	if msg := r.exits(exitUsage, "key", "bundle", "-ksk-wallet", file); !strings.Contains(msg, "bdns sign first") {
		t.Fatal(msg)
	}
	r.exits(0, "sign", "-ksk-wallet", file)
	if msg := r.exits(exitUsage, "key", "bundle"); !strings.Contains(msg, "no KSK source") {
		t.Fatal(msg)
	}
	r.exits(exitUsage, "key", "bundle", "-ksk-wallet", file, "-span", "0s")
	r.exits(exitUsage, "key", "bundle", "-ksk-wallet", file, "-span", "32256h1s") // 64 x 21 days and a second
	start := r.now
	out := r.ok("key", "bundle", "-ksk-wallet", file)
	if !strings.Contains(out, "example.com: 5 signature(s)") || !strings.Contains(out, start.Add(105*24*time.Hour).UTC().Format(time.RFC3339)) {
		t.Fatal(out)
	}
	b := r.state().Bundles
	if len(b) != 1 || len(b[0].RRSIGs) != 5 || b[0].Domain != "example.com" {
		t.Fatalf("%+v", b)
	}
	// A span past what a duration's sum could hold is refused, and the
	// bundle kept is the one before, whole.
	if msg := r.exits(exitUsage, "key", "bundle", "-ksk-wallet", file, "-span", "2562047h47m16s"); !strings.Contains(msg, "the most a bundle holds") {
		t.Fatal(msg)
	}
	if again := r.state().Bundles; len(again) != 1 || len(again[0].RRSIGs) != 5 {
		t.Fatalf("%+v", again)
	}

	ds := []*dns.DS{derived(t, cold, dnskey.KSK, 1).ToDS(dns.SHA256)}
	dnskeySig := func() []byte {
		t.Helper()
		v := signed(t, r)
		if err := dnssectest.Validate(v.zone, v.zone, "example.com", ds, r.now); err != nil {
			t.Fatalf("day %v: %v", r.now.Sub(start).Hours()/24, err)
		}
		sigs, _ := zonesign.DNSKEYSet(v.sigs)
		return sigs[0]
	}
	first := dnskeySig()

	// Each 21 days (56 - 35), the next signature of the bundle takes over,
	// with no KSK source named anywhere. The zone signatures are renewed
	// at the same pass.
	for i := 1; i < 5; i++ {
		r.now = start.Add(time.Duration(i)*21*24*time.Hour + time.Minute)
		out := r.exits(0, "keep", "-sign", "-once")
		if !strings.Contains(out, "the pre-signed bundle's next") {
			t.Fatalf("pass %d: %s", i, out)
		}
		got := dnskeySig()
		want, _ := base64.StdEncoding.DecodeString(r.state().Bundles[0].RRSIGs[i])
		if string(got) != string(want) || string(got) == string(first) {
			t.Fatalf("pass %d: the DNSKEY set's signature is not the bundle's %d", i, i)
		}
		// Within bundleWarn of the end, keep says so.
		warned := strings.Contains(out, "the pre-signed bundle runs out")
		if left := start.Add(105 * 24 * time.Hour).Sub(r.now); warned != (left < bundleWarn) {
			t.Fatalf("pass %d, %v left: warned %v\n%s", i, left, warned, out)
		}
	}
	// Past the bundle, with no KSK source: the zone's own signatures fall
	// due at the same time and are renewed, the DNSKEY set's carried with
	// a warning; the pass after publishes nothing and says why.
	r.now = start.Add(106 * 24 * time.Hour)
	if out := r.exits(0, "keep", "-sign", "-once"); !strings.Contains(out, "has run out") || !strings.Contains(out, "carried") {
		t.Fatal(out)
	}
	dnskeySig()
	seq := signed(t, r).origin.Seq
	if out := r.exits(0, "keep", "-sign", "-once"); !strings.Contains(out, "no KSK source is at hand") {
		t.Fatal(out)
	}
	if signed(t, r).origin.Seq != seq {
		t.Fatal("a state was published with nothing new to sign")
	}

	// The next session; then a DNSKEY set of another TTL: the bundle is
	// of no use, the KSK must sign, and keep says the bundle is stale.
	r.ok("key", "bundle", "-ksk-wallet", file)
	cfg, err := loadConfig(r.home)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signing = &SigningConfig{DNSKEYTTL: 300}
	if err := saveConfig(r.home, cfg); err != nil {
		t.Fatal(err)
	}
	r.exits(exitUsage, "sign")
	r.exits(0, "sign", "-ksk-wallet", file)
	if out := r.exits(0, "keep", "-sign", "-once"); !strings.Contains(out, "over another DNSKEY set") {
		t.Fatal(out)
	}
	dnskeySig()
}
