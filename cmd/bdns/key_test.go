package main

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// key show prints the keys a wallet over the wire makes for the home's
// context: the same keys the wallet makes when asked directly, and a DS
// that matches the KSK.
func TestKeyShow(t *testing.T) {
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	if out, errw, code := r.run("init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL, "-context", "example.com"); code != 0 {
		t.Fatalf("init: %d %s%s", code, out, errw)
	}

	out := r.ok("key", "show")
	if again := r.ok("key", "show", "-zone", "example.com."); again != out {
		t.Fatalf("not the same keys:\n%s\n%s", out, again)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("want 2 DNSKEY and 2 DS lines:\n%s", out)
	}
	var rrs []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		rrs = append(rrs, rr)
	}
	ksk, zsk := rrs[0].(*dns.DNSKEY), rrs[1].(*dns.DNSKEY)
	for i, want := range []dnskey.Role{dnskey.KSK, dnskey.ZSK} {
		k, err := dnskey.Derive(context.Background(), e, Originator, "example.com", want, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got := rrs[i].(*dns.DNSKEY); got.String() != k.DNSKEY("example.com", 3600).String() {
			t.Fatalf("%s: printed %s, the wallet makes %s", want, got, k.DNSKEY("example.com", 3600))
		}
	}
	if ksk.Flags != 257 || zsk.Flags != 256 || ksk.Algorithm != 14 || ksk.Header().Name != "example.com." {
		t.Fatalf("%s\n%s", ksk, zsk)
	}
	for i, digest := range []uint8{dns.SHA256, dns.SHA384} {
		if ds := rrs[2+i].(*dns.DS); ds.String() != ksk.ToDS(digest).String() {
			t.Fatalf("DS %s, want %s", ds, ksk.ToDS(digest))
		}
	}

	// A KSK roll: a new KSK and DS, the ZSK unchanged.
	rolled := strings.Split(strings.TrimSpace(r.ok("key", "show", "-ksk", "2")), "\n")
	if rolled[0] == lines[0] || rolled[1] != lines[1] || rolled[2] == lines[2] {
		t.Fatalf("-ksk 2:\n%s", strings.Join(rolled, "\n"))
	}
	r.exits(exitUsage, "key", "show", "-zsk", "0")
	r.exits(exitUsage, "key", "show", "extra")
	if out, _, code := r.run("key", "list"); code != exitUsage {
		t.Fatalf("key list: %d %s", code, out)
	}
}

// A home with no context names its zone.
func TestKeyShowNeedsAZone(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.exits(exitUsage, "key", "show")
	if out := r.ok("key", "show", "-zone", "example.org"); !strings.Contains(out, "example.org.\t3600\tIN\tDNSKEY\t257 3 14 ") {
		t.Fatalf("%s", out)
	}
}
