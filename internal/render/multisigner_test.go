package render_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/dnssectest"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/internal/zonesign"
	"github.com/lightwebinc/bdns/zonerec"
)

// operator is one operator of a child zone: its own KSK and ZSK, as its
// server makes them.
type operator struct {
	name     string
	ksk, zsk zonesign.Key
}

// dnskeyData is a key's DNSKEY data in zone file form, as bdns cut -dnskey
// writes it.
func dnskeyData(k *dns.DNSKEY) string {
	return fmt.Sprintf("%d %d %d %s", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)
}

// serve is the child zone c as operator o's server serves it, signed as
// Knot DNS signs a bdns-child zone with dnskey-management incremental: the
// DNSKEY set is the zone file's DNSKEY records (the cut's keys) with o's
// own KSK and ZSK, signed by o's KSK; every other set and the NSEC chain
// by o's ZSK. With imported false the zone file's keys are dropped, as
// dnskey-management full does.
func serve(t *testing.T, c *render.Zone, o operator, imported bool, now time.Time) []dns.RR {
	t.Helper()
	var leaves []*zonerec.Leaf
	set := map[string]*dns.DNSKEY{}
	for _, k := range []*dns.DNSKEY{o.ksk.DNSKEY, o.zsk.DNSKEY} {
		set[k.PublicKey+fmt.Sprint(k.Flags)] = k
	}
	for _, l := range c.Leaves {
		if l.Type != zonerec.TypeDNSKEY {
			leaves = append(leaves, l)
			continue
		}
		if len(l.Name) != 0 {
			t.Fatalf("a DNSKEY leaf off the child's apex: %s", l.Name)
		}
		if !imported {
			continue
		}
		for _, d := range l.Data {
			raw := d.Wire(nil)
			k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: dns.Fqdn(c.Domain), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: l.TTL},
				Flags: uint16(raw[0])<<8 | uint16(raw[1]), Protocol: raw[2], Algorithm: raw[3], PublicKey: base64.StdEncoding.EncodeToString(raw[4:])}
			set[k.PublicKey+fmt.Sprint(k.Flags)] = k
		}
	}
	keys := make([]*dns.DNSKEY, 0, len(set))
	for _, k := range set {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].PublicKey < keys[j].PublicKey })
	m, _ := zonesign.Absolute("ns." + c.Domain)
	rn, _ := zonesign.Absolute("hostmaster." + c.Domain)
	z := &zonesign.Zone{Domain: c.Domain, Leaves: leaves, Serial: 7,
		SOA:     zonerec.SOA{MName: m, RName: rn, Refresh: 3600, Retry: 600, Expire: 2419200, Minimum: 300, TTL: 3600},
		DNSKEYs: keys, ZSK: o.zsk, KSKs: []zonesign.Key{o.ksk},
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(56 * 24 * time.Hour).Unix()), Now: now}
	s, err := zonesign.Sign(z)
	if err != nil {
		t.Fatalf("%s signs: %v", o.name, err)
	}
	var rdata [][]byte
	for _, k := range keys {
		b, err := zonesign.RDATA(k)
		if err != nil {
			t.Fatal(err)
		}
		rdata = append(rdata, b)
	}
	sort.Slice(rdata, func(i, j int) bool { return bytes.Compare(rdata[i], rdata[j]) < 0 })
	zone, err := dnssectest.Zone(c.Domain, leaves, s, rdata)
	if err != nil {
		t.Fatal(err)
	}
	return zone
}

// A child zone carried by two operators (RFC 8901 model 2, render.md
// section 10.1, "Several operators"): the cut's DS names both operators'
// KSKs and its DNSKEY leaf both ZSKs. The renderer writes the leaf's keys
// into the child zone and never into the parent; each operator's server
// keeps them beside its own keys. Then a resolver that holds either
// operator's DNSKEY set validates either operator's answers from the
// parent's DS. Without the import, a resolver that holds one operator's set
// finds the other's answers bogus, the failure the leaf cures.
func TestMultiSigner(t *testing.T) {
	const child = "shop." + sdomain
	ops := []operator{
		{"A", skeyAt(t, child, 11, dnskey.KSK), skeyAt(t, child, 12, dnskey.ZSK)},
		{"B", skeyAt(t, child, 21, dnskey.KSK), skeyAt(t, child, 22, dnskey.ZSK)},
	}
	var ds []*dns.DS
	var dsData, keyData []string
	for _, o := range ops {
		d := o.ksk.DNSKEY.ToDS(dns.SHA384)
		ds = append(ds, d)
		dsData = append(dsData, fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, d.Digest))
		keyData = append(keyData, dnskeyData(o.zsk.DNSKEY))
	}
	answer := []*zonerec.Leaf{
		sleaf(t, "@", "3600", "NS", "ns1"),
		sleaf(t, "ns1", "300", "A", "192.0.2.53"),
		sleaf(t, "shop", "3600", "NS", "ns.shop", "ns2.example.net."),
		sleaf(t, "ns.shop", "3600", "A", "192.0.2.54"),
		sleaf(t, "shop", "3600", "DS", dsData...),
		sleaf(t, "shop", "3600", "DNSKEY", keyData...),
		sleaf(t, "_bweb.shop", "300", "TXT", `"v=bweb1 site=`+strings.Repeat("b3", 32)+`"`),
	}
	zonerec.SortLeaves(answer)
	if err := zonerec.CheckSignedAnswer(answer); err != nil {
		t.Fatal(err)
	}

	// The parent: no DNSKEY at the cut, written or signed; it validates.
	kept, ruled, skipped := render.Written(answer, sdomain)
	if len(skipped) > 0 {
		t.Fatal(skipped)
	}
	for _, l := range kept {
		if l.Type == zonerec.TypeDNSKEY {
			t.Fatalf("the parent writes the cut's keys at %s", l.Name)
		}
	}
	f := sign(t, kept, ruled)
	parent, err := dnssectest.Zone(sdomain, kept, f.sigs, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := dnssectest.Validate(parent, parent, sdomain, f.ds, snow); err != nil {
		t.Fatalf("the parent: %v", err)
	}

	// The child: the cut's keys at its apex, in the file the server loads.
	c, skipped := render.ChildOf(answer, zonerec.Name{"shop"}, sdomain)
	if len(skipped) > 0 {
		t.Fatal(skipped)
	}
	render.AddToChild(c, zonerec.Name{"shop"}, sdomain, []*zonerec.Leaf{sleaf(t, "shop", "60", "A", "192.0.2.80")})
	file, _ := render.MasterFile(c)
	for _, o := range ops {
		if !strings.Contains(string(file), "@ 3600 IN DNSKEY "+dnskeyData(o.zsk.DNSKEY)) {
			t.Fatalf("operator %s's ZSK is not in the child zone:\n%s", o.name, file)
		}
	}

	// Every answer of either operator validates under either's DNSKEY set.
	served := map[string][]dns.RR{}
	for _, o := range ops {
		served[o.name] = serve(t, c, o, true, snow)
	}
	for _, from := range ops {
		for _, held := range ops {
			if err := dnssectest.Validate(served[from.name], served[held.name], child, ds, snow); err != nil {
				t.Errorf("answered by %s, %s's DNSKEY set held: %v", from.name, held.name, err)
			}
		}
	}

	// Without the import: each copy validates alone, and mixed answers do
	// not.
	alone := map[string][]dns.RR{}
	for _, o := range ops {
		alone[o.name] = serve(t, c, o, false, snow)
		if err := dnssectest.Validate(alone[o.name], alone[o.name], child, ds, snow); err != nil {
			t.Fatalf("%s alone: %v", o.name, err)
		}
	}
	if err := dnssectest.Validate(alone["B"], alone["A"], child, ds, snow); err == nil {
		t.Fatal("B's answers validate under A's own DNSKEY set without the import")
	}
}

// The child zone without a DNSKEY leaf at its cut holds no DNSKEY record:
// a single operator's child is as before.
func TestChildNoKeys(t *testing.T) {
	answer := []*zonerec.Leaf{
		sleaf(t, "@", "3600", "NS", "ns1"),
		sleaf(t, "shop", "3600", "NS", "ns.shop"),
		sleaf(t, "ns.shop", "3600", "A", "192.0.2.54"),
		sleaf(t, "shop", "3600", "DS", "12345 14 2 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"),
	}
	zonerec.SortLeaves(answer)
	c, _ := render.ChildOf(answer, zonerec.Name{"shop"}, sdomain)
	for _, l := range c.Leaves {
		if l.Type == zonerec.TypeDNSKEY || l.Type == zonerec.TypeDS {
			t.Fatalf("type %d in the child zone", l.Type)
		}
	}
}
