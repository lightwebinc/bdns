package render_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

// The images the DNSSEC integration test runs, pinned by digest: Knot DNS
// as the render integration test runs it, and Unbound from Alpine's
// package on a pinned Alpine.
const (
	dnssecKnotImage = "cznic/knot:v3.6.2@sha256:174b0fcb24c6c3bc5065c9d1ce46b588eec607a5f32bc40ff0cda60150f00bd9"
	alpineImage     = "alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"
	unboundImage    = "bdns-test-unbound:alpine-694479177966"
)

// dnssecKnotConf is docs/render.md section 4's configuration, with the
// test's port: the three templates and the catalog that picks them.
const dnssecKnotConf = `server:
    listen: 0.0.0.0@5353

log:
  - target: stdout
    any: info

template:
  - id: bdns
    storage: /zones
    file: "%s.zone"
    zonefile-load: whole
    zonefile-sync: -1
    journal-content: none
  - id: bdns-presigned
    storage: /zones
    file: "%s.zone"
    zonefile-load: whole
    zonefile-sync: -1
    journal-content: none
    dnssec-signing: off
    dnssec-validation: on

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: [ bdns, bdns-presigned ]
  # The tampered zone, named here under the plain template, which checks
  # no signature: as a server holding no key could serve it.
  - domain: example.net
    template: bdns
`

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func hostPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// resolve asks the validating resolver at addr, with the DO bit, and
// with CD when cd is set.
func resolve(addr, name string, typ uint16, cd bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(name, typ)
	m.SetEdns0(4096, true)
	m.CheckingDisabled = cd
	in, _, err := (&dns.Client{Net: "tcp", Timeout: 5 * time.Second}).Exchange(m, addr)
	return in, err
}

func until(t *testing.T, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// A signed zone end to end, against Knot DNS 3.6.2 and a validating
// Unbound that holds the zone's KSK as its trust anchor: the renderer
// verifies the publisher's object and writes it as signed, Knot serves it
// under the bdns-presigned template, and Unbound answers with AD. A zone
// whose RRSIG was tampered with after signing (written past the renderer,
// which refuses it, and served under the plain template, which does not
// check) gives SERVFAIL, and with CD the data.
//
// BDNS_TEST_KNOT=1 runs it; it needs docker, and the network once to
// build the Unbound image from the pinned Alpine.
func TestDNSSECIntegration(t *testing.T) {
	if os.Getenv("BDNS_TEST_KNOT") != "1" {
		t.Skip("set BDNS_TEST_KNOT=1 to run the back ends against real servers")
	}
	// Asked for: without docker the test fails, it does not skip.
	if out, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		t.Fatalf("BDNS_TEST_KNOT=1 and docker does not answer: %v: %s", err, out)
	}
	if exec.Command("docker", "image", "inspect", unboundImage).Run() != nil {
		build := exec.Command("docker", "build", "-q", "-t", unboundImage, "-")
		build.Stdin = strings.NewReader("FROM " + alpineImage + "\nRUN apk add --no-cache unbound\n")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("docker build: %v: %s", err, out)
		}
	}
	now := time.Now()
	zones, conf, res := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{zones, conf, res} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conf, "knot.conf"), []byte(dnssecKnotConf), 0o644); err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("bdns-dnssec-test-%d", hostPort(t))
	docker(t, "network", "create", tag)
	knot, unbound := tag+"-knot", tag+"-unbound"
	t.Cleanup(func() {
		if t.Failed() {
			for _, c := range []string{knot, unbound} {
				logs, _ := exec.Command("docker", "logs", c).CombinedOutput()
				t.Logf("%s:\n%s", c, logs)
			}
		}
		_ = exec.Command("docker", "rm", "-f", knot, unbound).Run()
		_ = exec.Command("docker", "network", "rm", tag).Run()
	})
	docker(t, "run", "-d", "--rm", "--name", knot, "--network", tag, "-v", zones+":/zones:ro", "-v", conf+":/config:ro",
		dnssecKnotImage, "knotd", "-c", "/config/knot.conf")
	until(t, "knotd", func() error {
		out, err := exec.Command("docker", "exec", knot, "knotc", "status").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	})
	knotIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", knot)

	// example.com: signed and verified by the renderer. example.net: the
	// same, then one RRSIG tampered with.
	type signedZone struct {
		zone *render.Zone
		f    *fixture
	}
	build := func(domain string, origin byte) signedZone {
		ls := []*zonerec.Leaf{
			sleafAt(t, domain, "@", "300", "NS", "ns1"),
			sleafAt(t, domain, "ns1", "300", "A", "192.0.2.53"),
			sleafAt(t, domain, "www", "300", "A", "192.0.2.1"),
			sleafAt(t, domain, "*.wild", "60", "TXT", `"any"`),
		}
		zonerec.SortLeaves(ls)
		kept, ruled, _ := render.Written(ls, domain)
		f := signAt(t, domain, kept, ruled, now)
		signed, err := render.VerifySigned(domain, f.keys, f.sigs, kept, 7)
		if err != nil {
			t.Fatal(err)
		}
		return signedZone{zone: &render.Zone{Domain: domain, Origin: [32]byte{origin}, Serial: 7, Leaves: kept, DNSSEC: signed}, f: f}
	}
	com, bad := build("example.com", 1), build("example.net", 2)
	// The tampered zone: the renderer refuses it, so it is written past
	// the renderer, as a server holding no key could serve it.
	if _, err := render.VerifySigned("example.net", bad.f.keys, tamperObject(t, bad.f.sigs, "www"), bad.f.kept, 7); err == nil {
		t.Fatal("the renderer verifies a tampered RRSIG")
	}
	bad.zone.DNSSEC = tamperRecords(bad.zone.DNSSEC, "www.example.net.")

	reload := []string{"docker", "exec", knot, "knotc", "zone-reload"}
	k := render.NewKnot(render.BackendConfig{Kind: "knot", Dir: zones, Catalog: true, CatalogZone: render.DefaultCatalogZone, Reload: &reload, CatalogGroups: true}, t.Logf)
	if err := k.Reconcile(nil); err != nil {
		t.Fatal(err)
	}
	if err := k.Render(com.zone); err != nil {
		t.Fatal(err)
	}
	// The tampered zone is not in the catalog: knot.conf names it.
	plain := render.NewKnot(render.BackendConfig{Kind: "knot", Dir: zones, Reload: &reload}, t.Logf)
	if err := plain.Render(bad.zone); err != nil {
		t.Fatal(err)
	}
	if err := plain.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cat := string(mustReadFile(t, filepath.Join(zones, render.DefaultCatalogZone+".zone")))
	if !strings.Contains(cat, `TXT "bdns-presigned"`) {
		t.Fatalf("the catalog:\n%s", cat)
	}

	// The resolver: each zone's KSK its trust anchor, each zone a stub to
	// Knot.
	var b strings.Builder
	fmt.Fprintf(&b, "server:\n  interface: 0.0.0.0\n  port: 53\n  access-control: 0.0.0.0/0 allow\n  do-ip6: no\n  username: \"\"\n  chroot: \"\"\n  directory: \"/etc/unbound\"\n  logfile: \"\"\n  use-syslog: no\n  verbosity: 1\n  val-log-level: 2\n  ede: yes\n  module-config: \"validator iterator\"\n  cache-max-ttl: 0\n  cache-max-negative-ttl: 0\n")
	for _, z := range []signedZone{com, bad} {
		fmt.Fprintf(&b, "  trust-anchor: \"%s\"\n", strings.ReplaceAll(z.f.ksk.String(), "\t", " "))
	}
	for _, z := range []signedZone{com, bad} {
		fmt.Fprintf(&b, "stub-zone:\n  name: %q\n  stub-addr: %s@5353\n", z.zone.Domain, knotIP)
	}
	if err := os.WriteFile(filepath.Join(res, "unbound.conf"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	port := hostPort(t)
	docker(t, "run", "-d", "--name", unbound, "--network", tag, "-p", fmt.Sprintf("127.0.0.1:%d:53/tcp", port),
		"-v", res+":/r:ro", unboundImage, "unbound", "-d", "-c", "/r/unbound.conf")
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// AD for the signed zone: a name, the wildcard, and a name that is not
	// there (a signed NXDOMAIN).
	for _, q := range []struct {
		name  string
		typ   uint16
		rcode int
	}{
		{"www.example.com.", dns.TypeA, dns.RcodeSuccess},
		{"anything.wild.example.com.", dns.TypeTXT, dns.RcodeSuccess},
		{"example.com.", dns.TypeSOA, dns.RcodeSuccess},
		{"nothing.example.com.", dns.TypeA, dns.RcodeNameError},
		{"www.example.com.", dns.TypeAAAA, dns.RcodeSuccess},
	} {
		until(t, q.name, func() error {
			in, err := resolve(addr, q.name, q.typ, false)
			if err != nil {
				return err
			}
			if in.Rcode != q.rcode || !in.AuthenticatedData {
				return fmt.Errorf("rcode %s, AD %v", dns.RcodeToString[in.Rcode], in.AuthenticatedData)
			}
			return nil
		})
		t.Logf("%s %s: %s, AD", q.name, dns.TypeToString[q.typ], dns.RcodeToString[q.rcode])
	}
	// SERVFAIL for the tampered RRSIG; with CD, the data.
	until(t, "the tampered RRSIG", func() error {
		in, err := resolve(addr, "www.example.net.", dns.TypeA, false)
		if err != nil {
			return err
		}
		if in.Rcode != dns.RcodeServerFailure {
			return fmt.Errorf("rcode %s, AD %v", dns.RcodeToString[in.Rcode], in.AuthenticatedData)
		}
		return nil
	})
	t.Log("www.example.net. A (tampered RRSIG): SERVFAIL")
	in, err := resolve(addr, "www.example.net.", dns.TypeA, true)
	if err != nil || in.Rcode != dns.RcodeSuccess || len(in.Answer) == 0 || in.AuthenticatedData {
		t.Fatalf("with CD: %v %v", in, err)
	}
	t.Log("www.example.net. A +cd: NOERROR, the data, no AD")
	// The rest of that zone still validates: only the tampered set fails.
	in, err = resolve(addr, "ns1.example.net.", dns.TypeA, false)
	if err != nil || in.Rcode != dns.RcodeSuccess || !in.AuthenticatedData {
		t.Fatalf("an untouched set of the tampered zone: %v %v", in, err)
	}
	// The presigned template checks the signatures as it loads: a tampered
	// file under it is not loaded, and the zone keeps what it served.
	tampered := *com.zone
	tampered.DNSSEC = tamperRecords(com.zone.DNSSEC, "www.example.com.")
	tampered.Serial = 8
	if err := k.Render(&tampered); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	until(t, "knot refuses the tampered presigned file", func() error {
		logs, _ := exec.Command("docker", "logs", knot).CombinedOutput()
		if !strings.Contains(string(logs), "[example.com.] DNSSEC, validation failed") {
			return fmt.Errorf("not yet")
		}
		return nil
	})
	in, err = resolve(addr, "www.example.com.", dns.TypeA, false)
	if err != nil || in.Rcode != dns.RcodeSuccess || !in.AuthenticatedData {
		t.Fatalf("after a tampered presigned file: %v %v", in, err)
	}
	t.Log("a tampered presigned file: Knot keeps serial 7, www.example.com. still AD")
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tamperObject is a copy of s with the last byte of the first RRSIG of
// the set at name flipped.
func tamperObject(t *testing.T, s *zonerec.Sigs, name string) *zonerec.Sigs {
	t.Helper()
	c := clone(t, s)
	for i, x := range c.Sets {
		if x.Name.String() == name {
			r := c.Sets[i].RRSIGs[0]
			r[len(r)-1] ^= 1
			return c
		}
	}
	t.Fatalf("no set at %s", name)
	return nil
}

// tamperRecords is a copy of s whose RRSIG over the A set at owner has one
// bit of its signature flipped.
func tamperRecords(s *render.Signed, owner string) *render.Signed {
	out := &render.Signed{SOA: s.SOA, Expires: s.Expires}
	for _, rr := range s.Records {
		rr = dns.Copy(rr)
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeA && sig.Hdr.Name == owner {
			raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
			raw[0] ^= 1
			sig.Signature = base64.StdEncoding.EncodeToString(raw)
		}
		out.Records = append(out.Records, rr)
	}
	return out
}
