package render_test

import (
	"context"
	"encoding/hex"
	"fmt"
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

// childKnotConf is docs/render.md section 10's configuration, with the
// test's port: the bdns-presigned template for the signed parent and the
// bdns-child and bdns-multi templates, with their P-384 policies, for the
// child zones.
const childKnotConf = `server:
    listen: 0.0.0.0@5353

log:
  - target: stdout
    any: info

policy:
  - id: bdns-child
    algorithm: ecdsap384sha384
    nsec3: off
    rrsig-lifetime: 56d
    rrsig-refresh: 35d
    dnskey-management: incremental
    delete-delay: 14d
  - id: bdns-multi
    algorithm: ecdsap384sha384
    nsec3: off
    rrsig-lifetime: 56d
    rrsig-refresh: 35d
    dnskey-ttl: 3600
    zsk-lifetime: 0
    dnskey-management: incremental
    delete-delay: 14d
    cds-cdnskey-publish: none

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
  - id: bdns-child
    storage: /zones
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-child
  - id: bdns-multi
    storage: /zones
    file: "%s.zone"
    zonefile-load: difference-no-serial
    zonefile-sync: -1
    journal-content: all
    serial-policy: unixtime
    dnssec-signing: on
    dnssec-policy: bdns-multi

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: [ bdns, bdns-presigned, bdns-child, bdns-multi ]
`

// A child zone with a member, end to end, against Knot DNS 3.6.2 and a
// validating Unbound whose one trust anchor is the parent's KSK: the
// renderer writes the child zone at the cut (bdns-child: Knot signs it with
// a P-384 key of its own), the publisher puts the DS of Knot's KSK at the
// cut and signs the parent, and the member's address, the child's binding
// and the parent's own records validate, the child's through the parent's
// DS.
//
// BDNS_TEST_KNOT=1 runs it, as TestDNSSECIntegration.
func TestChildIntegration(t *testing.T) {
	if os.Getenv("BDNS_TEST_KNOT") != "1" {
		t.Skip("set BDNS_TEST_KNOT=1 to run the back ends against real servers")
	}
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
	const domain = "example.com"
	now := time.Now()
	zones, conf, res := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{zones, conf, res} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conf, "knot.conf"), []byte(childKnotConf), 0o644); err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("bdns-child-test-%d", hostPort(t))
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
	docker(t, "run", "-d", "--name", knot, "--network", tag, "-v", zones+":/zones:ro", "-v", conf+":/config:ro",
		dnssecKnotImage, "knotd", "-c", "/config/knot.conf")
	until(t, "knotd", func() error {
		out, err := exec.Command("docker", "exec", knot, "knotc", "-c", "/config/knot.conf", "status").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	})
	knotIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", knot)
	reload := []string{"docker", "exec", knot, "knotc", "-c", "/config/knot.conf", "zone-reload"}
	k := render.NewKnot(render.BackendConfig{Kind: "knot", Dir: zones, Catalog: true, CatalogZone: render.DefaultCatalogZone, Reload: &reload, CatalogGroups: true}, t.Logf)
	if err := k.Reconcile(nil); err != nil {
		t.Fatal(err)
	}

	// What the signed origin answers: a cut at shop with glue, its member
	// rule and its binding. The DS comes once Knot has made the child's key.
	site := strings.Repeat("b3", 32)
	writer, _ := hex.DecodeString("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
	rule := func(name string) *zonerec.Leaf {
		l, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{writer}}).Leaf(zonerec.Name{name}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	answer := []*zonerec.Leaf{
		sleafAt(t, domain, "@", "300", "NS", "ns1"),
		sleafAt(t, domain, "ns1", "300", "A", "192.0.2.53"),
		sleafAt(t, domain, "www", "300", "A", "192.0.2.1"),
		sleafAt(t, domain, "shop", "300", "NS", "ns.shop"),
		sleafAt(t, domain, "ns.shop", "300", "A", "192.0.2.54"),
		sleafAt(t, domain, "_bweb.shop", "300", "TXT", `"v=bweb1 site=`+site+`"`),
		rule("shop"),
		sleafAt(t, domain, "bad", "300", "NS", "ns.shop"),
		sleafAt(t, domain, "bad", "300", "DS", "4242 14 4 "+strings.Repeat("5a", 48)),
		sleafAt(t, domain, "_bweb.bad", "300", "TXT", `"v=bweb1 site=`+site+`"`),
		rule("bad"),
	}

	// The child zone, as a pass writes it: the members phase adds the
	// member's address and its CAA.
	var rest []*zonerec.Leaf
	for _, l := range answer {
		if l.Type != zonerec.TypeMemberRule {
			rest = append(rest, l)
		}
	}
	for _, cut := range []string{"shop", "bad"} {
		child, skipped := render.ChildOf(rest, zonerec.Name{cut}, domain)
		if len(skipped) != 0 {
			t.Fatal(skipped)
		}
		child.Origin, child.Serial = [32]byte{1}, 7
		render.AddToChild(child, zonerec.Name{cut}, domain, []*zonerec.Leaf{
			sleafAt(t, domain, cut, "60", "A", "192.0.2.80"),
			sleafAt(t, domain, cut, "60", "CAA", `0 issue "ca.example.org"`),
		})
		if err := k.Render(child); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("child zone file:\n%s", mustReadFile(t, filepath.Join(zones, "shop.example.com.zone")))

	// Knot signs the child with a key of its own: its DS, SHA-384.
	var ds *dns.DS
	until(t, "the child's KSK", func() error {
		out, err := exec.Command("docker", "exec", knot, "keymgr", "-c", "/config/knot.conf", "shop.example.com.", "ds").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			rr, err := dns.NewRR(line)
			if err != nil || rr == nil {
				continue
			}
			if d, ok := rr.(*dns.DS); ok && d.Algorithm == dns.ECDSAP384SHA384 && d.DigestType == dns.SHA384 {
				ds = d
				return nil
			}
		}
		return fmt.Errorf("no P-384 DS with SHA-384 in: %s", out)
	})
	t.Logf("the child's DS: %s", ds)

	// The parent: the DS at the cut, signed by the publisher, verified and
	// written by the renderer under bdns-presigned.
	answer = append(answer, sleafAt(t, domain, "shop", "300", "DS", strings.TrimPrefix(ds.String(), ds.Hdr.String())))
	zonerec.SortLeaves(answer)
	if err := zonerec.CheckSignedAnswer(answer); err != nil {
		t.Fatal(err)
	}
	kept, ruled, _ := render.Written(answer, domain)
	f := signAt(t, domain, kept, ruled, now)
	signed, err := render.VerifySigned(domain, f.keys, f.sigs, kept, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Render(&render.Zone{Domain: domain, Origin: [32]byte{1}, Serial: 7, Leaves: kept, DNSSEC: signed}); err != nil {
		t.Fatal(err)
	}
	if err := k.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	cat := string(mustReadFile(t, filepath.Join(zones, render.DefaultCatalogZone+".zone")))
	if !strings.Contains(cat, `TXT "bdns-presigned"`) || !strings.Contains(cat, `TXT "bdns-child"`) {
		t.Fatalf("the catalog:\n%s", cat)
	}

	// The resolver: the parent's KSK its one trust anchor; each zone a stub
	// to Knot.
	var b strings.Builder
	fmt.Fprintf(&b, "server:\n  interface: 0.0.0.0\n  port: 53\n  access-control: 0.0.0.0/0 allow\n  do-ip6: no\n  username: \"\"\n  chroot: \"\"\n  directory: \"/etc/unbound\"\n  logfile: \"\"\n  use-syslog: no\n  verbosity: 1\n  val-log-level: 2\n  ede: yes\n  module-config: \"validator iterator\"\n  cache-max-ttl: 0\n  cache-max-negative-ttl: 0\n")
	fmt.Fprintf(&b, "  trust-anchor: \"%s\"\n", strings.ReplaceAll(f.ksk.String(), "\t", " "))
	for _, z := range []string{domain, "shop." + domain, "bad." + domain} {
		fmt.Fprintf(&b, "stub-zone:\n  name: %q\n  stub-addr: %s@5353\n", z, knotIP)
	}
	if err := os.WriteFile(filepath.Join(res, "unbound.conf"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	port := hostPort(t)
	docker(t, "run", "-d", "--name", unbound, "--network", tag, "-p", fmt.Sprintf("127.0.0.1:%d:53/tcp", port),
		"-v", res+":/r:ro", unboundImage, "unbound", "-d", "-c", "/r/unbound.conf")
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	for _, q := range []struct {
		name string
		typ  uint16
		want string
	}{
		{"shop.example.com.", dns.TypeA, "192.0.2.80"},
		{"_bweb.shop.example.com.", dns.TypeTXT, site},
		{"shop.example.com.", dns.TypeCAA, "ca.example.org"},
		{"shop.example.com.", dns.TypeDS, ""},
		{"www.example.com.", dns.TypeA, "192.0.2.1"},
	} {
		until(t, q.name, func() error {
			in, err := resolve(addr, q.name, q.typ, false)
			if err != nil {
				return err
			}
			if in.Rcode != dns.RcodeSuccess || !in.AuthenticatedData || len(in.Answer) == 0 || !strings.Contains(fmt.Sprint(in.Answer), q.want) {
				return fmt.Errorf("rcode %s, AD %v, %v", dns.RcodeToString[in.Rcode], in.AuthenticatedData, in.Answer)
			}
			return nil
		})
		t.Logf("%s %s: NOERROR, AD", q.name, dns.TypeToString[q.typ])
	}

	// The child whose DS names no key of its own: SERVFAIL, and with CD
	// the data.
	until(t, "a DS for another key", func() error {
		in, err := resolve(addr, "bad.example.com.", dns.TypeA, false)
		if err != nil {
			return err
		}
		if in.Rcode != dns.RcodeServerFailure {
			return fmt.Errorf("rcode %s, AD %v", dns.RcodeToString[in.Rcode], in.AuthenticatedData)
		}
		return nil
	})
	in, err := resolve(addr, "bad.example.com.", dns.TypeA, true)
	if err != nil || in.Rcode != dns.RcodeSuccess || len(in.Answer) == 0 || in.AuthenticatedData {
		t.Fatalf("with CD: %v %v", in, err)
	}
	t.Log("bad.example.com. A under a DS for another key: SERVFAIL; +cd: the data, no AD")
}
