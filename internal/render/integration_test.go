package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/zonerec"
)

// knotImage is the Knot DNS image the integration test runs: the project's
// own, a 3.6 release, pinned by digest.
const knotImage = "cznic/knot:v3.6.2@sha256:174b0fcb24c6c3bc5065c9d1ce46b588eec607a5f32bc40ff0cda60150f00bd9"

// knotConf is the configuration docs/render.md gives an operator, with the
// test's port.
const knotConf = `server:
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

zone:
  - domain: bdns.catalog.invalid
    template: bdns
    catalog-role: interpret
    catalog-template: bdns
`

// freePort is a high loopback port nothing listens on, UDP and TCP.
func freePort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 20; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		_ = u.Close()
		if port > 1024 {
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// query asks the server at addr and returns the answer's records of the
// type asked, as sorted wire data, with their TTL and the response code.
func query(addr, name string, typ uint16) (data []string, ttl uint32, rcode int, err error) {
	m := new(dns.Msg)
	m.SetQuestion(name, typ)
	m.RecursionDesired = false
	c := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	in, _, err := c.Exchange(m, addr)
	if err != nil {
		return nil, 0, 0, err
	}
	for _, rr := range in.Answer {
		h := rr.Header()
		if h.Rrtype != typ {
			continue
		}
		buf := make([]byte, dns.MaxMsgSize)
		off, err := dns.PackRR(rr, buf, 0, nil, false)
		if err != nil {
			return nil, 0, 0, err
		}
		data = append(data, hex.EncodeToString(buf[len(h.Name)+1+10:off]))
		ttl = h.Ttl
	}
	sort.Strings(data)
	return data, ttl, in.Rcode, nil
}

func fqdn(l *zonerec.Leaf, domain string) string {
	if len(l.Name) == 0 {
		return domain + "."
	}
	return strings.Join(l.Name, ".") + "." + domain + "."
}

// eventually runs check until it passes or ten seconds are gone.
func eventually(t *testing.T, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// answers holds the server to the zone: its SOA serial, then every leaf
// asked by name and type, compared on the wire. only keeps the types a
// back end can hold.
func answers(t *testing.T, addr string, z *Zone, soa bool, only func(*zonerec.Leaf) bool) {
	t.Helper()
	eventually(t, "zone "+z.Domain, func() error {
		if soa {
			m := new(dns.Msg)
			m.SetQuestion(z.Domain+".", dns.TypeSOA)
			in, _, err := (&dns.Client{Net: "tcp", Timeout: 2 * time.Second}).Exchange(m, addr)
			if err != nil {
				return err
			}
			if len(in.Answer) != 1 {
				return fmt.Errorf("SOA: rcode %s, %d answers", dns.RcodeToString[in.Rcode], len(in.Answer))
			}
			if s := in.Answer[0].(*dns.SOA); s.Serial != z.Serial {
				return fmt.Errorf("serial %d, want %d", s.Serial, z.Serial)
			}
		}
		asked := 0
		for _, l := range z.Leaves {
			if only != nil && !only(l) {
				continue
			}
			got, ttl, rcode, err := query(addr, fqdn(l, z.Domain), l.Type)
			if err != nil {
				return err
			}
			want := wires(l, z.Domain)
			if rcode != dns.RcodeSuccess || !reflect.DeepEqual(got, want) {
				return fmt.Errorf("%s %d: rcode %s, answered %v, the leaf holds %v", fqdn(l, z.Domain), l.Type, dns.RcodeToString[rcode], got, want)
			}
			if soa && ttl != l.TTL {
				return fmt.Errorf("%s %d: TTL %d, want %d", fqdn(l, z.Domain), l.Type, ttl, l.TTL)
			}
			asked++
		}
		if asked == 0 {
			return fmt.Errorf("nothing to ask")
		}
		return nil
	})
}

func integration(t *testing.T) {
	t.Helper()
	if os.Getenv("BDNS_TEST_KNOT") != "1" {
		t.Skip("set BDNS_TEST_KNOT=1 to run the back ends against real servers")
	}
}

func testZones(t *testing.T) (com, org *Zone) {
	t.Helper()
	a, b := id(0x11), id(0x22)
	scoped := leaf(t, "shop", "60", "A", "192.0.2.80")
	scoped.Scope = a[:]
	// Data a publisher's tool would not write: a NULL record whose bytes
	// read as lines of a master file, and a DS cut short. The first is
	// written in RFC 3597 form; the second is not data of its type and is
	// left out, since a server refuses the whole zone for it.
	null := &zonerec.Leaf{Name: zonerec.Name{"null"}, Type: 10, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte(injection))}}}
	short := &zonerec.Leaf{Name: zonerec.Name{"short"}, Type: zonerec.TypeDS, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{1, 2, 3})}}}
	com = &Zone{Domain: "example.com", Origin: a, Serial: 7, Leaves: answer(t, a, []*zonerec.Leaf{
		null, short,
		leaf(t, "@", "3600", "NS", "ns1", "ns2.example.net."),
		leaf(t, "@", "3600", "MX", "10 mail", "20 backup.example.net."),
		leaf(t, "@", "300", "TXT", `"v=spf1 -all"`, `"semi;colon" "quote\"d" "back\\slash" "bytes\200\001"`),
		leaf(t, "@", "300", "CAA", `0 issue "ca.example.net"`),
		leaf(t, "@", "300", "HTTPS", `1 . alpn="h2,h3"`),
		leaf(t, "@", "300", "A", "192.0.2.10"),
		leaf(t, "ns1", "300", "A", "192.0.2.53"),
		leaf(t, "mail", "300", "A", "192.0.2.25"),
		leaf(t, "mail", "300", "AAAA", "2001:db8::25"),
		leaf(t, "www", "300", "A", "192.0.2.2", "192.0.2.1"),
		leaf(t, "ftp", "300", "CNAME", "www"),
		leaf(t, "*.wild", "60", "TXT", `"any"`),
		leaf(t, "_sip._tcp", "300", "SRV", "10 5 5060 sip", "20 5 5060 sip.example.net."),
		leaf(t, "raw", "60", "TYPE65281", `\# 3 010203`),
		scoped,
	}, leaf(t, "api", "30", "A", "192.0.2.9"))}
	kept, skipped := Fit(com.Leaves, com.Domain)
	if len(skipped) != 1 || skipped[0].Leaf != short || len(kept) != len(com.Leaves)-1 {
		t.Fatalf("skipped %v", skipped)
	}
	com.Leaves = kept
	org = &Zone{Domain: "example.org", Origin: b, Serial: 3, Leaves: answer(t, b, []*zonerec.Leaf{
		leaf(t, "@", "300", "NS", "ns1"), leaf(t, "ns1", "300", "A", "192.0.2.54"), leaf(t, "www", "300", "AAAA", "2001:db8::2")})}
	return com, org
}

// The knot back end against Knot DNS itself: the server starts with an
// empty directory and a catalog zone configured, and takes every zone,
// change, addition and withdrawal from the files and the reload command.
// It binds a high loopback port and is removed when the test ends.
func TestKnotIntegration(t *testing.T) {
	integration(t)
	// BDNS_TEST_KNOT=1 asks for the servers: without docker the test fails,
	// it does not pass by skipping.
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("BDNS_TEST_KNOT=1 and no docker")
	}
	if out, err := exec.Command("docker", "info").CombinedOutput(); err != nil {
		t.Fatalf("BDNS_TEST_KNOT=1 and docker does not answer: %v: %s", err, out)
	}
	zones, conf := t.TempDir(), t.TempDir()
	for _, d := range []string{zones, conf} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(conf, "knot.conf"), []byte(knotConf), 0o644); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	name := fmt.Sprintf("bdns-render-test-%d", port)
	bind := fmt.Sprintf("127.0.0.1:%d:5353", port)
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", bind+"/udp", "-p", bind+"/tcp",
		"-v", zones+":/zones:ro", "-v", conf+":/config:ro", knotImage, "knotd", "-c", "/config/knot.conf").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("knotd:\n%s", logs)
		}
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	eventually(t, "knotd", func() error {
		out, err := exec.Command("docker", "exec", name, "knotc", "status").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	reload := []string{"docker", "exec", name, "knotc", "zone-reload"}
	k := NewKnot(BackendConfig{Kind: "knot", Dir: zones, Catalog: true, CatalogZone: DefaultCatalogZone, Reload: &reload}, t.Logf)
	com, org := testZones(t)
	if err := k.Reconcile([]ZoneConfig{zoneConfig(com.Domain, com.Origin), zoneConfig(org.Domain, org.Origin)}); err != nil {
		t.Fatal(err)
	}
	pass := func(render []*Zone, remove ...string) {
		t.Helper()
		for _, z := range render {
			if err := k.Render(z); err != nil {
				t.Fatal(err)
			}
		}
		for _, d := range remove {
			if err := k.Remove(d); err != nil {
				t.Fatal(err)
			}
		}
		if err := k.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// One zone, from nothing: the catalog brings it in.
	pass([]*Zone{com})
	answers(t, addr, com, true, nil)
	// The NULL record's bytes made no record of their own.
	if file := mustRead(t, filepath.Join(zones, "example.com.zone")); !bytes.Contains(file, []byte("null 60 IN TYPE10 \\# ")) || !bytes.Contains(file, []byte("raw 60 IN TYPE65281 \\# 3 010203\n")) {
		t.Fatalf("the zone file:\n%s", file)
	}
	if got, _, _, err := query(addr, "www.example.com.", dns.TypeA); err != nil || len(got) != 2 {
		t.Fatalf("www: %v %v", got, err)
	}
	if got, _, _, err := query(addr, "example.com.", dns.TypeNS); err != nil || len(got) != 2 {
		t.Fatalf("the apex NS: %v %v", got, err)
	}
	if got, _, rcode, err := query(addr, "anything.wild.example.com.", dns.TypeTXT); err != nil || rcode != dns.RcodeSuccess || len(got) != 1 {
		t.Fatalf("the wildcard: %v %v %v", got, rcode, err)
	}
	if _, _, rcode, _ := query(addr, "www.example.org.", dns.TypeAAAA); rcode != dns.RcodeRefused {
		t.Fatalf("a zone not yet rendered: rcode %s", dns.RcodeToString[rcode])
	}
	// Two changes, each with a greater serial: one of the origin, one of
	// the record set.
	com.Serial = 8
	com.Leaves = answer(t, com.Origin, append(com.Leaves, leaf(t, "new", "60", "A", "192.0.2.90")))
	pass([]*Zone{com})
	answers(t, addr, com, true, nil)
	com.Serial = 9
	com.Leaves = answer(t, com.Origin, append(com.Leaves, leaf(t, "newer", "60", "A", "192.0.2.91")))
	pass([]*Zone{com})
	answers(t, addr, com, true, nil)
	// A lower serial, as after an unmined state lapsed.
	com.Serial = 6
	pass([]*Zone{com})
	answers(t, addr, com, true, nil)
	// A second zone joins through the catalog, with no configuration edit.
	pass([]*Zone{com, org})
	answers(t, addr, org, true, nil)
	answers(t, addr, com, true, nil)
	// A withdrawn zone is not answered; the other is.
	pass([]*Zone{com}, org.Domain)
	eventually(t, "the withdrawn zone", func() error {
		_, _, rcode, err := query(addr, "www.example.org.", dns.TypeAAAA)
		if err != nil {
			return err
		}
		if rcode != dns.RcodeRefused {
			return fmt.Errorf("rcode %s", dns.RcodeToString[rcode])
		}
		return nil
	})
	answers(t, addr, com, true, nil)
	if _, err := os.Stat(filepath.Join(zones, "example.org.zone")); err == nil {
		t.Fatal("the withdrawn zone's file is still there")
	}
	// It comes back.
	pass([]*Zone{com, org})
	answers(t, addr, org, true, nil)
	logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
	for _, line := range strings.Split(string(logs), "\n") {
		// The catalog zone has no file before the first pass.
		if strings.Contains(line, " error: ") && !strings.Contains(line, "[bdns.catalog.invalid.]") {
			t.Errorf("knotd logged: %s", line)
		}
	}
}

// The dnsmasq back end against dnsmasq itself, run unprivileged on a high
// loopback port: addresses appear, change and go with the hosts file, and
// nothing is signaled.
func TestDnsmasqIntegration(t *testing.T) {
	integration(t)
	bin, err := exec.LookPath("dnsmasq")
	if err != nil {
		// Asked for (BDNS_TEST_KNOT=1): without dnsmasq the test fails, it
		// does not pass by skipping.
		t.Fatalf("BDNS_TEST_KNOT=1 and no dnsmasq on the PATH: %v", err)
	}
	dir := t.TempDir()
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "--no-daemon", "--no-resolv", "--no-hosts", fmt.Sprintf("--port=%d", port), "--listen-address=127.0.0.1",
		"--bind-interfaces", "--hostsdir="+dir, "--conf-file=/dev/null", "--pid-file=", "--log-facility=-")
	var log strings.Builder
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("dnsmasq:\n%s", log.String())
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	left := 0
	d := NewDnsmasq(BackendConfig{Kind: "dnsmasq", HostsDir: dir}, func(_ string, n int) { left = n })
	com, _ := testZones(t)
	address := func(l *zonerec.Leaf) bool {
		return (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA) && (len(l.Name) == 0 || l.Name[0] != "*")
	}
	if err := d.Reconcile([]ZoneConfig{zoneConfig(com.Domain, com.Origin)}); err != nil {
		t.Fatal(err)
	}
	if err := d.Render(com); err != nil {
		t.Fatal(err)
	}
	answers(t, addr, com, false, address)
	if left == 0 {
		t.Fatal("nothing counted as not representable")
	}
	// A change: the old address goes, the new one answers.
	com.Leaves = answer(t, com.Origin, append(com.Leaves[:0:0], leaf(t, "www", "300", "A", "192.0.2.77"), leaf(t, "mail", "300", "AAAA", "2001:db8::26")))
	if err := d.Render(com); err != nil {
		t.Fatal(err)
	}
	answers(t, addr, com, false, address)
	eventually(t, "an address that was removed", func() error {
		got, _, _, err := query(addr, "ns1.example.com.", dns.TypeA)
		if err != nil {
			return err
		}
		if len(got) != 0 {
			return fmt.Errorf("still answered: %v", got)
		}
		return nil
	})
	// A withdrawal: nothing of the zone answers.
	if err := d.Remove(com.Domain); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the withdrawn zone", func() error {
		got, _, _, err := query(addr, "www.example.com.", dns.TypeA)
		if err != nil {
			return err
		}
		if len(got) != 0 {
			return fmt.Errorf("still answered: %v", got)
		}
		return nil
	})
}
