package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/lightwebinc/bdns/zonerec"
)

// Dnsmasq is the back end for dnsmasq: one hosts file a zone,
// <hostsdir>/<domain>.hosts, holding the zone's A and AAAA records. On
// Linux dnsmasq reads a file of --hostsdir when it changes, so nothing is
// signaled.
type Dnsmasq struct {
	dir string
	// skipped is told how many record sets a zone's file leaves out.
	skipped func(domain string, n int)
}

const hostsSuffix = ".hosts"

// NewDnsmasq is a dnsmasq back end over c. skipped may be nil.
func NewDnsmasq(c BackendConfig, skipped func(domain string, n int)) *Dnsmasq {
	if skipped == nil {
		skipped = func(string, int) {}
	}
	return &Dnsmasq{dir: c.HostsDir, skipped: skipped}
}

// Name is the back end's name.
func (d *Dnsmasq) Name() string { return "dnsmasq" }

func (d *Dnsmasq) path(domain string) string { return filepath.Join(d.dir, domain+hostsSuffix) }

// HostsFile is the zone's addresses as a hosts file: the marker, then one
// line for each A and AAAA record, the name in full. It also returns how
// many record sets it leaves out: every other type, a wildcard name, which
// a hosts file cannot hold, and an address record that is not an address.
func HostsFile(z *Zone) (file []byte, skipped int) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "#%s%s %s\n", marker, z.Domain, hex.EncodeToString(z.Origin[:]))
	b.WriteString("# Written by bdns render from the zone's chains. Edits are overwritten.\n")
	for _, l := range z.Leaves {
		size := 0
		switch l.Type {
		case zonerec.TypeA:
			size = 4
		case zonerec.TypeAAAA:
			size = 16
		}
		if size == 0 || (len(l.Name) > 0 && l.Name[0] == "*") {
			skipped++
			continue
		}
		name := strings.Join(append(append([]string{}, l.Name...), z.Domain), ".")
		var lines []string
		for _, d := range l.Data {
			if len(d) != 1 || d[0].IsName || len(d[0].Bytes) != size {
				lines = nil
				break
			}
			addr, _ := netip.AddrFromSlice(d[0].Bytes)
			lines = append(lines, addr.String()+" "+name+"\n")
		}
		if lines == nil {
			skipped++
			continue
		}
		b.WriteString(strings.Join(lines, ""))
	}
	return b.Bytes(), skipped
}

// Reconcile removes the hosts files of zones no longer configured.
func (d *Dnsmasq) Reconcile(zones []ZoneConfig) error {
	want := map[string]string{}
	for _, z := range zones {
		want[z.Domain] = z.Domain + " " + z.Origin
	}
	_, stale, err := sweep(d.dir, hostsSuffix, "#", func(name, mark string) bool { return want[name] == mark })
	if err != nil {
		return err
	}
	for _, name := range stale {
		if _, err := removeFile(d.path(name)); err != nil {
			return err
		}
	}
	return nil
}

// ErrSignedHosts is a signed zone given to the dnsmasq back end: a hosts
// file holds no signature, so the zone would be served unsigned under its
// DS. It is not written, and a hosts file written for it before is
// removed.
var ErrSignedHosts = errors.New("a signed zone is not written to a hosts file: dnsmasq cannot serve its signatures, and validating resolvers would refuse the unsigned answers; use the knot back end for it")

// ErrChildHosts is a child zone given to the dnsmasq back end: its server
// signs it, and dnsmasq signs nothing. It is not written.
var ErrChildHosts = errors.New("a child zone of a signed origin is not written to a hosts file: its server signs it, and dnsmasq cannot; use the knot back end for it")

// Render writes the zone's hosts file when it differs from the one there.
// A signed zone is refused (ErrSignedHosts) and its hosts file removed; so
// is a child zone (ErrChildHosts).
func (d *Dnsmasq) Render(z *Zone) error {
	if z.Child {
		if err := d.Remove(z.Domain); err != nil {
			return errors.Join(ErrChildHosts, err)
		}
		return ErrChildHosts
	}
	if z.DNSSEC != nil {
		if err := d.Remove(z.Domain); err != nil {
			return errors.Join(ErrSignedHosts, err)
		}
		return ErrSignedHosts
	}
	file, skipped := HostsFile(z)
	d.skipped(z.Domain, skipped)
	_, err := writeFile(d.path(z.Domain), file, "#", z.Domain)
	return err
}

// Remove withdraws the domain's hosts file, if this back end wrote it.
func (d *Dnsmasq) Remove(domain string) error {
	if _, ok := marked(d.path(domain), "#"); !ok {
		return nil
	}
	d.skipped(domain, 0)
	_, err := removeFile(d.path(domain))
	return err
}

// Flush does nothing: dnsmasq reads its hosts directory by itself.
func (d *Dnsmasq) Flush(context.Context) error { return nil }
