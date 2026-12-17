package render

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// The SOA fields a zone takes when its configuration names none.
const (
	soaTTL     = 3600
	soaRefresh = 3600
	soaRetry   = 600
	soaExpire  = 604800
	soaMinimum = 300
)

func or(v, def uint32) uint32 {
	if v == 0 {
		return def
	}
	return v
}

// apexNS is the first apex NS record's target as a full name, or "".
func apexNS(z *Zone) string {
	for _, l := range z.Leaves {
		if len(l.Name) != 0 || l.Type != zonerec.TypeNS {
			continue
		}
		for _, d := range l.Data {
			if len(d) != 1 || !d[0].IsName {
				continue
			}
			if d[0].Absolute {
				return strings.Join(d[0].Name, ".") + "."
			}
			return strings.Join(append(append([]string{}, d[0].Name...), z.Domain), ".") + "."
		}
	}
	return ""
}

// MasterFile is the zone as an RFC 1035 master file: the marker, $ORIGIN,
// the SOA the renderer synthesizes, then every leaf's records in key
// order, each on a line with its TTL. The same zone gives the same bytes.
// A zone with no NS record at its apex is written all the same; the second
// result says so.
func MasterFile(z *Zone) (file []byte, noNS bool) {
	var b bytes.Buffer
	fmt.Fprintf(&b, ";%s%s\n", marker, zoneMark(z.Domain, z.Origin, z.Child))
	b.WriteString("; Written by bdns render from the zone's chains. Edits are overwritten.\n")
	fmt.Fprintf(&b, "$ORIGIN %s.\n", z.Domain)
	soa, noNS := SOAOf(z)
	if z.DNSSEC != nil {
		// A signed zone's SOA is its signatures object's (spec section 6.1).
		a := z.DNSSEC.SOA
		soa = SOAConfig{MName: strings.Join(a.MName, "."), RName: strings.Join(a.RName, "."), TTL: a.TTL,
			Refresh: a.Refresh, Retry: a.Retry, Expire: a.Expire, Minimum: a.Minimum}
	}
	fmt.Fprintf(&b, "@ %d IN SOA %s. %s. %d %d %d %d %d\n", soa.TTL, soa.MName, soa.RName, z.Serial,
		soa.Refresh, soa.Retry, soa.Expire, soa.Minimum)
	origin := labelsOf(z.Domain)
	for _, l := range z.Leaves {
		for _, d := range l.Data {
			typ, text, ok := present.Master(l.Type, d, origin)
			if !ok {
				continue // Fit left such a leaf out already
			}
			fmt.Fprintf(&b, "%s %d IN %s %s\n", l.Name, l.TTL, typ, text)
		}
	}
	if z.DNSSEC != nil {
		// The DNSKEY set, the RRSIGs and the NSEC records exactly as signed,
		// each name in full. VerifySigned read each from its wire bytes.
		for _, rr := range z.DNSSEC.Records {
			line, err := signedLine(rr)
			if err != nil {
				continue // cannot happen for records read from the wire
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), noNS
}

// SOAOf is the SOA the renderer writes for z, every field filled: mname
// is the configured one, else the first apex NS record's target, else
// ns.<domain>; rname the configured one, else hostmaster.<domain>; both
// full names without the trailing dot. The numbers take their defaults
// when zero. noNS says the zone has no NS record at its apex. A signer
// that names no SOA of its own takes this one (bdns sign).
func SOAOf(z *Zone) (soa SOAConfig, noNS bool) {
	ns := strings.TrimSuffix(apexNS(z), ".")
	soa = SOAConfig{MName: strings.TrimSuffix(z.SOA.MName, "."), RName: strings.TrimSuffix(z.SOA.RName, "."),
		TTL: or(z.SOA.TTL, soaTTL), Refresh: or(z.SOA.Refresh, soaRefresh), Retry: or(z.SOA.Retry, soaRetry),
		Expire: or(z.SOA.Expire, soaExpire), Minimum: or(z.SOA.Minimum, soaMinimum)}
	switch {
	case soa.MName != "":
	case ns != "":
		soa.MName = ns
	default:
		soa.MName = "ns." + z.Domain
	}
	if soa.RName == "" {
		soa.RName = "hostmaster." + z.Domain
	}
	return soa, ns == ""
}

// zoneMark is what a master file's marker line says the file is: the
// zone's domain and origin, and "child" for a child zone (Zone.Child).
func zoneMark(domain string, origin [32]byte, child bool) string {
	m := domain + " " + hex.EncodeToString(origin[:])
	if child {
		m += " child"
	}
	return m
}

// CatalogLabel is a member zone's unique label in a catalog zone: the 28
// letters of the origin's topic, so a domain that moves to another origin
// is a new member, and its server starts it afresh (RFC 9432 section 5.4).
func CatalogLabel(origin [32]byte) string { return zonerec.TopicLetters(origin) }

// ChildLabel is a child zone's unique label in a catalog zone: 28 letters
// of a hash over the origin and the child's domain, so it is never the
// parent's label nor another child's, and a child that moves to another
// origin is a new member too.
func ChildLabel(origin [32]byte, domain string) string {
	h := sha256.New()
	h.Write([]byte("bdns child zone"))
	h.Write(origin[:])
	h.Write([]byte(domain))
	return zonerec.TopicLetters([32]byte(h.Sum(nil)))
}

// labelOf is z's catalog label.
func labelOf(z *Zone) string {
	if z.Child {
		return ChildLabel(z.Origin, z.Domain)
	}
	return CatalogLabel(z.Origin)
}

// CatalogFile is a catalog zone (RFC 9432, version 2) of the member
// zones, by domain: its SOA and NS, which a catalog needs and nobody
// reads, the version, and one PTR for each member.
func CatalogFile(name string, serial uint32, members map[string][32]byte) []byte {
	labels := make(map[string]string, len(members))
	for d, id := range members {
		labels[d] = CatalogLabel(id)
	}
	return CatalogGroups(name, serial, labels, nil)
}

// The catalog groups (RFC 9432 section 4.4.2) a knot back end with
// catalog_groups names its members with: Knot DNS takes the template of
// the group's name (docs/render.md section 4).
const (
	// GroupPresigned is a signed origin's zone, written with the
	// publisher's signatures: the server serves them and signs nothing.
	GroupPresigned = "bdns-presigned"
	// GroupChild is a child zone at a cut of a signed origin (Zone.Child):
	// the server signs it with its own keys.
	GroupChild = "bdns-child"
	// GroupMulti is a child zone whose cut carries keys (Zone.Multi),
	// signed by several operators: the server keeps the cut's keys in its
	// DNSKEY set and rolls no ZSK on its own clock.
	GroupMulti = "bdns-multi"
)

// CatalogGroups is a catalog zone of the member zones by domain, each
// under its catalog label (labels), with a group property for each member
// that groups names one for.
func CatalogGroups(name string, serial uint32, labels map[string]string, groups map[string]string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, ";%scatalog %s\n", marker, name)
	b.WriteString("; Written by bdns render: the zones it wrote. Edits are overwritten.\n")
	fmt.Fprintf(&b, "$ORIGIN %s.\n", name)
	fmt.Fprintf(&b, "@ 0 IN SOA invalid. invalid. %d 3600 600 2147483646 0\n", serial)
	b.WriteString("@ 0 IN NS invalid.\n")
	b.WriteString("version 0 IN TXT \"2\"\n")
	domains := make([]string, 0, len(labels))
	for d := range labels {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, d := range domains {
		fmt.Fprintf(&b, "%s.zones 0 IN PTR %s.\n", labels[d], d)
		if g := groups[d]; g != "" {
			fmt.Fprintf(&b, "group.%s.zones 0 IN TXT \"%s\"\n", labels[d], g)
		}
	}
	return b.Bytes()
}

// catalogSerial reads the serial of a catalog file this back end wrote.
func catalogSerial(raw []byte) uint32 {
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 7 && f[0] == "@" && f[3] == "SOA" {
			n, _ := strconv.ParseUint(f[6], 10, 32)
			return uint32(n)
		}
	}
	return 0
}

// Knot is the back end for Knot DNS, and for any server that loads RFC
// 1035 master files: one file a zone, <dir>/<domain>.zone, and with a
// catalog one more, <dir>/<catalog zone>.zone, that lists them.
type Knot struct {
	dir     string
	catalog string // the catalog zone's name, or ""
	reload  []string
	timeout time.Duration // of one run of the reload command
	logf    func(string, ...any)
	// run runs the reload command; a test replaces it. now is the clock
	// the reload's back-off runs on. reloaded, when set, is told the
	// outcome of every run.
	run      func(ctx context.Context, argv []string, limit time.Duration) error
	now      func() time.Time
	reloaded func(ok bool)

	// members are the zones with a file, by domain: the catalog's content.
	// labels are their catalog labels and groups their catalog groups, by
	// domain, the groups with catalog_groups.
	members map[string]member
	labels  map[string]string
	groups  map[string]string
	grouped bool
	// gone are the files of withdrawn zones, deleted at Flush once the
	// catalog no longer lists them.
	gone  []string
	dirty bool
	noNS  map[string]bool // zones warned of
	// A reload that failed is run again after wait, from 1 s doubling to
	// a minute, not at every pass.
	wait  time.Duration
	after time.Time
}

const zoneSuffix = ".zone"

// member is a zone with a file: its origin, and whether it is a child zone.
type member struct {
	origin [32]byte
	child  bool
}

// The bounds of the reload command: how long one run may take when the
// configuration names no time, how long its pipes are waited for after it
// ended or was killed, and how much of its output is kept.
const (
	reloadTimeout = time.Minute
	reloadGrace   = 2 * time.Second
	reloadOutput  = 64 << 10
	reloadRetry   = time.Second
	reloadRetryTo = time.Minute
)

// NewKnot is a knot back end over c.
func NewKnot(c BackendConfig, logf func(string, ...any)) *Knot {
	k := &Knot{dir: c.Dir, logf: logf, run: runCommand, now: time.Now, timeout: reloadTimeout, members: map[string]member{}, noNS: map[string]bool{},
		labels: map[string]string{}, groups: map[string]string{}, grouped: c.CatalogGroups}
	if c.Catalog {
		k.catalog = c.CatalogZone
	}
	if c.Reload != nil {
		k.reload = *c.Reload
	}
	if c.ReloadTimeoutSeconds > 0 {
		k.timeout = time.Duration(c.ReloadTimeoutSeconds) * time.Second
	}
	return k
}

// capped keeps the first bytes written to it, up to its bound.
type capped struct {
	b     bytes.Buffer
	bound int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.bound - c.b.Len(); room > 0 {
		c.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// runCommand runs argv for at most limit, and less when ctx ends first.
// A process the command left behind that holds its output open does not
// extend that: the pipes are given up reloadGrace after the command ended
// or was killed. At most reloadOutput bytes of output are kept.
func runCommand(ctx context.Context, argv []string, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out := &capped{bound: reloadOutput}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = reloadGrace
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		err = fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	s := strings.TrimSpace(out.b.String())
	if len(s) > 400 {
		s = s[:400] + "..."
	}
	return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, s)
}

// Name is the back end's name.
func (k *Knot) Name() string { return "knot" }

func (k *Knot) path(domain string) string { return filepath.Join(k.dir, domain+zoneSuffix) }

// Reconcile takes the files of configured zones as the catalog's members,
// so a zone stays on the state it was last rendered at across a restart,
// and withdraws the files of zones no longer configured as a running
// renderer does: at the first Flush the catalog stops listing them, the
// server reloads, and then they are deleted. A child zone's file is kept
// while a configured zone of its origin has a domain its domain is under,
// and is not a configured zone's itself; the renderer withdraws a kept
// child its first pass does not render (ChildrenOf).
func (k *Knot) Reconcile(zones []ZoneConfig) error {
	want := map[string][32]byte{}
	for _, z := range zones {
		want[z.Domain] = z.id
	}
	children := map[string]member{}
	kept, stale, err := sweep(k.dir, zoneSuffix, ";", func(name, mark string) bool {
		if strings.HasPrefix(mark, "catalog ") {
			return k.catalog != "" && name == k.catalog
		}
		// The file of a domain now configured under another origin is
		// another zone's.
		if id, ok := want[name]; ok {
			return mark == zoneMark(name, id, false)
		}
		for d, id := range want {
			if strings.HasSuffix(name, "."+d) && mark == zoneMark(name, id, true) {
				children[name] = member{origin: id, child: true}
				return true
			}
		}
		return false
	})
	if err != nil {
		return err
	}
	for _, name := range kept {
		switch m, child := children[name]; {
		case name == k.catalog:
		case child:
			k.members[name], k.labels[name] = m, ChildLabel(m.origin, name)
		default:
			k.members[name], k.labels[name] = member{origin: want[name]}, CatalogLabel(want[name])
		}
	}
	if k.grouped {
		// The groups the catalog on disk names stay until a pass renders the
		// zone again: a zone not rendered keeps its server's template.
		old, _ := os.ReadFile(k.path(k.catalog))
		byLabel := map[string]string{}
		for name, label := range k.labels {
			byLabel[label] = name
		}
		for _, line := range strings.Split(string(old), "\n") {
			f := strings.Fields(line)
			if len(f) == 5 && f[3] == "TXT" && strings.HasPrefix(f[0], "group.") && strings.HasSuffix(f[0], ".zones") {
				if name, ok := byLabel[strings.TrimSuffix(strings.TrimPrefix(f[0], "group."), ".zones")]; ok {
					k.groups[name] = strings.Trim(f[4], `"`)
				}
			}
		}
	}
	for _, name := range stale {
		k.gone = append(k.gone, name)
		k.dirty = true
	}
	return nil
}

// ErrChildUngrouped is a child zone given to a knot back end without
// catalog_groups: Knot DNS would load it under its default template,
// unsigned, and under the DS the parent publishes every validator would
// find it bogus. It is not written, and a file written for it before is
// withdrawn.
var ErrChildUngrouped = errors.New("a child zone of a signed origin is not written without catalog_groups: Knot DNS would serve it unsigned under the parent's DS, and validating resolvers would refuse it; set catalog_groups and add the bdns-child template")

// Render writes the zone's master file when it differs from the one there.
// A child zone without catalog_groups is refused (ErrChildUngrouped).
func (k *Knot) Render(z *Zone) error {
	if z.Child && !k.grouped {
		if err := k.Remove(z.Domain); err != nil {
			return errors.Join(ErrChildUngrouped, err)
		}
		return ErrChildUngrouped
	}
	file, noNS := MasterFile(z)
	if noNS && !k.noNS[z.Domain] {
		k.logf("knot: zone %s has no NS record at its apex: it is written, and a server may refuse or warn of it", z.Domain)
	}
	k.noNS[z.Domain] = noNS
	changed, err := writeFile(k.path(z.Domain), file, ";", z.Domain)
	if err != nil {
		return err
	}
	m := member{origin: z.Origin, child: z.Child}
	if have, ok := k.members[z.Domain]; !ok || have != m {
		k.members[z.Domain], k.labels[z.Domain] = m, labelOf(z)
		changed = true
	}
	if k.grouped {
		group := ""
		switch {
		case z.Multi():
			group = GroupMulti
		case z.Child:
			group = GroupChild
		case z.DNSSEC != nil:
			group = GroupPresigned
		}
		if k.groups[z.Domain] != group {
			k.groups[z.Domain] = group
			changed = true
		}
	}
	for i, g := range k.gone {
		if g == z.Domain {
			k.gone = append(k.gone[:i], k.gone[i+1:]...)
			break
		}
	}
	k.dirty = k.dirty || changed
	return nil
}

// Remove withdraws a zone: the catalog stops listing it, so the server
// drops it at the reload, and its file is removed. Without a catalog only
// the file goes: a server that has the zone loaded answers it until its
// operator takes it out of the server's configuration, and that is said.
func (k *Knot) Remove(domain string) error {
	_, member := k.members[domain]
	_, file := marked(k.path(domain), ";")
	if !member && !file {
		return nil
	}
	delete(k.members, domain)
	delete(k.labels, domain)
	delete(k.groups, domain)
	delete(k.noNS, domain)
	if file && !contains(k.gone, domain) {
		k.gone = append(k.gone, domain)
	}
	k.dirty = true
	if k.catalog == "" {
		k.logf("knot: zone %s is withdrawn and there is no catalog: its file is removed, and a server that loaded it answers it until the zone is taken out of the server's configuration", domain)
	}
	return nil
}

// ChildrenOf are the child zones of origin the back end has a file for, by
// domain: after a restart, those Reconcile kept. The renderer withdraws
// the ones its pass no longer renders.
func (k *Knot) ChildrenOf(origin [32]byte) []string {
	var out []string
	for d, m := range k.members {
		if m.child && m.origin == origin {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

// Flush writes the catalog when its members changed and runs the reload
// command when any file changed. The files of withdrawn zones are deleted
// once the catalog no longer lists them: after the reload, so the server
// is not sent looking for a file that is gone, and all the same when the
// reload fails or is waiting to be tried again. A reload that fails is
// run again after 1 s, doubling to a minute, not at every pass.
func (k *Knot) Flush(ctx context.Context) error {
	if k.catalog != "" {
		path := k.path(k.catalog)
		old, _ := os.ReadFile(path)
		serial := catalogSerial(old)
		if !bytes.Equal(old, CatalogGroups(k.catalog, serial, k.labels, k.groups)) {
			if _, err := writeFile(path, CatalogGroups(k.catalog, serial+1, k.labels, k.groups), ";", "catalog "+k.catalog); err != nil {
				return err
			}
			k.dirty = true
		}
	}
	if !k.dirty {
		return nil
	}
	if k.catalog == "" {
		if err := k.unlink(); err != nil {
			return err
		}
	}
	var rerr error
	switch {
	case len(k.reload) == 0:
		k.dirty = false
	case k.now().Before(k.after):
		// Waiting to try the reload again.
	default:
		rerr = k.run(ctx, k.reload, k.timeout)
		if k.reloaded != nil && ctx.Err() == nil {
			k.reloaded(rerr == nil)
		}
		if rerr == nil {
			k.dirty, k.wait = false, 0
		} else {
			k.wait = min(max(2*k.wait, reloadRetry), reloadRetryTo)
			k.after = k.now().Add(k.wait)
			rerr = fmt.Errorf("%w; the reload is run again in %s", rerr, k.wait)
		}
	}
	if err := k.unlink(); err != nil {
		return errors.Join(rerr, err)
	}
	return rerr
}

// unlink deletes the files of withdrawn zones, each only while it carries
// the marker.
func (k *Knot) unlink() error {
	for len(k.gone) > 0 {
		path := k.path(k.gone[0])
		if _, ok := marked(path, ";"); ok {
			if _, err := removeFile(path); err != nil {
				return err
			}
		}
		k.gone = k.gone[1:]
	}
	return nil
}
