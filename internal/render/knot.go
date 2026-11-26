package render

import (
	"bytes"
	"context"
	"encoding/hex"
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
	fmt.Fprintf(&b, ";%s%s %s\n", marker, z.Domain, hex.EncodeToString(z.Origin[:]))
	b.WriteString("; Written by bdns render from the zone's chains. Edits are overwritten.\n")
	fmt.Fprintf(&b, "$ORIGIN %s.\n", z.Domain)
	mname, rname := z.SOA.MName, z.SOA.RName
	ns := apexNS(z)
	switch {
	case mname != "":
		mname += "."
	case ns != "":
		mname = ns
	default:
		mname = "ns." + z.Domain + "."
	}
	if rname == "" {
		rname = "hostmaster." + z.Domain
	}
	fmt.Fprintf(&b, "@ %d IN SOA %s %s. %d %d %d %d %d\n", or(z.SOA.TTL, soaTTL), mname, rname, z.Serial,
		or(z.SOA.Refresh, soaRefresh), or(z.SOA.Retry, soaRetry), or(z.SOA.Expire, soaExpire), or(z.SOA.Minimum, soaMinimum))
	origin := labelsOf(z.Domain)
	for _, l := range z.Leaves {
		for _, d := range l.Data {
			text, ok := present.Master(l.Type, d, origin)
			if !ok {
				continue // Fit left such a leaf out already
			}
			fmt.Fprintf(&b, "%s %d IN %s %s\n", l.Name, l.TTL, present.TypeName(l.Type), text)
		}
	}
	return b.Bytes(), ns == ""
}

// CatalogLabel is a member zone's unique label in a catalog zone: the 28
// letters of the origin's topic, so a domain that moves to another origin
// is a new member, and its server starts it afresh (RFC 9432 section 5.4).
func CatalogLabel(origin [32]byte) string { return zonerec.TopicLetters(origin) }

// CatalogFile is a catalog zone (RFC 9432, version 2) of the member
// zones, by domain: its SOA and NS, which a catalog needs and nobody
// reads, the version, and one PTR for each member.
func CatalogFile(name string, serial uint32, members map[string][32]byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, ";%scatalog %s\n", marker, name)
	b.WriteString("; Written by bdns render: the zones it wrote. Edits are overwritten.\n")
	fmt.Fprintf(&b, "$ORIGIN %s.\n", name)
	fmt.Fprintf(&b, "@ 0 IN SOA invalid. invalid. %d 3600 600 2147483646 0\n", serial)
	b.WriteString("@ 0 IN NS invalid.\n")
	b.WriteString("version 0 IN TXT \"2\"\n")
	domains := make([]string, 0, len(members))
	for d := range members {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, d := range domains {
		fmt.Fprintf(&b, "%s.zones 0 IN PTR %s.\n", CatalogLabel(members[d]), d)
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
	logf    func(string, ...any)
	// run runs the reload command; a test replaces it.
	run func(ctx context.Context, argv []string) error

	// members are the zones with a file, by domain: the catalog's content.
	members map[string][32]byte
	// gone are the files of removed zones, deleted at Flush after the
	// catalog stops listing them.
	gone  []string
	dirty bool
	noNS  map[string]bool // zones warned of
}

const zoneSuffix = ".zone"

// NewKnot is a knot back end over c.
func NewKnot(c BackendConfig, logf func(string, ...any)) *Knot {
	k := &Knot{dir: c.Dir, logf: logf, run: runCommand, members: map[string][32]byte{}, noNS: map[string]bool{}}
	if c.Catalog {
		k.catalog = c.CatalogZone
	}
	if c.Reload != nil {
		k.reload = *c.Reload
	}
	return k
}

func runCommand(ctx context.Context, argv []string) error {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		s := strings.TrimSpace(string(out))
		if len(s) > 400 {
			s = s[:400] + "..."
		}
		return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, s)
	}
	return nil
}

func (k *Knot) Name() string { return "knot" }

func (k *Knot) path(domain string) string { return filepath.Join(k.dir, domain+zoneSuffix) }

// Reconcile removes the zone files of zones no longer configured and
// takes the rest as the catalog's members: a zone stays on the state it
// was last rendered at across a restart.
func (k *Knot) Reconcile(zones []ZoneConfig) error {
	want := map[string][32]byte{}
	for _, z := range zones {
		want[z.Domain] = z.id
	}
	kept, removed, err := sweep(k.dir, zoneSuffix, ";", func(name, mark string) bool {
		if strings.HasPrefix(mark, "catalog ") {
			return k.catalog != "" && name == k.catalog
		}
		// The file of a domain now configured under another origin is
		// another zone's.
		id, ok := want[name]
		return ok && mark == name+" "+hex.EncodeToString(id[:])
	})
	if err != nil {
		return err
	}
	for _, name := range kept {
		if name != k.catalog {
			k.members[name] = want[name]
		}
	}
	k.dirty = k.dirty || removed
	return nil
}

// Render writes the zone's master file when it differs from the one there.
func (k *Knot) Render(z *Zone) error {
	file, noNS := MasterFile(z)
	if noNS && !k.noNS[z.Domain] {
		k.logf("knot: zone %s has no NS record at its apex: it is written, and a server may refuse or warn of it", z.Domain)
	}
	k.noNS[z.Domain] = noNS
	changed, err := writeFile(k.path(z.Domain), file)
	if err != nil {
		return err
	}
	if id, ok := k.members[z.Domain]; !ok || id != z.Origin {
		k.members[z.Domain] = z.Origin
		changed = true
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

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

// Flush writes the catalog when its members changed and runs the reload
// command when any file changed. The files of withdrawn zones are removed
// after the reload when a catalog dropped them first, so the server never
// looks for a file that is gone, and before it otherwise. A reload that
// fails is run again at the next Flush.
func (k *Knot) Flush() error {
	if k.catalog != "" {
		path := k.path(k.catalog)
		old, _ := os.ReadFile(path)
		serial := catalogSerial(old)
		if !bytes.Equal(old, CatalogFile(k.catalog, serial, k.members)) {
			if _, err := writeFile(path, CatalogFile(k.catalog, serial+1, k.members)); err != nil {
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
	if len(k.reload) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := k.run(ctx, k.reload); err != nil {
			return err
		}
	}
	if err := k.unlink(); err != nil {
		return err
	}
	k.dirty = false
	return nil
}

// unlink removes the files of withdrawn zones.
func (k *Knot) unlink() error {
	for len(k.gone) > 0 {
		if _, err := removeFile(k.path(k.gone[0])); err != nil {
			return err
		}
		k.gone = k.gone[1:]
	}
	return nil
}
