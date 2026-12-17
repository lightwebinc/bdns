package render

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// Zone is one zone as a back end is given it: what its origin answers,
// verified and checked, under the domain its operator configured.
type Zone struct {
	// Domain is the zone's name in lower case, with no trailing dot.
	Domain string
	// Origin is the origin's identifier.
	Origin [32]byte
	// Serial is the SOA serial: the origin state's serial plus the record
	// set state's seq.
	Serial uint32
	// SOA is the configured SOA fields; an empty or zero one is defaulted.
	SOA SOAConfig
	// Leaves are what the origin answers, in key order, each fitting
	// under Domain (Fit).
	Leaves []*zonerec.Leaf
	// DNSSEC is a signed zone's DNSSEC records and SOA, written as signed
	// (VerifySigned); nil for a zone that is not signed.
	DNSSEC *Signed
	// Child marks a child zone: the zone at a cut of a signed origin whose
	// name has a member rule (docs/render.md section 10). Its server signs
	// it with keys of its own; the parent's DS at the cut names them.
	Child bool
}

// Multi reports whether z is a child zone signed by several operators: its
// cut carries keys (spec section 8, C5 rule 8), which childOf writes as a
// DNSKEY set at its apex. Its server keeps them and does not roll its ZSK
// on its own clock (the bdns-multi template, docs/render.md section 10.1).
func (z *Zone) Multi() bool {
	if !z.Child {
		return false
	}
	for _, l := range z.Leaves {
		if l.Type == zonerec.TypeDNSKEY && len(l.Name) == 0 {
			return true
		}
	}
	return false
}

// childLister is a back end that keeps zone files across a restart and
// can say which of them are an origin's child zones (Knot.ChildrenOf).
type childLister interface {
	ChildrenOf(origin [32]byte) []string
}

// Backend writes zones as one DNS server's configuration. Render and
// Remove change files; Flush finishes a pass: it writes what spans zones
// and tells the server, only when a file changed. A back end is used from
// one goroutine.
//
// Reconcile runs once at start: it withdraws the files of zones no longer
// configured, by the marker the back end wrote into each, and nothing else
// in its directory.
//
// A back end never replaces a file it did not write: Render fails with an
// *ForeignFile when the zone's file is there without the marker.
type Backend interface {
	Name() string
	Reconcile(zones []ZoneConfig) error
	Render(z *Zone) error
	Remove(domain string) error
	Flush(ctx context.Context) error
}

// marker starts the first line of every file a back end writes, after the
// file format's comment sign. Reconcile removes no file without it.
const marker = " bdns-render 1 "

// tmpPrefix starts the name of a file being written.
const tmpPrefix = ".bdns-render-"

// labelsOf are a configured domain's labels.
func labelsOf(domain string) []string { return strings.Split(domain, ".") }

// Skipped is a leaf left out of a zone, and why.
type Skipped struct {
	Leaf *zonerec.Leaf
	// Why is "a name would pass 255 bytes under the domain" or "its data
	// is not data of its type".
	Why string
}

// Fit splits leaves into those written under a domain and those left out:
// a leaf whose name, or a name in its data, would pass 255 bytes on the
// wire under the domain is not answered there (spec section 6), and
// neither is a leaf with a record that is not data of its type, which a
// DNS server would refuse the whole zone for.
func Fit(leaves []*zonerec.Leaf, domain string) (kept []*zonerec.Leaf, skipped []Skipped) {
	origin := labelsOf(domain)
	room := zonerec.MaxDNSName - 1 - zonerec.Name(origin).WireLen()
	for _, l := range leaves {
		why := ""
		if l.Name.WireLen() > room {
			why = "a name would pass 255 bytes under the domain"
		}
		for _, d := range l.Data {
			switch {
			case why != "":
			case d.Wire(origin) == nil:
				why = "a name would pass 255 bytes under the domain"
			case !present.WellFormed(l.Type, d, origin):
				why = "its data is not data of its type"
			}
		}
		if why == "" {
			kept = append(kept, l)
		} else {
			skipped = append(skipped, Skipped{Leaf: l, Why: why})
		}
	}
	return kept, skipped
}

// ForeignFile is a file in a back end's directory, at a path the back end
// writes, that does not carry the back end's marker for what it would
// write there. It is never replaced.
type ForeignFile struct{ Path string }

func (e *ForeignFile) Error() string {
	return fmt.Sprintf("%s exists and was not written by bdns render for this zone: it is not replaced (move it away, or name another directory)", e.Path)
}

// writeFile puts raw at path so that a reader sees the old file or the
// new one whole: a temporary file in the same directory, synced, renamed,
// and the directory synced. It reports false, and writes nothing, when the
// file already holds exactly raw. A file that is there must carry the
// marker for what: one that does not is refused (ForeignFile).
func writeFile(path string, raw []byte, comment, what string) (bool, error) {
	old, err := os.ReadFile(path)
	switch {
	case err == nil:
		if bytes.Equal(old, raw) {
			return false, nil
		}
		if mark, ok := marked(path, comment); !ok || (mark != what && !strings.HasPrefix(mark, what+" ")) {
			return false, &ForeignFile{Path: path}
		}
	case !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	fail := func(err error) (bool, error) {
		_ = f.Close()
		_ = os.Remove(tmp)
		return false, err
	}
	if _, err := f.Write(raw); err != nil {
		return fail(err)
	}
	// The server that reads the file runs as another user.
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, syncDir(dir)
}

// removeFile removes path and syncs its directory. It reports false when
// there was no file.
func removeFile(path string) (bool, error) {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// marked reports the rest of a file's first line after comment and the
// marker: what the back end said the file is. False for any other file.
func marked(path, comment string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	line, _ := bufio.NewReader(f).ReadString('\n')
	return strings.CutPrefix(strings.TrimRight(line, "\r\n"), comment+marker)
}

// sweep is a back end's reconcile over one directory: of the regular files
// whose name ends in suffix and that carry the marker, it returns the
// names (suffix cut) keep reports true for, and the names it reports false
// for, which the caller withdraws. It removes every temporary file a
// stopped renderer left, and nothing else.
func sweep(dir, suffix, comment string, keep func(name, mark string) bool) (kept, stale []string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			if err := os.Remove(path); err != nil {
				return nil, nil, err
			}
			continue
		}
		name, ok := strings.CutSuffix(e.Name(), suffix)
		if !ok {
			continue
		}
		mark, ok := marked(path, comment)
		if !ok {
			continue
		}
		if keep(name, mark) {
			kept = append(kept, name)
		} else {
			stale = append(stale, name)
		}
	}
	return kept, stale, nil
}
