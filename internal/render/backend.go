package render

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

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
}

// Backend writes zones as one DNS server's configuration. Render and
// Remove change files; Flush finishes a pass: it writes what spans zones
// and tells the server, only when a file changed. A back end is used from
// one goroutine.
//
// Reconcile runs once at start: it removes the files of zones no longer
// configured, by the marker the back end wrote into each, and nothing else
// in its directory.
type Backend interface {
	Name() string
	Reconcile(zones []ZoneConfig) error
	Render(z *Zone) error
	Remove(domain string) error
	Flush() error
}

// marker starts the first line of every file a back end writes, after the
// file format's comment sign. Reconcile removes no file without it.
const marker = " bdns-render 1 "

// tmpPrefix starts the name of a file being written.
const tmpPrefix = ".bdns-render-"

// labelsOf are a configured domain's labels.
func labelsOf(domain string) []string { return strings.Split(domain, ".") }

// Fit splits leaves into those that fit under a domain and those that do
// not: a leaf whose name, or a name in its data, would pass 255 bytes on
// the wire under the domain is not answered there (spec section 6).
func Fit(leaves []*zonerec.Leaf, domain string) (kept, skipped []*zonerec.Leaf) {
	origin := labelsOf(domain)
	room := zonerec.MaxDNSName - 1 - zonerec.Name(origin).WireLen()
	for _, l := range leaves {
		ok := l.Name.WireLen() <= room
		for _, d := range l.Data {
			ok = ok && d.Wire(origin) != nil
		}
		if ok {
			kept = append(kept, l)
		} else {
			skipped = append(skipped, l)
		}
	}
	return kept, skipped
}

// writeFile puts raw at path so that a reader sees the old file or the
// new one whole: a temporary file in the same directory, synced, renamed,
// and the directory synced. It reports false, and writes nothing, when the
// file already holds exactly raw.
func writeFile(path string, raw []byte) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, raw) {
		return false, nil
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
	defer d.Close()
	return d.Sync()
}

// marked reports the rest of a file's first line after comment and the
// marker: what the back end said the file is. False for any other file.
func marked(path, comment string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	return strings.CutPrefix(strings.TrimRight(line, "\r\n"), comment+marker)
}

// sweep is a back end's reconcile over one directory: of the regular files
// whose name ends in suffix, it removes those that carry the marker and
// that keep reports false for, and every temporary file a stopped renderer
// left. It returns the names kept (suffix cut) and whether a file was
// removed.
func sweep(dir, suffix, comment string, keep func(name, mark string) bool) (kept []string, removed bool, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, false, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			if err := os.Remove(path); err != nil {
				return nil, removed, err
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
			continue
		}
		if err := os.Remove(path); err != nil {
			return nil, removed, err
		}
		removed = true
	}
	if removed {
		err = syncDir(dir)
	}
	return kept, removed, err
}
