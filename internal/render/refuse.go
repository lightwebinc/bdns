package render

import (
	"bufio"
	"os"
	"strings"
	"sync"
	"time"
)

// Refusals is what a renderer refuses to render: a zone by its origin's
// identifier, by its domain, or by an owner key. One entry a line,
// "origin:<hex>", "domain:<name>" or "key:<hex>"; blank lines and lines
// starting with # are skipped. The file is read again when it changes.
//
// A domain entry refuses that domain and every domain under it. A key
// entry refuses a zone whose origin or record set has that genesis key or
// that owner now.
type Refusals struct {
	path string
	mu   sync.RWMutex
	set  map[string]bool
	at   time.Time
	size int64
}

// OpenRefusals reads a refusal list; an empty path is a list that refuses
// nothing.
func OpenRefusals(path string) (*Refusals, error) {
	d := &Refusals{path: path, set: map[string]bool{}}
	if path == "" {
		return d, nil
	}
	return d, d.load()
}

func (d *Refusals) load() error {
	f, err := os.Open(d.path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	set := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if name, ok := strings.CutPrefix(line, "domain:"); ok {
			line = "domain:" + strings.TrimSuffix(strings.TrimSpace(name), ".")
		}
		set[line] = true
	}
	if err := sc.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	d.set, d.at, d.size = set, info.ModTime(), info.Size()
	d.mu.Unlock()
	return nil
}

// Refresh loads the file again when its time or size changed. A file that cannot
// be read leaves the last list in force: a refusal list never fails open.
func (d *Refusals) Refresh() {
	if d.path == "" {
		return
	}
	info, err := os.Stat(d.path)
	if err != nil {
		return
	}
	d.mu.RLock()
	same := info.ModTime().Equal(d.at) && info.Size() == d.size
	d.mu.RUnlock()
	if !same {
		_ = d.load()
	}
}

// Has reports whether kind:value is refused.
func (d *Refusals) Has(kind, value string) bool {
	if value == "" {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.set[kind+":"+strings.ToLower(value)]
}

// HasDomain reports whether domain, or a domain it is under, is refused.
func (d *Refusals) HasDomain(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	for domain != "" {
		if d.Has("domain", domain) {
			return true
		}
		_, rest, ok := strings.Cut(domain, ".")
		if !ok {
			break
		}
		domain = rest
	}
	return false
}
