package render

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lightwebinc/bdns/zonerec"
)

// Refusals is what a renderer refuses to render: a zone by its origin's
// identifier, by its domain, or by an owner key, and a front-door name by
// the site it is bound to or by the name itself. One entry a line; blank
// lines are skipped, and so is everything from a # on. The file is read
// again when it changes.
//
// The file is the bweb web node's deny list, so one file can serve both on
// a host that runs both: "origin:<hex>", "domain:<name>" and "key:<hex>"
// are the renderer's own; "owner:<hex>" is the same as "key:", "site:<id>"
// refuses every name bound to that site, "host:<name>" refuses that one
// front-door name, "root:" and "sha256:" name content a renderer never
// serves and are passed over, and "h:<hex>" is the SHA-256 of any other
// entry's text ("kind:value", lower case), so a list of the worst content
// can be shared without being a directory of it.
//
// A domain entry refuses that domain and every domain under it. A key
// entry refuses a zone whose origin or record set has that genesis key or
// that owner now.
//
// A line that is not an entry is not dropped in silence: it is a problem
// of the list (Problems), and every other line applies.
type Refusals struct {
	path string
	mu   sync.RWMutex
	set  map[string]bool
	at   time.Time
	size int64
	// problems are the lines of the list in force that are not entries,
	// or why the file could not be read at the last try. fresh is whether
	// they were not yet taken by Report.
	problems []string
	fresh    bool
}

// maxRefusalLine bounds a line of the list: the longest entry is a key's
// 70 bytes, and a domain is at most 253.
const maxRefusalLine = 1024

// OpenRefusals reads a refusal list; an empty path is a list that refuses
// nothing. A file that cannot be read is an error; a line that is not an
// entry is a problem of the list.
func OpenRefusals(path string) (*Refusals, error) {
	d := &Refusals{path: path, set: map[string]bool{}}
	if path == "" {
		return d, nil
	}
	return d, d.load()
}

// entry reads one line: an entry as the set keeps it, "" for a line with
// none, or why it is not an entry.
func entry(line string) (string, error) {
	// No value of any kind holds a #: everything from one on is a comment,
	// as the web node reads it.
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return "", nil
	}
	kind, value, ok := strings.Cut(line, ":")
	if !ok {
		return "", errors.New("not kind:value")
	}
	value = strings.TrimSpace(value)
	switch kind {
	case "origin":
		if b, err := hex.DecodeString(value); err != nil || len(b) != 32 {
			return "", errors.New("an origin is 64 hexadecimal digits")
		}
	case "key", "owner":
		if b, err := hex.DecodeString(value); err != nil || zonerec.CheckKey(b) != nil {
			return "", errors.New("a key is a compressed public key, 66 hexadecimal digits")
		}
	case "domain", "host":
		value = strings.TrimSuffix(value, ".")
		if !zonerec.ValidDomain(value) {
			return "", errors.New("not a domain")
		}
	case "site":
		// A web node names a site by its identifier (64 hexadecimal
		// digits, what a binding names) or by its bucket's name; only the
		// first can match a binding, and the other is kept for the web node.
		if value == "" || len(value) > 253 || strings.ContainsAny(value, " \t") {
			return "", errors.New("not a site")
		}
	case "h", "root", "sha256":
		if b, err := hex.DecodeString(value); err != nil || len(b) != 32 {
			return "", fmt.Errorf("%s: is 64 hexadecimal digits", kind)
		}
	default:
		return "", fmt.Errorf("kind %q is not origin, domain, key, owner, site, host, root, sha256 or h", kind)
	}
	return kind + ":" + value, nil
}

func (d *Refusals) load() error {
	f, err := os.Open(d.path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	set := map[string]bool{}
	var problems []string
	r := bufio.NewReaderSize(f, maxRefusalLine)
	for n := 1; ; n++ {
		raw, err := r.ReadSlice('\n')
		line := string(raw)
		if errors.Is(err, bufio.ErrBufferFull) {
			// Over the bound: the rest of the line is passed over.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			problems = append(problems, fmt.Sprintf("line %d: longer than %d bytes", n, maxRefusalLine))
			line = ""
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if e, perr := entry(line); perr != nil {
			problems = append(problems, fmt.Sprintf("line %d: %v", n, perr))
		} else if e != "" {
			set[e] = true
		}
		if err != nil {
			break
		}
	}
	d.mu.Lock()
	d.set, d.at, d.size, d.problems, d.fresh = set, info.ModTime(), info.Size(), problems, true
	d.mu.Unlock()
	return nil
}

// Refresh loads the file again when its time or size changed. A file that
// cannot be read leaves the last list in force, with that as a problem: a
// refusal list never fails open.
func (d *Refusals) Refresh() {
	if d.path == "" {
		return
	}
	info, err := os.Stat(d.path)
	if err == nil {
		d.mu.RLock()
		same := info.ModTime().Equal(d.at) && info.Size() == d.size
		d.mu.RUnlock()
		if same {
			return
		}
		err = d.load()
	}
	if err != nil {
		why := "the list cannot be read, and the last one read stays in force: " + err.Error()
		d.mu.Lock()
		if len(d.problems) != 1 || d.problems[0] != why {
			d.problems, d.fresh = []string{why}, true
			d.at, d.size = time.Time{}, -1 // read again when it can be
		}
		d.mu.Unlock()
	}
}

// Problems is how many lines of the list in force are not entries, or 1
// when the file could not be read.
func (d *Refusals) Problems() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.problems)
}

// Report returns the problems once for each load: nil until the list is
// read again.
func (d *Refusals) Report() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.fresh {
		return nil
	}
	d.fresh = false
	return append([]string(nil), d.problems...)
}

// Hashed is the h: form of an entry: the SHA-256 of "kind:value" in lower
// case, as the web node computes it.
func Hashed(kind, value string) string {
	h := sha256.Sum256([]byte(kind + ":" + strings.ToLower(value)))
	return "h:" + hex.EncodeToString(h[:])
}

// Has reports whether kind:value is refused, by its entry or by its h:
// form.
func (d *Refusals) Has(kind, value string) bool {
	if d == nil || value == "" {
		return false
	}
	value = strings.ToLower(value)
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.set[kind+":"+value] || d.set[Hashed(kind, value)]
}

// HasKey reports whether a key is refused, as key: or as owner:.
func (d *Refusals) HasKey(key string) bool {
	return d.Has("key", key) || d.Has("owner", key)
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
