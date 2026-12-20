// Package watch is the certificate watcher (derived configuration, step
// C6; bdns requirement B19): it follows Certificate Transparency logs and
// reports each certificate for a front-door name whose key no admitted
// member's host record lists, or whose issuer is not an authority those
// host records allow. The renderer gives it, at each pass, what admission
// allows for each grant name; the watcher compares each logged
// certificate with it. A certificate shows its issuer, names and key, not
// the account that asked for it, so with pinned keys (host record key 10)
// the comparison is exact: every certificate for the name carries a listed
// key or is reported.
package watch

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// The reasons a certificate is reported.
const (
	ReasonKey    = "key"    // its key is not listed by an admitted member's host record
	ReasonIssuer = "issuer" // its issuer is not an authority the admitted members' host records allow
)

// Allowed is what admission allows for one name: the TLS key hashes of the
// admitted members' host records (key 10) and their authorities' CAA
// domains (key 5).
type Allowed struct {
	Keys map[[32]byte]bool
	CAs  map[string]bool
}

// Policy is a zone's grant names, in full and lower case, and what each
// allows.
type Policy map[string]Allowed

// Finding is one certificate reported.
type Finding struct {
	Zone, Name, Reason string
	Log                string
	Index              uint64
	Precert            bool
	Serial, Issuer     string
	// Key is the certificate's SPKI SHA-256 in hexadecimal.
	Key string
}

func (f Finding) String() string {
	kind := "certificate"
	if f.Precert {
		kind = "precertificate"
	}
	why := "its key is listed by no admitted member's host record"
	if f.Reason == ReasonIssuer {
		why = "its issuer is not an authority the admitted members allow"
	}
	return fmt.Sprintf("zone %s: %s for %s, %s entry %d, serial %s, issuer %q, key %s: %s",
		f.Zone, kind, f.Name, f.Log, f.Index, f.Serial, f.Issuer, f.Key, why)
}

// SPKIHash is the SHA-256 of a certificate's SubjectPublicKeyInfo.
func SPKIHash(c *x509.Certificate) [32]byte { return sha256.Sum256(c.RawSubjectPublicKeyInfo) }

// covers reports whether a certificate name (a SAN) covers name: the same
// name, or a wildcard one label above it. Both are lower case, no final dot.
func covers(san, name string) bool {
	if san == name {
		return true
	}
	rest, ok := strings.CutPrefix(san, "*.")
	if !ok {
		return false
	}
	_, parent, found := strings.Cut(name, ".")
	return found && parent == rest
}

// sans are a certificate's DNS names, lower case with no final dot; its
// common name when it has none.
func sans(c *x509.Certificate) []string {
	names := c.DNSNames
	if len(names) == 0 && c.Subject.CommonName != "" {
		names = []string{c.Subject.CommonName}
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, strings.TrimSuffix(strings.ToLower(n), "."))
	}
	return out
}

// issuedBy reports whether the certificate's issuer is one of the
// authorities: an authority is named by its CAA domain, and issuers maps a
// CAA domain to the issuer names (the issuer's organization or common
// name) its certificates carry. An authority with no issuer names
// configured allows none: its certificates are reported, never passed in
// silence.
func issuedBy(c *x509.Certificate, cas map[string]bool, issuers map[string][]string) bool {
	names := append(append([]string{}, c.Issuer.Organization...), c.Issuer.CommonName)
	for ca := range cas {
		for _, want := range issuers[ca] {
			for _, n := range names {
				if n != "" && strings.EqualFold(n, want) {
					return true
				}
			}
		}
	}
	return false
}

// Check is the findings for one certificate against every zone's policy:
// for each grant name a certificate name covers, a key no admitted host
// lists (when the name's hosts list any key), and an issuer none of their
// authorities is. A name whose members list no key is held to its
// issuers alone: there is nothing to compare the key with.
func Check(zones map[string]Policy, issuers map[string][]string, c *x509.Certificate) []Finding {
	key := SPKIHash(c)
	var out []Finding
	zs := make([]string, 0, len(zones))
	for z := range zones {
		zs = append(zs, z)
	}
	sort.Strings(zs)
	for _, z := range zs {
		p := zones[z]
		names := make([]string, 0, len(p))
		for n := range p {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			hit := false
			for _, s := range sans(c) {
				if covers(s, name) {
					hit = true
				}
			}
			if !hit {
				continue
			}
			a := p[name]
			f := Finding{Zone: z, Name: name, Serial: c.SerialNumber.Text(16), Issuer: c.Issuer.String(), Key: hex.EncodeToString(key[:])}
			if len(a.Keys) > 0 && !a.Keys[key] {
				f.Reason = ReasonKey
				out = append(out, f)
			}
			if !issuedBy(c, a.CAs, issuers) {
				f.Reason = ReasonIssuer
				out = append(out, f)
			}
		}
	}
	return out
}

// LogConfig is one log the watcher follows.
type LogConfig struct {
	// URL is the log's base URL up to /ct/v1, https only.
	URL string `json:"url"`
	// PublicKey is the log's key, PEM or base64 DER: with it, a signed
	// tree head whose signature does not verify is not used. Optional.
	PublicKey string `json:"public_key,omitempty"`
}

// Config is the watcher's part of the renderer's configuration.
type Config struct {
	// Logs are the RFC 6962 logs followed.
	Logs []LogConfig `json:"logs"`
	// StateFile keeps each log's next entry across restarts.
	StateFile string `json:"state_file"`
	// Issuers maps an authority's CAA domain to the issuer names its
	// certificates carry (organization or common name).
	Issuers map[string][]string `json:"issuers,omitempty"`
	// PollSeconds is how often each log is asked for its new entries.
	PollSeconds int `json:"poll_seconds,omitempty"`
	// Batch is the most entries one get-entries asks for.
	Batch int `json:"batch,omitempty"`
	// MaxBatches bounds the batches one log is read in one round, so a log
	// far ahead does not hold the others back.
	MaxBatches int `json:"max_batches,omitempty"`
	// FromStart reads a log new to the state file from entry 0; else from
	// its size when first seen.
	FromStart bool `json:"from_start,omitempty"`
}

// Check holds the configuration to its rules and fills the defaults.
func (c *Config) Check() error {
	if len(c.Logs) == 0 {
		return errors.New("watch: logs names at least one log")
	}
	if c.StateFile == "" {
		return errors.New("watch: state_file is required")
	}
	if c.PollSeconds == 0 {
		c.PollSeconds = 60
	}
	if c.Batch == 0 {
		c.Batch = 256
	}
	if c.MaxBatches == 0 {
		c.MaxBatches = 64
	}
	if c.PollSeconds < 1 || c.PollSeconds > 86400 || c.Batch < 1 || c.Batch > 1000 || c.MaxBatches < 1 || c.MaxBatches > 10000 {
		return errors.New("watch: poll_seconds is 1 to 86400, batch 1 to 1000, max_batches 1 to 10000")
	}
	for _, l := range c.Logs {
		if _, err := NewRFC6962(l.URL, l.PublicKey, 0, nil); err != nil {
			return fmt.Errorf("watch: %w", err)
		}
	}
	for ca, names := range c.Issuers {
		if len(names) == 0 {
			return fmt.Errorf("watch: issuers %q names no issuer", ca)
		}
	}
	return nil
}

// Watcher follows logs against the zones' policies.
type Watcher struct {
	cfg  Config
	logs []Log

	mu       sync.Mutex
	zones    map[string]Policy
	pos      map[string]uint64
	seen     map[string]bool   // issuer and serial of each certificate reported, bounded
	size     map[string]uint64 // the largest tree size each log has shown
	Report   func(Finding)
	Position func(log string, next uint64)
	Error    func(log string, err error)
	// ParseError is an entry of a log that is a certificate entry but does
	// not parse: it is passed over, and counted.
	ParseError func(log string, index uint64, err error)
	// Shrunk is a log whose tree head is smaller than one it showed
	// before, or than the position kept: a log must only grow. The
	// position is not moved back.
	Shrunk func(log string, size, before uint64)
	// BadSTH is a tree head whose signature does not verify under the
	// log's key: it is not used.
	BadSTH func(log string, err error)
}

// maxSeen bounds the certificates remembered as reported: a final
// certificate and its precertificate, or one certificate in two logs, are
// reported once while remembered.
const maxSeen = 4096

// New is a watcher over logs, its positions read from the state file.
func New(cfg Config, logs []Log) (*Watcher, error) {
	w := &Watcher{cfg: cfg, logs: logs, zones: map[string]Policy{}, pos: map[string]uint64{}, seen: map[string]bool{}, size: map[string]uint64{}}
	b, err := os.ReadFile(cfg.StateFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &w.pos); err != nil {
			return nil, fmt.Errorf("watch: %s: %w", cfg.StateFile, err)
		}
	}
	return w, nil
}

// SetPolicy replaces a zone's policy. An empty policy watches none of its
// names.
func (w *Watcher) SetPolicy(zone string, p Policy) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) == 0 {
		delete(w.zones, zone)
		return
	}
	w.zones[zone] = p
}

func (w *Watcher) save() error {
	b, err := json.MarshalIndent(w.pos, "", "  ")
	if err != nil {
		return err
	}
	tmp := w.cfg.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Clean(w.cfg.StateFile))
}

// Round reads each log's new entries, up to MaxBatches batches each, and
// reports what Check finds. A log that fails is reported and left where it
// stood.
func (w *Watcher) Round(ctx context.Context) {
	for _, l := range w.logs {
		err := w.follow(ctx, l)
		switch {
		case err == nil:
		case errors.Is(err, ErrBadSTH) && w.BadSTH != nil:
			w.BadSTH(l.Name(), err)
		case w.Error != nil:
			w.Error(l.Name(), err)
		}
	}
}

func (w *Watcher) follow(ctx context.Context, l Log) error {
	size, err := l.Size(ctx)
	if err != nil {
		return err
	}
	w.mu.Lock()
	next, known := w.pos[l.Name()]
	before := max(w.size[l.Name()], next)
	if size < before {
		w.mu.Unlock()
		if w.Shrunk != nil {
			w.Shrunk(l.Name(), size, before)
		}
		return nil
	}
	w.size[l.Name()] = size
	if !known {
		if !w.cfg.FromStart {
			next = size
		}
		w.pos[l.Name()] = next
		err = w.save()
	}
	w.mu.Unlock()
	if err != nil {
		return err
	}
	for range w.cfg.MaxBatches {
		if next >= size {
			break
		}
		end := min(next+uint64(w.cfg.Batch)-1, size-1) //nolint:gosec // 1 to 1000
		entries, failed, read, err := l.Entries(ctx, next, end)
		if err != nil {
			return err
		}
		if w.ParseError != nil {
			for _, f := range failed {
				w.ParseError(l.Name(), f.Index, f.Err)
			}
		}
		if read == 0 {
			return fmt.Errorf("get-entries %d to %d: no entries", next, end)
		}
		w.mu.Lock()
		for _, e := range entries {
			for _, f := range Check(w.zones, w.cfg.Issuers, e.Cert) {
				k := f.Issuer + "|" + f.Serial + "|" + f.Name + "|" + f.Reason
				if w.seen[k] {
					continue
				}
				if len(w.seen) >= maxSeen {
					w.seen = map[string]bool{}
				}
				w.seen[k] = true
				f.Log, f.Index, f.Precert = l.Name(), e.Index, e.Precert
				if w.Report != nil {
					w.Report(f)
				}
			}
		}
		next += uint64(read) //nolint:gosec // at most Batch
		w.pos[l.Name()] = next
		err = w.save()
		w.mu.Unlock()
		if err != nil {
			return err
		}
		if w.Position != nil {
			w.Position(l.Name(), next)
		}
	}
	return nil
}
