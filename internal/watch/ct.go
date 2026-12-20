package watch

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Entry is one certificate a log holds: a final certificate, or the
// precertificate a final one is issued from (RFC 6962 section 3.1).
type Entry struct {
	Index   uint64
	Cert    *x509.Certificate
	Precert bool
}

// Log is a Certificate Transparency log, read in order.
type Log interface {
	// Name names the log in reports and in the position file.
	Name() string
	// Size is the log's tree size: entries 0 to Size-1 exist.
	Size(ctx context.Context) (uint64, error)
	// Entries are entries start to end, inclusive; a log may answer fewer,
	// from start. An entry that is no certificate is left out.
	Entries(ctx context.Context, start, end uint64) ([]Entry, int, error)
}

// maxAnswer bounds one answer of a log as it is read.
const maxAnswer = 32 << 20

// RFC6962 is a log over RFC 6962's HTTP interface (section 4): get-sth and
// get-entries under the log's base URL.
type RFC6962 struct {
	base   string
	client *http.Client
}

// NewRFC6962 is a client of the log at base, its URL up to /ct/v1.
func NewRFC6962(base string, timeout time.Duration) (*RFC6962, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("log %q is not an http or https URL with no query", base)
	}
	return &RFC6962{base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: timeout}}, nil
}

// Name is the log's base URL.
func (l *RFC6962) Name() string { return l.base }

func (l *RFC6962) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(out)
}

// Size asks get-sth.
func (l *RFC6962) Size(ctx context.Context) (uint64, error) {
	var sth struct {
		TreeSize *uint64 `json:"tree_size"`
	}
	if err := l.get(ctx, "/ct/v1/get-sth", &sth); err != nil {
		return 0, err
	}
	if sth.TreeSize == nil {
		return 0, errors.New("get-sth: no tree_size")
	}
	return *sth.TreeSize, nil
}

// Entries asks get-entries and parses each, counting the entries read
// (certificates or not) so the caller moves past them.
func (l *RFC6962) Entries(ctx context.Context, start, end uint64) ([]Entry, int, error) {
	var ans struct {
		Entries []struct {
			Leaf  string `json:"leaf_input"`
			Extra string `json:"extra_data"`
		} `json:"entries"`
	}
	q := "?start=" + strconv.FormatUint(start, 10) + "&end=" + strconv.FormatUint(end, 10)
	if err := l.get(ctx, "/ct/v1/get-entries"+q, &ans); err != nil {
		return nil, 0, err
	}
	if uint64(len(ans.Entries)) > end-start+1 {
		return nil, 0, errors.New("get-entries: more entries than asked")
	}
	var out []Entry
	for i, e := range ans.Entries {
		leaf, err1 := base64.StdEncoding.DecodeString(e.Leaf)
		extra, err2 := base64.StdEncoding.DecodeString(e.Extra)
		if err1 != nil || err2 != nil {
			return nil, 0, fmt.Errorf("get-entries: entry %d is not base64", start+uint64(i)) //nolint:gosec // i < len
		}
		c, pre, err := ParseEntry(leaf, extra)
		if err != nil || c == nil {
			continue
		}
		out = append(out, Entry{Index: start + uint64(i), Cert: c, Precert: pre}) //nolint:gosec // i < len
	}
	return out, len(ans.Entries), nil
}

// ParseEntry reads a MerkleTreeLeaf (RFC 6962 section 3.4) and its
// extra_data: an x509_entry is the certificate itself; a precert_entry's
// certificate is the precertificate in extra_data's PrecertChainEntry,
// whose key and names are the final certificate's. Another leaf is
// (nil, false, nil).
func ParseEntry(leaf, extra []byte) (*x509.Certificate, bool, error) {
	if len(leaf) < 12 || leaf[0] != 0 || leaf[1] != 0 {
		return nil, false, nil
	}
	switch binary.BigEndian.Uint16(leaf[10:12]) {
	case 0:
		der, err := opaque24(leaf[12:])
		if err != nil {
			return nil, false, err
		}
		c, err := x509.ParseCertificate(der)
		return c, false, err
	case 1:
		der, err := opaque24(extra)
		if err != nil {
			return nil, true, err
		}
		c, err := x509.ParseCertificate(der)
		return c, true, err
	}
	return nil, false, nil
}

// opaque24 is the first opaque<1..2^24-1> of b.
func opaque24(b []byte) ([]byte, error) {
	if len(b) < 3 {
		return nil, errors.New("a certificate's length is cut short")
	}
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	if n == 0 || 3+n > len(b) {
		return nil, errors.New("a certificate is cut short")
	}
	return b[3 : 3+n], nil
}
