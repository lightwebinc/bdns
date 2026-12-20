package watch

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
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

// ParseFailure is an entry that is a certificate entry but does not parse.
type ParseFailure struct {
	Index uint64
	Err   error
}

// Log is a Certificate Transparency log, read in order.
type Log interface {
	// Name names the log in reports and in the position file.
	Name() string
	// Size is the tree size of the log's signed tree head, its signature
	// verified when the log has a key: entries 0 to Size-1 exist.
	Size(ctx context.Context) (uint64, error)
	// Entries are entries start to end, inclusive; a log may answer fewer,
	// from start. read counts every entry answered; a leaf that is no
	// certificate entry is left out silently, and one that is but does not
	// parse is a failure.
	Entries(ctx context.Context, start, end uint64) (entries []Entry, failed []ParseFailure, read int, err error)
}

// ErrBadSTH is a signed tree head whose signature does not verify under
// the log's key, or that cannot be read as one: it is not used.
var ErrBadSTH = errors.New("the signed tree head does not verify under the log's key")

// maxAnswer bounds one answer of a log as it is read.
const maxAnswer = 32 << 20

// RFC6962 is a log over RFC 6962's HTTP interface (section 4): get-sth and
// get-entries under the log's base URL, over https, following no redirect.
type RFC6962 struct {
	base   string
	key    crypto.PublicKey // nil: the tree head's signature is not checked
	client *http.Client
}

// NewRFC6962 is a client of the log at base, an https URL up to /ct/v1.
// publicKey is the log's key, PEM or base64 DER (SubjectPublicKeyInfo), or
// "" for none. client may be nil.
func NewRFC6962(base, publicKey string, timeout time.Duration, client *http.Client) (*RFC6962, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("log %q is not an https URL with no query", base)
	}
	l := &RFC6962{base: strings.TrimRight(base, "/")}
	if publicKey != "" {
		if l.key, err = ParseLogKey(publicKey); err != nil {
			return nil, fmt.Errorf("log %s: public_key: %w", base, err)
		}
	}
	c := http.Client{Timeout: timeout}
	if client != nil {
		c = *client
		if timeout > 0 {
			c.Timeout = timeout
		}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	l.client = &c
	return l, nil
}

// ParseLogKey reads a log's public key: PEM, or base64 DER, of a
// SubjectPublicKeyInfo holding an ECDSA or RSA key.
func ParseLogKey(s string) (crypto.PublicKey, error) {
	der := []byte(nil)
	if b, _ := pem.Decode([]byte(s)); b != nil {
		der = b.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(strings.TrimSpace(s)); err != nil {
			return nil, errors.New("neither PEM nor base64")
		}
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch k.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return k, nil
	}
	return nil, errors.New("not an ECDSA or RSA key")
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

// Size asks get-sth and, with a key, verifies the tree head's signature.
func (l *RFC6962) Size(ctx context.Context) (uint64, error) {
	var sth struct {
		TreeSize  *uint64 `json:"tree_size"`
		Timestamp uint64  `json:"timestamp"`
		Root      string  `json:"sha256_root_hash"`
		Signature string  `json:"tree_head_signature"`
	}
	if err := l.get(ctx, "/ct/v1/get-sth", &sth); err != nil {
		return 0, err
	}
	if sth.TreeSize == nil {
		return 0, errors.New("get-sth: no tree_size")
	}
	if l.key != nil {
		root, err1 := base64.StdEncoding.DecodeString(sth.Root)
		sig, err2 := base64.StdEncoding.DecodeString(sth.Signature)
		if err1 != nil || err2 != nil || len(root) != sha256.Size {
			return 0, fmt.Errorf("%w: its root or signature is not base64 of the right length", ErrBadSTH)
		}
		if err := VerifySTH(l.key, sth.Timestamp, *sth.TreeSize, root, sig); err != nil {
			return 0, err
		}
	}
	return *sth.TreeSize, nil
}

// TreeHeadInput is what a tree head's signature covers (RFC 6962 section
// 3.5): version v1 (0), signature type tree_hash (1), the timestamp, the
// tree size and the root.
func TreeHeadInput(timestamp, size uint64, root []byte) []byte {
	b := make([]byte, 0, 2+8+8+len(root))
	b = append(b, 0, 1)
	b = binary.BigEndian.AppendUint64(b, timestamp)
	b = binary.BigEndian.AppendUint64(b, size)
	return append(b, root...)
}

// VerifySTH checks a DigitallySigned tree head signature (RFC 5246 section
// 4.7, as RFC 6962 uses it): SHA-256 (4), then ECDSA (3) or RSA (1) by the
// key's type, then the signature, two bytes of length first.
func VerifySTH(key crypto.PublicKey, timestamp, size uint64, root, ds []byte) error {
	if len(ds) < 4 || ds[0] != 4 {
		return fmt.Errorf("%w: not a SHA-256 signature", ErrBadSTH)
	}
	n := int(ds[2])<<8 | int(ds[3])
	if 4+n != len(ds) {
		return fmt.Errorf("%w: its length does not hold", ErrBadSTH)
	}
	sig := ds[4:]
	digest := sha256.Sum256(TreeHeadInput(timestamp, size, root))
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if ds[1] == 3 && ecdsa.VerifyASN1(k, digest[:], sig) {
			return nil
		}
	case *rsa.PublicKey:
		if ds[1] == 1 && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) == nil {
			return nil
		}
	}
	return ErrBadSTH
}

// Entries asks get-entries and parses each.
func (l *RFC6962) Entries(ctx context.Context, start, end uint64) ([]Entry, []ParseFailure, int, error) {
	var ans struct {
		Entries []struct {
			Leaf  string `json:"leaf_input"`
			Extra string `json:"extra_data"`
		} `json:"entries"`
	}
	q := "?start=" + strconv.FormatUint(start, 10) + "&end=" + strconv.FormatUint(end, 10)
	if err := l.get(ctx, "/ct/v1/get-entries"+q, &ans); err != nil {
		return nil, nil, 0, err
	}
	if uint64(len(ans.Entries)) > end-start+1 {
		return nil, nil, 0, errors.New("get-entries: more entries than asked")
	}
	var out []Entry
	var failed []ParseFailure
	for i, e := range ans.Entries {
		idx := start + uint64(i) //nolint:gosec // i < len
		leaf, err1 := base64.StdEncoding.DecodeString(e.Leaf)
		extra, err2 := base64.StdEncoding.DecodeString(e.Extra)
		if err1 != nil || err2 != nil {
			failed = append(failed, ParseFailure{Index: idx, Err: errors.New("not base64")})
			continue
		}
		c, pre, err := ParseEntry(leaf, extra)
		if err != nil {
			failed = append(failed, ParseFailure{Index: idx, Err: err})
			continue
		}
		if c != nil {
			out = append(out, Entry{Index: idx, Cert: c, Precert: pre})
		}
	}
	return out, failed, len(ans.Entries), nil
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
