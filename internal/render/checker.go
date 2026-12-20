package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The local checker (docs/render.md section 5.4): a program on the same
// host that runs the serving challenge of a bweb site against servers and
// answers verdicts. bdns owns the contract; bweb implements it as
// `bweb check`. bdns imports no bweb code: the challenge, the site's
// record, its advertisements and the reference store are the checker's.

// CheckPath and AdvertisedPath are the checker's questions for the
// renderer; ObservePath is the profile's (docs/profile.md).
const (
	CheckPath      = "/v1/check"
	AdvertisedPath = "/v1/advertised"
	ObservePath    = "/v1/observe"
)

// Verdict is one server's verdict, as the checker answers it.
type Verdict struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	URL     string `json:"url"`
	Pass    bool   `json:"pass"`
	Checked string `json:"checked"`
	Samples int    `json:"samples"`
	Passed  int    `json:"passed"`
	Reason  string `json:"reason"`
	// Unjudged is an address the checker cannot judge now: it keeps its
	// last verdict, as for a 503, and is not a failure.
	Unjudged bool `json:"unjudged,omitempty"`
	// TLS is the hash of the TLS key the server presented, asked with
	// pins: "" when no handshake was made. A checker that does not know
	// pins leaves it out, and the renderer fails the verdict.
	TLS *string `json:"tls,omitempty"`

	// received is when the renderer received the answer that carried it.
	received time.Time
}

// CheckAnswer is the checker's answer to either question.
type CheckAnswer struct {
	Site    string    `json:"site"`
	Servers []Verdict `json:"servers"`
}

// ErrUnjudged is a checker that cannot judge now: it answered 503, or did
// not answer. The renderer keeps its last verdicts, bounded.
var ErrUnjudged = errors.New("the checker cannot judge now")

// ErrUnknownSite is a site the checker does not know (404).
var ErrUnknownSite = errors.New("the checker does not know the site")

// maxCheckAnswer bounds an answer as it is read.
const maxCheckAnswer = 1 << 20

// MaxCheckAddrs is the most addresses one /v1/check names (the checker's
// max_addrs default). A longer question is asked in requests of at most
// this many, and their answers merged.
const MaxCheckAddrs = 16

// checker asks the local checker.
type checker struct {
	base   string
	token  string
	client *http.Client
	// now stamps each verdict when its answer arrived; nil is time.Now.
	now func() time.Time
}

func newChecker(c *MembersConfig, now func() time.Time) *checker {
	return &checker{base: strings.TrimRight(c.Checker, "/"), token: c.token, now: now,
		client: &http.Client{Timeout: time.Duration(c.CheckerTimeoutSeconds) * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// check asks for the verdicts of a grant name's servers: each exact
// address at port, challenged with the site's host name. More than
// MaxCheckAddrs addresses are asked in several requests and the answers
// merged. A request the checker cannot judge leaves its addresses without
// a verdict: the answer holds the others, with an ErrUnjudged error, and
// is nil when no request was judged. Any other error (404, 400) is the
// whole question's.
func (c *checker) check(ctx context.Context, site [32]byte, name string, addrs []netip.Addr, port int, fresh bool, pin *tlsCheck) (*CheckAnswer, error) {
	merged := &CheckAnswer{Site: hex.EncodeToString(site[:])}
	var unjudged error
	answered := false
	for first := true; first || len(addrs) > 0; first = false {
		n := min(len(addrs), MaxCheckAddrs)
		q := url.Values{"site": {merged.Site}, "port": {strconv.Itoa(port)}}
		if name != "" {
			// The name answered: a site record of version 2 holds its names
			// as hashes only, so the checker needs it for Host and SNI.
			q.Set("name", name)
		}
		for _, a := range addrs[:n] {
			q.Add("addr", a.String())
		}
		pin.add(q)
		addrs = addrs[n:]
		a, err := c.ask(ctx, CheckPath, q, fresh)
		switch {
		case errors.Is(err, ErrUnjudged):
			if unjudged == nil {
				unjudged = err
			}
		case err != nil:
			return nil, err
		default:
			answered = true
			merged.Servers = append(merged.Servers, a.Servers...)
		}
	}
	if unjudged != nil && !answered {
		return nil, unjudged
	}
	return merged, unjudged
}

// advertised asks for the verdicts of the site's live advertisements, one
// for each advertisement and address it resolves to.
func (c *checker) advertised(ctx context.Context, site [32]byte, fresh bool) (*CheckAnswer, error) {
	return c.ask(ctx, AdvertisedPath, url.Values{"site": {hex.EncodeToString(site[:])}}, fresh)
}

func (c *checker) ask(ctx context.Context, path string, q url.Values, fresh bool) (*CheckAnswer, error) {
	body, err := c.get(ctx, path, q, fresh, maxCheckAnswer)
	if err != nil {
		return nil, err
	}
	var a CheckAnswer
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("the checker's answer: %w", err)
	}
	if a.Site != q.Get("site") {
		return nil, fmt.Errorf("the checker answered for site %q", a.Site)
	}
	now := time.Now
	if c.now != nil {
		now = c.now
	}
	at := now()
	for i := range a.Servers {
		a.Servers[i].received = at
	}
	return &a, nil
}

// get asks the checker one question and returns a 200's body, at most
// limit bytes.
func (c *checker) get(ctx context.Context, path string, q url.Values, fresh bool, limit int) ([]byte, error) {
	if fresh {
		q.Set("fresh", "1")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnjudged, err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnjudged, err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusServiceUnavailable:
		return nil, fmt.Errorf("%w: %q", ErrUnjudged, firstLine(errors.New(strings.TrimSpace(string(body)))))
	case http.StatusNotFound:
		return nil, ErrUnknownSite
	default:
		return nil, fmt.Errorf("the checker answered %q: %q", res.Status, firstLine(errors.New(strings.TrimSpace(string(body)))))
	}
	if len(body) > limit {
		return nil, fmt.Errorf("the checker's answer is over %d bytes", limit)
	}
	return body, nil
}

// MaxPins is the most TLS key hashes one /v1/check names: a host record's
// key 10 holds at most four.
const MaxPins = 4

// tlsCheck is the TLS part of a question about a signed front door's
// servers (docs/render.md section 5.4): the host record's port, and the
// hashes of the keys the host lists.
type tlsCheck struct {
	port int
	pins [][32]byte
	// established are the addresses of servers answered at the name in the
	// last good set: for them no handshake is a failure.
	established map[netip.Addr]bool
}

// ask is one question to the checker: servers that share their pins.
type ask struct {
	servers []*server
	fresh   bool
}

func (t *tlsCheck) add(q url.Values) {
	if t == nil {
		return
	}
	q.Set("tls_port", strconv.Itoa(t.port))
	for _, p := range t.pins {
		q.Add("pin", hex.EncodeToString(p[:]))
	}
}

// hold applies the TLS part of the contract to a's verdicts: a passing
// verdict without the tls field came from a checker that does not know
// pins, and fails; one whose handshake showed a key that is not a pin
// fails. No handshake ("") is accepted only for a server not yet
// answered at the name: a new member holds no certificate for the name
// before it is answered (section 5.4). Once answered, in the signed or
// the unsigned form of the name, it must complete a handshake with a
// listed key, so a member cannot list a key it does not hold.
func (t *tlsCheck) hold(a *CheckAnswer) {
	if t == nil || a == nil {
		return
	}
	for i := range a.Servers {
		v := &a.Servers[i]
		if !v.Pass {
			continue
		}
		switch {
		case v.TLS == nil:
			v.Pass, v.Reason = false, "tls key: the checker does not check pins"
		case *v.TLS == "":
			if addr, err := netip.ParseAddr(v.Address); err != nil || t.established[addr.Unmap()] {
				v.Pass, v.Reason = false, "tls key: no handshake from a server already answered"
			}
		default:
			ok := false
			for _, p := range t.pins {
				if *v.TLS == hex.EncodeToString(p[:]) {
					ok = true
				}
			}
			if !ok {
				v.Pass, v.Reason = false, "tls key: the server presented a key its host record does not list"
			}
		}
	}
}

// MaxObservePaths is the most paths one /v1/observe names.
const MaxObservePaths = 16

// maxObserveAnswer bounds an observe answer: it carries the manifest.
const maxObserveAnswer = 4 << 20

// Observed is the checker's answer to /v1/observe: what a reader should
// observe of a site at a name, computed from its record and the store
// (docs/render.md section 5.4).
type Observed struct {
	Site     string        `json:"site"`
	Name     string        `json:"name"`
	State    string        `json:"state"`
	URLs     []ObservedURL `json:"urls"`
	Manifest string        `json:"manifest"`
}

// ObservedURL is one path's expected answer.
type ObservedURL struct {
	Path     string            `json:"path"`
	Status   int               `json:"status"`
	ETag     string            `json:"etag"`
	Headers  map[string]string `json:"headers"`
	Location string            `json:"location"`
}

// Observer asks a checker the profile's question.
type Observer struct{ c *checker }

// NewObserver is an observer of the checker c names, nil when none.
func NewObserver(c *Config) *Observer {
	if c.Members.Checker == "" {
		return nil
	}
	return &Observer{c: newChecker(&c.Members, nil)}
}

// Observe asks what a reader should observe for site at name, at paths
// (none: the checker's defaults, / and /manifest.json).
func (o *Observer) Observe(ctx context.Context, site, name string, paths []string) (*Observed, error) {
	if len(paths) > MaxObservePaths {
		return nil, fmt.Errorf("at most %d paths", MaxObservePaths)
	}
	q := url.Values{"site": {site}, "name": {name}}
	for _, p := range paths {
		q.Add("path", p)
	}
	body, err := o.c.get(ctx, ObservePath, q, true, maxObserveAnswer)
	if err != nil {
		return nil, err
	}
	var w wireObserved
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, fmt.Errorf("the checker's answer: %w", err)
	}
	a := Observed{Site: w.Site, Name: w.Name, State: w.State, Manifest: w.Manifest}
	for _, u := range w.URLs {
		a.URLs = append(a.URLs, ObservedURL{Path: u.Path, Status: u.Status, ETag: u.ETag, Headers: u.Headers, Location: u.Location})
	}
	if a.Site != site || a.Name != name {
		return nil, fmt.Errorf("the checker answered for site %q at %q", a.Site, a.Name)
	}
	return &a, nil
}

// maxObserveHeaders bounds the headers one observed path lists.
const maxObserveHeaders = 64

// wireObserved is Observed as decoded from a checker, its lists bounded
// while they are decoded: an answer names at most MaxObservePaths paths,
// each with at most maxObserveHeaders headers.
type wireObserved struct {
	Site     string      `json:"site"`
	Name     string      `json:"name"`
	State    string      `json:"state"`
	URLs     boundedURLs `json:"urls"`
	Manifest string      `json:"manifest"`
}

type wireURL struct {
	Path     string         `json:"path"`
	Status   int            `json:"status"`
	ETag     string         `json:"etag"`
	Headers  boundedHeaders `json:"headers"`
	Location string         `json:"location"`
}

type boundedURLs []wireURL

func (b *boundedURLs) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if tok != json.Delim('[') {
		return errors.New("urls is not a list")
	}
	for dec.More() {
		if len(*b) == MaxObservePaths {
			return fmt.Errorf("more than %d urls", MaxObservePaths)
		}
		var u wireURL
		if err := dec.Decode(&u); err != nil {
			return err
		}
		*b = append(*b, u)
	}
	return nil
}

type boundedHeaders map[string]string

func (h *boundedHeaders) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if tok != json.Delim('{') {
		return errors.New("headers is not an object")
	}
	m := boundedHeaders{}
	for dec.More() {
		if len(m) == maxObserveHeaders {
			return fmt.Errorf("more than %d headers", maxObserveHeaders)
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := tok.(string)
		if !ok {
			return errors.New("a header name is not a string")
		}
		var v string
		if err := dec.Decode(&v); err != nil {
			return err
		}
		m[k] = v
	}
	*h = m
	return nil
}
