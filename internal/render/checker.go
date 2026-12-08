package render

import (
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

// CheckPath and AdvertisedPath are the checker's two questions.
const (
	CheckPath      = "/v1/check"
	AdvertisedPath = "/v1/advertised"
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
func (c *checker) check(ctx context.Context, site [32]byte, addrs []netip.Addr, port int, fresh bool) (*CheckAnswer, error) {
	merged := &CheckAnswer{Site: hex.EncodeToString(site[:])}
	var unjudged error
	answered := false
	for first := true; first || len(addrs) > 0; first = false {
		n := min(len(addrs), MaxCheckAddrs)
		q := url.Values{"site": {merged.Site}, "port": {strconv.Itoa(port)}}
		for _, a := range addrs[:n] {
			q.Add("addr", a.String())
		}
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
	body, err := io.ReadAll(io.LimitReader(res.Body, maxCheckAnswer+1))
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
	if len(body) > maxCheckAnswer {
		return nil, errors.New("the checker's answer is over 1 MiB")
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
