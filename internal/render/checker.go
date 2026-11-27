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

// checker asks the local checker.
type checker struct {
	base   string
	token  string
	client *http.Client
}

func newChecker(c *MembersConfig) *checker {
	return &checker{base: strings.TrimRight(c.Checker, "/"), token: c.token,
		client: &http.Client{Timeout: time.Duration(c.CheckerTimeoutSeconds) * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// check asks for the verdicts of a grant name's servers: each exact
// address at port, challenged with the site's host name.
func (c *checker) check(ctx context.Context, site [32]byte, addrs []netip.Addr, port int, fresh bool) (*CheckAnswer, error) {
	q := url.Values{"site": {hex.EncodeToString(site[:])}, "port": {strconv.Itoa(port)}}
	for _, a := range addrs {
		q.Add("addr", a.String())
	}
	return c.ask(ctx, CheckPath, q, fresh)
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
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxCheckAnswer+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnjudged, err)
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusServiceUnavailable:
		return nil, fmt.Errorf("%w: %s", ErrUnjudged, firstLine(errors.New(strings.TrimSpace(string(body)))))
	case http.StatusNotFound:
		return nil, ErrUnknownSite
	default:
		return nil, fmt.Errorf("the checker answered %s: %s", res.Status, firstLine(errors.New(strings.TrimSpace(string(body)))))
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
	return &a, nil
}
