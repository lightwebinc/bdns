package render

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lightwebinc/bweb/challenge"
)

// S3Ref is a challenge's reference (challenge.Reference): a bstore
// gateway's S3 endpoint, read path style with Signature Version 4. The
// gateway proves every object against the bucket's chain before it answers
// it, so what a server's answer is compared with is the site's proven
// content (docs/render.md section 5.4). It holds no state but the endpoint
// and the key.
type S3Ref struct {
	endpoint  *url.URL
	region    string
	accessKey string
	secret    string
	client    *http.Client
	now       func() time.Time
}

// NewS3Ref is a reference over the configured store.
func NewS3Ref(c StoreConfig) (*S3Ref, error) {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("members: store: endpoint %q is not an http or https URL", c.Endpoint)
	}
	return &S3Ref{endpoint: u, region: c.Region, accessKey: c.AccessKey, secret: c.Secret, now: time.Now,
		client: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// condHeaders are the request headers a read passes to the store.
var condHeaders = []string{"Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"}

// passHeaders are the answer headers a challenge reads.
var passHeaders = []string{"Content-Type", "Content-Length", "Etag", "Last-Modified", "Content-Range", "Accept-Ranges"}

// maxListing bounds one page of a listing as it is read.
const maxListing = 4 << 20

// List implements challenge.Reference: one page of ListObjectsV2.
func (s *S3Ref) List(ctx context.Context, bucket, after string) ([]challenge.Object, bool, error) {
	path := "/" + uriEncode(bucket)
	query := "list-type=2"
	if after != "" {
		query += "&start-after=" + queryEncode(after)
	}
	u := &url.URL{Scheme: s.endpoint.Scheme, Host: s.endpoint.Host, Path: "/" + bucket, RawPath: path, RawQuery: query}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, false, err
	}
	s.sign(req, path, query)
	res, err := s.client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxListing+1))
	if err != nil {
		return nil, false, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("store: listing %s: %s", bucket, res.Status)
	}
	if len(body) > maxListing {
		return nil, false, fmt.Errorf("store: listing %s: a page of more than %d bytes", bucket, maxListing)
	}
	var page struct {
		IsTruncated bool `xml:"IsTruncated"`
		Contents    []struct {
			Key  string `xml:"Key"`
			ETag string `xml:"ETag"`
			Size uint64 `xml:"Size"`
		} `xml:"Contents"`
	}
	if err := xml.Unmarshal(body, &page); err != nil {
		return nil, false, fmt.Errorf("store: listing %s: %w", bucket, err)
	}
	out := make([]challenge.Object, 0, len(page.Contents))
	for _, c := range page.Contents {
		out = append(out, challenge.Object{Key: c.Key, ETag: c.ETag, Size: c.Size})
	}
	return out, page.IsTruncated, nil
}

// Read implements challenge.Reference: GetObject, or HeadObject with head.
func (s *S3Ref) Read(ctx context.Context, bucket, key string, head bool, cond http.Header) (*challenge.Answer, error) {
	method := http.MethodGet
	if head {
		method = http.MethodHead
	}
	path := "/" + uriEncode(bucket) + "/" + uriEncode(key)
	u := &url.URL{Scheme: s.endpoint.Scheme, Host: s.endpoint.Host, Path: "/" + bucket + "/" + key, RawPath: path}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if req.URL.EscapedPath() != path {
		return nil, fmt.Errorf("store: key %q cannot be sent as it is signed", key)
	}
	for _, h := range condHeaders {
		if v := cond.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	s.sign(req, path, "")
	res, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch res.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusNotModified, http.StatusNotFound,
		http.StatusPreconditionFailed, http.StatusRequestedRangeNotSatisfiable:
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		res.Body.Close()
		return nil, fmt.Errorf("store: %s %s: %s", method, path, res.Status)
	}
	a := &challenge.Answer{Status: res.StatusCode, Header: http.Header{}, Root: res.Header.Get("X-Amz-Meta-Bstore-Root"), Body: res.Body}
	for _, h := range passHeaders {
		if v := res.Header.Get(h); v != "" {
			a.Header.Set(h, v)
		}
	}
	return a, nil
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// sign adds Signature Version 4 headers to a request with no body, its
// query given as it is sent, signing host, x-amz-content-sha256 and
// x-amz-date.
func (s *S3Ref) sign(req *http.Request, path, query string) {
	t := s.now().UTC()
	date, day := t.Format("20060102T150405Z"), t.Format("20060102")
	req.Header.Set("X-Amz-Date", date)
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{req.Method, path, query,
		"host:" + s.endpoint.Host, "x-amz-content-sha256:" + emptySHA256, "x-amz-date:" + date, "",
		signed, emptySHA256}, "\n")
	scope := day + "/" + s.region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA256([]byte("AWS4"+s.secret), day)
	k = hmacSHA256(k, s.region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+s.accessKey+"/"+scope+
		", SignedHeaders="+signed+", Signature="+hex.EncodeToString(hmacSHA256(k, toSign)))
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// uriEncode is Signature Version 4's encoding of a path: every byte but
// the unreserved ones and the slash.
func uriEncode(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~', c == '/':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

// queryEncode is Signature Version 4's encoding of a query value.
func queryEncode(s string) string { return strings.ReplaceAll(uriEncode(s), "/", "%2F") }
