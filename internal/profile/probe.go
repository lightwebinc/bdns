package profile

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// A Prober compares what a name's servers answer with its profile (derived
// configuration section 8.3): each nameserver's answer for each record
// set, each answered address's TLS key, each sampled path's answer, and
// the manifest. A finding is the prober's word; it makes others check for
// themselves.
type Prober struct {
	// Nameservers are host:port addresses asked for every record set.
	Nameservers []string
	// HTTPSPort is the port the HTTP checks connect to (default 443).
	HTTPSPort int
	// Roots verifies a server's certificate chain when the profile lists
	// no TLS key for it; nil is the system's roots.
	Roots *x509.CertPool
	// Timeout bounds each question (default 10 s).
	Timeout time.Duration
	// AllowPrivate probes addresses that are not global unicast (loopback,
	// private, link-local, shared); by default they are skipped, so a
	// record cannot point the probe into its own network.
	AllowPrivate bool
}

// Global reports whether a is a global unicast address: not loopback,
// private, link-local, multicast, unspecified or shared (100.64.0.0/10).
func Global(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !shared.Contains(a)
}

var shared = netip.MustParsePrefix("100.64.0.0/10")

// ValidPath reports whether s is a path a probe may ask for: it starts
// with /, and holds no backslash, query, fragment or control character.
func ValidPath(s string) error {
	if !strings.HasPrefix(s, "/") {
		return fmt.Errorf("path %q does not start with /", s)
	}
	for _, r := range s {
		if r == '\\' || r == '?' || r == '#' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("path %q has %q", s, r)
		}
	}
	return nil
}

// Finding is one difference the probe saw.
type Finding = Change

// memberTypes are the types a renderer writes at a member name from the
// servers it answers: the server answers a subset of what the records
// admit (those that pass its checker), so the probe holds them to a subset.
var memberTypes = map[string]bool{"A": true, "AAAA": true, "CAA": true, "HTTPS": true, "TLSA": true}

func (pr *Prober) timeout() time.Duration {
	if pr.Timeout > 0 {
		return pr.Timeout
	}
	return 10 * time.Second
}

// Probe observes p's name and returns every difference from p, and the
// answered addresses it skipped as not global. It never writes anything.
func (pr *Prober) Probe(ctx context.Context, p *Profile) (found []Finding, skipped []netip.Addr) {
	var out []Finding
	answered := map[netip.Addr]bool{}
	member := p.TLS != nil
	for _, ns := range pr.Nameservers {
		for _, set := range p.DNS {
			got, err := pr.ask(ctx, ns, set)
			if err != nil {
				out = append(out, Finding{Part: "dns", Where: ns + " " + setKey(set), Was: setText(set), Now: "no answer: " + err.Error()})
				continue
			}
			if set.Name == p.Name && (set.Type == "A" || set.Type == "AAAA") {
				for _, d := range got.Data {
					if a, err := netip.ParseAddr(d); err == nil {
						answered[a] = true
					}
				}
			}
			subset := member && memberTypes[set.Type] || strings.HasPrefix(set.Name, "_acme-challenge.")
			if f, ok := compareSet(set, got, subset); !ok {
				f.Where = ns + " " + f.Where
				out = append(out, f)
			}
		}
	}
	if len(pr.Nameservers) == 0 {
		// No nameserver asked: the profile's admitted addresses.
		if p.TLS != nil {
			for _, s := range p.TLS.Servers {
				if a, err := netip.ParseAddr(s.Address); err == nil {
					answered[a] = true
				}
			}
		}
	}
	addrs := make([]netip.Addr, 0, len(answered))
	for a := range answered {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	for _, a := range addrs {
		if !pr.AllowPrivate && !Global(a) {
			skipped = append(skipped, a)
			continue
		}
		out = append(out, pr.server(ctx, p, a)...)
	}
	return out, skipped
}

// ask asks ns for set's name and type, without recursion.
func (pr *Prober) ask(ctx context.Context, ns string, set RRSet) (RRSet, error) {
	t, ok := dns.StringToType[set.Type]
	if !ok {
		if n, err := strconv.ParseUint(strings.TrimPrefix(set.Type, "TYPE"), 10, 16); err == nil && strings.HasPrefix(set.Type, "TYPE") {
			t = uint16(n)
		} else {
			return RRSet{}, fmt.Errorf("type %s", set.Type)
		}
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(set.Name), t)
	m.RecursionDesired = false
	c := &dns.Client{Timeout: pr.timeout()}
	in, _, err := c.ExchangeContext(ctx, m, ns)
	if err != nil {
		return RRSet{}, err
	}
	if in.Rcode != dns.RcodeSuccess && in.Rcode != dns.RcodeNameError {
		return RRSet{}, errors.New(dns.RcodeToString[in.Rcode])
	}
	got := RRSet{Name: set.Name, Type: set.Type}
	for _, rr := range in.Answer {
		if rr.Header().Rrtype != t || !strings.EqualFold(strings.TrimSuffix(rr.Header().Name, "."), set.Name) {
			continue
		}
		got.TTL = rr.Header().Ttl
		got.Data = append(got.Data, strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String())))
	}
	sort.Strings(got.Data)
	return got, nil
}

// withoutHints is an HTTPS record's data less its address hints, which
// follow the servers answered.
func withoutHints(d string) string {
	var keep []string
	for _, f := range strings.Fields(d) {
		if !strings.HasPrefix(f, "ipv4hint=") && !strings.HasPrefix(f, "ipv6hint=") {
			keep = append(keep, f)
		}
	}
	return strings.Join(keep, " ")
}

// compareSet holds what a nameserver answered to the profile's set: the
// same records and TTL, or for a member type a subset with the same TTL. A
// member name may answer CAA ";" (no member answered), which forbids
// issuance and is never a widening.
func compareSet(want, got RRSet, subset bool) (Finding, bool) {
	f := Finding{Part: "dns", Where: setKey(want), Was: setText(want), Now: setText(got)}
	if len(got.Data) > 0 && got.TTL != want.TTL {
		return f, false
	}
	if !subset {
		return f, slices.Equal(want.Data, got.Data)
	}
	allowed := map[string]bool{}
	for _, d := range want.Data {
		allowed[d] = true
		if want.Type == "HTTPS" {
			allowed[withoutHints(d)] = true
		}
	}
	for _, d := range got.Data {
		k := d
		if want.Type == "HTTPS" {
			k = withoutHints(d)
		}
		if want.Type == "CAA" && d == `0 issue ";"` {
			continue
		}
		if !allowed[k] {
			return f, false
		}
	}
	return f, true
}

// SPKIHash is the SHA-256 of a certificate's SubjectPublicKeyInfo, hex.
func SPKIHash(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(h[:])
}

// pins is the TLS key hashes the profile lists for an address.
func pins(p *Profile, a netip.Addr) []string {
	if p.TLS == nil {
		return nil
	}
	var out []string
	for _, s := range p.TLS.Servers {
		if x, err := netip.ParseAddr(s.Address); err == nil && x == a {
			out = append(out, s.SHA256...)
		}
	}
	return out
}

// server probes one answered address: its TLS key, each sampled path, and
// the manifest.
func (pr *Prober) server(ctx context.Context, p *Profile, a netip.Addr) []Finding {
	var out []Finding
	port := pr.HTTPSPort
	if port == 0 {
		port = 443
	}
	where := netip.AddrPortFrom(a, uint16(port)).String() //nolint:gosec // 1 to 65535
	listed := pins(p, a)
	presented := ""
	cfg := &tls.Config{ServerName: p.Name, MinVersion: tls.VersionTLS12, RootCAs: pr.Roots}
	if len(listed) > 0 {
		// A pinned key is checked here, with no authority trusted.
		cfg.InsecureSkipVerify = true //nolint:gosec // the key is held to the pins below
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			presented = SPKIHash(cs.PeerCertificates[0])
			if !slices.Contains(listed, presented) {
				return fmt.Errorf("tls key %s is not listed", presented)
			}
			return nil
		}
	} else {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				presented = SPKIHash(cs.PeerCertificates[0])
			}
			return nil
		}
	}
	dialer := &net.Dialer{Timeout: pr.timeout()}
	client := &http.Client{
		Timeout: pr.timeout(),
		Transport: &http.Transport{
			TLSClientConfig:    cfg,
			DisableCompression: true,
			DisableKeepAlives:  true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, where)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	if p.HTTP == nil {
		// A name bound to no site: the handshake alone.
		_, err := client.Get("https://" + p.Name + "/") //nolint:noctx // bounded by the client's timeout
		if err != nil && (presented != "" || len(listed) > 0) {
			out = append(out, Finding{Part: "tls", Where: where, Was: strings.Join(listed, ","), Now: firstErr(err)})
		}
		return out
	}
	for _, u := range p.HTTP.URLs {
		if err := ValidPath(u.Path); err != nil {
			out = append(out, Finding{Part: "http", Where: where, Now: "not asked: " + err.Error()})
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.Name+u.Path, nil)
		if err != nil {
			continue
		}
		res, err := client.Do(req)
		if err != nil {
			part := "http"
			if presented != "" && len(listed) > 0 && !slices.Contains(listed, presented) || strings.Contains(err.Error(), "tls") {
				part = "tls"
			}
			out = append(out, Finding{Part: part, Where: where + " " + u.Path, Was: wantText(u), Now: firstErr(err)})
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		_ = res.Body.Close()
		out = append(out, compareURL(where, u, res)...)
		if u.Path == "/manifest.json" && p.HTTP.ManifestSHA256 != "" {
			sum := sha256.Sum256(body)
			if got := hex.EncodeToString(sum[:]); got != p.HTTP.ManifestSHA256 {
				out = append(out, Finding{Part: "manifest", Where: where + " /manifest.json", Was: "sha256 " + p.HTTP.ManifestSHA256, Now: "sha256 " + got})
			}
		}
		if u.Path == "/manifest.json" {
			for _, d := range CheckManifest(p.Manifest, body) {
				out = append(out, Finding{Part: "manifest", Where: where + " /manifest.json", Now: d})
			}
		}
	}
	return out
}

func wantText(u URL) string {
	return fmt.Sprintf("%d %s %s %s", u.Status, u.ETag, headersText(u.Headers), u.Location)
}

// compareURL holds one answer to the profile's: status, ETag, each header
// the record decides, the redirect, and no cookie.
func compareURL(where string, u URL, res *http.Response) []Finding {
	var out []Finding
	w := where + " " + u.Path
	if res.StatusCode != u.Status {
		out = append(out, Finding{Part: "http", Where: w + " status", Was: strconv.Itoa(u.Status), Now: strconv.Itoa(res.StatusCode)})
	}
	if u.ETag != "" && res.Header.Get("ETag") != u.ETag {
		out = append(out, Finding{Part: "http", Where: w + " etag", Was: u.ETag, Now: res.Header.Get("ETag")})
	}
	for k, v := range u.Headers {
		if got := res.Header.Get(k); got != v {
			out = append(out, Finding{Part: "http", Where: w + " " + k, Was: v, Now: got})
		}
	}
	if got := res.Header.Get("Location"); got != u.Location {
		out = append(out, Finding{Part: "http", Where: w + " location", Was: u.Location, Now: got})
	}
	if c := res.Header.Values("Set-Cookie"); len(c) > 0 {
		// The cookie names only: a value may be a secret.
		names := make([]string, 0, len(c))
		for _, v := range c {
			n, _, _ := strings.Cut(v, "=")
			names = append(names, strings.TrimSpace(n))
		}
		out = append(out, Finding{Part: "http", Where: w + " set-cookie", Now: strings.Join(names, ", ")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Where < out[j].Where })
	return out
}

func firstErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
