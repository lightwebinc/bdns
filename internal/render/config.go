// Package render is the bdns renderer: a daemon beside an overlay host
// that follows the zones its operator names, verifies every state itself,
// and writes configuration for an ordinary DNS server (docs/render.md).
package render

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/borg/hostclient"

	"github.com/lightwebinc/bdns/internal/watch"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// Config is the renderer's configuration file.
type Config struct {
	// Hosts are the overlay hosts whose lookup service is asked, in order:
	// the first that answers a chain is read.
	Hosts []string `json:"hosts"`
	// Headers is the header source proofs are checked against (bcommon
	// headers: woc:main, chaintracks:URL, bhs:URL, arcade:URL, or the URL
	// of an overlay bridge). Network is main, test or regtest when the
	// source does not imply it.
	Headers string `json:"headers"`
	Network string `json:"network,omitempty"`
	// Chain is a chain view (bcommon nodeapi: woc:main, woc:test,
	// asset:URL) asked for the proof of a state the host answers without
	// one, each proof checked against Headers. Optional: without it a
	// state is known mined only by the proof a host's answer carries.
	Chain string `json:"chain,omitempty"`
	// Engine names the overlay engine on the same host. With a URL the
	// renderer asks it to carry each zone's topics. Optional.
	Engine EngineConfig `json:"engine,omitzero"`
	// Zones are the zones rendered, each by its operator's word: a domain,
	// the origin's identifier and the origin's genesis key.
	Zones []ZoneConfig `json:"zones"`
	// Backends are the DNS servers written for; every zone goes to each.
	Backends []BackendConfig `json:"backends"`
	// RefuseFile is the refusal list (see Refusals). Optional.
	RefuseFile string `json:"refuse_file,omitempty"`
	// Listen is an address the metrics (/metrics) and the health path
	// (/health) are served on. Optional.
	Listen string `json:"listen,omitempty"`
	// PollMS is how often each zone's chains are read again (default 2000).
	PollMS int `json:"poll_ms,omitempty"`
	// Workers is how many zones are read and judged at once (default 8).
	Workers int `json:"workers,omitempty"`
	// ZoneTimeoutSeconds bounds the read of one zone's chains in one pass
	// (default 30): a host or a zone that is slow does not hold the others
	// back longer.
	ZoneTimeoutSeconds int `json:"zone_timeout_seconds,omitempty"`
	// Members is how names with a member rule are answered (docs/render.md
	// section 5). Optional: without a checker, such a name answers no member.
	Members MembersConfig `json:"members,omitzero"`
	// Watch follows Certificate Transparency for the zones' grant names
	// (docs/render.md section 11). Optional.
	Watch *watch.Config `json:"watch,omitempty"`
}

// MembersConfig is how the renderer answers a name with a member rule.
type MembersConfig struct {
	// TTLSeconds is the lifetime of a member address set and of the records
	// that follow it (default 60, at most 60). A server is
	// challenged again once a lifetime, or half of one with FreshRecheck.
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// FreshRecheck (default true) asks the checker again, with fresh=1, for
	// each address whose last verdict is half a lifetime old: the checker's
	// own cache of a verdict then adds nothing to how long a removed server
	// is answered. False asks once a lifetime and takes a cached verdict.
	FreshRecheck *bool `json:"fresh_recheck,omitempty"`
	// LastGoodSeconds bounds how long a name answers its last good set when
	// every admitted member fails (default 600; 0 answers nothing then).
	LastGoodSeconds *int `json:"last_good_seconds,omitempty"`
	// AllowRanges are address ranges a member may name although the
	// public-address rule refuses them (CIDR, either family). The zone's
	// records hold no such list in this version, so the operator's
	// configuration does.
	AllowRanges []string `json:"allow_ranges,omitempty"`
	// Checker is the local checker's base URL on loopback, such as
	// http://127.0.0.1:9180 (docs/render.md section 5.4). Without it, a
	// member name answers no member.
	Checker string `json:"checker,omitempty"`
	// CheckerTokenFile holds a bearer token the checker is asked with.
	CheckerTokenFile string `json:"checker_token_file,omitempty"`
	// CheckerTimeoutSeconds bounds one question to the checker (default 30).
	CheckerTimeoutSeconds int `json:"checker_timeout_seconds,omitempty"`
	// ChallengePort is the port a grant member's address is challenged on,
	// over plain HTTP (default 80).
	ChallengePort int `json:"challenge_port,omitempty"`
	// Org is how a grant that names a borg organization is read
	// (docs/render.md section 5.6). Optional: without it, such a grant
	// admits its listed keys only.
	Org OrgConfig `json:"org,omitzero"`

	allow []netip.Prefix
	token string
}

// OrgConfig is where and how borg organizations are read.
type OrgConfig struct {
	// Hosts are overlay hosts that carry the organizations' halls, two or
	// more independent ones, every one asked. Every answer is checked against the renderer's headers, and
	// every grant held current by its chain view (config key chain, which
	// must answer spends).
	Hosts []string `json:"hosts,omitempty"`
	// AllowSeconds is how long an allow is reused, and how often an
	// organization's latest token is read again (default half of
	// ttl_seconds, at most ttl_seconds): a grant revoked is answered at most
	// this long, plus a record lifetime.
	AllowSeconds int `json:"allow_seconds,omitempty"`
	// DenySeconds is how long a deny is reused, and how often the latest
	// token is read again while a writer is denied (default 10, at most
	// allow_seconds): it bounds the reads a writer the organization does
	// not grant costs, and how long a member just granted waits.
	DenySeconds int `json:"deny_seconds,omitempty"`
	// TimeoutSeconds bounds one request to a host (default 10).
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

func (o *OrgConfig) check(ttl int) error {
	if len(o.Hosts) == 0 {
		if o.AllowSeconds != 0 || o.DenySeconds != 0 || o.TimeoutSeconds != 0 {
			return errors.New("members: org needs hosts")
		}
		return nil
	}
	for i, h := range o.Hosts {
		if !httpURL(h) {
			return fmt.Errorf("members: org: host %q is not an http or https URL", h)
		}
		o.Hosts[i] = strings.TrimRight(h, "/")
	}
	// Two or more independent hosts: one could withhold a revocation
	// unseen (borg hostclient counts a host once by its normalized URL).
	if _, err := hostclient.Clients(o.Hosts, hostclient.Options{}); err != nil {
		return fmt.Errorf("members: org: %w", err)
	}
	if o.AllowSeconds == 0 {
		o.AllowSeconds = max(ttl/2, 1)
	}
	if o.DenySeconds == 0 {
		o.DenySeconds = min(10, o.AllowSeconds)
	}
	if o.TimeoutSeconds == 0 {
		o.TimeoutSeconds = 10
	}
	if o.AllowSeconds < 1 || o.AllowSeconds > ttl || o.DenySeconds < 1 || o.DenySeconds > o.AllowSeconds || o.TimeoutSeconds < 1 || o.TimeoutSeconds > 120 {
		return errors.New("members: org: allow_seconds is from 1 to ttl_seconds, deny_seconds from 1 to allow_seconds, and timeout_seconds from 1 to 120")
	}
	return nil
}

// MaxMemberTTL is the longest lifetime of a member address set.
const MaxMemberTTL = 60

func (m *MembersConfig) check() error {
	if m.TTLSeconds == 0 {
		m.TTLSeconds = MaxMemberTTL
	}
	if m.TTLSeconds < 1 || m.TTLSeconds > MaxMemberTTL {
		return fmt.Errorf("members: ttl_seconds is from 1 to %d", MaxMemberTTL)
	}
	if m.FreshRecheck == nil {
		on := true
		m.FreshRecheck = &on
	}
	if m.LastGoodSeconds == nil {
		d := 600
		m.LastGoodSeconds = &d
	}
	if *m.LastGoodSeconds < 0 || *m.LastGoodSeconds > 86400 {
		return errors.New("members: last_good_seconds is from 0 to 86400")
	}
	m.allow = nil
	for _, r := range m.AllowRanges {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return fmt.Errorf("members: allow_ranges: %q is not a CIDR range", r)
		}
		m.allow = append(m.allow, p.Masked())
	}
	if m.ChallengePort == 0 {
		m.ChallengePort = 80
	}
	if m.CheckerTimeoutSeconds == 0 {
		m.CheckerTimeoutSeconds = 30
	}
	if m.ChallengePort < 1 || m.ChallengePort > 65535 || m.CheckerTimeoutSeconds < 1 || m.CheckerTimeoutSeconds > 600 {
		return errors.New("members: challenge_port is from 1 to 65535, and checker_timeout_seconds from 1 to 600")
	}
	if m.Checker != "" {
		u, err := url.Parse(m.Checker)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Path != "" && u.Path != "/" {
			return fmt.Errorf("members: checker %q is not an http URL with no path", m.Checker)
		}
		if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(m.Checker, "#") {
			return fmt.Errorf("members: checker %q carries userinfo, a query or a fragment: the token goes in checker_token_file", m.Checker)
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.IsLoopback() || u.Port() == "" {
			return fmt.Errorf("members: checker %q is not a loopback address and port", m.Checker)
		}
	}
	if err := m.Org.check(m.TTLSeconds); err != nil {
		return err
	}
	if m.CheckerTokenFile != "" {
		if m.Checker == "" {
			return errors.New("members: checker_token_file needs checker")
		}
		fi, err := os.Stat(m.CheckerTokenFile)
		if err != nil {
			return fmt.Errorf("members: checker_token_file: %w", err)
		}
		if fi.Mode().Perm()&0o044 != 0 {
			return fmt.Errorf("members: checker_token_file %s is readable by group or others (mode %04o): make it 0600", m.CheckerTokenFile, fi.Mode().Perm())
		}
		b, err := os.ReadFile(m.CheckerTokenFile)
		if err != nil {
			return fmt.Errorf("members: checker_token_file: %w", err)
		}
		if m.token = strings.TrimSpace(string(b)); m.token == "" {
			return errors.New("members: checker_token_file is empty")
		}
	}
	return nil
}

// EngineConfig names the overlay engine asked for topics.
type EngineConfig struct {
	// URL is the engine's base URL, such as http://127.0.0.1:8280.
	URL string `json:"url,omitempty"`
	// AskTTLSeconds is an ask's lifetime (default 600); it is asked again
	// at half of it. An engine refuses one above its own bound.
	AskTTLSeconds int `json:"ask_ttl_seconds,omitempty"`
}

// ZoneConfig is one zone.
type ZoneConfig struct {
	Domain string `json:"domain"`
	// Origin is the origin's identifier, 64 lower-case hex digits.
	Origin string `json:"origin"`
	// Key is the origin's genesis key, 66 hex digits. It is pinned: an
	// origin chain of another genesis key is never rendered.
	Key string `json:"key"`
	// RecordSet is the origin's record set, 64 lower-case hex digits.
	// Optional: given, the first ask carries its topic, so a new zone
	// renders in one pass. It must be the origin's base when read.
	RecordSet string `json:"record_set,omitempty"`
	// SOA overrides the SOA record the renderer writes. Optional.
	SOA SOAConfig `json:"soa,omitzero"`

	id  [32]byte
	key []byte
}

// SOAConfig is the SOA record's fields other than the serial, which is the
// origin state's. A zero or empty field takes its default.
type SOAConfig struct {
	// MName defaults to the first apex NS record's target, or ns.<domain>
	// when the zone has none; RName to hostmaster.<domain>. Both are full
	// names, with or without the trailing dot.
	MName string `json:"mname,omitempty"`
	RName string `json:"rname,omitempty"`
	// TTL is the SOA record's own (default 3600).
	TTL     uint32 `json:"ttl,omitempty"`
	Refresh uint32 `json:"refresh,omitempty"` // default 3600
	Retry   uint32 `json:"retry,omitempty"`   // default 600
	Expire  uint32 `json:"expire,omitempty"`  // default 604800
	Minimum uint32 `json:"minimum,omitempty"` // default 300
}

// BackendConfig is one back end.
type BackendConfig struct {
	// Kind is "knot" (RFC 1035 master files, and a catalog zone) or
	// "dnsmasq" (hosts files).
	Kind string `json:"kind"`
	// Dir is where a knot back end writes <domain>.zone.
	Dir string `json:"dir,omitempty"`
	// Catalog has a knot back end keep a catalog zone (RFC 9432) of the
	// zones it wrote; CatalogZone is its name (default
	// bdns.catalog.invalid).
	Catalog     bool   `json:"catalog,omitempty"`
	CatalogZone string `json:"catalog_zone,omitempty"`
	// Reload is the command a knot back end runs after a file changed
	// (default ["knotc", "zone-reload"]); an empty list runs nothing.
	Reload *[]string `json:"reload,omitempty"`
	// ReloadTimeoutSeconds bounds one run of the reload command (default
	// 60).
	ReloadTimeoutSeconds int `json:"reload_timeout_seconds,omitempty"`
	// CatalogGroups has a knot back end's catalog name each signed zone's
	// group, bdns-presigned, so the server takes that template for it
	// (docs/render.md section 4). Needs catalog.
	CatalogGroups bool `json:"catalog_groups,omitempty"`
	// HostsDir is where a dnsmasq back end writes <domain>.hosts.
	HostsDir string `json:"hostsdir,omitempty"`
}

// maxDomain bounds a configured domain, so that hostmaster.<domain> is a
// name.
const maxDomain = 240

// DefaultCatalogZone is a catalog zone's name when none is set. The
// invalid top-level domain is never delegated (RFC 6761).
const DefaultCatalogZone = "bdns.catalog.invalid"

// LoadConfig reads and checks a configuration file. A member the file
// names that this version does not know is an error.
func LoadConfig(path string) (*Config, error) { return loadConfig(path, false) }

// LoadProfileConfig reads a configuration for a profiler (bdns profile,
// probe, explain): the renderer's own file, or one with no back ends.
func LoadProfileConfig(path string) (*Config, error) { return loadConfig(path, true) }

func loadConfig(path string, profiler bool) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if profiler && len(c.Backends) == 0 {
		// Nothing is written: a stand-in back end passes the check.
		c.Backends = []BackendConfig{{Kind: "dnsmasq", HostsDir: os.TempDir()}}
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// domainName is a configured domain in lower case with no trailing dot.
func domainName(s string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(s), ".")
	return d, zonerec.ValidDomain(d)
}

func (c *Config) check() error {
	if len(c.Hosts) == 0 {
		return errors.New("hosts names at least one overlay host")
	}
	for i, h := range c.Hosts {
		if !httpURL(h) {
			return fmt.Errorf("host %q is not an http or https URL", h)
		}
		c.Hosts[i] = strings.TrimRight(h, "/")
	}
	if _, _, _, err := headers.Parse(c.Headers); err != nil {
		return fmt.Errorf("headers: %w", err)
	}
	if c.Chain != "" {
		if _, err := nodeapi.ParseChain(c.Chain, nodeapi.ChainOptions{Headers: headers.New(c.Headers)}); err != nil {
			return fmt.Errorf("chain: %w", err)
		}
	}
	switch c.Network {
	case "", headers.Mainnet, headers.Testnet, headers.Regtest:
	default:
		return errors.New("network is main, test or regtest")
	}
	if c.Engine.URL != "" {
		if !httpURL(c.Engine.URL) {
			return fmt.Errorf("engine.url %q is not an http or https URL", c.Engine.URL)
		}
		if c.Engine.AskTTLSeconds == 0 {
			c.Engine.AskTTLSeconds = 600
		}
		if c.Engine.AskTTLSeconds < 10 || c.Engine.AskTTLSeconds > 7*24*3600 {
			return errors.New("engine: ask_ttl_seconds is from 10 to 604800 (a week)")
		}
	} else if c.Engine.AskTTLSeconds != 0 {
		return errors.New("engine: url is required with ask_ttl_seconds")
	}
	if c.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Listen); err != nil {
			return fmt.Errorf("listen: %q is not an address and a port", c.Listen)
		}
	}
	if c.PollMS == 0 {
		c.PollMS = 2000
	}
	if c.PollMS < 100 {
		return errors.New("poll_ms is at least 100")
	}
	if c.Workers == 0 {
		c.Workers = 8
	}
	if c.ZoneTimeoutSeconds == 0 {
		c.ZoneTimeoutSeconds = 30
	}
	if c.Workers < 1 || c.Workers > 256 || c.ZoneTimeoutSeconds < 1 || c.ZoneTimeoutSeconds > 3600 {
		return errors.New("workers is from 1 to 256, and zone_timeout_seconds from 1 to 3600")
	}
	if len(c.Members.Org.Hosts) > 0 {
		if c.Chain == "" {
			return errors.New("members: org needs chain: a grant is current only while its output is unspent, and the chain view answers spends")
		}
		if err := checkOrgSources(c.Headers, c.Chain); err != nil {
			return fmt.Errorf("members: org: %w", err)
		}
	}
	if err := c.Members.check(); err != nil {
		return err
	}
	if c.Watch != nil {
		if err := c.Watch.Check(); err != nil {
			return err
		}
	}
	if len(c.Zones) == 0 {
		return errors.New("zones names at least one zone")
	}
	if len(c.Zones) > module.MaxZones/2 {
		return fmt.Errorf("zones: at most %d, each with its record set, are what one host carries", module.MaxZones/2)
	}
	domains, origins := map[string]bool{}, map[string]bool{}
	for i := range c.Zones {
		z := &c.Zones[i]
		d, ok := domainName(z.Domain)
		if !ok {
			return fmt.Errorf("zone %d: %q is not a domain", i, z.Domain)
		}
		// Room for the names the renderer writes under it (hostmaster.).
		if len(d) > maxDomain {
			return fmt.Errorf("zone %s: a domain is at most %d bytes here", d, maxDomain)
		}
		z.Domain = d
		if z.id, ok = module.ParseZone(z.Origin); !ok {
			return fmt.Errorf("zone %s: origin is the origin's identifier, 64 lower-case hex digits", d)
		}
		key, err := hex.DecodeString(z.Key)
		if err != nil || zonerec.CheckKey(key) != nil {
			return fmt.Errorf("zone %s: key is the origin's genesis key, 66 hex digits", d)
		}
		z.key, z.Key = key, hex.EncodeToString(key)
		if z.RecordSet != "" {
			if _, ok := module.ParseZone(z.RecordSet); !ok || z.RecordSet == z.Origin {
				return fmt.Errorf("zone %s: record_set is the origin's record set's identifier, 64 lower-case hex digits", d)
			}
		}
		if domains[d] {
			return fmt.Errorf("zone %s is named twice", d)
		}
		if origins[z.Origin] {
			return fmt.Errorf("origin %s is named by two zones", z.Origin)
		}
		domains[d], origins[z.Origin] = true, true
		for what, n := range map[string]*string{"mname": &z.SOA.MName, "rname": &z.SOA.RName} {
			if *n == "" {
				continue
			}
			full, ok := domainName(*n)
			if !ok {
				return fmt.Errorf("zone %s: soa.%s %q is not a full domain name", d, what, *n)
			}
			*n = full
		}
		if z.SOA.TTL > zonerec.MaxTTL || z.SOA.Refresh > zonerec.MaxTTL || z.SOA.Retry > zonerec.MaxTTL || z.SOA.Expire > zonerec.MaxTTL || z.SOA.Minimum > zonerec.MaxTTL {
			return fmt.Errorf("zone %s: an soa time is at most %d", d, zonerec.MaxTTL)
		}
	}
	if len(c.Backends) == 0 {
		return errors.New("backends names at least one back end")
	}
	dirs := map[string]bool{}
	for i := range c.Backends {
		b := &c.Backends[i]
		var dir *string
		switch b.Kind {
		case "knot":
			if b.HostsDir != "" {
				return fmt.Errorf("backend %d: hostsdir is a dnsmasq back end's", i)
			}
			dir = &b.Dir
			if b.Catalog {
				if b.CatalogZone == "" {
					b.CatalogZone = DefaultCatalogZone
				}
				name, ok := domainName(b.CatalogZone)
				if !ok {
					return fmt.Errorf("backend %d: catalog_zone %q is not a domain", i, b.CatalogZone)
				}
				if domains[name] {
					return fmt.Errorf("backend %d: catalog_zone %s is also a zone", i, name)
				}
				b.CatalogZone = name
			} else if b.CatalogZone != "" || b.CatalogGroups {
				return fmt.Errorf("backend %d: catalog_zone and catalog_groups need catalog", i)
			}
			if b.Reload == nil {
				b.Reload = &[]string{"knotc", "zone-reload"}
			}
			if b.ReloadTimeoutSeconds < 0 || b.ReloadTimeoutSeconds > 3600 {
				return fmt.Errorf("backend %d: reload_timeout_seconds is 0 (the default, 60) or from 1 to 3600", i)
			}
		case "dnsmasq":
			if b.Dir != "" || b.Catalog || b.CatalogZone != "" || b.CatalogGroups || b.Reload != nil || b.ReloadTimeoutSeconds != 0 {
				return fmt.Errorf("backend %d: dir, catalog, catalog_zone, catalog_groups, reload and reload_timeout_seconds are a knot back end's", i)
			}
			dir = &b.HostsDir
		default:
			return fmt.Errorf("backend %d: kind is \"knot\" or \"dnsmasq\"", i)
		}
		if *dir == "" || !filepath.IsAbs(*dir) {
			return fmt.Errorf("backend %d: a %s back end names its directory by an absolute path", i, b.Kind)
		}
		*dir = filepath.Clean(*dir)
		if dirs[*dir] {
			return fmt.Errorf("backend %d: directory %s is another back end's", i, *dir)
		}
		dirs[*dir] = true
	}
	return nil
}
