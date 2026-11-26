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
	// section 5). Optional: without a store, such a name answers no member.
	Members MembersConfig `json:"members,omitzero"`
}

// MembersConfig is how the renderer answers a name with a member rule.
type MembersConfig struct {
	// TTLSeconds is the lifetime of a member address set and of the records
	// that follow it (default 60, at most 60, spec B7). A server is
	// challenged again once a lifetime.
	TTLSeconds int `json:"ttl_seconds,omitempty"`
	// LastGoodSeconds bounds how long a name answers its last good set when
	// every admitted member fails (default 600; 0 answers nothing then).
	LastGoodSeconds *int `json:"last_good_seconds,omitempty"`
	// AllowRanges are address ranges a member may name although the
	// public-address rule refuses them (CIDR, either family). The zone's
	// records hold no such list in this version, so the operator's
	// configuration does.
	AllowRanges []string `json:"allow_ranges,omitempty"`
	// Challenge is the renderer's own serving challenge.
	Challenge ChallengeConfig `json:"challenge,omitzero"`
	// Store is the reference a challenge holds a server's answers to: the
	// S3 endpoint of a bstore gateway that serves the site's bucket.
	Store StoreConfig `json:"store,omitzero"`
	// Workers is how many challenges run at once (default 8).
	Workers int `json:"workers,omitempty"`

	allow []netip.Prefix
}

// ChallengeConfig is the serving challenge's bounds.
type ChallengeConfig struct {
	// Port is the port a grant member's address is challenged on, over
	// plain HTTP (default 80).
	Port int `json:"port,omitempty"`
	// Samples is how many reads one challenge makes (default 5).
	Samples int `json:"samples,omitempty"`
	// FirstByteMS bounds a sample's first byte (default 2000).
	FirstByteMS int `json:"first_byte_ms,omitempty"`
	// BudgetSeconds bounds one server's whole challenge (default 20).
	BudgetSeconds int `json:"budget_seconds,omitempty"`
}

// StoreConfig is a bstore gateway's S3 endpoint and the key it is read with.
type StoreConfig struct {
	Endpoint   string `json:"endpoint,omitempty"`
	Region     string `json:"region,omitempty"`
	AccessKey  string `json:"access_key,omitempty"`
	Secret     string `json:"secret,omitempty"`
	SecretFile string `json:"secret_file,omitempty"`
}

// MaxMemberTTL is the longest lifetime of a member address set (B7).
const MaxMemberTTL = 60

func (m *MembersConfig) check() error {
	if m.TTLSeconds == 0 {
		m.TTLSeconds = MaxMemberTTL
	}
	if m.TTLSeconds < 1 || m.TTLSeconds > MaxMemberTTL {
		return fmt.Errorf("members: ttl_seconds is from 1 to %d", MaxMemberTTL)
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
	c := &m.Challenge
	if c.Port == 0 {
		c.Port = 80
	}
	if c.Samples == 0 {
		c.Samples = 5
	}
	if c.FirstByteMS == 0 {
		c.FirstByteMS = 2000
	}
	if c.BudgetSeconds == 0 {
		c.BudgetSeconds = 20
	}
	if c.Port < 1 || c.Port > 65535 || c.Samples < 1 || c.Samples > 100 || c.FirstByteMS < 1 || c.FirstByteMS > 60000 || c.BudgetSeconds < 1 || c.BudgetSeconds > 300 {
		return errors.New("members: challenge: port is from 1 to 65535, samples from 1 to 100, first_byte_ms from 1 to 60000, budget_seconds from 1 to 300")
	}
	if m.Workers == 0 {
		m.Workers = 8
	}
	if m.Workers < 1 || m.Workers > 256 {
		return errors.New("members: workers is from 1 to 256")
	}
	s := &m.Store
	if s.SecretFile != "" {
		if s.Secret != "" {
			return errors.New("members: store: secret and secret_file are one or the other")
		}
		b, err := os.ReadFile(s.SecretFile)
		if err != nil {
			return fmt.Errorf("members: store: %w", err)
		}
		s.Secret = strings.TrimSpace(string(b))
	}
	if s.Endpoint != "" {
		if !httpURL(s.Endpoint) {
			return fmt.Errorf("members: store: endpoint %q is not an http or https URL", s.Endpoint)
		}
		if s.Region == "" {
			s.Region = "us-east-1"
		}
		if s.AccessKey == "" || s.Secret == "" {
			return errors.New("members: store: endpoint needs access_key and a secret")
		}
	} else if s.AccessKey != "" || s.Secret != "" {
		return errors.New("members: store: access_key and secret need endpoint")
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
func LoadConfig(path string) (*Config, error) {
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
	if err := c.Members.check(); err != nil {
		return err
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
			} else if b.CatalogZone != "" {
				return fmt.Errorf("backend %d: catalog_zone needs catalog", i)
			}
			if b.Reload == nil {
				b.Reload = &[]string{"knotc", "zone-reload"}
			}
			if b.ReloadTimeoutSeconds < 0 || b.ReloadTimeoutSeconds > 3600 {
				return fmt.Errorf("backend %d: reload_timeout_seconds is from 1 to 3600", i)
			}
		case "dnsmasq":
			if b.Dir != "" || b.Catalog || b.CatalogZone != "" || b.Reload != nil || b.ReloadTimeoutSeconds != 0 {
				return fmt.Errorf("backend %d: dir, catalog, catalog_zone, reload and reload_timeout_seconds are a knot back end's", i)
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
