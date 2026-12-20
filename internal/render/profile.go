package render

import (
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

// A profiler is a renderer that writes nothing (docs/profile.md): it reads
// and verifies the configured zones as `bdns render` does, but each member
// name answers every server its records admit, unchallenged, before local
// health, and the zones are kept in memory with the member facts of each
// name. Two profilers of the same records compute the same zones.

// MemberFacts is what a member name's records admit, beyond its DNS
// records: the TLS keys, authorities and protocols of the admitted
// members' host records, and the members themselves.
type MemberFacts struct {
	Name    string // the name in full, lower case, no final dot
	Grant   bool
	Signed  bool
	Site    string // the bound site, 64 hex, or ""
	Members []Admitted
	// Refused counts members not admitted, by reason.
	Refused map[string]int
}

// Admitted is one admitted member's server.
type Admitted struct {
	Writer    string   // the member record's writer, hex (an advert: its URL)
	Carrier   string   // the member record's outpoint ("" for an advert)
	Host      string   // the host key, hex ("" for an advert)
	Address   string   // the server's address
	Port      uint16   // the host record's port (0 for an advert)
	Protocols []string // ALPN
	CA        string
	Account   string
	Methods   []string
	TLS       []string // key 10 hashes, hex, ascending
}

// capture is the profiler's back end: it keeps each zone given it.
type capture struct{ zones map[string]*Zone }

func (c *capture) Name() string                 { return "profile" }
func (c *capture) Reconcile([]ZoneConfig) error { return nil }
func (c *capture) Render(z *Zone) error         { cp := *z; c.zones[z.Domain] = &cp; return nil }
func (c *capture) Remove(domain string) error   { delete(c.zones, domain); return nil }
func (c *capture) Flush(context.Context) error  { return nil }
func (c *capture) ChildrenOf([32]byte) []string { return nil }

// NewProfiler is a profiler over c: c's back ends are not used.
func NewProfiler(c *Config) (*Renderer, error) {
	r, err := New(c)
	if err != nil {
		return nil, err
	}
	r.backends = []Backend{&capture{zones: map[string]*Zone{}}}
	r.admitOnly, r.facts = true, map[string]*MemberFacts{}
	// A profiler follows no log: the watcher is the renderer's.
	r.watch = nil
	return r, nil
}

// ErrNotProfiler is Profile asked of a renderer that writes.
var ErrNotProfiler = errors.New("render: not a profiler")

// Profiled is what one profiler pass made: every zone and child zone by
// domain, the member facts by name, and the zones not rendered with why.
type Profiled struct {
	Zones       map[string]*Zone
	Facts       map[string]*MemberFacts
	NotRendered map[string]string
	// States names each configured zone's states: the origin token and the
	// record set token, "txid:vout txid:vout".
	States map[string]string
}

// Profile runs one pass (two when an ask changed) and returns what it
// made.
func (r *Renderer) Profile(ctx context.Context) (*Profiled, error) {
	if !r.admitOnly {
		return nil, ErrNotProfiler
	}
	not, err := r.Once(ctx)
	if err != nil {
		return nil, err
	}
	out := &Profiled{Zones: map[string]*Zone{}, Facts: r.facts, NotRendered: not, States: map[string]string{}}
	for d, z := range r.backends[0].(*capture).zones {
		out.Zones[d] = z
	}
	for _, z := range r.zones {
		out.States[z.cfg.Domain] = z.tokens
	}
	return out, nil
}

// keepFacts keeps a member name's facts for the profile.
func (r *Renderer) keepFacts(domain string, o *nameOutcome) {
	full := strings.ToLower(domain)
	if len(o.name) > 0 {
		full = strings.ToLower(strings.Join(o.name, ".")) + "." + full
	}
	f := &MemberFacts{Name: full, Grant: o.grant, Signed: o.signed, Refused: map[string]int{}}
	if o.bound {
		f.Site = hex.EncodeToString(o.site[:])
	}
	for k, n := range o.refused {
		f.Refused[k] = n
	}
	for _, sv := range o.answered {
		a := Admitted{Writer: hex.EncodeToString(sv.member), Address: sv.addr.String(), Carrier: sv.carrier}
		if !o.grant {
			a.Writer = string(sv.member)
		}
		if h := sv.hostRec; h != nil {
			a.Host, a.Port, a.Protocols = hex.EncodeToString(sv.host), h.Port, append([]string(nil), h.Protocols...)
			a.CA, a.Account, a.Methods = h.CA, h.Account, append([]string(nil), h.Methods...)
			for _, k := range h.TLS {
				a.TLS = append(a.TLS, hex.EncodeToString(k[:]))
			}
		}
		f.Members = append(f.Members, a)
	}
	sort.Slice(f.Members, func(i, j int) bool {
		a, b := f.Members[i], f.Members[j]
		if a.Writer != b.Writer {
			return a.Writer < b.Writer
		}
		return a.Address < b.Address
	})
	r.hmu.Lock()
	r.facts[full] = f
	r.hmu.Unlock()
}

// tokensOf names the states a verdict renders, for the profile.
func tokensOf(v *verdict) string {
	if v == nil || v.origin == nil || v.origin.tip == nil || v.paired == nil {
		return ""
	}
	return v.origin.tip.Outpoint().String() + " " + v.paired.Outpoint().String()
}
