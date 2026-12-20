// Package profile computes a name's profile (docs/profile.md): everything a
// reader should observe at the name for a state of its chains, as one
// canonical document, a pure function of public records and the local
// checker's answer to /v1/observe. bdns plan, probe and explain read it.
package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/lightwebinc/bcommon/binding"
	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

// Version is the profile's encoding version, its "v".
const Version = 1

// Profile is a name's profile. Its encoding (Encode) is canonical: the
// fields in this order, every list sorted, maps with sorted keys, no
// insignificant space, no HTML escaping.
type Profile struct {
	V        int       `json:"v"`
	Name     string    `json:"name"`
	Zone     string    `json:"zone"`
	State    string    `json:"state"`
	DNS      []RRSet   `json:"dns"`
	TLS      *TLS      `json:"tls,omitempty"`
	HTTP     *HTTP     `json:"http,omitempty"`
	Manifest *Manifest `json:"manifest,omitempty"`
}

// RRSet is one record set at the name or one of its "_" names: the owner
// in full (lower case, no final dot), the type's mnemonic, the TTL, and the
// records' data in presentation form, sorted.
type RRSet struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	TTL  uint32   `json:"ttl"`
	Data []string `json:"data"`
}

// TLS is what a reader may see in a TLS handshake at a member name: the
// admitted servers with their host records' TLS key hashes and ports, the
// authorities the host records name (CAA issue values), and the
// protocols.
type TLS struct {
	Signed    bool     `json:"signed"`
	Servers   []Server `json:"servers"`
	Issuers   []string `json:"issuers"`
	Protocols []string `json:"protocols"`
}

// Server is one admitted server.
type Server struct {
	Address string   `json:"address"`
	Port    uint16   `json:"port"`
	Host    string   `json:"host"`
	Writer  string   `json:"writer"`
	SHA256  []string `json:"sha256"`
}

// HTTP is the checker's /v1/observe answer, as the profile holds it: the
// site, the site token read, and each path's expected answer; the
// manifest object as its SHA-256.
type HTTP struct {
	Site           string `json:"site"`
	State          string `json:"state"`
	URLs           []URL  `json:"urls"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// URL is one path's expected answer.
type URL struct {
	Path     string            `json:"path"`
	Status   int               `json:"status"`
	ETag     string            `json:"etag"`
	Headers  map[string]string `json:"headers"`
	Location string            `json:"location"`
}

// Manifest is the metanet object the publisher's tool writes into
// /manifest.json from the bindings at the name (bcommon docs/bindings.md).
type Manifest struct {
	Overlays map[string]string `json:"overlays,omitempty"`
	Trust    *Trust            `json:"trust,omitempty"`
}

// Trust is BRC-68's metanet.trust.
type Trust struct {
	Name      string `json:"name"`
	Note      string `json:"note"`
	Icon      string `json:"icon,omitempty"`
	PublicKey string `json:"publicKey"`
}

// Encode is the canonical encoding.
func (p *Profile) Encode() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// Digest is the SHA-256 of the canonical encoding, hex.
func (p *Profile) Digest() (string, error) {
	raw, err := p.Encode()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

// DNSDigest is the SHA-256 of the canonical encoding of the DNS part
// alone: what a render receipt will name (derived configuration section
// 9), the same for every honest renderer of the state.
func (p *Profile) DNSDigest() (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p.DNS); err != nil {
		return "", err
	}
	h := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return hex.EncodeToString(h[:]), nil
}

// ErrNotProfiled is a name under no zone the profiler rendered.
var ErrNotProfiled = errors.New("profile: the name is under no zone that was rendered")

// zoneOf is the most specific zone (a child zone first) holding name.
func zoneOf(p *render.Profiled, name string) *render.Zone {
	var best *render.Zone
	for d, z := range p.Zones {
		if (name == d || strings.HasSuffix(name, "."+d)) && (best == nil || len(d) > len(best.Domain)) {
			best = z
		}
	}
	return best
}

// configured is the configured zone over domain d (a child's parent).
func configured(p *render.Profiled, d string) string {
	best := ""
	for c := range p.States {
		if (d == c || strings.HasSuffix(d, "."+c)) && len(c) > len(best) {
			best = c
		}
	}
	return best
}

// relative is name's labels under domain, and whether it is under it.
func relative(name, domain string) (zonerec.Name, bool) {
	if name == domain {
		return zonerec.Name{}, true
	}
	if !strings.HasSuffix(name, "."+domain) {
		return nil, false
	}
	return zonerec.Name(strings.Split(strings.TrimSuffix(name, "."+domain), ".")), true
}

// at reports whether a leaf's name is rel or an "_" name above it: rel
// with one or more labels starting "_" put first.
func at(n, rel zonerec.Name) bool {
	k := len(n) - len(rel)
	if k < 0 || !n[k:].Equal(rel) {
		return false
	}
	for _, l := range n[:k] {
		if !strings.HasPrefix(l, "_") {
			return false
		}
	}
	return true
}

// Compute is name's profile from a profiler's pass and, for a name bound
// to a site, the checker's observe answer (nil leaves the HTTP part out).
// name is in full, lower case, with no final dot.
func Compute(p *render.Profiled, name string, obs *render.Observed) (*Profile, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	z := zoneOf(p, name)
	if z == nil {
		return nil, ErrNotProfiled
	}
	rel, _ := relative(name, z.Domain)
	out := &Profile{V: Version, Name: name, Zone: z.Domain, State: p.States[configured(p, z.Domain)], DNS: []RRSet{}}
	var bindings []*binding.Binding
	for _, l := range z.Leaves {
		if !at(l.Name, rel) {
			continue
		}
		rrs, err := present.RRs(l, z.Domain)
		if err != nil {
			continue // render.Fit leaves such a leaf out too
		}
		set := RRSet{Name: strings.TrimSuffix(strings.ToLower(rrs[0].Header().Name), "."), Type: present.TypeName(l.Type), TTL: l.TTL}
		for _, rr := range rrs {
			text := strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
			set.Data = append(set.Data, text)
			if t, ok := rr.(*dns.TXT); ok && len(l.Name) > len(rel) {
				if b, err := binding.Parse(strings.Join(t.Txt, "")); err == nil {
					bindings = append(bindings, b)
				}
			}
		}
		sort.Strings(set.Data)
		out.DNS = append(out.DNS, set)
	}
	sort.Slice(out.DNS, func(i, j int) bool {
		a, b := out.DNS[i], out.DNS[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Type < b.Type
	})
	if f := p.Facts[name]; f != nil {
		out.TLS = tlsPart(f)
	}
	if m := ManifestOf(bindings); m != nil {
		out.Manifest = m
	}
	if obs != nil {
		h, err := httpPart(obs)
		if err != nil {
			return nil, err
		}
		out.HTTP = h
	}
	return out, nil
}

func tlsPart(f *render.MemberFacts) *TLS {
	t := &TLS{Signed: f.Signed, Servers: []Server{}, Issuers: []string{}, Protocols: []string{}}
	issuers, protos := map[string]bool{}, map[string]bool{}
	for _, m := range f.Members {
		s := Server{Address: m.Address, Port: m.Port, Host: m.Host, Writer: m.Writer, SHA256: append([]string{}, m.TLS...)}
		t.Servers = append(t.Servers, s)
		if m.CA != "" {
			v := m.CA
			if m.Account != "" {
				v += "; accounturi=" + m.Account
			}
			if len(m.Methods) > 0 {
				v += "; validationmethods=" + strings.Join(m.Methods, ",")
			}
			issuers[v] = true
		}
		for _, p := range m.Protocols {
			protos[p] = true
		}
	}
	for v := range issuers {
		t.Issuers = append(t.Issuers, v)
	}
	for v := range protos {
		t.Protocols = append(t.Protocols, v)
	}
	sort.Strings(t.Issuers)
	sort.Strings(t.Protocols)
	sort.Slice(t.Servers, func(i, j int) bool {
		a, b := t.Servers[i], t.Servers[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.Writer < b.Writer
	})
	return t
}

func httpPart(o *render.Observed) (*HTTP, error) {
	h := &HTTP{Site: o.Site, State: o.State, URLs: []URL{}}
	for _, u := range o.URLs {
		hd := map[string]string{}
		for k, v := range u.Headers {
			hd[strings.ToLower(k)] = v
		}
		h.URLs = append(h.URLs, URL{Path: u.Path, Status: u.Status, ETag: u.ETag, Headers: hd, Location: u.Location})
	}
	sort.Slice(h.URLs, func(i, j int) bool { return h.URLs[i].Path < h.URLs[j].Path })
	if o.Manifest != "" {
		raw, err := base64.StdEncoding.DecodeString(o.Manifest)
		if err != nil {
			return nil, fmt.Errorf("the checker's manifest is not base64: %w", err)
		}
		sum := sha256.Sum256(raw)
		h.ManifestSHA256 = hex.EncodeToString(sum[:])
	}
	return h, nil
}

// ManifestOf is the metanet object the bindings call for, nil for none.
func ManifestOf(bs []*binding.Binding) *Manifest {
	m := &Manifest{}
	for _, b := range bs {
		switch b.Label {
		case "overlay":
			if m.Overlays == nil {
				m.Overlays = map[string]string{}
			}
			m.Overlays[b.Get("service")] = b.Get("url")
		case "trust":
			m.Trust = &Trust{Name: b.Get("name"), Note: b.Get("note"), Icon: b.Get("icon"), PublicKey: b.Get("key")}
		}
	}
	if m.Overlays == nil && m.Trust == nil {
		return nil
	}
	return m
}

// CheckManifest holds a stored /manifest.json to the bindings' metanet
// object: its overlays and trust equal the bindings' (other members of the
// document are the publisher's own and are not read). It returns the
// differences, none when it agrees.
func CheckManifest(want *Manifest, raw []byte) []string {
	if want == nil {
		return nil
	}
	var doc struct {
		Metanet struct {
			Overlays map[string]string `json:"overlays"`
			Trust    *Trust            `json:"trust"`
		} `json:"metanet"`
	}
	if len(raw) == 0 {
		return []string{"no /manifest.json, and the bindings call for one"}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return []string{"/manifest.json is not JSON: " + err.Error()}
	}
	var diffs []string
	keys := map[string]bool{}
	for k := range want.Overlays {
		keys[k] = true
	}
	for k := range doc.Metanet.Overlays {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		if a, b := want.Overlays[k], doc.Metanet.Overlays[k]; a != b {
			diffs = append(diffs, fmt.Sprintf("metanet.overlays.%s: the bindings say %s, the manifest %s", k, strconv.Quote(a), strconv.Quote(b)))
		}
	}
	switch {
	case want.Trust == nil && doc.Metanet.Trust != nil:
		diffs = append(diffs, "metanet.trust: in the manifest, and no _trust binding")
	case want.Trust != nil && (doc.Metanet.Trust == nil || *doc.Metanet.Trust != *want.Trust):
		diffs = append(diffs, "metanet.trust: not the _trust binding's")
	}
	return diffs
}
