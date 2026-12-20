package render

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/miekg/dns"

	"github.com/lightwebinc/bcommon/binding"
	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/watch"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// Why a member, or one of its addresses, is not answered: the values of
// the reason label of bdns_render_members_refused.
const (
	RefusedNotGranted = "not-granted" // the writer is not one of the grant's keys, nor granted by its organization
	RefusedOrgUnread  = "org-unread"  // the grant's organization could not be read: no member is admitted through it
	RefusedNoHost     = "no-host"     // no live host record of the member's host
	RefusedAddress    = "address"     // the address is in a refused range
	RefusedChallenge  = "challenge"   // the local checker's challenge failed
	RefusedUnjudged   = "unjudged"    // not challenged yet, or the checker could not judge
	RefusedNoBinding  = "no-binding"  // the name has no _bweb binding to one site
	RefusedNoSite     = "no-site"     // the checker does not know the bound site
	RefusedNoChecker  = "no-checker"  // no local checker is configured
	RefusedDenied     = "denied"      // the refusal list names the bound site, or the name (site: or host:)
	RefusedNoTLS      = "no-tls-key"  // a signed front door's member whose host record lists no TLS key
)

// MemberRefusals are every value of the reason label.
var MemberRefusals = []string{RefusedNotGranted, RefusedOrgUnread, RefusedNoHost, RefusedAddress, RefusedChallenge, RefusedUnjudged, RefusedNoBinding, RefusedNoSite, RefusedNoChecker, RefusedDenied, RefusedNoTLS}

// rule is one member rule the origin answers: a name and its rule.
type rule struct {
	name zonerec.Name
	mr   *zonerec.MemberRule
}

// rulesOf takes the member rule leaves out of what an origin answers: they
// decide which members a name answers and are never written as records.
func rulesOf(answer []*zonerec.Leaf) (rest []*zonerec.Leaf, rules []rule) {
	for _, l := range answer {
		if l.Type != zonerec.TypeMemberRule {
			rest = append(rest, l)
			continue
		}
		mr, err := zonerec.DecodeMemberRule(l)
		if err != nil {
			continue // check C7 refused the state already
		}
		rules = append(rules, rule{name: l.Name, mr: mr})
	}
	return rest, rules
}

// written is what the renderer writes of what an origin answers under
// domain: the answer with its member rules taken out (spec section 4.1: a
// member rule is never written as a record, it decides which members its
// name answers), the rules, and of the rest the leaves that fit (Fit) and
// those left out.
func written(answer []*zonerec.Leaf, domain string) (rest []*zonerec.Leaf, rules []rule, kept []*zonerec.Leaf, skipped []Skipped) {
	rest, rules = rulesOf(answer)
	kept, skipped = Fit(withoutChildLeaves(rest), domain)
	return rest, rules, kept, skipped
}

// withoutChildLeaves is leaves less what C5 lets through at a cut in a
// signed origin for the child zone alone (spec section 8): each binding of
// a cut's name, _bweb.<cut> TXT (rule 7), and each cut's keys, a DNSKEY
// leaf at the cut's own name (rule 8). The parent zone never serves them
// and the signer never signs them there; the child zone reads them from
// rest.
func withoutChildLeaves(leaves []*zonerec.Leaf) []*zonerec.Leaf {
	cuts := map[string]bool{}
	for _, l := range leaves {
		if l.Type == zonerec.TypeNS && len(l.Name) > 0 {
			cuts[string(l.Name.KeyPrefix())] = true
		}
	}
	if len(cuts) == 0 {
		return leaves
	}
	out := make([]*zonerec.Leaf, 0, len(leaves))
	for _, l := range leaves {
		if l.IsCutBinding(1) && cuts[string(l.Name[1:].KeyPrefix())] {
			continue
		}
		if l.Type == zonerec.TypeDNSKEY && len(l.Name) > 0 && cuts[string(l.Name.KeyPrefix())] {
			continue
		}
		out = append(out, l)
	}
	return out
}

// Written is what the renderer writes of what an origin answers under
// domain, for a publisher that signs it (bdns sign): the leaves written
// as records, the names that carry a member rule, whose records the
// renderer makes at each pass, and the leaves left out. It is the
// renderer's own code, so the signer signs what a renderer writes.
func Written(answer []*zonerec.Leaf, domain string) (kept []*zonerec.Leaf, ruled []zonerec.Name, skipped []Skipped) {
	_, rules, kept, skipped := written(answer, domain)
	for _, r := range rules {
		ruled = append(ruled, r.name)
	}
	return kept, ruled, skipped
}

// binding is the site _bweb.<name> binds, spec section 11: false when the
// name has none, or its texts name no site or more than one.
func siteBinding(leaves []*zonerec.Leaf, name zonerec.Name) ([32]byte, bool) {
	want := append(zonerec.Name{zonerec.LabelBinding}, name...)
	var site [32]byte
	found := false
	for _, l := range leaves {
		if l.Type != zonerec.TypeTXT || !l.Name.Equal(want) {
			continue
		}
		for _, d := range l.Data {
			// The one form of bcommon's binding registry: v=bweb1 site=<64 hex>.
			bd, err := binding.Parse(txtString(d.Wire(nil)))
			if err != nil || bd.Label != "bweb" || bd.Version != 1 {
				continue
			}
			b, _ := hex.DecodeString(bd.Get("site"))
			id := [32]byte(b)
			if found && id != site {
				return [32]byte{}, false
			}
			site, found = id, true
		}
	}
	return site, found
}

// txtString joins a TXT record's character strings.
func txtString(wire []byte) string {
	var b strings.Builder
	for len(wire) > 0 {
		n := int(wire[0])
		if 1+n > len(wire) {
			return ""
		}
		b.Write(wire[1 : 1+n])
		wire = wire[1+n:]
	}
	return b.String()
}

// refusedRanges are the ranges the public-address rule refuses beyond
// what netip names itself: documentation, shared address space, the IETF
// protocol assignments, benchmarking, reserved IPv4, "this network", the
// 6to4 relay anycast, IPv4-compatible IPv6, the discard prefix, Teredo,
// 6to4, and the NAT64 prefixes, which map onto IPv4 addresses of any kind.
var refusedRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
		"2001:db8::/32", "2002::/16", "3fff::/20"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Public reports whether a member may name addr under the public-address
// rule: not loopback, private, link-local, multicast, documentation,
// unspecified or reserved, in either family, unless allow lists a range
// that holds it. allowed reports that the address passed by allow alone.
func Public(addr netip.Addr, allow []netip.Prefix) (ok, allowed bool) {
	addr = addr.Unmap()
	for _, p := range allow {
		if p.Contains(addr) {
			return true, true
		}
	}
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false, false
	}
	for _, p := range refusedRanges {
		if p.Contains(addr) {
			return false, false
		}
	}
	return true, false
}

// server is one address a name may answer, and how it is challenged.
type server struct {
	// member is the member's key: the writer of a member record (grant), or
	// an advertisement's host (advert). host is a grant member's host key.
	member, host []byte
	addr         netip.Addr
	// url is the server's origin: http://<address>:<port> for a grant
	// member, the advertisement's URL for an advert member.
	url     string
	hostRec *zonerec.Host
	// carrier is a grant member's member record's outpoint, for a
	// profile's explanation.
	carrier string
	// pins is a signed front door's server's TLS key hashes, its host
	// record's key 10, which the checker holds the key it presents to.
	pins [][32]byte
}

// pinKey names a server's pins: a change of them is a new verdict.
func (s *server) pinKey() string {
	var b strings.Builder
	for _, p := range s.pins {
		b.WriteString(hex.EncodeToString(p[:]))
	}
	return b.String()
}

func (s *server) key() string { return hex.EncodeToString(s.member) + "|" + s.addr.String() }

// healthKey names the server's verdict for a site: its URL and the address
// the checker dialed.
func (s *server) healthKey(site [32]byte) string {
	k := hex.EncodeToString(site[:]) + " " + s.url + " " + s.addr.String()
	if len(s.pins) > 0 {
		k += " tls " + s.pinKey()
	}
	return k
}

// health is the last verdict on one server for one site, and when the
// renderer received it.
type health struct {
	ok bool
	at time.Time
}

// advertSet is an advert name's servers as the checker last answered them.
type advertSet struct {
	servers []*server
	refused int // addresses the public-address rule refused
	urls    int // advertisements
	at      time.Time
}

// memberState is what the renderer keeps of a zone's members between
// passes: the last good set of each name, and the findings already acted on.
type memberState struct {
	good     map[string]*lastGood
	findings map[transaction.Outpoint]bool
	// recordsAt is when the zone's records were last read (or the first
	// pass, before any read).
	recordsAt time.Time
	// adverts are each advert name's servers, by name key.
	adverts map[string]*advertSet
}

type lastGood struct {
	keys map[string]bool
	at   time.Time
}

// records are a zone's live records, read from its two chains.
type records struct {
	members    []*zonerec.Kept
	hosts      map[string]*zonerec.Host // by host key
	findings   []*zonerec.Kept
	challenges []*zonerec.Kept
	bad        int
}

// readRecords reads the live members, host records, findings and challenges
// of the chains ids from the first host that answers each question, every
// record held to its writer's signature (chainread.ReadRecord). A host
// record counts only while a live member on its own chain names its host:
// a hosts question without a name answers a host record whose member has
// expired, and such a record is left out here.
func (r *Renderer) readRecords(ctx context.Context, ids ...[32]byte) (*records, error) {
	now := r.Now().Unix()
	out := &records{hosts: map[string]*zonerec.Host{}}
	for _, id := range ids {
		var named map[string]bool
		for _, kind := range []string{module.KindMembers, module.KindHosts, module.KindFindings, module.KindChallenges} {
			var kept []*zonerec.Kept
			var errs []error
			done := false
			for _, host := range r.cfg.Hosts {
				k, bad, err := chainread.Records(ctx, host, kind, id, now)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				kept, done = k, true
				out.bad += bad
				break
			}
			if !done {
				return nil, fmt.Errorf("the %s of chain %x: %w", kind, id, errors.Join(errs...))
			}
			switch kind {
			case module.KindMembers:
				out.members = append(out.members, kept...)
				named = map[string]bool{}
				for _, m := range kept {
					named[string(m.Names)] = true
				}
			case module.KindHosts:
				for _, k := range kept {
					h := k.Host
					if h == nil || !named[string(h.Host)] {
						continue
					}
					if have := out.hosts[string(h.Host)]; have == nil || have.Expiry < h.Expiry {
						out.hosts[string(h.Host)] = h
					}
				}
			case module.KindFindings:
				out.findings = append(out.findings, kept...)
			case module.KindChallenges:
				out.challenges = append(out.challenges, kept...)
			}
		}
	}
	return out, nil
}

// membersAt are the live members at name, one for each writer (the latest
// expiry when two chains carry one).
func (rs *records) membersAt(name zonerec.Name) []*zonerec.Kept {
	by := map[string]*zonerec.Kept{}
	for _, m := range rs.members {
		if m.Attached == nil || m.Attached.Kind != zonerec.KindMember || !m.Name().Equal(name) {
			continue
		}
		if have := by[string(m.Writer())]; have == nil || have.Expiry() < m.Expiry() {
			by[string(m.Writer())] = m
		}
	}
	out := make([]*zonerec.Kept, 0, len(by))
	for _, m := range by {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Writer(), out[j].Writer()) < 0 })
	return out
}

// nameOutcome is what one name with a member rule answers.
type nameOutcome struct {
	name     zonerec.Name
	grant    bool
	admitted int
	answered []*server
	refused  map[string]int
	fallback bool
	topics   int
	// signed is a name that is a cut of a signed origin: its members are
	// the child zone's, each must list a TLS key, and TLSA is written.
	signed bool
	// site is the site the name is bound to, when it is.
	site  [32]byte
	bound bool
	// hosts are a grant name's admitted members' host records: what the
	// certificate watcher allows for the name.
	hosts []*zonerec.Host
}

// memberPass is what the members phase made of one zone.
type memberPass struct {
	names   []*nameOutcome
	digest  string
	reason  string
	err     error
	skipped []Skipped
	bad     int
	// stale is a pass whose records could not be read past the bound: its
	// member names answer no member.
	stale bool
}

// members answers the names of a zone that carry a member rule: it reads
// the zone's records, holds each member to its name's rule and to the
// public-address rule, challenges every server that is due, and writes the
// addresses, CAA, HTTPS and _acme-challenge records of what passes
// (docs/render.md section 5). It changes nothing of the verdict but its
// zone's leaves and the member fields.
func (r *Renderer) members(ctx context.Context, z *zone, v *verdict) {
	if len(v.rules) == 0 {
		return
	}
	mp := &memberPass{}
	v.members = mp
	ids := [][32]byte{z.cfg.id}
	if v.set != nil && v.set.tip != nil {
		ids = append(ids, v.set.tip.St.ID())
	}
	now := r.Now()
	st := r.memberStateOf(z)
	if st.recordsAt.IsZero() {
		st.recordsAt = now // a start counts as a read: the files hold the last
	}
	recs, err := r.readRecords(ctx, ids...)
	if err != nil {
		// Admission is a function of the records: without them the zone stays
		// as it was last rendered, for at most last_good_seconds since they
		// were last read. Past that, its member names answer no member.
		bound := time.Duration(*r.cfg.Members.LastGoodSeconds) * time.Second
		if now.Sub(st.recordsAt) <= bound {
			mp.reason, mp.err = ReasonUnreachable, fmt.Errorf("the zone's members: %w", err)
			return
		}
		r.logOnce("records "+z.cfg.Domain, fmt.Sprintf("zone %s: its member records have not been read for %s, past last_good_seconds: its member names answer no member (%v)", z.cfg.Domain, now.Sub(st.recordsAt).Round(time.Second), firstLine(err)))
		recs, mp.stale = &records{hosts: map[string]*zonerec.Host{}}, true
	} else {
		st.recordsAt = now
		r.logOnce("records "+z.cfg.Domain, "")
	}
	mp.bad = recs.bad
	// Findings: each new one makes its host's servers due at once. One
	// whose challenge could not be judged is acted on again next pass.
	triggered := map[string]bool{}
	unjudged := map[string]bool{}
	for _, f := range recs.findings {
		if !st.findings[f.Outpoint] {
			triggered[string(f.Name().KeyPrefix())+"|"+string(f.Names)] = true
		}
	}
	defer func() {
		live := map[transaction.Outpoint]bool{}
		for _, f := range recs.findings {
			if !unjudged[string(f.Name().KeyPrefix())+"|"+string(f.Names)] {
				live[f.Outpoint] = true
			}
		}
		st.findings = live
	}()

	var drop []func(l *zonerec.Leaf) bool
	var add, childAdded []*zonerec.Leaf
	ttl := uint32(r.cfg.Members.TTLSeconds) //nolint:gosec // 1 to 60
	for _, ru := range v.rules {
		c := v.childAt(ru.name, z.cfg.Domain)
		o := &nameOutcome{name: ru.name, grant: ru.mr.Rule == zonerec.RuleGrant, refused: map[string]int{}, topics: 2, signed: c != nil}
		if !mp.stale {
			o = r.memberName(ctx, z.cfg.Domain, st, recs, v.answer, ru, c != nil, triggered, unjudged, now)
		}
		mp.names = append(mp.names, o)
		if r.admitOnly {
			r.keepFacts(z.cfg.Domain, o)
		}
		name := ru.name
		acme := append(zonerec.Name{"_acme-challenge"}, name...)
		leaves := r.memberLeaves(o, recs, ttl, now)
		if c != nil {
			// A signed zone: the name is a cut, its members the child zone's.
			fitted, skipped := addToChild(c, name, z.cfg.Domain, leaves)
			childAdded = append(childAdded, fitted...)
			mp.skipped = append(mp.skipped, skipped...)
			continue
		}
		drop = append(drop, func(l *zonerec.Leaf) bool {
			if !o.grant {
				return false
			}
			return l.Name.Equal(name) && (l.Type == zonerec.TypeCAA || l.Type == zonerec.TypeHTTPS) ||
				l.Name.Equal(acme) && l.Type == zonerec.TypeTXT
		})
		add = append(add, leaves...)
	}
	if r.watch != nil && !mp.stale {
		r.watch.SetPolicy(z.cfg.Domain, watchPolicy(z.cfg.Domain, mp.names))
	}
	kept := make([]*zonerec.Leaf, 0, len(v.zone.Leaves)+len(add))
	for _, l := range v.zone.Leaves {
		if !slices.ContainsFunc(drop, func(f func(*zonerec.Leaf) bool) bool { return f(l) }) {
			kept = append(kept, l)
		}
	}
	fitted, skipped := Fit(add, z.cfg.Domain)
	mp.skipped = append(mp.skipped, skipped...)
	kept = append(kept, fitted...)
	zonerec.SortLeaves(kept)
	v.zone.Leaves = kept
	h := sha256.New()
	for _, l := range append(fitted, childAdded...) {
		if b, err := l.Encode(); err == nil {
			h.Write(b)
		}
	}
	mp.digest = hex.EncodeToString(h.Sum(nil))
}

// memberStateOf is z's member state, made on first use. Only the zone's
// own worker uses it in a pass.
func (r *Renderer) memberStateOf(z *zone) *memberState {
	if z.mstate == nil {
		z.mstate = &memberState{good: map[string]*lastGood{}, findings: map[transaction.Outpoint]bool{}, adverts: map[string]*advertSet{}}
	}
	return z.mstate
}

// granted is "" when the grant admits writer: one of its keys, or, for a
// grant that names a borg organization, a writer the organization grants
// the name's permission now. Otherwise it is the refusal. A read of the
// organization that fails refuses: no member is answered through it.
func (r *Renderer) granted(ctx context.Context, domain string, ru rule, writer []byte) string {
	if ru.mr.Grants(writer) {
		return ""
	}
	if ru.mr.Origin == nil {
		return RefusedNotGranted
	}
	// One log key for each outcome at a name, not one for the name: two
	// writers with two outcomes would otherwise change the line every pass.
	at := domain + " " + ru.name.String()
	key := func(outcome string) string { return "org " + outcome + " " + at }
	perm, err := zonerec.Permission(domain, ru.name)
	if err != nil {
		r.logOnce(key("permission"), fmt.Sprintf("zone %s: %v", domain, err))
		return RefusedNotGranted
	}
	if r.Org == nil {
		r.logOnce(key("reader"), fmt.Sprintf("zone %s: %s grants through a borg organization, and no organization reader is configured (members.org, chain): only its listed keys are answered", domain, ru.name))
		return RefusedOrgUnread
	}
	ok, err := r.Org.Allows(ctx, ru.mr.Hall, ru.mr.Origin, writer, perm)
	if ok && errors.Is(err, ErrOrgStale) {
		r.logOnce(key("stale"), fmt.Sprintf("zone %s: %s: the organization [%s, %x] could not be read; writers it granted within last_good_seconds stay admitted: %v", domain, ru.name, ru.mr.Hall, ru.mr.Origin, firstLine(err)))
		return ""
	}
	if err != nil {
		r.logOnce(key("unread"), fmt.Sprintf("zone %s: %s: the organization [%s, %x] could not be read, so no member is admitted through it: %v", domain, ru.name, ru.mr.Hall, ru.mr.Origin, firstLine(err)))
		return RefusedOrgUnread
	}
	r.logOnce(key("stale"), "")
	r.logOnce(key("unread"), "")
	if !ok {
		return RefusedNotGranted
	}
	return ""
}

// memberName decides one name: its servers by its rule and the public-address rule, each
// judged by the local checker when due, the answered set, and the last
// good set when every admitted server fails.
func (r *Renderer) memberName(ctx context.Context, domain string, st *memberState, recs *records, answer []*zonerec.Leaf, ru rule, signed bool, triggered, unjudged map[string]bool, now time.Time) *nameOutcome {
	o := &nameOutcome{name: ru.name, grant: ru.mr.Rule == zonerec.RuleGrant, refused: map[string]int{}, topics: 2, signed: signed}
	cfg := &r.cfg.Members
	site, ok := siteBinding(answer, ru.name)
	o.site, o.bound = site, ok
	members := recs.membersAt(ru.name)
	if !ok {
		o.refused[RefusedNoBinding] += max(len(members), 1)
		return o
	}
	// The operator's refusal list: a name bound to a refused site, or a
	// refused front-door name, answers no member (and no CAA issuer, HTTPS
	// or challenge text, which follow the answered members).
	full := strings.TrimSuffix(strings.ToLower(domain), ".")
	if len(ru.name) > 0 {
		full = strings.Join(ru.name, ".") + "." + full
	}
	if r.refuse.Has("site", hex.EncodeToString(site[:])) || r.refuse.Has("host", full) {
		o.refused[RefusedDenied] += max(len(members), 1)
		return o
	}
	if r.checker == nil && (!r.admitOnly || !o.grant) {
		o.refused[RefusedNoChecker] += max(len(members), 1)
		return o
	}
	ttl := time.Duration(cfg.TTLSeconds) * time.Second
	nk := string(ru.name.KeyPrefix())
	var servers []*server
	if o.grant {
		for _, m := range members {
			// The host record first: it is read from memory, and a grant
			// through an organization costs a read of it, which a member
			// with no host could otherwise make at no cost of its own.
			h := recs.hosts[string(m.Names)]
			if h == nil {
				o.refused[RefusedNoHost]++
				continue
			}
			// At a signed front door a TLS key is part of admission (spec
			// section 10): a client that checks the rendered TLSA fails
			// against a member that lists none, so it is not answered.
			if signed && len(h.TLS) == 0 {
				o.refused[RefusedNoTLS]++
				continue
			}
			if why := r.granted(ctx, domain, ru, m.Writer()); why != "" {
				o.refused[why]++
				continue
			}
			o.admitted++
			o.hosts = append(o.hosts, h)
			// An IPv4-mapped address is its IPv4 address: one server, asked
			// about and written as IPv4.
			mine := map[netip.Addr]bool{}
			for _, a := range h.Addresses {
				addr, _ := netip.AddrFromSlice(a)
				addr = addr.Unmap()
				if mine[addr] {
					continue
				}
				mine[addr] = true
				if pub, _ := Public(addr, cfg.allow); !pub {
					o.refused[RefusedAddress]++
					continue
				}
				var pins [][32]byte
				if signed {
					pins = h.TLS
				}
				servers = append(servers, &server{member: m.Writer(), host: m.Names, addr: addr, hostRec: h, pins: pins, carrier: m.Outpoint.String(),
					url: "http://" + netip.AddrPortFrom(addr, uint16(cfg.ChallengePort)).String()}) //nolint:gosec // 1 to 65535
			}
		}
		if r.admitOnly {
			// The profile (docs/profile.md): what the records admit,
			// before local health. Nothing is challenged.
			o.answered = servers
			return o
		}
		// Ask for every server that is due: never judged, judged a lifetime
		// ago, or named by a new finding, which asks for a fresh challenge.
		// With fresh_recheck, a verdict is due at half a lifetime and asked
		// for fresh: the checker's cache (up to 60 s) then adds nothing, and
		// a removed server is answered half a lifetime at most past a pass.
		// A server is asked fresh for staleness at most once a half lifetime
		// (an address the checker keeps leaving unjudged is stale at every
		// pass), and freshness is each address's own: a fresh and a plain
		// request are sent apart.
		trigger := func(sv *server) string { return nk + "|" + string(sv.host) }
		after, recheck := ttl, cfg.FreshRecheck == nil || *cfg.FreshRecheck
		if recheck {
			after = ttl / 2
		}
		var due []*server
		freshAddr := map[netip.Addr]bool{}
		for _, sv := range servers {
			h, seen := r.healthOf(sv.healthKey(site))
			stale := seen && now.Sub(h.at) >= after
			if !seen || stale || triggered[trigger(sv)] {
				due = append(due, sv)
				if triggered[trigger(sv)] || (recheck && stale && r.freshDue(sv.healthKey(site), now, after)) {
					freshAddr[sv.addr] = true
				}
			}
		}
		var batches [2][]*server // plain, fresh
		for _, sv := range due {
			if freshAddr[sv.addr] {
				batches[1] = append(batches[1], sv)
				r.setFreshAt(sv.healthKey(site), now)
			} else {
				batches[0] = append(batches[0], sv)
			}
		}
		noSite := false
		// A signed front door's servers are asked one host's pins and port
		// at a time: the checker holds every address of a question to them.
		var asks []ask
		for i, batch := range batches {
			byPins := map[string]int{}
			for _, sv := range batch {
				k := ""
				if len(sv.pins) > 0 {
					k = sv.pinKey() + " " + strconv.Itoa(int(sv.hostRec.Port))
				}
				j, ok := byPins[k]
				if !ok {
					j = len(asks)
					byPins[k] = j
					asks = append(asks, ask{fresh: i == 1})
				}
				asks[j].servers = append(asks[j].servers, sv)
			}
		}
		for _, q := range asks {
			batch := q.servers
			var addrs []netip.Addr
			seen := map[netip.Addr]bool{}
			for _, sv := range batch {
				if !seen[sv.addr] {
					seen[sv.addr] = true
					addrs = append(addrs, sv.addr)
				}
			}
			var pin *tlsCheck
			if len(batch[0].pins) > 0 {
				pin = &tlsCheck{port: int(batch[0].hostRec.Port), pins: batch[0].pins, established: map[netip.Addr]bool{}}
				// The last good set holds servers answered at the name,
				// signed or not: each must now show a listed key.
				if g := st.good[nk]; g != nil {
					for _, sv := range batch {
						if g.keys[sv.key()] {
							pin.established[sv.addr] = true
						}
					}
				}
			}
			start := time.Now()
			a, err := r.checker.check(ctx, site, full, addrs, cfg.ChallengePort, q.fresh, pin)
			pin.hold(a)
			// A verdict is matched by its parsed address, never by its text.
			got := r.judged(domain, site, a, err, time.Since(start), batch, func(v Verdict) (verdictKey, bool) {
				addr, perr := netip.ParseAddr(v.Address)
				return verdictKey{addr: addr.Unmap()}, perr == nil && v.Port == cfg.ChallengePort
			}, func(sv *server) verdictKey { return verdictKey{addr: sv.addr} })
			if errors.Is(err, ErrUnknownSite) && !noSite {
				noSite = true
				o.refused[RefusedNoSite] += max(o.admitted, 1)
			}
			for _, sv := range batch {
				if triggered[trigger(sv)] && !got[sv] {
					unjudged[trigger(sv)] = true
				}
			}
		}
	} else {
		// The advertisements are the checker's to read and challenge, one
		// verdict for each advertisement and address; the public-address rule is applied here.
		fresh := false
		for k := range triggered {
			if strings.HasPrefix(k, nk+"|") {
				fresh = true
			}
		}
		set := st.adverts[nk]
		if set == nil || now.Sub(set.at) >= ttl || fresh {
			start := time.Now()
			a, err := r.checker.advertised(ctx, site, fresh)
			next := &advertSet{at: now}
			urls := map[string]bool{}
			if err == nil {
				// One server for each advertised URL and address, the address
				// unmapped: the checker may list one twice.
				seen := map[verdictKey]bool{}
				for _, v := range a.Servers {
					addr, perr := netip.ParseAddr(v.Address)
					if perr != nil {
						continue
					}
					urls[v.URL] = true
					k := verdictKey{url: v.URL, addr: addr.Unmap()}
					if seen[k] {
						continue
					}
					seen[k] = true
					if pub, _ := Public(k.addr, cfg.allow); !pub {
						next.refused++
						continue
					}
					next.servers = append(next.servers, &server{member: []byte(v.URL), addr: k.addr, url: v.URL})
				}
				next.urls = len(urls)
				st.adverts[nk] = next
			}
			got := r.judged(domain, site, a, err, time.Since(start), next.servers, func(v Verdict) (verdictKey, bool) {
				addr, perr := netip.ParseAddr(v.Address)
				return verdictKey{url: v.URL, addr: addr.Unmap()}, perr == nil
			}, func(sv *server) verdictKey { return verdictKey{url: sv.url, addr: sv.addr} })
			if errors.Is(err, ErrUnknownSite) {
				o.refused[RefusedNoSite]++
				delete(st.adverts, nk)
			}
			if fresh && (err != nil || len(got) < len(next.servers)) {
				for k := range triggered {
					if strings.HasPrefix(k, nk+"|") {
						unjudged[k] = true
					}
				}
			}
		}
		if set := st.adverts[nk]; set != nil {
			servers, o.admitted = set.servers, set.urls
			o.refused[RefusedAddress] += set.refused
		}
	}
	if r.admitOnly {
		// An advert name's profile: every advertised server the
		// public-address rule lets through, whatever its verdict.
		o.answered = servers
		return o
	}
	var answered []*server
	for _, sv := range servers {
		h, seen := r.healthOf(sv.healthKey(site))
		switch {
		case seen && h.ok && now.Sub(h.at) < 3*ttl:
			answered = append(answered, sv)
		case seen && !h.ok:
			o.refused[RefusedChallenge]++
		default:
			o.refused[RefusedUnjudged]++
		}
	}
	if len(answered) > 0 {
		g := &lastGood{keys: map[string]bool{}, at: now}
		for _, sv := range answered {
			g.keys[sv.key()] = true
		}
		st.good[nk] = g
	} else if g := st.good[nk]; g != nil && len(servers) > 0 && now.Sub(g.at) <= time.Duration(*cfg.LastGoodSeconds)*time.Second {
		// Every admitted server fails: the last good set, never an address
		// the rule does not admit now. Only servers still offered by a
		// member the rule admits, at an address the public-address rule lets through, are in it.
		for _, sv := range servers {
			if g.keys[sv.key()] {
				answered = append(answered, sv)
			}
		}
		o.fallback = len(answered) > 0
	}
	o.answered = answered
	return o
}

// verdictKey names what one verdict is about: the parsed, unmapped address
// the checker dialed, and for an advert name the advertised URL.
type verdictKey struct {
	url  string
	addr netip.Addr
}

// judged records what the checker answered about servers: each server's
// verdict, found by key, stamped when its answer arrived. A server the
// checker could not judge (a whole 503, an entry marked unjudged, or no
// entry) keeps its last verdict: it is not blamed for it. Two verdicts on
// one key that disagree fail closed: the server fails. It returns the
// servers that received a verdict.
func (r *Renderer) judged(domain string, site [32]byte, a *CheckAnswer, err error, took time.Duration, servers []*server,
	key func(Verdict) (verdictKey, bool), keyOf func(*server) verdictKey) map[*server]bool {
	got := map[*server]bool{}
	if err != nil {
		r.Metrics.challenge(domain, "error", took)
		r.logOnce("checker "+hex.EncodeToString(site[:]), fmt.Sprintf("site %x: the checker: %v", site, err))
	} else {
		r.logOnce("checker "+hex.EncodeToString(site[:]), "")
	}
	if a == nil {
		return got
	}
	type entry struct {
		v        Verdict
		conflict bool
	}
	by := map[verdictKey]*entry{}
	for _, v := range a.Servers {
		k, ok := key(v)
		if !ok {
			continue
		}
		if e := by[k]; e != nil {
			e.conflict = e.conflict || e.v.Pass != v.Pass || e.v.Unjudged != v.Unjudged
			if v.received.After(e.v.received) {
				e.v.received = v.received
			}
			continue
		}
		by[k] = &entry{v: v}
	}
	for _, sv := range servers {
		e := by[keyOf(sv)]
		if e == nil {
			continue
		}
		v, hk := e.v, sv.healthKey(site)
		at := v.received
		if at.IsZero() {
			at = r.Now()
		}
		var line string
		switch {
		case e.conflict:
			r.Metrics.challenge(domain, "failed", took)
			r.setHealth(hk, health{ok: false, at: at})
			got[sv] = true
			line = fmt.Sprintf("site %x: %q at %s FAILED the challenge: the checker gave verdicts that disagree", site, sv.url, sv.addr)
		case v.Unjudged:
			r.Metrics.challenge(domain, "error", took)
			line = fmt.Sprintf("site %x: %q at %s could not be judged: %q", site, sv.url, sv.addr, v.Reason)
		default:
			result := "failed"
			if v.Pass {
				result = "passed"
			}
			r.Metrics.challenge(domain, result, took)
			r.setHealth(hk, health{ok: v.Pass, at: at})
			got[sv] = true
			line = fmt.Sprintf("site %x: %q at %s passed the challenge", site, sv.url, sv.addr)
			if !v.Pass {
				line = fmt.Sprintf("site %x: %q at %s FAILED the challenge (%d of %d samples passed): %q", site, sv.url, sv.addr, v.Passed, v.Samples, v.Reason)
			}
		}
		r.logOnce("challenge "+hk, line)
	}
	return got
}

// healthOf is a server's last verdict for a site.
func (r *Renderer) healthOf(key string) (health, bool) {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	h, ok := r.health[key]
	return h, ok
}

func (r *Renderer) setHealth(key string, h health) {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	r.health[key] = h
}

// freshDue reports whether a server was last asked about fresh at least
// after ago, or never.
func (r *Renderer) freshDue(key string, now time.Time, after time.Duration) bool {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	at, ok := r.freshAt[key]
	return !ok || now.Sub(at) >= after
}

func (r *Renderer) setFreshAt(key string, at time.Time) {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	if r.freshAt == nil {
		r.freshAt = map[string]time.Time{}
	}
	r.freshAt[key] = at
}

// logOnce logs a line for a key only when it changed; an empty line logs
// nothing and lets the next line for the key through.
func (r *Renderer) logOnce(key, line string) {
	r.hmu.Lock()
	same := r.logged[key] == line
	r.logged[key] = line
	r.hmu.Unlock()
	if !same && line != "" {
		r.logf("%s", line)
	}
}

// memberLeaves are the records a name with a member rule answers: A and
// AAAA from its answered servers; for a grant name also CAA from their
// host records (or one that forbids issuance), HTTPS from their ports and
// protocols, and _acme-challenge texts of the members answered. Each is
// built from the DNS library's records, never from text a writer chose,
// so no value can become another field or record.
func (r *Renderer) memberLeaves(o *nameOutcome, recs *records, ttl uint32, now time.Time) []*zonerec.Leaf {
	var out []*zonerec.Leaf
	leaf := func(name zonerec.Name, rrs []dns.RR) error {
		if len(rrs) == 0 {
			return nil
		}
		l, err := present.RecordSet(name, ttl, rrs)
		if err != nil {
			r.logf("%s %s: %v", name, present.TypeName(rrs[0].Header().Rrtype), err)
			return err
		}
		out = append(out, l)
		return nil
	}
	hdr := func(t uint16) dns.RR_Header { return dns.RR_Header{Rrtype: t, Class: dns.ClassINET} }
	var as, aaaas []dns.RR
	for _, sv := range o.answered {
		if sv.addr.Is4() {
			as = append(as, &dns.A{Hdr: hdr(dns.TypeA), A: sv.addr.AsSlice()})
		} else {
			aaaas = append(aaaas, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: sv.addr.AsSlice()})
		}
	}
	_ = leaf(o.name, as)
	_ = leaf(o.name, aaaas)
	if !o.grant {
		return out
	}
	// The members answered, and their host records.
	answered := map[string]bool{}
	hosts := map[string]*zonerec.Host{}
	for _, sv := range o.answered {
		answered[string(sv.member)] = true
		hosts[string(sv.host)] = sv.hostRec
	}
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	forbid := []dns.RR{&dns.CAA{Hdr: hdr(dns.TypeCAA), Tag: "issue", Value: ";"}}
	var caa []dns.RR
	for _, k := range keys {
		h := hosts[k]
		if h.CA == "" {
			continue
		}
		v := h.CA
		if h.Account != "" {
			v += "; accounturi=" + h.Account
		}
		if len(h.Methods) > 0 {
			v += "; validationmethods=" + strings.Join(h.Methods, ",")
		}
		caa = append(caa, &dns.CAA{Hdr: hdr(dns.TypeCAA), Tag: "issue", Value: v})
	}
	if len(caa) == 0 {
		caa = forbid
	}
	// A name with members never goes without CAA: whatever fails to build
	// forbids issuance instead.
	if leaf(o.name, caa) != nil {
		_ = leaf(o.name, forbid)
	}
	// HTTPS: one record for each port and protocols, with the addresses of
	// the servers that offer them as hints.
	type group struct {
		port   uint16
		protos []string
		v4, v6 []net.IP
	}
	groups := map[string]*group{}
	var order []string
	for _, sv := range o.answered {
		h := sv.hostRec
		k := strconv.Itoa(int(h.Port)) + " " + strings.Join(h.Protocols, "\x00")
		g := groups[k]
		if g == nil {
			g = &group{port: h.Port, protos: h.Protocols}
			groups[k] = g
			order = append(order, k)
		}
		if sv.addr.Is4() {
			g.v4 = append(g.v4, sv.addr.AsSlice())
		} else {
			g.v6 = append(g.v6, sv.addr.AsSlice())
		}
	}
	var https []dns.RR
	for _, k := range order {
		g := groups[k]
		var kv []dns.SVCBKeyValue
		if len(g.protos) > 0 {
			kv = append(kv, &dns.SVCBAlpn{Alpn: append([]string(nil), g.protos...)})
		}
		if g.port != 443 {
			kv = append(kv, &dns.SVCBPort{Port: g.port})
		}
		if len(g.v4) > 0 {
			kv = append(kv, &dns.SVCBIPv4Hint{Hint: g.v4})
		}
		if len(g.v6) > 0 {
			kv = append(kv, &dns.SVCBIPv6Hint{Hint: g.v6})
		}
		https = append(https, &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(dns.TypeHTTPS), Priority: 1, Target: ".", Value: kv}})
	}
	_ = leaf(o.name, https)
	// TLSA at a signed front door (spec section 11): 3 1 1, one for each
	// TLS key hash of each answered member's host record, at the host
	// record's port. A child zone is signed, so DANE clients can read it.
	if o.signed {
		ports := map[uint16]map[[32]byte]bool{}
		var portOrder []int
		for _, sv := range o.answered {
			p := sv.hostRec.Port
			if ports[p] == nil {
				ports[p] = map[[32]byte]bool{}
				portOrder = append(portOrder, int(p))
			}
			for _, k := range sv.hostRec.TLS {
				ports[p][k] = true
			}
		}
		sort.Ints(portOrder)
		for _, p := range portOrder {
			var hashes []string
			for k := range ports[uint16(p)] { //nolint:gosec // a port, 1 to 65535
				hashes = append(hashes, hex.EncodeToString(k[:]))
			}
			sort.Strings(hashes)
			var tlsa []dns.RR
			for _, h := range hashes {
				tlsa = append(tlsa, &dns.TLSA{Hdr: hdr(dns.TypeTLSA), Usage: 3, Selector: 1, MatchingType: 1, Certificate: h})
			}
			_ = leaf(append(zonerec.Name{"_" + strconv.Itoa(p), "_tcp"}, o.name...), tlsa)
		}
	}
	// _acme-challenge: the live texts of members answered at the name.
	var texts []dns.RR
	for _, c := range recs.challenges {
		if c.Attached == nil || !c.Name().Equal(o.name) || !answered[string(c.Writer())] || !c.Live(now.Unix()) {
			continue
		}
		ch, err := zonerec.DecodeChallenge(c.Attached.Body)
		if err != nil {
			continue
		}
		for _, tx := range ch.Texts {
			texts = append(texts, &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: []string{tx}})
		}
	}
	_ = leaf(append(zonerec.Name{"_acme-challenge"}, o.name...), texts)
	return out
}

func dedupe(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return slices.Compact(out)
}

// reportMembers sets the members' metrics of a pass and logs each change of
// what a name answers.
func (r *Renderer) reportMembers(domain string, mp *memberPass) {
	r.Metrics.badRecords(domain, mp.bad)
	for _, o := range mp.names {
		members := map[string]bool{}
		var addrs []string
		for _, sv := range o.answered {
			members[string(sv.member)] = true
			addrs = append(addrs, sv.addr.String())
		}
		r.Metrics.name(domain, o, len(members))
		var why []string
		for _, k := range MemberRefusals {
			if n := o.refused[k]; n > 0 {
				why = append(why, fmt.Sprintf("%s %d", k, n))
			}
		}
		line := fmt.Sprintf("zone %s: %s answers %d member(s) at [%s]", domain, o.name, len(members), strings.Join(dedupe(addrs), " "))
		if o.fallback {
			line += ", its last good set: every admitted server fails"
		}
		if len(why) > 0 {
			line += "; not answered: " + strings.Join(why, ", ")
		}
		r.logOnce("name "+domain+" "+o.name.String(), line)
	}
	for _, k := range mp.skipped {
		r.logOnce("skip "+domain+" "+k.Leaf.Name.String()+" "+present.TypeName(k.Leaf.Type), fmt.Sprintf("zone %s: left out %s %s: %s", domain, k.Leaf.Name, present.TypeName(k.Leaf.Type), k.Why))
	}
}

// pruneHealth forgets verdicts no pass has used for an hour past the
// longest they can count.
func (r *Renderer) pruneHealth() {
	ttl := time.Duration(r.cfg.Members.TTLSeconds) * time.Second
	old := r.Now().Add(-3*ttl - time.Hour)
	r.hmu.Lock()
	defer r.hmu.Unlock()
	for k, h := range r.health {
		if h.at.Before(old) {
			delete(r.health, k)
		}
	}
	for k, at := range r.freshAt {
		if at.Before(old) {
			delete(r.freshAt, k)
		}
	}
	if len(r.logged) > 1<<16 {
		clear(r.logged)
	}
}

// watchPolicy is what admission allows for each grant name of a zone: the
// TLS keys and authorities of its admitted members' host records. A name
// that admits no member allows no key and no authority, as its CAA
// forbids issuance.
func watchPolicy(domain string, names []*nameOutcome) watch.Policy {
	p := watch.Policy{}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	for _, o := range names {
		if !o.grant {
			continue
		}
		full := domain
		if len(o.name) > 0 {
			full = strings.ToLower(strings.Join(o.name, ".")) + "." + domain
		}
		a := watch.Allowed{Keys: map[[32]byte]bool{}, CAs: map[string]bool{}}
		for _, h := range o.hosts {
			for _, k := range h.TLS {
				a.Keys[k] = true
			}
			if h.CA != "" {
				a.CAs[h.CA] = true
			}
		}
		p[full] = a
	}
	return p
}
