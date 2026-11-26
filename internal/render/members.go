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
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bstore/storerec"
	"github.com/lightwebinc/bweb/challenge"
	"github.com/lightwebinc/bweb/siterec"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// Why a member, or one of its addresses, is not answered: the values of
// the reason label of bdns_render_members_refused.
const (
	RefusedNotGranted = "not-granted" // the writer is not one of the grant's keys
	RefusedNoHost     = "no-host"     // no live host record of the member's host
	RefusedAddress    = "address"     // the address is in a refused range (B6)
	RefusedChallenge  = "challenge"   // the renderer's own challenge failed
	RefusedUnjudged   = "unjudged"    // not challenged yet, or the challenge could not be judged
	RefusedNoBinding  = "no-binding"  // the name has no _bweb binding to one site
	RefusedNoSite     = "no-site"     // the bound site's record could not be read
	RefusedNoStore    = "no-store"    // no reference store is configured
)

// MemberRefusals are every value of the reason label.
var MemberRefusals = []string{RefusedNotGranted, RefusedNoHost, RefusedAddress, RefusedChallenge, RefusedUnjudged, RefusedNoBinding, RefusedNoSite, RefusedNoStore}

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

var bindingText = regexp.MustCompile(`^v=bweb1 site=([0-9a-f]{64})$`)

// binding is the site _bweb.<name> binds, spec section 11: false when the
// name has none, or its texts name no site or more than one.
func binding(leaves []*zonerec.Leaf, name zonerec.Name) ([32]byte, bool) {
	want := append(zonerec.Name{zonerec.LabelBinding}, name...)
	var site [32]byte
	found := false
	for _, l := range leaves {
		if l.Type != zonerec.TypeTXT || !l.Name.Equal(want) {
			continue
		}
		for _, d := range l.Data {
			m := bindingText.FindStringSubmatch(txtString(d.Wire(nil)))
			if m == nil {
				continue
			}
			b, _ := hex.DecodeString(m[1])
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

// refusedRanges are the ranges the public-address rule refuses (B6) beyond
// what netip names itself: documentation, shared address space, the IETF
// protocol assignments, benchmarking, reserved IPv4, "this network", and
// the NAT64 prefix, which maps onto IPv4 addresses of any kind.
var refusedRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "2001:db8::/32", "3fff::/20"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Public reports whether a member may name addr under the public-address
// rule (B6): not loopback, private, link-local, multicast, documentation,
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
	// url is what the challenge reads, and private lets the challenge dial
	// an address in an allowed range.
	url     string
	private bool
	hostRec *zonerec.Host
}

func (s *server) key() string { return hex.EncodeToString(s.member) + "|" + s.addr.String() }

// health is the renderer's own verdict on one server for one site.
type health struct {
	ok bool
	at time.Time
}

// prepared is a site's challenge, its keys read from the reference.
type prepared struct {
	ch *challenge.Challenge
	at time.Time
}

// memberState is what the renderer keeps of a zone's members between
// passes: the last good set of each name, and the findings already acted on.
type memberState struct {
	good     map[string]*lastGood
	findings map[transaction.Outpoint]bool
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
}

// memberPass is what the members phase made of one zone.
type memberPass struct {
	names   []*nameOutcome
	digest  string
	sites   map[string]string // site hex -> bucket name
	reason  string
	err     error
	skipped []Skipped
	bad     int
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
	mp := &memberPass{sites: map[string]string{}}
	v.members = mp
	ids := [][32]byte{z.cfg.id}
	if v.set != nil && v.set.tip != nil {
		ids = append(ids, v.set.tip.St.ID())
	}
	recs, err := r.readRecords(ctx, ids...)
	if err != nil {
		// Admission is a function of the records: without them the zone stays
		// as it was last rendered.
		mp.reason, mp.err = ReasonUnreachable, fmt.Errorf("the zone's members: %w", err)
		return
	}
	mp.bad = recs.bad
	now := r.Now()
	st := r.memberStateOf(z)
	// Findings: each new one makes its host's servers due at once (B5).
	triggered := map[string]bool{}
	live := map[transaction.Outpoint]bool{}
	for _, f := range recs.findings {
		live[f.Outpoint] = true
		if !st.findings[f.Outpoint] {
			triggered[string(f.Name().KeyPrefix())+"|"+string(f.Names)] = true
		}
	}
	st.findings = live

	var drop []func(l *zonerec.Leaf) bool
	var add []*zonerec.Leaf
	ttl := uint32(r.cfg.Members.TTLSeconds) //nolint:gosec // 1 to 60
	for _, ru := range v.rules {
		o := r.memberName(ctx, z.cfg.Domain, st, recs, v.answer, ru, triggered, now)
		mp.names = append(mp.names, o)
		if site, ok := binding(v.answer, ru.name); ok {
			if s := r.siteSeen(site); s != "" {
				mp.sites[hex.EncodeToString(site[:])] = s
			}
		}
		name := ru.name
		acme := append(zonerec.Name{"_acme-challenge"}, name...)
		drop = append(drop, func(l *zonerec.Leaf) bool {
			if !o.grant {
				return false
			}
			return l.Name.Equal(name) && (l.Type == zonerec.TypeCAA || l.Type == zonerec.TypeHTTPS) ||
				l.Name.Equal(acme) && l.Type == zonerec.TypeTXT
		})
		add = append(add, r.memberLeaves(o, recs, ttl, now)...)
	}
	kept := make([]*zonerec.Leaf, 0, len(v.zone.Leaves)+len(add))
	for _, l := range v.zone.Leaves {
		if !slices.ContainsFunc(drop, func(f func(*zonerec.Leaf) bool) bool { return f(l) }) {
			kept = append(kept, l)
		}
	}
	fitted, skipped := Fit(add, z.cfg.Domain)
	mp.skipped = skipped
	kept = append(kept, fitted...)
	zonerec.SortLeaves(kept)
	v.zone.Leaves = kept
	h := sha256.New()
	for _, l := range fitted {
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
		z.mstate = &memberState{good: map[string]*lastGood{}, findings: map[transaction.Outpoint]bool{}}
	}
	return z.mstate
}

// memberName decides one name: its servers by its rule and B6, each
// challenged when due, the answered set, and the last good set when every
// admitted server fails (B2).
func (r *Renderer) memberName(ctx context.Context, domain string, st *memberState, recs *records, answer []*zonerec.Leaf, ru rule, triggered map[string]bool, now time.Time) *nameOutcome {
	o := &nameOutcome{name: ru.name, grant: ru.mr.Rule == zonerec.RuleGrant, refused: map[string]int{}, topics: 2}
	cfg := &r.cfg.Members
	site, ok := binding(answer, ru.name)
	members := recs.membersAt(ru.name)
	if !ok {
		o.refused[RefusedNoBinding] += max(len(members), 1)
		return o
	}
	o.topics++
	if r.ref == nil {
		o.refused[RefusedNoStore] += max(len(members), 1)
		return o
	}
	s, err := r.Sites.Site(ctx, site)
	if err != nil {
		r.logOnce("site "+hex.EncodeToString(site[:]), fmt.Sprintf("site %x: %v", site, err))
		o.refused[RefusedNoSite] += max(len(members), 1)
		return o
	}
	r.noteSite(site, s.Bucket)
	o.topics++
	var servers []*server
	if o.grant {
		for _, m := range members {
			if !ru.mr.Grants(m.Writer()) {
				o.refused[RefusedNotGranted]++
				continue
			}
			h := recs.hosts[string(m.Names)]
			if h == nil {
				o.refused[RefusedNoHost]++
				continue
			}
			o.admitted++
			for _, a := range h.Addresses {
				addr, _ := netip.AddrFromSlice(a)
				pub, allowed := Public(addr, cfg.allow)
				if !pub {
					o.refused[RefusedAddress]++
					continue
				}
				servers = append(servers, &server{member: m.Writer(), host: m.Names, addr: addr, hostRec: h, private: allowed,
					url: "http://" + netip.AddrPortFrom(addr, uint16(cfg.Challenge.Port)).String()}) //nolint:gosec // 1 to 65535
			}
		}
	} else {
		ads, err := r.Sites.Ads(ctx, site, now.Unix())
		if err != nil {
			o.refused[RefusedNoSite]++
			return o
		}
		for _, ad := range ads {
			o.admitted++
			servers = append(servers, r.adServers(ctx, ad, o)...)
		}
	}
	// Challenge every server that is due: never judged, judged a lifetime
	// ago, or named by a new finding.
	ttl := time.Duration(cfg.TTLSeconds) * time.Second
	var due []*server
	for _, sv := range servers {
		hk := hex.EncodeToString(site[:]) + " " + sv.url
		h, seen := r.healthOf(hk)
		if !seen || now.Sub(h.at) >= ttl || triggered[string(ru.name.KeyPrefix())+"|"+string(sv.host)] || !o.grant && triggered[string(ru.name.KeyPrefix())+"|"+string(sv.member)] {
			due = append(due, sv)
		}
	}
	r.challengeAll(ctx, domain, site, s, due, now)
	var answered []*server
	for _, sv := range servers {
		h, seen := r.healthOf(hex.EncodeToString(site[:]) + " " + sv.url)
		switch {
		case seen && h.ok && now.Sub(h.at) < 3*ttl:
			answered = append(answered, sv)
		case seen && !h.ok:
			o.refused[RefusedChallenge]++
		default:
			o.refused[RefusedUnjudged]++
		}
	}
	nk := string(ru.name.KeyPrefix())
	if len(answered) > 0 {
		g := &lastGood{keys: map[string]bool{}, at: now}
		for _, sv := range answered {
			g.keys[sv.key()] = true
		}
		st.good[nk] = g
	} else if g := st.good[nk]; g != nil && len(servers) > 0 && now.Sub(g.at) <= time.Duration(*cfg.LastGoodSeconds)*time.Second {
		// Every admitted server fails: the last good set, never an address
		// the rule does not admit now (B2). Only servers still offered by a
		// member the rule admits, at an address B6 lets through, are in it.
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

// adServers are the servers of one advertisement: its URL's address, or
// the addresses its host name resolves to, each held to B6. The URL is
// what the challenge reads; it dials a private address only when the URL
// names one an allowed range holds.
func (r *Renderer) adServers(ctx context.Context, ad *siterec.Advertisement, o *nameOutcome) []*server {
	u, err := url.Parse(ad.URL)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	var addrs []netip.Addr
	literal := false
	if a, err := netip.ParseAddr(host); err == nil {
		addrs, literal = []netip.Addr{a}, true
	} else {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
		cancel()
		if err != nil {
			return nil
		}
		addrs = got
	}
	var out []*server
	for _, a := range addrs {
		pub, allowed := Public(a, r.cfg.Members.allow)
		if !pub {
			o.refused[RefusedAddress]++
			continue
		}
		out = append(out, &server{member: ad.Host, addr: a.Unmap(), url: ad.URL, private: literal && allowed})
	}
	return out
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

// noteSite remembers a site's bucket, for the engine ask (B4).
func (r *Renderer) noteSite(site [32]byte, bucket string) {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	r.siteBuckets[site] = bucket
}

func (r *Renderer) siteSeen(site [32]byte) string {
	r.hmu.Lock()
	defer r.hmu.Unlock()
	return r.siteBuckets[site]
}

// logOnce logs a line for a key only when it changed.
func (r *Renderer) logOnce(key, line string) {
	r.hmu.Lock()
	same := r.logged[key] == line
	r.logged[key] = line
	r.hmu.Unlock()
	if !same {
		r.logf("%s", line)
	}
}

// challengeOf is a site's prepared challenge, read again once a lifetime
// so its keys follow the bucket. private has it dial an address in an
// allowed range.
func (r *Renderer) challengeOf(ctx context.Context, site [32]byte, s *siterec.Site, private bool, now time.Time) (*challenge.Challenge, error) {
	key := hex.EncodeToString(site[:]) + " " + strconv.FormatBool(private)
	ttl := time.Duration(r.cfg.Members.TTLSeconds) * time.Second
	r.hmu.Lock()
	p := r.prepared[key]
	r.hmu.Unlock()
	if p != nil && now.Sub(p.at) < ttl {
		return p.ch, nil
	}
	c := r.cfg.Members.Challenge
	ch, err := challenge.New(r.ref, s, c.Samples, time.Duration(c.FirstByteMS)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	ch.Private = private
	ch.Budget = time.Duration(c.BudgetSeconds) * time.Second
	if err := ch.Prepare(ctx); err != nil {
		return nil, err
	}
	r.hmu.Lock()
	r.prepared[key] = &prepared{ch: ch, at: now}
	r.hmu.Unlock()
	return ch, nil
}

// challengeAll runs the challenge against each server, several at once,
// and records each verdict. A challenge the renderer could not judge (its
// store did not answer) changes nothing: the server is not blamed.
func (r *Renderer) challengeAll(ctx context.Context, domain string, site [32]byte, s *siterec.Site, due []*server, now time.Time) {
	if len(due) == 0 {
		return
	}
	// One challenge per URL, whichever members name it.
	urls := map[string]*server{}
	for _, sv := range due {
		urls[sv.url] = sv
	}
	slots := make(chan struct{}, r.cfg.Members.Workers)
	var wg sync.WaitGroup
	for u, sv := range urls {
		ch, err := r.challengeOf(ctx, site, s, sv.private, now)
		if err != nil {
			r.Metrics.challenge(domain, "error", 0)
			r.logOnce("prepare "+hex.EncodeToString(site[:]), fmt.Sprintf("site %x: preparing the challenge: %v", site, err))
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			start := time.Now()
			res, err := ch.Run(ctx, u)
			took := time.Since(start)
			hk := hex.EncodeToString(site[:]) + " " + u
			switch {
			case err != nil:
				r.Metrics.challenge(domain, "error", took)
				r.logOnce("challenge "+hk, fmt.Sprintf("site %x: the challenge of %s could not be judged: %v", site, u, err))
			case res.Pass():
				r.Metrics.challenge(domain, "passed", took)
				r.setHealth(hk, health{ok: true, at: now})
				r.logOnce("challenge "+hk, fmt.Sprintf("site %x: %s passed the challenge", site, u))
			default:
				r.Metrics.challenge(domain, "failed", took)
				r.setHealth(hk, health{ok: false, at: now})
				why := ""
				if len(res.Failures) > 0 {
					why = ": " + res.Failures[0]
				}
				r.logOnce("challenge "+hk, fmt.Sprintf("site %x: %s FAILED the challenge (%d of %d samples passed)%s", site, u, res.Passed, res.Samples, why))
			}
		}()
	}
	wg.Wait()
}

// memberLeaves are the records a name with a member rule answers: A and
// AAAA from its answered servers; for a grant name also CAA from their
// host records (or one that forbids issuance), HTTPS from their ports and
// protocols, and _acme-challenge texts of the members answered.
func (r *Renderer) memberLeaves(o *nameOutcome, recs *records, ttl uint32, now time.Time) []*zonerec.Leaf {
	t := strconv.FormatUint(uint64(ttl), 10)
	var out []*zonerec.Leaf
	leaf := func(name zonerec.Name, typ string, records []string) {
		if len(records) == 0 {
			return
		}
		records = dedupe(records)
		l, err := present.Leaf("@", t, typ, records, "")
		if err != nil {
			r.logf("%s %s: %v", name, typ, err)
			return
		}
		l.Name = append(zonerec.Name(nil), name...)
		out = append(out, l)
	}
	var v4, v6 []string
	for _, sv := range o.answered {
		if sv.addr.Is4() {
			v4 = append(v4, sv.addr.String())
		} else {
			v6 = append(v6, sv.addr.String())
		}
	}
	leaf(o.name, "A", v4)
	leaf(o.name, "AAAA", v6)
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
	var caa []string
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
		caa = append(caa, `0 issue "`+v+`"`)
	}
	if len(caa) == 0 {
		caa = []string{`0 issue ";"`}
	}
	leaf(o.name, "CAA", caa)
	// HTTPS: one record for each port and protocols, with the addresses of
	// the servers that offer them as hints.
	type group struct {
		port   uint16
		protos string
		v4, v6 []string
	}
	groups := map[string]*group{}
	for _, sv := range o.answered {
		h := sv.hostRec
		k := strconv.Itoa(int(h.Port)) + " " + strings.Join(h.Protocols, ",")
		g := groups[k]
		if g == nil {
			g = &group{port: h.Port, protos: strings.Join(h.Protocols, ",")}
			groups[k] = g
		}
		if sv.addr.Is4() {
			g.v4 = append(g.v4, sv.addr.String())
		} else {
			g.v6 = append(g.v6, sv.addr.String())
		}
	}
	var https []string
	for _, g := range groups {
		rec := "1 ."
		if g.protos != "" {
			rec += " alpn=" + g.protos
		}
		if g.port != 443 {
			rec += " port=" + strconv.Itoa(int(g.port))
		}
		if len(g.v4) > 0 {
			rec += " ipv4hint=" + strings.Join(dedupe(g.v4), ",")
		}
		if len(g.v6) > 0 {
			rec += " ipv6hint=" + strings.Join(dedupe(g.v6), ",")
		}
		https = append(https, rec)
	}
	leaf(o.name, "HTTPS", https)
	// _acme-challenge: the live texts of members answered at the name.
	var texts []string
	for _, c := range recs.challenges {
		if c.Attached == nil || !c.Name().Equal(o.name) || !answered[string(c.Writer())] || !c.Live(now.Unix()) {
			continue
		}
		ch, err := zonerec.DecodeChallenge(c.Attached.Body)
		if err != nil {
			continue
		}
		for _, tx := range ch.Texts {
			texts = append(texts, `"`+tx+`"`)
		}
	}
	leaf(append(zonerec.Name{"_acme-challenge"}, o.name...), "TXT", texts)
	return out
}

func dedupe(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return slices.Compact(out)
}

// bucketTopic is the records topic of a site's bucket: the bucket token
// the site serves, as bstore names it.
func bucketTopic(bucket string) (string, string) {
	name, _, _ := strings.Cut(bucket, ":")
	return storerec.RecordsTopic(name), name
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

// pruneHealth forgets verdicts and prepared challenges no pass has used for
// an hour past the longest they can count.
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
	for k, p := range r.prepared {
		if p.at.Before(old) {
			delete(r.prepared, k)
		}
	}
	if len(r.logged) > 1<<16 {
		clear(r.logged)
	}
}
