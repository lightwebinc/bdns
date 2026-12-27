package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lightwebinc/bcommon/binding"
	"github.com/miekg/dns"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/profile"
	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

// The profile and the commands that read it (docs/profile.md): profile,
// probe and explain read the zones a renderer's configuration names, as
// bdns render does, and write nothing; plan shows what a write would
// change before it is signed.

// paths is a repeatable -path flag.
type paths []string

func (p *paths) String() string { return strings.Join(*p, ",") }
func (p *paths) Set(s string) error {
	if err := profile.ValidPath(s); err != nil {
		return err
	}
	*p = append(*p, s)
	return nil
}

// profiled is one profiler pass over a configuration, the observer of its
// checker, and the name asked about.
type profiled struct {
	cfg *render.Config
	run *render.Profiled
	obs *render.Observer
}

func (c *cli) profiler(ctx context.Context, path string) (*profiled, error) {
	cfg, err := render.LoadProfileConfig(path)
	if err != nil {
		return nil, usagef("%v", err)
	}
	r, err := render.NewProfiler(cfg)
	if err != nil {
		return nil, err
	}
	r.Now = c.now
	r.Logf = log.New(c.errw, "", log.LstdFlags|log.LUTC).Printf
	run, err := r.Profile(ctx)
	if err != nil {
		return nil, err
	}
	return &profiled{cfg: cfg, run: run, obs: render.NewObserver(cfg)}, nil
}

// compute is name's profile, asking the checker when the name is bound to
// a site. A checker that cannot answer leaves the HTTP part out, said on
// the error stream.
func (c *cli) compute(ctx context.Context, pr *profiled, name string, ps []string) (*profile.Profile, *render.Observed, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	site := ""
	if f := pr.run.Facts[name]; f != nil {
		site = f.Site
	} else {
		site = boundSite(pr.run, name)
	}
	var obs *render.Observed
	if site != "" && pr.obs != nil {
		o, err := pr.obs.Observe(ctx, site, name, ps)
		if err != nil {
			c.notef("bdns: the checker, asked about site %s at %s: %v: the profile has no HTTP part", site, name, err)
		} else {
			obs = o
		}
	}
	p, err := profile.Compute(pr.run, name, obs)
	if errors.Is(err, profile.ErrNotProfiled) {
		var why []string
		for d, r := range pr.run.NotRendered {
			why = append(why, d+" ("+r+")")
		}
		sort.Strings(why)
		return nil, nil, failf(exitFailed, "%s is under no zone the configuration renders%s", name, strings.TrimSuffix(" (not rendered: "+strings.Join(why, ", ")+")", " (not rendered: )"))
	}
	return p, obs, err
}

// boundSite is the site _bweb.<name> binds in the profiled zones, or "".
func boundSite(run *render.Profiled, name string) string {
	for _, z := range run.Zones {
		for _, l := range z.Leaves {
			if l.Type != zonerec.TypeTXT || len(l.Name) == 0 || l.Name[0] != zonerec.LabelBinding {
				continue
			}
			full := strings.Join(l.Name[1:], ".")
			if full == "" {
				full = z.Domain
			} else {
				full += "." + z.Domain
			}
			if full != name {
				continue
			}
			for _, t := range txtTexts(l, z.Domain) {
				if b, err := binding.Parse(t); err == nil && b.Label == "bweb" {
					return b.Get("site")
				}
			}
		}
	}
	return ""
}

func (c *cli) profileFlags(name, synopsis string) (*flag.FlagSet, *string, *paths, *bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.errw)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(c.errw, "usage: bdns %s\n", synopsis)
		fs.PrintDefaults()
	}
	cfg := fs.String("config", "", "a renderer's configuration file (docs/render.md); back ends are not needed")
	ps := &paths{}
	fs.Var(ps, "path", "a path whose answer the profile holds (repeatable, at most 16; default / and /manifest.json)")
	js := fs.Bool("json", false, "print the machine form")
	return fs, cfg, ps, js
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errHelp
		}
		return &exitError{code: exitUsage, err: err}
	}
	return nil
}

const profileSynopsis = `profile -config FILE [-path P]... [-json] NAME

Compute NAME's profile: every record set at the name and its _ names as
the records admit them (members before local health), the TLS keys,
authorities and protocols of the admitted members' host records, what the
local checker says a reader should observe of the bound site, and the
manifest the bindings call for. Prints the canonical document and its
digest. docs/profile.md has the encoding.`

func (c *cli) cmdProfile(ctx context.Context, args []string) error {
	fs, cfg, ps, js := c.profileFlags("profile", profileSynopsis)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *cfg == "" {
		return usagef("profile -config FILE NAME")
	}
	pr, err := c.profiler(ctx, *cfg)
	if err != nil {
		return err
	}
	p, _, err := c.compute(ctx, pr, fs.Arg(0), *ps)
	if err != nil {
		return err
	}
	raw, err := p.Encode()
	if err != nil {
		return err
	}
	digest, _ := p.Digest()
	dnsDigest, _ := p.DNSDigest()
	if *js {
		c.printf("%s", raw)
		return nil
	}
	c.printf("profile  %s, zone %s, state %s", p.Name, p.Zone, p.State)
	c.printf("digest   %s (dns %s)", digest, dnsDigest)
	for _, s := range p.DNS {
		for _, d := range s.Data {
			c.printf("dns      %s %d %s %s", s.Name, s.TTL, s.Type, d)
		}
	}
	if t := p.TLS; t != nil {
		for _, s := range t.Servers {
			c.printf("tls      %s port %d keys %s", s.Address, s.Port, orNone(strings.Join(s.SHA256, ",")))
		}
		for _, i := range t.Issuers {
			c.printf("issuer   %s", i)
		}
	}
	if h := p.HTTP; h != nil {
		for _, u := range h.URLs {
			c.printf("http     %s %d %s %s", u.Path, u.Status, u.ETag, headersLine(u.Headers, u.Location))
		}
	}
	if m := p.Manifest; m != nil {
		raw, _ := json.Marshal(m)
		c.printf("manifest %s", raw)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func headersLine(h map[string]string, location string) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		out = append(out, k+": "+h[k])
	}
	if location != "" {
		out = append(out, "location: "+location)
	}
	return strings.Join(out, "; ")
}

const probeSynopsis = `probe -config FILE [-ns HOST:PORT]... [-port N] [-roots FILE] [-allow-private] [-path P]... [-json] NAME

Compute NAME's profile, then observe: ask each nameserver (-ns, default
the zone's NS names and their glue) for every record set, connect to each
answered address and hold its TLS key to the host records' hashes, fetch
the profile's paths over HTTPS and compare status, ETag, the headers the
site's record decides, the redirect and the absence of cookies, and read
/manifest.json against the bindings. Prints each difference and exits 1
when there is one.`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func (c *cli) cmdProbe(ctx context.Context, args []string) error {
	fs, cfg, ps, js := c.profileFlags("probe", probeSynopsis)
	var ns multi
	fs.Var(&ns, "ns", "a nameserver to ask, host:port (repeatable)")
	port := fs.Int("port", 443, "the HTTPS port")
	roots := fs.String("roots", "", "a PEM file of authorities for a server whose key is not pinned (default: the system's)")
	private := fs.Bool("allow-private", false, "probe addresses that are not global unicast (loopback, private, link-local)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *cfg == "" {
		return usagef("probe -config FILE NAME")
	}
	if *port < 1 || *port > 65535 {
		return usagef("-port is 1 to 65535")
	}
	pr, err := c.profiler(ctx, *cfg)
	if err != nil {
		return err
	}
	p, _, err := c.compute(ctx, pr, fs.Arg(0), *ps)
	if err != nil {
		return err
	}
	prb := &profile.Prober{Nameservers: ns, HTTPSPort: *port, AllowPrivate: *private}
	if len(ns) == 0 {
		// The zone's own nameservers, global ones only unless allowed:
		// a record must not point the probe into its own network.
		for _, n := range nameservers(pr.run, p.Zone) {
			if a, err := netip.ParseAddrPort(n); err == nil && !*private && !profile.Global(a.Addr()) {
				c.notef("bdns: nameserver %s skipped: not a global address (-allow-private)", n)
				continue
			}
			prb.Nameservers = append(prb.Nameservers, n)
		}
	}
	if *roots != "" {
		pem, err := os.ReadFile(*roots)
		if err != nil {
			return usagef("-roots: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return usagef("-roots: no certificate in %s", *roots)
		}
		prb.Roots = pool
	}
	found, skipped := prb.Probe(ctx, p)
	for _, a := range skipped {
		c.notef("bdns: %s skipped: not a global address (-allow-private)", a)
	}
	digest, _ := p.Digest()
	if *js {
		raw, err := json.Marshal(struct {
			Name     string           `json:"name"`
			Digest   string           `json:"digest"`
			Findings []profile.Change `json:"findings"`
		}{p.Name, digest, append([]profile.Change{}, found...)})
		if err != nil {
			return err
		}
		c.printf("%s", raw)
	} else {
		c.printf("probe    %s, profile %s, %d nameserver(s)", p.Name, digest, len(prb.Nameservers))
		for _, f := range found {
			c.printf("%s", f)
		}
	}
	if len(found) > 0 {
		return failf(exitFailed, "%s: %d difference(s) from its profile", p.Name, len(found))
	}
	if !*js {
		c.printf("ok       every answer is the profile's")
	}
	return nil
}

// nameservers are the zone's apex NS names as addresses: glue in the zone
// first, else the system's resolver.
func nameservers(run *render.Profiled, zone string) []string {
	z := run.Zones[zone]
	if z == nil {
		return nil
	}
	var names []string
	glue := map[string][]string{}
	for _, l := range z.Leaves {
		rrs, err := present.RRs(l, z.Domain)
		if err != nil {
			continue
		}
		for _, rr := range rrs {
			owner := strings.TrimSuffix(strings.ToLower(rr.Header().Name), ".")
			f := strings.Fields(strings.TrimPrefix(rr.String(), rr.Header().String()))
			if len(f) == 0 {
				continue
			}
			switch {
			case l.Type == zonerec.TypeNS && len(l.Name) == 0:
				names = append(names, strings.TrimSuffix(strings.ToLower(f[0]), "."))
			case l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA:
				glue[owner] = append(glue[owner], f[0])
			}
		}
	}
	var out []string
	for _, n := range names {
		addrs := glue[n]
		if len(addrs) == 0 {
			addrs, _ = net.LookupHost(n)
		}
		for _, a := range addrs {
			out = append(out, net.JoinHostPort(a, "53"))
		}
	}
	sort.Strings(out)
	return out
}

const explainSynopsis = `explain -config FILE [-json] URL

For what a reader sees at URL, the record that causes it: the name's zone
and states, its binding, each admitted member with its member record, the
TLS keys and authorities of their host records, and, from the local
checker, the path's status, redirect and headers as the site's record
decides them.`

// Explained is one line of explain: what, the value, and the record.
type Explained struct {
	What   string `json:"what"`
	Value  string `json:"value"`
	Record string `json:"record"`
}

func (c *cli) cmdExplain(ctx context.Context, args []string) error {
	fs, cfg, _, js := c.profileFlags("explain", explainSynopsis)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *cfg == "" {
		return usagef("explain -config FILE URL")
	}
	u, err := url.Parse(fs.Arg(0))
	if err != nil || u.Hostname() == "" {
		return usagef("explain takes a URL, such as https://www.example.com/docs/")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if err := profile.ValidPath(path); err != nil {
		return usagef("explain: %v", err)
	}
	if u.Path != "" {
		if err := profile.ValidPath(u.Path); err != nil {
			return usagef("explain: %v", err)
		}
	}
	pr, err := c.profiler(ctx, *cfg)
	if err != nil {
		return err
	}
	name := strings.ToLower(u.Hostname())
	p, obs, err := c.compute(ctx, pr, name, []string{path})
	if err != nil {
		return err
	}
	lines := explainLines(pr.run, p, obs, path)
	if *js {
		raw, err := json.Marshal(lines)
		if err != nil {
			return err
		}
		c.printf("%s", raw)
		return nil
	}
	for _, l := range lines {
		c.printf("%-9s %-40s %s", l.What, l.Value, l.Record)
	}
	return nil
}

func explainLines(run *render.Profiled, p *profile.Profile, obs *render.Observed, path string) []Explained {
	var out []Explained
	add := func(what, value, record string) { out = append(out, Explained{what, value, record}) }
	states := strings.Fields(p.State)
	origin, set := "", ""
	if len(states) == 2 {
		origin, set = states[0], states[1]
	}
	add("name", p.Name, "zone "+p.Zone+", origin state "+origin)
	f := run.Facts[p.Name]
	site := boundSite(run, p.Name)
	if f != nil && f.Site != "" {
		site = f.Site
	}
	if site != "" {
		add("binding", "_bweb ", "site "+site+", record set state "+set)
	}
	for _, s := range p.DNS {
		if s.Name != p.Name || s.Type == "A" || s.Type == "AAAA" || s.Type == "CAA" || s.Type == "HTTPS" {
			continue
		}
		add("record", s.Type+" "+strings.Join(s.Data, " | "), "record set state "+set)
	}
	if f != nil {
		for _, m := range f.Members {
			rec := "advertisement " + m.Writer
			if f.Grant {
				rec = "member record " + m.Carrier + ", host " + m.Host + ", writer " + m.Writer
			}
			add("member", m.Address, rec)
			for _, k := range m.TLS {
				add("tls key", "sha256 "+k, "host record key 10, host "+m.Host)
			}
			if m.CA != "" {
				v := m.CA
				if m.Account != "" {
					v += ", account " + m.Account
				}
				add("authority", v, "host record keys 5, 6, 9, host "+m.Host)
			}
		}
		keys := make([]string, 0, len(f.Refused))
		for k := range f.Refused {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			add("refused", strconv.Itoa(f.Refused[k])+" "+k, "docs/render.md section 5.1")
		}
	}
	if obs != nil {
		for _, u := range obs.URLs {
			if u.Path != path {
				continue
			}
			add("object", fmt.Sprintf("%s %d %s", u.Path, u.Status, u.ETag), "site token "+obs.State)
			if u.Location != "" {
				add("redirect", u.Location, "site record redirect rule, site token "+obs.State)
			} else {
				add("redirect", "none", "")
			}
			keys := make([]string, 0, len(u.Headers))
			for k := range u.Headers {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				add("header", k+": "+u.Headers[k], "site record, site token "+obs.State)
			}
		}
		if obs.Manifest != "" && path == "/manifest.json" {
			if raw, err := base64.StdEncoding.DecodeString(obs.Manifest); err == nil {
				for _, d := range profile.CheckManifest(p.Manifest, raw) {
					add("manifest", d, "the _overlay and _trust bindings")
				}
			}
		}
	}
	return out
}

// planMode is bdns plan: a write command shows what it would change and
// signs nothing.
type planMode struct {
	json   bool
	config string
	// out is where the machine form goes: with -json the command's own
	// lines are not printed, so the output is the JSON alone.
	out io.Writer
}

const planSynopsis = `plan [-json] [-config FILE] COMMAND ARGS...

Run a write command (set, delete, import, grant, advert, bind, cut, guard
set, guard drop) as far as the
leaves it would write, and print the difference from the latest state
instead of signing it: each record set added, removed or changed, which of
them the guard protects, and the checks across services (spec section 11;
derived configuration section 4.5): a bound site the local checker knows
and whose record answers the name, and a stored /manifest.json that
agrees with the _overlay and _trust bindings. With -config, the checker
of that renderer configuration is asked; without, those checks are not
made and the plan says so. Nothing is signed, paid or sent.`

func (c *cli) cmdPlan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(c.errw)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(c.errw, "usage: bdns %s\n", planSynopsis)
		fs.PrintDefaults()
	}
	js := fs.Bool("json", false, "print the machine form")
	cfg := fs.String("config", "", "a renderer's configuration, whose checker is asked")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return usagef("plan COMMAND ARGS...")
	}
	// Only the commands that write through one path, which plan stops
	// before anything is signed, paid or sent.
	switch cmd := fs.Arg(0); {
	case cmd == "guard" && fs.NArg() > 1 && (fs.Arg(1) == "set" || fs.Arg(1) == "drop"):
	case slices.Contains(planned, cmd):
	default:
		return usagef("plan takes one of %s, guard set and guard drop", strings.Join(planned, ", "))
	}
	c.plan = &planMode{json: *js, config: *cfg, out: c.out}
	if *js {
		c.out = io.Discard
	}
	defer func() { c.out, c.plan = c.plan.out, nil }()
	return c.dispatch(ctx, fs.Args())
}

// planned are the commands plan runs: each writes through cli.write.
var planned = []string{"set", "delete", "import", "grant", "advert", "bind", "cut"}

// PlanReport is plan's machine form.
type PlanReport struct {
	Zone    string           `json:"zone"`
	Changes []profile.Change `json:"changes"`
	// Protected names the changed record sets the guard protects.
	Protected []string `json:"protected"`
	// Checks are the checks across services, each "ok", or why not.
	Checks []Explained `json:"checks"`
}

// planReport prints what a write would change, from the leaves before to
// the leaves after, and makes the checks across services.
func (c *cli) planReport(ctx context.Context, domain string, before, after []*zonerec.Leaf) error {
	if domain == "" {
		domain = "zone.invalid"
	}
	rep := &PlanReport{Zone: domain, Changes: profile.DiffSets(setsOf(before, domain), setsOf(after, domain)), Protected: []string{}, Checks: []Explained{}}
	changedKeys := map[string]bool{}
	for _, ch := range rep.Changes {
		changedKeys[ch.Where] = true
	}
	for _, l := range append(append([]*zonerec.Leaf{}, before...), after...) {
		k := setKey(l, domain)
		if changedKeys[k] && zonerec.Protected(l) && !slices.Contains(rep.Protected, k) {
			rep.Protected = append(rep.Protected, k)
		}
	}
	sort.Strings(rep.Protected)
	var obs *render.Observer
	if c.plan.config != "" {
		rc, err := render.LoadProfileConfig(c.plan.config)
		if err != nil {
			return usagef("%v", err)
		}
		obs = render.NewObserver(rc)
	}
	rep.Checks = crossChecks(ctx, obs, after, domain)
	if c.plan.json {
		raw, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.plan.out, "%s\n", raw)
		return err
	}
	c.printf("plan     %s: %d change(s), nothing signed", domain, len(rep.Changes))
	for _, ch := range rep.Changes {
		c.printf("%s", ch)
	}
	for _, k := range rep.Protected {
		c.printf("guard    %s: protected, the guard's key signs this change", k)
	}
	for _, ck := range rep.Checks {
		c.printf("check    %s %s: %s", ck.What, ck.Value, ck.Record)
	}
	return nil
}

func fullName(n zonerec.Name, domain string) string {
	if len(n) == 0 {
		return domain
	}
	return strings.ToLower(strings.Join(n, ".")) + "." + domain
}

func setKey(l *zonerec.Leaf, domain string) string {
	return fullName(l.Name, domain) + " " + present.TypeName(l.Type)
}

// setsOf are leaves as the profile's record sets. A leaf that does not
// fit under domain is shown by its records' presentation as they stand.
func setsOf(leaves []*zonerec.Leaf, domain string) []profile.RRSet {
	var out []profile.RRSet
	for _, l := range leaves {
		s := profile.RRSet{Name: fullName(l.Name, domain), Type: present.TypeName(l.Type), TTL: l.TTL}
		if len(l.Scope) > 0 {
			s.Type += " scope " + hex.EncodeToString(l.Scope)[:16]
		}
		if rrs, err := present.RRs(l, domain); err == nil {
			for _, rr := range rrs {
				s.Data = append(s.Data, strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String())))
			}
		} else {
			s.Data = present.Records(l)
		}
		sort.Strings(s.Data)
		out = append(out, s)
	}
	return out
}

// crossChecks are the checks across services of the leaves after a
// change: each _bweb binding's site is known to the checker and its
// record answers the name; each name with _overlay or _trust bindings
// serves a /manifest.json that agrees with them.
func crossChecks(ctx context.Context, obs *render.Observer, leaves []*zonerec.Leaf, domain string) []Explained {
	sites := map[string]string{}
	manifests := map[string][]*binding.Binding{}
	var bad []Explained
	for _, l := range leaves {
		if l.Type != zonerec.TypeTXT || len(l.Name) == 0 || !binding.IsBindingName(l.Name[0]) {
			continue
		}
		name := fullName(l.Name[1:], domain)
		for _, t := range txtTexts(l, domain) {
			b, err := binding.Parse(t)
			if err != nil {
				bad = append(bad, Explained{"binding", name, "does not parse: " + err.Error()})
				continue
			}
			switch b.Label {
			case "bweb":
				sites[name] = b.Get("site")
			case "overlay", "trust":
				manifests[name] = append(manifests[name], b)
			}
		}
	}
	out := bad
	names := make([]string, 0, len(sites))
	for n := range sites {
		names = append(names, n)
	}
	for n := range manifests {
		if _, ok := sites[n]; !ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		site := sites[n]
		if site == "" {
			out = append(out, Explained{"manifest", n, "no _bweb binding at the name: no site serves /manifest.json"})
			continue
		}
		if obs == nil {
			out = append(out, Explained{"site", n, "not checked: no -config names a checker"})
			continue
		}
		o, err := obs.Observe(ctx, site, n, []string{"/manifest.json"})
		switch {
		case errors.Is(err, render.ErrUnknownSite):
			out = append(out, Explained{"site", n, "site " + site + " is not known to the checker"})
			continue
		case err != nil:
			out = append(out, Explained{"site", n, "site " + site + ": " + err.Error()})
			continue
		}
		out = append(out, Explained{"site", n, "ok: site " + site + " answers the name, token " + o.State})
		if bs := manifests[n]; len(bs) > 0 {
			raw, _ := base64.StdEncoding.DecodeString(o.Manifest)
			want := profile.ManifestOf(bs)
			diffs := profile.CheckManifest(want, raw)
			if len(diffs) == 0 {
				out = append(out, Explained{"manifest", n, "ok: /manifest.json agrees with the bindings"})
			}
			for _, d := range diffs {
				out = append(out, Explained{"manifest", n, d})
			}
		}
	}
	return out
}

// txtTexts are a TXT leaf's records, each its character strings joined.
func txtTexts(l *zonerec.Leaf, domain string) []string {
	rrs, err := present.RRs(l, domain)
	if err != nil {
		return nil
	}
	var out []string
	for _, rr := range rrs {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out
}
