package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/carrier"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// A web host's commands of version 2 (spec sections 9, 10 and 12.7). The
// home's publisher key is the writer: of each member, finding and
// challenge, and the host key of its host record. So the key a publisher
// grants is that key, and a host home serves one host.
//
// Each record rides a carrier that spends one output of the home's pool
// (lot attach for an attached record, lot host for a host record), mined
// ahead of time like a leaves output: no record makes its funding. A
// record lapses at its expiry, and bdns keep writes it again before then,
// on a new output each time. The latest carrier of each record is kept
// under records/ until the next.

// The kinds of record a home writes.
const (
	recMember    = "member"
	recChallenge = "challenge"
	recHost      = "host"
	recFinding   = "finding"
)

// HostSpec is the host record this home writes (spec section 10).
type HostSpec struct {
	Addresses []string `json:"addresses"`
	Port      uint16   `json:"port"`
	Protocols []string `json:"protocols,omitempty"`
	CA        string   `json:"ca,omitempty"`
	Account   string   `json:"account,omitempty"`
	Methods   []string `json:"methods,omitempty"`
	Location  string   `json:"location,omitempty"`
}

// Rec is one record this home writes and renews.
type Rec struct {
	Kind string `json:"kind"`
	Zone string `json:"zone"`
	// Name is the labels of what an attached record is about.
	Name []string `json:"name,omitempty"`
	// Host is a member's or finding's host key.
	Host  string   `json:"host,omitempty"`
	Texts []string `json:"texts,omitempty"`
	// Expiry is the latest carrier's, Txid its txid (records/<txid>.beef),
	// Sent the hosts that took it.
	Expiry uint64   `json:"expiry"`
	Txid   string   `json:"txid,omitempty"`
	Sent   []string `json:"sent,omitempty"`
}

func (r *Rec) name() zonerec.Name { return zonerec.Name(r.Name) }

func (r *Rec) what() string {
	if r.Kind == recHost {
		return fmt.Sprintf("host record on %s", short(r.Zone))
	}
	return fmt.Sprintf("%s %s on %s", r.Kind, nameText(r.name(), ""), short(r.Zone))
}

// recordParams are the carrier parameters of an attached record (key id
// attach) or a host record (key id host).
func recordParams(keyID string) carrier.Params {
	validate := func(p []byte) error { _, err := zonerec.DecodeAttached(p); return err }
	if keyID == zonerec.KeyIDHost {
		validate = func(p []byte) error { _, err := zonerec.DecodeHost(p); return err }
	}
	return carrier.Params{Derivation: zonerec.MemberDerivation(keyID), FundingTag: zonerec.TagFunding, ValidatePayload: validate}
}

// ahead is how far ahead a record of kind may expire, and its lot.
func ahead(kind string) (uint64, string) {
	switch kind {
	case recChallenge:
		return zonerec.AheadChallenge, lotAttach
	case recHost:
		return zonerec.AheadHost, lotHost
	case recFinding:
		return zonerec.AheadFinding, lotAttach
	}
	return zonerec.AheadMember, lotAttach
}

// margin is how far short of its bound a record's expiry is set, so that
// a host whose clock is behind this one's by less still admits it.
func margin(bound uint64) uint64 { return min(60, bound/20) }

// due reports a record that bdns keep writes again: half its lifetime or
// less is left.
func (h *home) due(r *Rec) bool {
	bound, _ := ahead(r.Kind)
	now := uint64(h.c.now().Unix()) //nolint:gosec // a clock after 1970
	return r.Txid == "" || r.Expiry < now+bound/2
}

func (h *home) recordPath(txid string) string { return filepath.Join(h.dir, "records", txid+".beef") }

// recordBytes is the record r stands for, with its expiry.
func (h *home) recordBytes(r *Rec) ([]byte, string, error) {
	zone, ok := parseID(r.Zone)
	if !ok {
		return nil, "", fmt.Errorf("zone %q is not an identifier", r.Zone)
	}
	if r.Kind == recHost {
		w := h.st.Web
		if w == nil {
			return nil, "", errors.New("this home names no host record: bdns host")
		}
		rec := &zonerec.Host{Host: h.genesis(), Port: w.Port, Protocols: w.Protocols, CA: w.CA, Account: w.Account,
			Location: w.Location, Expiry: r.Expiry, Methods: w.Methods}
		for _, a := range w.Addresses {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				return nil, "", err
			}
			rec.Addresses = append(rec.Addresses, ip.AsSlice())
		}
		sort.Slice(rec.Addresses, func(i, j int) bool { return bytes.Compare(rec.Addresses[i], rec.Addresses[j]) < 0 })
		raw, err := rec.Encode()
		return raw, zonerec.KeyIDHost, err
	}
	a := &zonerec.Attached{Zone: zone, Writer: h.genesis(), Name: r.name(), Expiry: r.Expiry}
	var err error
	switch r.Kind {
	case recMember, recFinding:
		host, herr := hex.DecodeString(r.Host)
		if herr != nil {
			return nil, "", herr
		}
		if r.Kind == recMember {
			a.Kind = zonerec.KindMember
			a.Body, err = (&zonerec.Member{Host: host}).Encode()
		} else {
			a.Kind = zonerec.KindFinding
			a.Body, err = (&zonerec.Finding{Host: host}).Encode()
		}
	case recChallenge:
		a.Kind = zonerec.KindChallenge
		a.Body, err = (&zonerec.Challenge{Texts: r.Texts}).Encode()
	default:
		return nil, "", fmt.Errorf("no record kind %q", r.Kind)
	}
	if err != nil {
		return nil, "", err
	}
	raw, err := a.Encode()
	return raw, zonerec.KeyIDAttach, err
}

// mint writes r again with a new expiry, on a carrier that spends one
// output of the pool: recorded in state.json, and its carrier under
// records/, before anything is sent.
func (h *home) mint(ctx context.Context, r *Rec) error {
	bound, lot := ahead(r.Kind)
	now := uint64(h.c.now().Unix()) //nolint:gosec // a clock after 1970
	exp := now + bound - margin(bound)
	// A host keeps the later of two records only (rule held).
	if exp <= r.Expiry {
		exp = r.Expiry + 1
	}
	if exp > now+bound {
		return fmt.Errorf("%s: it was written a moment ago; try again in a minute", r.what())
	}
	was := r.Expiry
	r.Expiry = exp
	raw, keyID, err := h.recordBytes(r)
	if err != nil {
		r.Expiry = was
		return usagef("%s: %v", r.what(), err)
	}
	refs, err := h.peek(ctx, lot, 1)
	if err != nil {
		r.Expiry = was
		return err
	}
	tree, err := refs[0].split.tx()
	if err != nil {
		r.Expiry = was
		return err
	}
	tx, err := carrier.Mint(ctx, h.pub, Originator, recordParams(keyID), raw, tree, refs[0].vout)
	if err != nil {
		r.Expiry = was
		return fmt.Errorf("%s: its carrier: %w", r.what(), err)
	}
	beef, err := tx.BEEF()
	if err == nil && len(beef) > zonerec.MaxRecordBEEF {
		err = fmt.Errorf("its BEEF is %d bytes, over the %d a host admits", len(beef), zonerec.MaxRecordBEEF)
	}
	if err == nil {
		err = h.writeBlob(h.recordPath(tx.TxID().String()), beef)
	}
	if err != nil {
		r.Expiry = was
		return fmt.Errorf("%s: %w", r.what(), err)
	}
	use(refs[0])
	old := r.Txid
	r.Txid, r.Sent = tx.TxID().String(), nil
	if err := h.save(); err != nil {
		return err
	}
	if old != "" {
		_ = os.Remove(h.recordPath(old))
	}
	return nil
}

// sendRec hands r's carrier to every host that has not taken it.
func (h *home) sendRec(ctx context.Context, r *Rec) []hostLine {
	zone, _ := parseID(r.Zone)
	topic := zonerec.Topic(zone)
	until := time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339) //nolint:gosec // at most 2^53 - 1
	beef, rerr := os.ReadFile(h.recordPath(r.Txid))
	var out []hostLine
	for _, host := range h.cfg.Hosts {
		if contains(r.Sent, host) {
			continue
		}
		if rerr != nil {
			out = append(out, hostLine{host: host, what: r.what(), text: rerr.Error()})
			continue
		}
		if _, err := submit(ctx, host, topic, beef); err != nil {
			out = append(out, hostLine{host: host, what: r.what(), text: fmt.Sprintf("carrier %s: %v", r.Txid, err)})
			continue
		}
		r.Sent = append(r.Sent, host)
		out = append(out, hostLine{host: host, what: r.what(), ok: true, text: fmt.Sprintf("carrier %s admitted, until %s", r.Txid, until)})
	}
	return out
}

// findRec is the record of kind, zone and name this home keeps, or nil.
func (h *home) findRec(kind, zone string, name zonerec.Name) *Rec {
	for _, r := range h.st.Records {
		if r.Kind == kind && r.Zone == zone && (kind == recHost || r.name().Equal(name)) {
			return r
		}
	}
	return nil
}

// dropRecs forgets the records keep matches: they are not renewed, and
// lapse at their expiry.
func (h *home) dropRecs(keep func(*Rec) bool) []*Rec {
	var kept, gone []*Rec
	for _, r := range h.st.Records {
		if keep(r) {
			kept = append(kept, r)
		} else {
			gone = append(gone, r)
		}
	}
	h.st.Records = kept
	return gone
}

// write mints and sends records in order: a member before the host record
// and the challenges that need it (rule unnamed).
func (h *home) writeRecs(ctx context.Context, recs ...*Rec) error {
	var lines []hostLine
	for _, r := range recs {
		if err := h.mint(ctx, r); err != nil {
			return errors.Join(err, h.report(lines))
		}
		lines = append(lines, h.sendRec(ctx, r)...)
	}
	if err := h.save(); err != nil {
		return err
	}
	return h.report(lines)
}

// zoneFlag reads a zone named on the command line: the identifier of a
// record set or an origin.
func zoneFlag(s string) (string, error) {
	id, ok := parseID(s)
	if !ok {
		return "", usagef("ZONE is the identifier of the record set or origin, 64 hexadecimal digits (bdns create prints both)")
	}
	return hex.EncodeToString(id[:]), nil
}

// recName reads NAME: relative to the zone's origin, "@" its apex.
func recName(s string) (zonerec.Name, error) {
	n, err := present.Owner(s, "")
	if err != nil {
		return nil, usagef("%v", err)
	}
	if len(n) > 0 && n[0] == "*" {
		return nil, usagef("%s: a member, challenge or finding is about a name, not a wildcard", s)
	}
	return n, nil
}

func (h *home) printWriter() {
	h.c.printf("%-8s %s", "writer", hex.EncodeToString(h.genesis()))
}

const memberSynopsis = `member [-host KEY] [-wait D] ZONE NAME
       member -drop ZONE NAME

Offer this home's host for NAME of ZONE: a member record (spec section 9),
written by this home's publisher key, the key the publisher grants. It
names this home's host (or -host KEY, another host), and its host record
follows it on the same topic. ZONE is the identifier of the record set
or origin whose member rule grants NAME. bdns keep renews it; -drop stops
renewing it, and its challenges, and it lapses within the hour.`

func (c *cli) cmdMember(ctx context.Context, args []string) error {
	fs := c.flagSet("member", memberSynopsis)
	hostKey := fs.String("host", "", "the host the member names, a public key (default: this home's)")
	drop := fs.Bool("drop", false, "stop renewing the member")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) != 2 {
		return usagef("member ZONE NAME")
	}
	zone, err := zoneFlag(rest[0])
	if err != nil {
		return err
	}
	name, err := recName(rest[1])
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	h.printWriter()
	if *drop {
		gone := h.dropRecs(func(r *Rec) bool {
			return r.Zone != zone || !r.name().Equal(name) || r.Kind == recHost
		})
		if len(gone) == 0 {
			return usagef("this home keeps no member %s on %s", rest[1], short(zone))
		}
		// A host record on a zone where no member of this home names it is
		// of no use: a host would refuse its renewal (unnamed).
		own := hex.EncodeToString(h.genesis())
		named := false
		for _, r := range h.st.Records {
			named = named || r.Kind == recMember && r.Zone == zone && r.Host == own
		}
		if !named {
			gone = append(gone, h.dropRecs(func(r *Rec) bool { return r.Kind != recHost || r.Zone != zone })...)
		}
		for _, r := range gone {
			c.printf("%s: no longer renewed; it lapses at %s", r.what(), time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		}
		return h.save()
	}
	host := hex.EncodeToString(h.genesis())
	if *hostKey != "" {
		k, err := parseKeys([]string{*hostKey})
		if err != nil {
			return err
		}
		host = hex.EncodeToString(k[0])
	}
	m := h.findRec(recMember, zone, name)
	if m == nil {
		m = &Rec{Kind: recMember, Zone: zone, Name: name}
		h.st.Records = append(h.st.Records, m)
	}
	m.Host = host
	recs := []*Rec{m}
	if host == hex.EncodeToString(h.genesis()) {
		switch hr := h.findRec(recHost, zone, nil); {
		case h.st.Web == nil:
			c.notef("this home names no host record yet: bdns host writes it on this zone, after the member")
		case hr == nil:
			hr = &Rec{Kind: recHost, Zone: zone}
			h.st.Records = append(h.st.Records, hr)
			recs = append(recs, hr)
		case h.due(hr):
			recs = append(recs, hr)
		}
	}
	return h.writeRecs(ctx, recs...)
}

const hostSynopsis = `host [-addr IP,...] [-port N] [-alpn LIST] [-ca DOMAIN] [-account URI]
     [-methods LIST] [-location IATA]
host -drop

Write this home's host record (spec section 10): where its server answers,
signed by this home's publisher key. Flags change the record this home
keeps (the first needs -addr); with none it is written again as it is. It
goes on the topic of each zone where a member of this home names it,
after the member, and bdns keep renews it. -drop stops renewing it.`

func (c *cli) cmdHost(ctx context.Context, args []string) error {
	fs := c.flagSet("host", hostSynopsis)
	addr := fs.String("addr", "", "the server's addresses, comma separated, IPv4 or IPv6")
	port := fs.Uint("port", 443, "the HTTPS port")
	alpn := fs.String("alpn", "", "ALPN protocols, comma separated, such as h2,http/1.1")
	ca := fs.String("ca", "", "the certificate authority's CAA domain, such as ca.example.org")
	account := fs.String("account", "", "the account URI at that authority")
	methods := fs.String("methods", "", "ACME validation methods, comma separated, such as dns-01 (RFC 8657)")
	location := fs.String("location", "", "an IATA metro code, three letters")
	drop := fs.Bool("drop", false, "stop renewing the host record")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("host takes flags only")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	h.printWriter()
	if *drop {
		h.st.Web = nil
		for _, r := range h.dropRecs(func(r *Rec) bool { return r.Kind != recHost }) {
			c.printf("%s: no longer renewed; it lapses at %s", r.what(), time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		}
		return h.save()
	}
	spec := HostSpec{Port: 443}
	if h.st.Web != nil {
		spec = *h.st.Web
	}
	list := func(s string) []string {
		out := splitList(s)
		sort.Strings(out)
		return out
	}
	if set["addr"] {
		spec.Addresses = nil
		for _, a := range list(*addr) {
			ip, err := netip.ParseAddr(a)
			if err != nil || ip.Zone() != "" {
				return usagef("-addr: not an address: %q", a)
			}
			spec.Addresses = append(spec.Addresses, ip.Unmap().String())
		}
	}
	if set["port"] {
		if *port == 0 || *port > 65535 {
			return usagef("-port is 1 to 65535")
		}
		spec.Port = uint16(*port) //nolint:gosec // checked above
	}
	if set["alpn"] {
		spec.Protocols = list(*alpn)
	}
	if set["ca"] {
		spec.CA = strings.ToLower(strings.TrimSuffix(*ca, "."))
	}
	if set["account"] {
		spec.Account = *account
	}
	if set["methods"] {
		spec.Methods = list(*methods)
	}
	if set["location"] {
		spec.Location = strings.ToUpper(*location)
	}
	if len(spec.Addresses) == 0 {
		return usagef("host needs -addr: the server's addresses")
	}
	old := h.st.Web
	h.st.Web = &spec
	// Held to the record's rules before anything is kept.
	if _, _, err := h.recordBytes(&Rec{Kind: recHost, Zone: strings.Repeat("00", 32), Expiry: 1}); err != nil {
		h.st.Web = old
		return usagef("the host record: %v", err)
	}
	own := hex.EncodeToString(h.genesis())
	var recs []*Rec
	for _, m := range append([]*Rec(nil), h.st.Records...) {
		if m.Kind != recMember || m.Host != own {
			continue
		}
		hr := h.findRec(recHost, m.Zone, nil)
		if hr == nil {
			hr = &Rec{Kind: recHost, Zone: m.Zone}
			h.st.Records = append(h.st.Records, hr)
		}
		if !containsRec(recs, hr) {
			recs = append(recs, hr)
		}
	}
	if len(recs) == 0 {
		c.printf("no member of this home names this host yet: the host record is written on each zone after its member (bdns member)")
		return h.save()
	}
	return h.writeRecs(ctx, recs...)
}

func containsRec(recs []*Rec, r *Rec) bool {
	for _, x := range recs {
		if x == r {
			return true
		}
	}
	return false
}

const challengeSynopsis = `challenge ZONE NAME TEXT...
          challenge -drop ZONE NAME

Ask for _acme-challenge.<NAME> TXT texts (spec section 9, kind challenge):
1 to 4 texts of base64url letters, each up to 255. A renderer answers them
only while this home's member at NAME is answered. Each lasts 10 minutes,
and bdns keep renews it until -drop: an ACME client's hook runs
challenge before the validation and challenge -drop after it.`

func (c *cli) cmdChallenge(ctx context.Context, args []string) error {
	fs := c.flagSet("challenge", challengeSynopsis)
	drop := fs.Bool("drop", false, "stop renewing the texts")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) < 2 || !*drop && len(rest) < 3 || *drop && len(rest) != 2 {
		return usagef("challenge ZONE NAME TEXT..., or challenge -drop ZONE NAME")
	}
	zone, err := zoneFlag(rest[0])
	if err != nil {
		return err
	}
	name, err := recName(rest[1])
	if err != nil {
		return err
	}
	texts := append([]string(nil), rest[2:]...)
	sort.Strings(texts)
	if _, err := (&zonerec.Challenge{Texts: texts}).Encode(); err != nil && !*drop {
		return usagef("the texts: %v", err)
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	if *drop {
		gone := h.dropRecs(func(r *Rec) bool { return r.Kind != recChallenge || r.Zone != zone || !r.name().Equal(name) })
		if len(gone) == 0 {
			return usagef("this home keeps no challenge at %s on %s", rest[1], short(zone))
		}
		c.printf("%s: no longer renewed; it lapses at %s", gone[0].what(), time.Unix(int64(gone[0].Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		return h.save()
	}
	if h.findRec(recMember, zone, name) == nil {
		return usagef("this home keeps no member %s on %s: a host admits a challenge only beside its writer's member (bdns member)", rest[1], short(zone))
	}
	r := h.findRec(recChallenge, zone, name)
	if r == nil {
		r = &Rec{Kind: recChallenge, Zone: zone, Name: name}
		h.st.Records = append(h.st.Records, r)
	}
	r.Texts = texts
	return h.writeRecs(ctx, r)
}

const findingSynopsis = `finding ZONE NAME HOST

Say that HOST, a host behind NAME of ZONE, fails: a finding (spec section
9). A renderer challenges that host at once; a finding removes nothing by
itself. It is written once, lasts an hour, and is not renewed.`

func (c *cli) cmdFinding(ctx context.Context, args []string) error {
	fs := c.flagSet("finding", findingSynopsis)
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) != 3 {
		return usagef("finding ZONE NAME HOST")
	}
	zone, err := zoneFlag(rest[0])
	if err != nil {
		return err
	}
	name, err := recName(rest[1])
	if err != nil {
		return err
	}
	k, err := parseKeys(rest[2:])
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	h.printWriter()
	r := &Rec{Kind: recFinding, Zone: zone, Name: name, Host: hex.EncodeToString(k[0])}
	if err := h.mint(ctx, r); err != nil {
		return err
	}
	lines := h.sendRec(ctx, r)
	_ = os.Remove(h.recordPath(r.Txid))
	return h.report(lines)
}

const keepSynopsis = `keep [-interval D] [-once]

Keep this home's records alive, a daemon: each pass writes again every
member, host record and challenge with half its lifetime or less left
(members first), sends each to the hosts that have not taken it, and tops
the pool up when the attach or host outputs fall under half their depth
(pool.attach, pool.host), without waiting for the split's block. The home
is open only during a pass, so the other commands run between passes.`

func (c *cli) cmdKeep(ctx context.Context, args []string) error {
	fs := c.flagSet("keep", keepSynopsis)
	interval := fs.Duration("interval", 30*time.Second, "the time between passes")
	once := fs.Bool("once", false, "run one pass and exit")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("keep takes flags only")
	}
	if *interval <= 0 {
		return usagef("-interval is more than 0")
	}
	for {
		err := c.keepPass(ctx, *fs.home)
		if *once || ctx.Err() != nil {
			return err
		}
		if err != nil {
			c.notef("%v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
}

// kindOrder writes a member before what needs it.
var kindOrder = map[string]int{recMember: 0, recHost: 1, recChallenge: 2}

func (c *cli) keepPass(ctx context.Context, dir string) error {
	h, err := c.open(ctx, dir)
	if errors.Is(err, errInUse) {
		c.notef("the home is in use: this pass is skipped")
		return nil
	}
	if err != nil {
		return err
	}
	defer h.close()
	h.ready(ctx)
	d := h.depths(ctx)
	for _, k := range []string{lotAttach, lotHost} {
		if want := h.cfg.Pool.of(k); want > 0 && d[k].Ready+d[k].Pending < (want+1)/2 {
			if s, err := h.topUp(ctx, h.cfg.Pool); err != nil {
				c.notef("topping the pool up: %v", err)
			} else if s != nil {
				c.notef("split %s sent: its outputs are ready after its block", s.Txid)
			}
			break
		}
	}
	recs := append([]*Rec(nil), h.st.Records...)
	sort.SliceStable(recs, func(i, j int) bool { return kindOrder[recs[i].Kind] < kindOrder[recs[j].Kind] })
	var lines []hostLine
	var errs []error
	for _, r := range recs {
		if h.due(r) {
			if err := h.mint(ctx, r); err != nil {
				errs = append(errs, err)
				continue
			}
			c.printf("%s: written again, until %s", r.what(), time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		}
		lines = append(lines, h.sendRec(ctx, r)...)
	}
	if err := h.save(); err != nil {
		errs = append(errs, err)
	}
	if err := h.report(lines); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
