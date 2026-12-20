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
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/homelock"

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
	// TLS is the hashes of the TLS keys the server may present, 64
	// lower-case hexadecimal digits each, ascending (key 10).
	TLS []string `json:"tls,omitempty"`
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
	if r.Kind == recFinding {
		return r.Txid == "" // written once
	}
	return r.Txid == "" || r.Expiry < now+bound/2
}

// legacyHome refuses a web host command in a home that writes under its
// identity (written by bdns 0.2.0 or earlier): its records would name the
// identity as their writer.
func (h *home) legacyHome() error {
	if h.st.Publisher == "" {
		return usagef("this home writes under its identity key (bdns 0.2.0 or earlier), and a web host's records would name it: " +
			"make a new home for the web host (bdns init -home DIR)")
	}
	return nil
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
		for _, t := range w.TLS {
			b, err := hex.DecodeString(t)
			if err != nil || len(b) != 32 {
				return nil, "", fmt.Errorf("tls key hash %q is not 64 hexadecimal digits", t)
			}
			rec.TLS = append(rec.TLS, [32]byte(b))
		}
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

// outgoing is one carrier on its way to the hosts that have not taken it:
// all a send needs, read under the home's lock, so the send itself runs
// without it.
type outgoing struct {
	txid, topic, what, until string
	beef                     []byte
	readErr                  error
	hosts                    []string
}

// outgoingOf is r's carrier and the hosts that have not taken it.
func (h *home) outgoingOf(r *Rec) *outgoing {
	zone, _ := parseID(r.Zone)
	o := &outgoing{txid: r.Txid, topic: zonerec.Topic(zone), what: r.what(),
		until: time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339)} //nolint:gosec // at most 2^53 - 1
	for _, host := range h.cfg.Hosts {
		if !contains(r.Sent, host) {
			o.hosts = append(o.hosts, host)
		}
	}
	if len(o.hosts) > 0 {
		o.beef, o.readErr = os.ReadFile(h.recordPath(r.Txid))
	}
	return o
}

// send submits the carrier to each host, and returns those that took it.
func (o *outgoing) send(ctx context.Context) ([]string, []hostLine) {
	var took []string
	var out []hostLine
	for _, host := range o.hosts {
		if o.readErr != nil {
			out = append(out, hostLine{host: host, what: o.what, text: o.readErr.Error()})
			continue
		}
		if testSend != nil {
			testSend()
		}
		if _, err := submit(ctx, host, o.topic, o.beef); err != nil {
			// The host keeps a record of this writer, kind and name that
			// expires as late or later (rule held): a newer write took this
			// one's place, and there is nothing to send.
			if strings.Contains(err.Error(), "refused, held") {
				took = append(took, host)
				out = append(out, hostLine{host: host, what: o.what, ok: true, text: fmt.Sprintf("carrier %s not needed: the host holds a later one", o.txid)})
				continue
			}
			out = append(out, hostLine{host: host, what: o.what, text: fmt.Sprintf("carrier %s: %v", o.txid, err)})
			continue
		}
		took = append(took, host)
		out = append(out, hostLine{host: host, what: o.what, ok: true, text: fmt.Sprintf("carrier %s admitted, until %s", o.txid, o.until)})
	}
	return took, out
}

// testSend, in a test, runs before each carrier is submitted.
var testSend func()

// sendRec hands r's carrier to every host that has not taken it.
func (h *home) sendRec(ctx context.Context, r *Rec) []hostLine {
	took, lines := h.outgoingOf(r).send(ctx)
	r.Sent = append(r.Sent, took...)
	return lines
}

// settleFindings forgets each finding that a host took, or that lapsed:
// a finding is written once, and kept only until it is delivered.
func (h *home) settleFindings() {
	now := uint64(h.c.now().Unix()) //nolint:gosec // a clock after 1970
	for _, r := range h.dropRecs(func(r *Rec) bool { return r.Kind != recFinding || len(r.Sent) == 0 && r.Expiry >= now }) {
		_ = os.Remove(h.recordPath(r.Txid))
	}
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

// job is a record a command writes: minted again when mint is set, and
// sent to the hosts that lack its latest carrier either way.
type job struct {
	r    *Rec
	mint bool
}

// writeRecs mints and sends records in order: a member before the host
// record and the challenges that need it (rule unnamed). A live record that
// is not due and did not change is only sent again where it is missing.
func (h *home) writeRecs(ctx context.Context, jobs ...job) error {
	var lines []hostLine
	for _, j := range jobs {
		if j.mint || h.due(j.r) {
			if err := h.mint(ctx, j.r); err != nil {
				return errors.Join(err, h.report(lines))
			}
		} else {
			h.c.printf("%s: live until %s and not due: sent where missing, not written again (-force writes it)", j.r.what(),
				time.Unix(int64(j.r.Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		}
		lines = append(lines, h.sendRec(ctx, j.r)...)
	}
	h.settleFindings()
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

const memberSynopsis = `member [-host KEY] [-force] ZONE NAME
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
	force := fs.Bool("force", false, "write the member (and its host record) again although it is live and not due")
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
	if err := h.legacyHome(); err != nil {
		return err
	}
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
	changed := m.Host != host
	m.Host = host
	jobs := []job{{r: m, mint: *force || changed}}
	if host == hex.EncodeToString(h.genesis()) {
		switch hr := h.findRec(recHost, zone, nil); {
		case h.st.Web == nil:
			c.notef("this home names no host record yet: bdns host writes it on this zone, after the member")
		case hr == nil:
			hr = &Rec{Kind: recHost, Zone: zone}
			h.st.Records = append(h.st.Records, hr)
			jobs = append(jobs, job{r: hr, mint: true})
		default:
			jobs = append(jobs, job{r: hr, mint: *force})
		}
	}
	return h.writeRecs(ctx, jobs...)
}

const hostSynopsis = `host [-addr IP,...] [-port N] [-alpn LIST] [-ca DOMAIN] [-account URI]
     [-methods LIST] [-location IATA] [-tls LIST] [-force]
host -drop

Write this home's host record (spec section 10): where its server answers,
signed by this home's publisher key. Flags change the record this home
keeps (the first needs -addr); with none it is written again as it is. It
goes on the topic of each zone where a member of this home names it,
after the member, and bdns keep renews it. -drop stops renewing it.

-tls lists the TLS keys the server may present, at most four: each a
SHA-256 hash of the key's SubjectPublicKeyInfo in 64 hexadecimal digits,
or a PEM file (a certificate, a public key or a private key) whose key is
hashed. At a signed front door a member whose host record lists none is
not answered, and the renderer writes TLSA 3 1 1 from them. To roll a key,
list the next one, wait two lifetimes of the record, deploy it, then list
the new one alone. -tls "" lists none.`

func (c *cli) cmdHost(ctx context.Context, args []string) error {
	fs := c.flagSet("host", hostSynopsis)
	addr := fs.String("addr", "", "the server's addresses, comma separated, IPv4 or IPv6")
	port := fs.Uint("port", 443, "the HTTPS port")
	alpn := fs.String("alpn", "", "ALPN protocols, comma separated, such as h2,http/1.1")
	ca := fs.String("ca", "", "the certificate authority's CAA domain, such as ca.example.org")
	account := fs.String("account", "", "the account URI at that authority")
	methods := fs.String("methods", "", "ACME validation methods, comma separated, such as dns-01 (RFC 8657)")
	location := fs.String("location", "", "an IATA metro code, three letters")
	tlsKeys := fs.String("tls", "", "TLS keys the server may present: SPKI SHA-256 hashes or PEM files, comma separated, at most 4")
	drop := fs.Bool("drop", false, "stop renewing the host record")
	force := fs.Bool("force", false, "write the host record again although it is live, unchanged and not due")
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
	if err := h.legacyHome(); err != nil {
		return err
	}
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
	if set["tls"] {
		hashes, err := tlsHashes(splitList(*tlsKeys))
		if err != nil {
			return usagef("-tls: %v", err)
		}
		spec.TLS = hashes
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
	changed := old == nil || !reflect.DeepEqual(*old, spec)
	own := hex.EncodeToString(h.genesis())
	var jobs []job
	for _, m := range append([]*Rec(nil), h.st.Records...) {
		if m.Kind != recMember || m.Host != own {
			continue
		}
		hr := h.findRec(recHost, m.Zone, nil)
		fresh := hr == nil
		if fresh {
			hr = &Rec{Kind: recHost, Zone: m.Zone}
			h.st.Records = append(h.st.Records, hr)
		}
		if !containsJob(jobs, hr) {
			jobs = append(jobs, job{r: hr, mint: fresh || changed || *force})
		}
	}
	if len(jobs) == 0 {
		c.printf("no member of this home names this host yet: the host record is written on each zone after its member (bdns member)")
		return h.save()
	}
	return h.writeRecs(ctx, jobs...)
}

func containsJob(jobs []job, r *Rec) bool {
	for _, j := range jobs {
		if j.r == r {
			return true
		}
	}
	return false
}

const challengeSynopsis = `challenge [-force] ZONE NAME TEXT...
          challenge -drop ZONE NAME

Ask for _acme-challenge.<NAME> TXT texts (spec section 9, kind challenge):
1 to 4 texts of base64url letters, each up to 255. A renderer answers them
only while this home's member at NAME is answered. Each lasts 10 minutes,
and bdns keep renews it until -drop: an ACME client's hook runs
challenge before the validation and challenge -drop after it.`

func (c *cli) cmdChallenge(ctx context.Context, args []string) error {
	fs := c.flagSet("challenge", challengeSynopsis)
	drop := fs.Bool("drop", false, "stop renewing the texts")
	force := fs.Bool("force", false, "write the texts again although they are live, unchanged and not due")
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
	if err := h.legacyHome(); err != nil {
		return err
	}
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
	changed := !reflect.DeepEqual(r.Texts, texts)
	r.Texts = texts
	return h.writeRecs(ctx, job{r: r, mint: changed || *force})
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
	if err := h.legacyHome(); err != nil {
		return err
	}
	h.ready(ctx)
	h.printWriter()
	// Kept until a host takes it (bdns keep sends it again), then
	// forgotten: a finding is never renewed.
	r := &Rec{Kind: recFinding, Zone: zone, Name: name, Host: hex.EncodeToString(k[0])}
	h.st.Records = append(h.st.Records, r)
	return h.writeRecs(ctx, job{r: r, mint: true})
}

const keepSynopsis = `keep [-interval D] [-once] [-sign]

Keep this home's records alive, a daemon: each pass writes again every
member, host record and challenge with half its lifetime or less left
(members first), sends each to the hosts that have not taken it, and tops
the pool up when the attach or host outputs fall under half their depth
(pool.attach, pool.host), without waiting for the split's block. The home
is open only during a pass, so the other commands run between passes.
With -sign, each pass first signs again every signed origin whose record
set moved on or whose signatures are due (bdns sign).`

func (c *cli) cmdKeep(ctx context.Context, args []string) error {
	fs := c.flagSet("keep", keepSynopsis)
	interval := fs.Duration("interval", 30*time.Second, "the time between passes")
	once := fs.Bool("once", false, "run one pass and exit")
	sign := fs.Bool("sign", false, "sign the home's signed origins again when their record set moves on or their signatures are due")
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
		var err error
		if *sign {
			err = c.keepSign(ctx, *fs.home)
		}
		if !errors.Is(err, homelock.ErrLeased) {
			err = errors.Join(err, c.keepPass(ctx, *fs.home))
		}
		// A home leased to another host stays refused until the operator
		// moves it: keep stops rather than asking again every pass.
		if *once || ctx.Err() != nil || errors.Is(err, homelock.ErrLeased) {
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

// keepPass is one pass of bdns keep, in three steps so that the home's
// lock is never held over a send to the hosts: under the lock, mint what
// is due and save; without it, send; under the lock again, record which
// hosts took what. A command such as an ACME hook's bdns challenge waits
// at most for the first or the last step.
func (c *cli) keepPass(ctx context.Context, dir string) error {
	outs, errs, err := c.keepMint(ctx, dir)
	if err != nil {
		return err
	}
	var lines []hostLine
	took := map[string][]string{}
	for _, o := range outs {
		t, ls := o.send(ctx)
		took[o.txid] = t
		lines = append(lines, ls...)
	}
	h, err := c.open(ctx, dir)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("recording what the hosts took: %w", err))...)
	}
	defer h.close()
	for _, r := range h.st.Records {
		for _, host := range took[r.Txid] {
			if !contains(r.Sent, host) {
				r.Sent = append(r.Sent, host)
			}
		}
	}
	h.settleFindings()
	if err := h.save(); err != nil {
		errs = append(errs, err)
	}
	if err := h.report(lines); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// keepMint is keep's first step, under the home's lock: the pool topped up
// when shallow, each due record minted and saved, and what each record has
// yet to reach.
func (c *cli) keepMint(ctx context.Context, dir string) ([]*outgoing, []error, error) {
	h, err := c.open(ctx, dir)
	if errors.Is(err, errInUse) {
		c.notef("the home is in use: this pass is skipped")
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer h.close()
	if err := h.legacyHome(); err != nil {
		return nil, nil, err
	}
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
	var outs []*outgoing
	var errs []error
	for _, r := range recs {
		if h.due(r) {
			if err := h.mint(ctx, r); err != nil {
				errs = append(errs, err)
				continue
			}
			c.printf("%s: written again, until %s", r.what(), time.Unix(int64(r.Expiry), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
		}
		if o := h.outgoingOf(r); len(o.hosts) > 0 {
			outs = append(outs, o)
		}
	}
	if err := h.save(); err != nil {
		errs = append(errs, err)
	}
	return outs, errs, nil
}

// tlsHashes reads -tls's items: a SPKI SHA-256 hash in hexadecimal, or a
// PEM file whose key is hashed. The hashes come back distinct, ascending,
// at most zonerec.MaxTLS.
func tlsHashes(items []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, it := range items {
		h := strings.ToLower(it)
		if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
			pem, rerr := os.ReadFile(it) //nolint:gosec // the operator's own file
			if rerr != nil {
				return nil, fmt.Errorf("%q is neither 64 hexadecimal digits nor a readable file", it)
			}
			if h, err = present.SPKIHash(pem); err != nil {
				return nil, fmt.Errorf("%s: %v", it, err)
			}
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if len(out) > zonerec.MaxTLS {
		return nil, fmt.Errorf("%d keys: a host record lists at most %d", len(out), zonerec.MaxTLS)
	}
	sort.Strings(out)
	return out, nil
}
