package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// ready takes into the pool the splits that mined since the last command:
// one question each, no wait.
func (h *home) ready(ctx context.Context) {
	if err := h.collect(ctx, false); err != nil {
		h.c.notef("%v", err)
	}
}

// domain reads -domain: lower case, no trailing dot; empty stays empty.
func domainFlag(s string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(s), ".")
	if d != "" && !zonerec.ValidDomain(d) {
		return "", usagef("not a domain: %q", s)
	}
	return d, nil
}

// recoveryFlag reads -recovery: a public key, kept as its SHA-256.
func recoveryFlag(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(s)
	if err == nil {
		err = zonerec.CheckKey(key)
	}
	if err != nil {
		return nil, usagef("-recovery is a compressed public key, 66 hexadecimal digits")
	}
	sum := sha256.Sum256(key)
	return sum[:], nil
}

// newOrigin is the draft of a new origin over the record set base, on a
// chain output of the pool, and the commitment the record set lists for it.
func (h *home) newOrigin(ctx context.Context, base [32]byte, domain string, recovery []byte) (*draft, [32]byte, error) {
	refs, err := h.peek(ctx, lotChainOrigin, 1)
	if err != nil {
		return nil, [32]byte{}, err
	}
	txid, err := chainHash(refs[0].split.Txid)
	if err != nil {
		return nil, [32]byte{}, err
	}
	var secret [32]byte
	rnd := h.c.random
	if rnd == nil {
		rnd = rand.Reader
	}
	if _, err := io.ReadFull(rnd, secret[:]); err != nil {
		return nil, [32]byte{}, err
	}
	id := zonerec.OriginID(h.genesis(), [32]byte(txid), refs[0].vout)
	o := &zonerec.Origin{ID: id, Genesis: h.genesis(), Owner: h.genesis(), AnchorTxid: [32]byte(txid), AnchorVout: refs[0].vout,
		Base: base, Secret: secret, Serial: 1, Recovery: recovery, Lapse: h.lapseAt()}
	return &draft{id: hex.EncodeToString(id[:]), kind: zonerec.ChainOrigin, origin: o, anchor: &refs[0], domain: domain,
		base: hex.EncodeToString(base[:])}, o.Commitment(), nil
}

// announce prints a chain's identifier and topic, and for an origin the
// text that proves control of its domain (section 11).
func (h *home) announce(d *draft) {
	id, _ := parseID(d.id)
	h.c.printf("%-10s %s", chainWord(d.kind), d.id)
	h.c.printf("%-10s %s", "topic", zonerec.Topic(id))
	if d.kind != zonerec.ChainOrigin {
		return
	}
	name := "<domain>"
	if d.domain != "" {
		name = d.domain
	}
	h.c.printf("%-10s _bdns.%s. TXT \"v=bdns1 zone=%s key=%s\"", "txt", name, zonerec.TopicLetters(id), hex.EncodeToString(h.genesis()))
	// The renderer's zone entry (docs/render.md section 1), ready to paste.
	entry, _ := json.Marshal(struct {
		Domain    string `json:"domain"`
		Origin    string `json:"origin"`
		Key       string `json:"key"`
		RecordSet string `json:"record_set"`
	}{name, d.id, hex.EncodeToString(h.genesis()), d.base})
	h.c.printf("%-10s %s", "renderer", entry)
}

const createSynopsis = `create [-domain NAME] [-recovery PUBKEY] [-linked]

Mint a record set and one origin over it, each a chain of its own: the
origin names the record set as its base, and the record set lists the
origin's commitment. Prints both identifiers and topics, the TXT record
that proves control of the domain, and the renderer's zone entry. The domain is kept in the home
and is in no record. A home that holds a zone already takes another only
with -linked: the two are written under one key and can be grouped.`

func (c *cli) cmdCreate(ctx context.Context, args []string) error {
	fs := c.flagSet("create", createSynopsis)
	domain := fs.String("domain", "", "the origin's domain, kept in the home only")
	recovery := fs.String("recovery", "", "a public key that may replace a lost owner key (its SHA-256 goes in the origin)")
	linked := fs.Bool("linked", false, "in a home that holds a zone already: write this one under the same publisher key, so that anyone can group the two")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("create takes flags only")
	}
	dom, err := domainFlag(*domain)
	if err != nil {
		return err
	}
	rec, err := recoveryFlag(*recovery)
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if err := h.linkable("create", dom, *linked); err != nil {
		return err
	}
	h.ready(ctx)
	refs, err := h.peek(ctx, lotChainSet, 1)
	if err != nil {
		return err
	}
	txid, err := chainHash(refs[0].split.Txid)
	if err != nil {
		return err
	}
	sid := zonerec.RecordSetID(h.genesis(), [32]byte(txid), refs[0].vout)
	origin, commitment, err := h.newOrigin(ctx, sid, dom, rec)
	if err != nil {
		return err
	}
	set := &draft{id: hex.EncodeToString(sid[:]), kind: zonerec.ChainRecordSet, anchor: &refs[0],
		set: &zonerec.RecordSet{ID: sid, Genesis: h.genesis(), Owner: h.genesis(), AnchorTxid: [32]byte(txid), AnchorVout: refs[0].vout,
			Accepts: [][32]byte{commitment}, Lapse: h.lapseAt()}}
	for _, d := range []*draft{set, origin} {
		if err := h.prepare(d); err != nil {
			return err
		}
	}
	h.announce(set)
	h.announce(origin)
	c.printf("%-10s BDNS_ZONES=%s,%s", "hosts", set.id, origin.id)
	return h.publish(ctx, []*draft{set, origin})
}

const originAddSynopsis = `origin add -linked [-zone ID] [-domain NAME] [-recovery PUBKEY] [-wait D]

Mint a second origin over a record set this home holds: a new origin
chain, and a new state of the record set that lists its commitment. The
two domains share the publisher key and the record set, so anyone can
group them: it takes -linked.`

func (c *cli) cmdOriginAdd(ctx context.Context, args []string) error {
	fs := c.flagSet("origin add", originAddSynopsis)
	zone := fs.String("zone", "", "the record set: its identifier, or an origin's domain")
	domain := fs.String("domain", "", "the new origin's domain, kept in the home only")
	recovery := fs.String("recovery", "", "a public key that may replace a lost owner key")
	wait := fs.Duration("wait", 0, "wait this long for the record set's latest state to mine (default: do not wait)")
	linked := fs.Bool("linked", false, "group the new domain with the record set's others on purpose: they share the publisher key and the record set")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("origin add takes flags only")
	}
	dom, err := domainFlag(*domain)
	if err != nil {
		return err
	}
	rec, err := recoveryFlag(*recovery)
	if err != nil {
		return err
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if err := h.linkable("origin add", dom, *linked); err != nil {
		return err
	}
	h.ready(ctx)
	sid, sc, err := h.recordSet(*zone)
	if err != nil {
		return err
	}
	if err := h.settled(ctx, sid, sc, *wait); err != nil {
		return err
	}
	base, _ := parseID(sid)
	origin, commitment, err := h.newOrigin(ctx, base, dom, rec)
	if err != nil {
		return err
	}
	leaves, err := h.leavesOf(sc)
	if err != nil {
		return err
	}
	set, err := h.next(sid, sc, leaves, func(s *zonerec.RecordSet) {
		s.Accepts = append(s.Accepts, commitment)
		sort.Slice(s.Accepts, func(i, j int) bool { return bytes.Compare(s.Accepts[i][:], s.Accepts[j][:]) < 0 })
	})
	if err != nil {
		return err
	}
	for _, d := range []*draft{origin, set} {
		if err := h.prepare(d); err != nil {
			return err
		}
	}
	h.announce(origin)
	c.printf("%-10s BDNS_ZONES gains %s", "hosts", origin.id)
	return h.publish(ctx, []*draft{origin, set})
}

// linkable lets a second zone into a home only when it is asked for with
// -linked. Every chain of a home is written under its publisher key, which
// each origin's _bdns record names, and paid from its pool's transactions:
// two domains in one home can be grouped by anyone. A domain that must not
// be grouped with another takes a home of its own (and on a shared wallet
// a context of its own, which init gives it).
func (h *home) linkable(cmd, domain string, linked bool) error {
	var held []string
	for _, id := range h.chainIDs(zonerec.ChainOrigin) {
		if d := h.st.Chains[id].Domain; d != "" {
			held = append(held, d)
		} else {
			held = append(held, id)
		}
	}
	if len(held) == 0 {
		held = h.chainIDs(zonerec.ChainRecordSet)
	}
	if len(held) == 0 {
		return nil
	}
	list := strings.Join(held, ", ")
	if !linked {
		again := ""
		if cmd == "create" {
			// A create whose hosts did not all take it holds its chains:
			// confirm sends them, and a create again would be a second zone.
			again = " If this is the zone an earlier create made and a host did not take, bdns confirm sends it again: it is not made twice."
		}
		return usagef("%s: this home holds a zone already (%s). A second one here is written under the same publisher key and can be grouped with it by anyone. "+
			"Make a home of its own for it (bdns init -home DIR), or pass -linked to group them on purpose.%s", cmd, list, again)
	}
	name := domain
	if name == "" {
		name = "the new origin"
	}
	h.c.notef("-linked: %s and %s share publisher key %s and this home's pool transactions; anyone can group them", name, list, hex.EncodeToString(h.genesis()))
	return nil
}

// recordSet reads a record set named on the command line: its identifier,
// or the domain of an origin over it.
func (h *home) recordSet(name string) (string, *Chain, error) {
	if _, hexID := parseID(name); name == "" || hexID {
		return h.resolve(name, zonerec.ChainRecordSet)
	}
	_, o, err := h.resolve(name, zonerec.ChainOrigin)
	if err != nil {
		return "", nil, err
	}
	c := h.st.Chains[o.Base]
	if c == nil {
		return "", nil, usagef("this home does not hold the record set of %s", name)
	}
	return o.Base, c, nil
}

// place is where a write goes: an origin's own leaves, or a record set's
// leaves of one scope.
type place struct {
	id     string
	c      *Chain
	scope  []byte
	domain string // lets a name be written in full
}

func (h *home) place(zone, origin, scope string) (*place, error) {
	if origin != "" {
		if zone != "" || scope != "" {
			return nil, usagef("-origin writes the origin's own leaves: it takes no -zone and no -scope")
		}
		id, c, err := h.resolve(origin, zonerec.ChainOrigin)
		if err != nil {
			return nil, err
		}
		return &place{id: id, c: c, domain: c.Domain}, nil
	}
	id, c, err := h.recordSet(zone)
	if err != nil {
		return nil, err
	}
	p := &place{id: id, c: c}
	if scope == "" {
		// A record set under one origin here may take that origin's names.
		var over []*Chain
		for _, oid := range h.chainIDs(zonerec.ChainOrigin) {
			if o := h.st.Chains[oid]; o.Base == id {
				over = append(over, o)
			}
		}
		if len(over) == 1 {
			p.domain = over[0].Domain
		}
		return p, nil
	}
	if sid, ok := parseID(scope); ok {
		if sid == ([32]byte{}) {
			return nil, usagef("-scope is an origin's identifier")
		}
		p.scope = sid[:]
		if o := h.st.Chains[hex.EncodeToString(sid[:])]; o != nil {
			p.domain = o.Domain
		}
		return p, nil
	}
	oid, o, err := h.resolve(scope, zonerec.ChainOrigin)
	if err != nil {
		return nil, err
	}
	sid, _ := parseID(oid)
	p.scope, p.domain = sid[:], o.Domain
	return p, nil
}

// target is the flags every write takes: the place it goes to, how long it
// waits for the latest state to mine, and where the guard key is.
type target struct {
	home                *string
	zone, origin, scope *string
	wait                *time.Duration
	guard               *string
	// own is a write to an origin's own leaves only: with no -origin, the
	// home's one origin.
	own bool
}

// targetFlags adds the write flags to fs. A chain-wide write (the guard)
// takes no -scope.
func targetFlags(fs *flags, scoped bool) *target {
	t := &target{home: fs.home, scope: new(string)}
	t.zone = fs.String("zone", "", "the record set: its identifier, or an origin's domain")
	t.origin = fs.String("origin", "", "an origin's own leaves: its identifier or its domain")
	if scoped {
		t.scope = fs.String("scope", "", "the leaves scoped to one origin: its identifier or its domain")
	}
	t.wait = fs.Duration("wait", 0, "wait this long for the latest state to mine (default: do not wait)")
	t.guard = fs.String("guard", "", "the guard key, for a protected change: a key file or a wallet URL (default config.json guard)")
	return t
}

// guardChange is a write's change of the chain's guard: key nil drops it.
type guardChange struct{ key []byte }

// write publishes the place's chain with its leaves changed by edit, which
// reports whether anything changed, and its guard changed by g when g is
// not nil. A protected change of a chain that has a guard is signed by the
// guard too, or refused before anything is signed (guard.go).
func (c *cli) write(ctx context.Context, t *target, g *guardChange,
	edit func(h *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error)) error {
	h, err := c.open(ctx, *t.home)
	if err != nil {
		return err
	}
	defer h.close()
	if g != nil && g.key != nil {
		if err := h.ownWallet(g.key); err != nil {
			return err
		}
	}
	h.ready(ctx)
	origin := *t.origin
	if t.own && origin == "" {
		if origin, _, err = h.resolve("", zonerec.ChainOrigin); err != nil {
			return err
		}
	}
	p, err := h.place(*t.zone, origin, *t.scope)
	if err != nil {
		return err
	}
	if err := h.settled(ctx, p.id, p.c, *t.wait); err != nil {
		return err
	}
	if p.c = h.st.Chains[p.id]; p.c == nil {
		return fmt.Errorf("chain %s is no longer held", p.id)
	}
	leaves, err := h.leavesOf(p.c)
	if err != nil {
		return err
	}
	before := append([]*zonerec.Leaf(nil), leaves...)
	tip, _, err := h.tipState(p.c)
	if err != nil {
		return err
	}
	changed := false
	if edit != nil {
		if leaves, changed, err = edit(h, p, leaves); err != nil {
			return err
		}
	}
	guard := tip.Guard()
	if g != nil {
		changed = changed || !bytes.Equal(guard, g.key)
		guard = g.key
	}
	if !changed {
		c.printf("no change: the latest state holds exactly this")
		return nil
	}
	if c.plan != nil {
		if g != nil && !bytes.Equal(tip.Guard(), g.key) {
			c.printf("guard    the guard changes: the old guard's key signs this change")
		}
		return c.planReport(ctx, p.domain, before, leaves)
	}
	d, err := h.next(p.id, p.c, leaves, nil)
	if err != nil {
		return err
	}
	if d.set != nil {
		d.set.Guard = guard
	} else {
		d.origin.Guard = guard
	}
	if d.origin != nil && d.origin.Signed() {
		// Every state of a signed origin is signed: a change of its own
		// leaves changes what it answers, and keys 19 to 22 copied from
		// the state before would commit to signatures over the old answer.
		zonerec.SortLeaves(d.leaves)
		if err := h.signDraft(ctx, d, signOpts{}); err != nil {
			return err
		}
	}
	signer, err := h.guardFor(ctx, p, *t.guard, tip.Guard(), before, guard, leaves)
	if err != nil {
		return err
	}
	if err := h.prepare(d); err != nil {
		return err
	}
	if signer != nil {
		if err := h.guardSign(ctx, d, signer, tip, before); err != nil {
			return err
		}
	}
	return h.publish(ctx, []*draft{d})
}

func sameLeaf(a, b *zonerec.Leaf) bool {
	x, err1 := a.Encode()
	y, err2 := b.Encode()
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

const setSynopsis = `set [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME TTL TYPE RECORD...

Write one record set in zone file form, one argument for each record:

  bdns set www 300 A 192.0.2.1 192.0.2.2
  bdns set @ 3600 MX "10 mail" "20 backup.example.net."
  bdns set @ 300 TXT '"v=spf1 -all"'

It replaces every record of that name and type. A name in a record is
relative to the origin unless it ends in a dot. -origin writes into an
origin's own leaves; -scope writes a record set leaf that only one origin
answers.`

func (c *cli) cmdSet(ctx context.Context, args []string) error {
	fs := c.flagSet("set", setSynopsis)
	t := targetFlags(fs, true)
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) < 4 {
		return usagef("set NAME TTL TYPE RECORD...")
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		leaf, err := present.Leaf(rest[0], rest[1], rest[2], rest[3:], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		leaf.Scope = p.scope
		key := leaf.Key()
		for i, l := range leaves {
			if bytes.Equal(l.Key(), key) {
				if sameLeaf(l, leaf) {
					return leaves, false, nil
				}
				leaves[i] = leaf
				return leaves, true, nil
			}
		}
		return append(leaves, leaf), true, nil
	})
}

const deleteSynopsis = `delete [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME [TYPE]

Remove the record set of a name and type, or with no type every record
set of the name, in the place the flags name (as bdns set).`

func (c *cli) cmdDelete(ctx context.Context, args []string) error {
	fs := c.flagSet("delete", deleteSynopsis)
	t := targetFlags(fs, true)
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) < 1 || len(rest) > 2 {
		return usagef("delete NAME [TYPE]")
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		typ := uint16(0)
		if len(rest) == 2 {
			if typ, err = present.Type(rest[1]); err != nil {
				return nil, false, usagef("%v", err)
			}
		}
		var kept []*zonerec.Leaf
		for _, l := range leaves {
			if l.Name.Equal(name) && bytes.Equal(l.Scope, p.scope) && (typ == 0 || l.Type == typ) {
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) == len(leaves) {
			return nil, false, fmt.Errorf("nothing to delete: no such record set in the latest state")
		}
		return kept, true, nil
	})
}

const importSynopsis = `import [-zone ID | -origin ID] [-scope ORIGIN] [-domain NAME] [-wait D] [-guard KEY] ZONEFILE

Read an RFC 1035 master file for the domain into one new state. It
replaces every leaf of the place the flags name (as bdns set) and leaves
the others. SOA and DNSSEC records are left out, with a note: a renderer
writes them. Names at or under the domain are written relative to the
origin.`

func (c *cli) cmdImport(ctx context.Context, args []string) error {
	fs := c.flagSet("import", importSynopsis)
	t := targetFlags(fs, true)
	domain := fs.String("domain", "", "the domain the file is for (default: the one the home keeps)")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usagef("import ZONEFILE")
	}
	dom, err := domainFlag(*domain)
	if err != nil {
		return err
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		if dom == "" {
			dom = p.domain
		}
		if dom == "" {
			return nil, false, usagef("name the file's domain: -domain")
		}
		f, err := os.Open(rest[0])
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		defer func() { _ = f.Close() }()
		read, notes, err := present.Zone(f, dom, rest[0])
		if err != nil {
			return nil, false, usagef("%s: %v", rest[0], err)
		}
		for _, n := range notes {
			c.notef("%s", n)
		}
		var out, old []*zonerec.Leaf
		for _, l := range leaves {
			if bytes.Equal(l.Scope, p.scope) {
				old = append(old, l)
			} else {
				out = append(out, l)
			}
		}
		for _, l := range read {
			l.Scope = p.scope
		}
		zonerec.SortLeaves(read)
		same := len(read) == len(old)
		for i := 0; same && i < len(read); i++ {
			same = sameLeaf(read[i], old[i])
		}
		c.notef("%d record set(s) read from %s", len(read), rest[0])
		return append(out, read...), !same, nil
	})
}
