package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/chaincfg"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// A read asks one overlay host and believes nothing it says: every token
// is decoded and held to the chain's rules from seq 0, every leaves object
// to the state that commits to it, and every proof to the root and count
// of a state verified here.

// verifyf is the error of what a host answered that does not verify.
func verifyf(format string, args ...any) error { return failf(exitVerify, format, args...) }

// reader reads one chain from one host (internal/chainread, which the
// renderer shares).
type reader = chainread.Reader

// readErr gives what the reader could not verify the command's exit code.
func readErr(err error) error {
	var v *chainread.VerifyError
	if errors.As(err, &v) {
		return &exitError{code: exitVerify, err: err}
	}
	return err
}

// opened is a state's leaves, read and held to the state, also when they
// fail one of checks C2 to C7: then with the check.
func opened(ctx context.Context, r *reader, s *chainread.Seen) ([]*zonerec.Leaf, *chainread.CheckError, error) {
	l, check, err := r.Opened(ctx, s)
	return l, check, readErr(err)
}

// checkFailed is the error of a read whose state fails one of checks C2
// to C6: exit 5, as the command's own checks.
func checkFailed(check *chainread.CheckError, what string) error {
	return failf(exitCheck, "%v: %s", check, what)
}

// guarded is the guard check of the state at index i (spec section 5.1),
// as the renderer applies it, from the leaves themselves: a
// *chainread.GuardError when it marks the state. A state that fails one
// of C2 to C7 is that check's to report, and is not marked here.
func guarded(ctx context.Context, r *reader, i int) (*chainread.GuardError, error) {
	err := r.Guard(ctx, i)
	var ge *chainread.GuardError
	if errors.As(err, &ge) {
		return ge, nil
	}
	return nil, readErr(err)
}

// stoppedAt is the index of the first state at or before i with a critical
// extension this version does not know, and its kind; -1 when none has
// one. The renderer renders no state at or after it.
func stoppedAt(r *reader, i int) (int, uint64) {
	for k := 0; k <= i && k < len(r.Chain); k++ {
		if kind, ok := r.Chain[k].St.UnknownCritical(func(uint64) bool { return false }); ok {
			return k, kind
		}
	}
	return -1, 0
}

// rendering is the index of the latest state at or before i that renders:
// one before any state with an unknown critical extension, that neither
// checks C2 to C7 nor the guard check mark. A renderer that rendered it
// keeps the zone so until a state that passes. -1 when there is none.
func rendering(ctx context.Context, r *reader, i int) (int, error) {
	if k, _ := stoppedAt(r, i); k >= 0 {
		i = k - 1
	}
	for j := i; j >= 0; j-- {
		_, check, err := opened(ctx, r, r.Chain[j])
		if err != nil {
			return 0, err
		}
		if check != nil {
			continue
		}
		ge, err := guarded(ctx, r, j)
		if err != nil {
			return 0, err
		}
		if ge == nil {
			return j, nil
		}
	}
	return -1, nil
}

// guardLabel is the guard check's label (spec section 12.2, rule 17).
var guardLabel = zonerec.Reason(zonerec.ErrGuard)

// notRendered is how a line names why a state is not rendered.
func notRendered(label string) string {
	if label == guardLabel {
		return "not rendered: fails the guard check"
	}
	return fmt.Sprintf("not rendered: fails check %s (%s)", chainread.CheckNumber(label), label)
}

// extend reads the chain's states from seq on (chainread.Reader.Extend).
func extend(ctx context.Context, r *reader, from uint64) (int, error) {
	first, err := r.Extend(ctx, from)
	return first, readErr(err)
}

// leafView is a leaf as the command prints it.
type leafView struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     uint32   `json:"ttl"`
	Scope   string   `json:"scope,omitempty"`
	Records []string `json:"records"`
}

func viewLeaf(l *zonerec.Leaf) leafView {
	return leafView{Name: l.Name.String(), Type: present.TypeName(l.Type), TTL: l.TTL, Scope: hex.EncodeToString(l.Scope), Records: present.Records(l)}
}

func viewLeaves(ls []*zonerec.Leaf) []leafView {
	out := make([]leafView, 0, len(ls))
	for _, l := range ls {
		out = append(out, viewLeaf(l))
	}
	return out
}

// lines are a leaf's records, one a line, as a zone file writes them.
func (v leafView) lines(prefix string) []string {
	out := make([]string, 0, len(v.Records))
	for _, r := range v.Records {
		s := fmt.Sprintf("%s%s %d %s %s", prefix, v.Name, v.TTL, v.Type, r)
		if v.Scope != "" {
			s += " ; scope " + v.Scope
		}
		out = append(out, s)
	}
	return out
}

// change is one state's change of leaves from the state before it.
type change struct {
	Added   []leafView `json:"added"`
	Removed []leafView `json:"removed"`
	Changed []leafView `json:"changed"`
}

// diff is what cur changed from prev: leaves added, leaves removed, and
// leaves of a key both hold whose TTL or records differ, as cur has them.
func diff(prev, cur []*zonerec.Leaf) change {
	c := change{Added: []leafView{}, Removed: []leafView{}, Changed: []leafView{}}
	old := map[string]*zonerec.Leaf{}
	for _, l := range prev {
		old[string(l.Key())] = l
	}
	for _, l := range cur {
		k := string(l.Key())
		o, ok := old[k]
		switch {
		case !ok:
			c.Added = append(c.Added, viewLeaf(l))
		case !sameLeaf(o, l):
			c.Changed = append(c.Changed, viewLeaf(l))
		}
		delete(old, k)
	}
	for _, l := range prev {
		if _, gone := old[string(l.Key())]; gone {
			c.Removed = append(c.Removed, viewLeaf(l))
		}
	}
	return c
}

// event is one line of bdns follow (docs/follow.md). The members and their
// order are a stable interface.
type event struct {
	Zone  string `json:"zone"`
	Seq   uint64 `json:"seq"`
	Txid  string `json:"txid"`
	Mined bool   `json:"mined"`
	change
	// Check is the label of the check of C2 to C7 the state fails, or
	// "guard" for the guard check: the chain goes on through it, and it is
	// not rendered.
	Check string `json:"check,omitempty"`
}

// eventAt is the event of the state at seq i.
func eventAt(ctx context.Context, r *reader, i int) (*event, error) {
	s := r.Chain[i]
	if _, critical := s.St.UnknownCritical(func(uint64) bool { return false }); critical {
		return nil, failf(exitFailed, "the state at seq %d has a critical extension this version does not know: it cannot be read", i)
	}
	// A state that fails a check is in the chain: its leaves are what the
	// next state's change is against.
	cur, check, err := opened(ctx, r, s)
	if err != nil {
		return nil, err
	}
	var prev []*zonerec.Leaf
	if i > 0 {
		if prev, _, err = opened(ctx, r, r.Chain[i-1]); err != nil {
			return nil, err
		}
	}
	ev := &event{Zone: hex.EncodeToString(r.Zone[:]), Seq: s.St.Seq(), Txid: s.Tx.TxID().String(), Mined: s.Mined, change: diff(prev, cur)}
	if check != nil {
		ev.Check = check.Label
	} else {
		ge, err := guarded(ctx, r, i)
		if err != nil {
			return nil, err
		}
		if ge != nil {
			ev.Check = guardLabel
		}
	}
	return ev, nil
}

// source is what a read command needs of a home: the hosts and the
// headers. A read takes no lock on the home and spends nothing.
type source struct {
	hosts   []string
	headers chaintracker.ChainTracker
	proof   func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error)
	txRaw   func(ctx context.Context, txid string) ([]byte, error)
	zone    [32]byte
}

// readFlags are the flags every read command takes.
type readFlags struct {
	*flags
	zone, origin, host *string
}

func (c *cli) readFlagSet(name, synopsis string) *readFlags {
	fs := c.flagSet(name, synopsis)
	return &readFlags{flags: fs,
		zone:   fs.String("zone", "", "a chain: its identifier, or for a record set an origin's domain"),
		origin: fs.String("origin", "", "an origin: its identifier or its domain"),
		host:   fs.String("host", "", "the overlay host to ask (default: the configuration's, in order)")}
}

// source opens the home far enough to read: its configuration, and the
// chain the flags name. An identifier needs no chain of the home.
func (c *cli) source(_ context.Context, f *readFlags) (*source, error) {
	cfg, err := loadConfig(*f.home)
	if err != nil {
		return nil, err
	}
	spec, err := cfg.spec()
	if err != nil {
		return nil, err
	}
	view, err := chaincfg.Open(spec)
	if err != nil {
		return nil, err
	}
	s := &source{hosts: cfg.Hosts, headers: view.Headers, proof: view.Chain.Proof, txRaw: view.Chain.TxRaw}
	if *f.host != "" {
		s.hosts = []string{strings.TrimRight(*f.host, "/")}
	}
	if len(s.hosts) == 0 {
		return nil, usagef("no overlay host to ask: -host, or hosts in config.json")
	}
	name, kind := *f.zone, zonerec.ChainRecordSet
	if *f.origin != "" {
		if *f.zone != "" {
			return nil, usagef("name -zone or -origin, not both")
		}
		name, kind = *f.origin, zonerec.ChainOrigin
	}
	if id, ok := parseID(name); ok {
		s.zone = id
		return s, nil
	}
	h, err := c.peekHome(*f.home, cfg)
	if err != nil {
		return nil, err
	}
	var id string
	if kind == zonerec.ChainOrigin {
		id, _, err = h.resolve(name, kind)
	} else {
		id, _, err = h.recordSet(name)
	}
	if err != nil {
		return nil, err
	}
	s.zone, _ = parseID(id)
	return s, nil
}

// peekHome is the home's chains, read and not opened: a read command
// takes no lock.
func (c *cli) peekHome(dir string, cfg *Config) (*home, error) {
	h := &home{c: c, dir: dir, cfg: cfg, st: &State{Chains: map[string]*Chain{}}}
	if raw, err := os.ReadFile(statePath(dir)); err == nil {
		if err := json.Unmarshal(raw, h.st); err != nil {
			return nil, fmt.Errorf("%s: %w", statePath(dir), err)
		}
	}
	return h, nil
}

// read reads and verifies the whole chain from the first host that
// answers. A host that answers what does not verify ends the read.
func (s *source) read(ctx context.Context) (*reader, error) {
	var errs []error
	for _, host := range s.hosts {
		r := &reader{Host: host, Zone: s.zone, Headers: s.headers, Proof: s.proof, TxRaw: s.txRaw}
		if _, err := extend(ctx, r, 0); err != nil {
			var e *exitError
			if errors.As(err, &e) {
				return nil, fmt.Errorf("%s: %w", host, err)
			}
			var nl *chainread.NoLookupError
			if errors.As(err, &nl) {
				err = fmt.Errorf("%w; ask an overlay engine instead: -host URL, or one in hosts in config.json (a host a read asks must answer the lookup service)", err)
			}
			errs = append(errs, err)
			continue
		}
		if len(r.Chain) == 0 {
			errs = append(errs, fmt.Errorf("%s holds nothing it believes of chain %s (does it carry the topic %s?)", host, hex.EncodeToString(s.zone[:]), zonerec.Topic(s.zone)))
			continue
		}
		return r, nil
	}
	return nil, errors.Join(errs...)
}

const showSynopsis = `show [-zone ID | -origin ID] [-host URL] [-json]

The chain's latest state and its records, as an overlay host answers
them, verified here: every token from seq 0 (identifier, continuity, lock,
signature, proof against the headers), then the leaves object against the
state (checks C1 to C7) and the guard check. A latest state that fails
one is marked not rendered, printed with the state that renders, and
exits 5.`

func (c *cli) cmdShow(ctx context.Context, args []string) error {
	fs := c.readFlagSet("show", showSynopsis)
	asJSON := fs.Bool("json", false, "print one JSON object")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("show takes flags only")
	}
	src, err := c.source(ctx, fs)
	if err != nil {
		return err
	}
	r, err := src.read(ctx)
	if err != nil {
		return err
	}
	s := r.Chain[len(r.Chain)-1]
	st := s.St
	root := st.Root()
	view := struct {
		Zone     string     `json:"zone"`
		Chain    string     `json:"chain"`
		Topic    string     `json:"topic"`
		Host     string     `json:"host"`
		Seq      uint64     `json:"seq"`
		Token    string     `json:"token"`
		Mined    bool       `json:"mined"`
		Height   uint32     `json:"height,omitempty"`
		Lapse    uint64     `json:"lapse"`
		Genesis  string     `json:"genesis"`
		Owner    string     `json:"owner"`
		Guard    string     `json:"guard,omitempty"`
		Count    uint64     `json:"count"`
		Root     string     `json:"root"`
		Accepts  []string   `json:"accepts,omitempty"`
		Base     string     `json:"base,omitempty"`
		Serial   uint32     `json:"serial,omitempty"`
		Critical *uint64    `json:"critical,omitempty"`
		Check    string     `json:"check,omitempty"`
		Leaves   []leafView `json:"leaves"`
		// Renders, when the latest state is not rendered, is the state that
		// renders: the latest that passes every check.
		Renders *rendersView `json:"renders,omitempty"`
		// StoppedBy is an earlier state with a critical extension this
		// version does not know: no state at or after it renders.
		StoppedBy *stoppedView `json:"stopped_by,omitempty"`
	}{Zone: hex.EncodeToString(r.Zone[:]), Chain: string(st.Chain), Topic: zonerec.Topic(r.Zone), Host: r.Host, Seq: st.Seq(),
		Token: s.Outpoint().String(), Mined: s.Mined, Height: s.Height, Lapse: st.Lapse(), Genesis: hex.EncodeToString(st.Genesis()),
		Owner: hex.EncodeToString(st.Owner()), Guard: hex.EncodeToString(st.Guard()), Count: st.Count(), Root: hex.EncodeToString(root[:]), Leaves: []leafView{}}
	if st.Set != nil {
		for _, a := range st.Set.Accepts {
			view.Accepts = append(view.Accepts, hex.EncodeToString(a[:]))
		}
	} else {
		view.Base, view.Serial = hex.EncodeToString(st.Origin.Base[:]), st.Origin.Serial
	}
	var check *chainread.CheckError
	var guard *chainread.GuardError
	if kind, critical := st.UnknownCritical(func(uint64) bool { return false }); critical {
		view.Critical = &kind
	} else {
		var leaves []*zonerec.Leaf
		if leaves, check, err = opened(ctx, r, s); err != nil {
			return err
		}
		view.Leaves = viewLeaves(leaves)
		if check != nil {
			view.Check = check.Label
		} else if guard, err = guarded(ctx, r, len(r.Chain)-1); err != nil {
			return err
		} else if guard != nil {
			view.Check = guardLabel
		}
		// An earlier state with an unknown critical extension stops the
		// chain for the renderer: this one is not rendered either.
		if k, kind := stoppedAt(r, len(r.Chain)-1); k >= 0 {
			view.StoppedBy = &stoppedView{Seq: r.Chain[k].St.Seq(), Kind: kind}
		}
		if view.Check != "" || view.StoppedBy != nil {
			j, err := rendering(ctx, r, len(r.Chain)-1)
			if err != nil {
				return err
			}
			view.Renders = &rendersView{Leaves: []leafView{}}
			if j >= 0 {
				rs := r.Chain[j]
				l, _, err := opened(ctx, r, rs)
				if err != nil {
					return err
				}
				seq := rs.St.Seq()
				view.Renders.Seq, view.Renders.Token, view.Renders.Leaves = &seq, rs.Outpoint().String(), viewLeaves(l)
			}
		}
	}
	// A latest state that fails a check, the guard check included, is
	// printed with the state that renders, and exits 5.
	failed := func() error {
		switch {
		case check != nil:
			return checkFailed(check, "it is the chain's latest state and is not rendered")
		case guard != nil:
			return failf(exitCheck, "%v: it is the chain's latest state and is not rendered", guard)
		}
		return nil
	}
	if *asJSON {
		enc := json.NewEncoder(c.out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(view); err != nil {
			return err
		}
		return failed()
	}
	c.printf("%-8s %s", "zone", view.Zone)
	c.printf("%-8s %s", "chain", view.Chain)
	c.printf("%-8s %s", "topic", view.Topic)
	c.printf("%-8s %s", "host", view.Host)
	c.printf("%-8s %d", "seq", view.Seq)
	c.printf("%-8s %s", "token", view.Token)
	if view.Mined {
		c.printf("%-8s yes, at height %d", "mined", view.Height)
	} else {
		c.printf("%-8s no: believed until %s", "mined", time.Unix(int64(view.Lapse), 0).UTC().Format(time.RFC3339)) //nolint:gosec // at most 2^53 - 1
	}
	c.printf("%-8s %s", "owner", view.Owner)
	if view.Guard != "" {
		c.printf("%-8s %s", "guard", view.Guard)
	}
	if st.Set != nil {
		c.printf("%-8s %s", "accepts", strings.Join(view.Accepts, " "))
	} else {
		c.printf("%-8s %s", "base", view.Base)
		c.printf("%-8s %d", "serial", view.Serial)
	}
	switch {
	case view.Check != "":
		c.printf("%-8s %s", "status", notRendered(view.Check))
	case view.StoppedBy != nil:
		c.printf("%-8s not rendered: the state at seq %d has a critical extension of kind %d that this version does not know", "status", view.StoppedBy.Seq, view.StoppedBy.Kind)
	}
	c.printf("%-8s %d leaves under root %s", "leaves", view.Count, view.Root)
	if view.Critical != nil {
		c.printf("the state has a critical extension of kind %d that this version does not know: its records are not read", *view.Critical)
		return nil
	}
	for _, l := range view.Leaves {
		for _, line := range l.lines("") {
			c.printf("%s", line)
		}
	}
	if rv := view.Renders; rv != nil {
		if rv.Seq == nil {
			c.printf("%-8s none: no state of the chain passes every check", "renders")
		} else {
			c.printf("%-8s seq %d, token %s: the latest state that passes every check, %d leaves", "renders", *rv.Seq, rv.Token, len(rv.Leaves))
			for _, l := range rv.Leaves {
				for _, line := range l.lines("  ") {
					c.printf("%s", line)
				}
			}
		}
	}
	return failed()
}

// stoppedView is the state with an unknown critical extension that stops
// the chain for the renderer, and the extension's kind.
type stoppedView struct {
	Seq  uint64 `json:"seq"`
	Kind uint64 `json:"kind"`
}

// rendersView is the state that renders, as show prints it when the
// latest state does not: nil Seq when no state of the chain renders.
type rendersView struct {
	Seq    *uint64    `json:"seq,omitempty"`
	Token  string     `json:"token,omitempty"`
	Leaves []leafView `json:"leaves"`
}

const logSynopsis = `log [-zone ID | -origin ID] [-host URL] [-from SEQ] [-json]

The chain's states, verified as bdns show verifies them: seq, token,
mined or not, owner, and what each changed from the state before it.`

func (c *cli) cmdLog(ctx context.Context, args []string) error {
	fs := c.readFlagSet("log", logSynopsis)
	from := fs.Uint64("from", 0, "the first seq to print")
	asJSON := fs.Bool("json", false, "print one JSON object a line")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("log takes flags only")
	}
	src, err := c.source(ctx, fs)
	if err != nil {
		return err
	}
	r, err := src.read(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(c.out)
	// A from past the chain's end prints nothing.
	start := len(r.Chain)
	if *from < uint64(start) {
		start = int(*from) //nolint:gosec // below the chain's length
	}
	for i := start; i < len(r.Chain); i++ {
		s := r.Chain[i]
		ev, err := eventAt(ctx, r, i)
		if err != nil {
			return err
		}
		owner := hex.EncodeToString(s.St.Owner())
		if *asJSON {
			if err := enc.Encode(struct {
				*event
				Owner  string `json:"owner"`
				Height uint32 `json:"height,omitempty"`
			}{ev, owner, s.Height}); err != nil {
				return err
			}
			continue
		}
		mined := "unmined"
		if s.Mined {
			mined = fmt.Sprintf("mined at %d", s.Height)
		}
		line := fmt.Sprintf("seq %d  %s  %s  owner %s  +%d -%d ~%d", ev.Seq, ev.Txid, mined, owner, len(ev.Added), len(ev.Removed), len(ev.Changed))
		switch {
		case ev.Check == guardLabel:
			line += "  " + notRendered(ev.Check)
		case ev.Check != "":
			line += fmt.Sprintf("  fails check %s (%s): not rendered", chainread.CheckNumber(ev.Check), ev.Check)
		}
		c.printf("%s", line)
		for _, g := range []struct {
			mark   string
			leaves []leafView
		}{{"  + ", ev.Added}, {"  - ", ev.Removed}, {"  ~ ", ev.Changed}} {
			for _, l := range g.leaves {
				for _, line := range l.lines(g.mark) {
					c.printf("%s", line)
				}
			}
		}
	}
	return nil
}

const followSynopsis = `follow [-zone ID | -origin ID] [-host URL] [-from SEQ] [-interval D] [-once]

Stream the chain's changes as JSON lines, one object for each state,
verified as bdns show verifies them. docs/follow.md is the format.`

func (c *cli) cmdFollow(ctx context.Context, args []string) error {
	fs := c.readFlagSet("follow", followSynopsis)
	from := fs.Uint64("from", 0, "the first seq to print: one more than the last seq read")
	interval := fs.Duration("interval", 30*time.Second, "how often the host is asked")
	once := fs.Bool("once", false, "print what the host holds now and stop")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("follow takes flags only")
	}
	if *interval <= 0 {
		return usagef("-interval is more than nothing")
	}
	src, err := c.source(ctx, fs)
	if err != nil {
		return err
	}
	var r *reader
	enc := json.NewEncoder(c.out)
	// pass reads what is new and prints it. The chain is verified from seq
	// 0 on the first pass; after it, from the first state not yet mined.
	pass := func() error {
		first := 0
		if r == nil {
			var err error
			if r, err = src.read(ctx); err != nil {
				r = nil
				return err
			}
		} else {
			at := uint64(len(r.Chain))
			if at > 0 && !r.Chain[at-1].Mined {
				at--
			}
			var err error
			if first, err = extend(ctx, r, at); err != nil {
				return err
			}
		}
		for i := first; i < len(r.Chain); i++ {
			if uint64(i) < *from { //nolint:gosec // a slice index
				continue
			}
			ev, err := eventAt(ctx, r, i)
			if err != nil {
				return err
			}
			if err := enc.Encode(ev); err != nil {
				return err
			}
		}
		return nil
	}
	for {
		err := pass()
		var e *exitError
		switch {
		case err == nil:
		case *once || errors.As(err, &e):
			return err
		default:
			c.notef("%v", err)
		}
		if *once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
}

const proveSynopsis = `prove [-zone ID | -origin ID] [-scope ORIGIN] [-host URL] [-out FILE] [-state-out FILE] [-no-leaves] NAME [TYPE]
       bdns prove -verify FILE -state FILE

Ask a host for a proof that the record set of a name and type is in the
latest state, or is not (with no type: every record set of the name), and
verify it here against the root and count of the state, itself verified
as bdns show verifies it. -out keeps the proof's bytes and -state-out the
state token's BEEF; -verify checks a kept proof against a kept state.
A proof that holds is not enough: the state's leaves are read and held to
checks C2 to C7 and the guard check, as a renderer holds them, and a state
that fails one exits 5 (-no-leaves skips that read). Exits 6 when the
proof does not hold.`

func (c *cli) cmdProve(ctx context.Context, args []string) error {
	fs := c.readFlagSet("prove", proveSynopsis)
	scope := fs.String("scope", "", "the leaf's scope: an origin's identifier or its domain")
	out := fs.String("out", "", "write the proof's bytes to this file")
	stateOut := fs.String("state-out", "", "write the state token's BEEF to this file")
	verify := fs.String("verify", "", "check the proof in this file")
	stateIn := fs.String("state", "", "with -verify: the state token's BEEF")
	noLeaves := fs.Bool("no-leaves", false, "do not read the state's leaves to apply the checks")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if *verify != "" {
		if *stateIn == "" || len(rest) > 0 {
			return usagef("prove -verify FILE -state FILE")
		}
		raw, err := readFile(*verify)
		if err != nil {
			return err
		}
		beef, err := readFile(*stateIn)
		if err != nil {
			return err
		}
		tx, err := transaction.NewTransactionFromBEEF(beef)
		if err != nil {
			return verifyf("%s is not a state token's BEEF: %v", *stateIn, err)
		}
		st, _, err := zonerec.ReadState(tx)
		if err != nil {
			return verifyf("%s holds no state token (%s): %v", *stateIn, zonerec.Reason(err), err)
		}
		id := st.ID()
		c.printf("state    %s seq %d, token %s (its place in the chain is not checked here)", hex.EncodeToString(id[:]), st.Seq(), tx.TxID())
		return c.verdict(raw, st, nil)
	}
	if len(rest) < 1 || len(rest) > 2 {
		return usagef("prove NAME [TYPE]")
	}
	name, err := present.Owner(rest[0], "")
	if err != nil {
		return usagef("%v", err)
	}
	q := module.Query{Kind: module.KindProof, Name: (*[]string)(&name)}
	if name == nil {
		q.Name = &[]string{}
	}
	if len(rest) == 2 {
		if q.Type, err = present.Type(rest[1]); err != nil {
			return usagef("%v", err)
		}
	}
	var scopeID []byte
	if *scope != "" {
		if q.Type == 0 {
			return usagef("-scope goes with a type")
		}
		id, ok := parseID(*scope)
		if !ok {
			// A domain the home keeps for one of its origins, as set takes.
			cfg, err := loadConfig(*fs.home)
			if err != nil {
				return err
			}
			h, err := c.peekHome(*fs.home, cfg)
			if err != nil {
				return err
			}
			oid, _, err := h.resolve(*scope, zonerec.ChainOrigin)
			if err != nil {
				return err
			}
			id, _ = parseID(oid)
		}
		if id == ([32]byte{}) {
			return usagef("-scope is an origin's identifier or its domain")
		}
		scopeID, q.Scope = id[:], hex.EncodeToString(id[:])
	}
	src, err := c.source(ctx, fs)
	if err != nil {
		return err
	}
	q.Zone = hex.EncodeToString(src.zone[:])
	r, err := src.read(ctx)
	if err != nil {
		return err
	}
	var ans module.ProofAnswer
	for try := 0; ; try++ {
		ok, err := chainread.Freeform(ctx, r.Host, q, &ans)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s holds nothing it believes of the chain", r.Host)
		}
		if tip := r.Chain[len(r.Chain)-1]; ans.Token == tip.Outpoint().String() {
			break
		}
		// The chain moved between the two questions: read it again, once.
		if try > 0 {
			return verifyf("%s proves against token %s, which is not the latest state it answers", r.Host, ans.Token)
		}
		if _, err := extend(ctx, r, uint64(len(r.Chain)-1)); err != nil {
			return err
		}
	}
	tip := r.Chain[len(r.Chain)-1]
	if !ans.Renderable || ans.Proof == "" {
		// Why is read here, not taken from the host's answer.
		for _, s := range r.Chain {
			if _, critical := s.St.UnknownCritical(func(uint64) bool { return false }); critical {
				return fmt.Errorf("%s gives no proof against seq %d: the state at seq %d has a critical extension this version does not know", r.Host, tip.St.Seq(), s.St.Seq())
			}
		}
		_, check, err := opened(ctx, r, tip)
		if err != nil {
			return err
		}
		if check != nil {
			return checkFailed(check, fmt.Sprintf("it is the chain's latest state, and %s gives no proof against it", r.Host))
		}
		guard, err := guarded(ctx, r, len(r.Chain)-1)
		if err != nil {
			return err
		}
		if guard != nil {
			return failf(exitCheck, "%v: it is the chain's latest state, it is not rendered, and %s gives no proof against it", guard, r.Host)
		}
		return verifyf("%s gives no proof against seq %d, whose leaves pass every check here", r.Host, tip.St.Seq())
	}
	raw, err := base64.StdEncoding.DecodeString(ans.Proof)
	if err != nil {
		return verifyf("%s: the proof is not base64: %v", r.Host, err)
	}
	mined := "not mined"
	if tip.Mined {
		mined = fmt.Sprintf("mined at height %d", tip.Height)
	}
	c.printf("state    %s seq %d, token %s, %s", q.Zone, tip.St.Seq(), tip.Tx.TxID(), mined)
	if err := c.verdict(raw, tip.St, &zonerec.Proof{Whole: q.Type == 0, Name: name, Type: q.Type, Scope: scopeID}); err != nil {
		return err
	}
	// A host that proves against a state vouches for nothing beyond the
	// root: the leaves are read here and held to the checks a renderer
	// applies, so a state no renderer writes is not reported as answered.
	if !*noLeaves {
		_, check, err := opened(ctx, r, tip)
		if err != nil {
			return err
		}
		if check != nil {
			return checkFailed(check, fmt.Sprintf("the proof holds against the chain's latest state, which is not rendered: %s proves against it all the same", r.Host))
		}
		guard, err := guarded(ctx, r, len(r.Chain)-1)
		if err != nil {
			return err
		}
		if guard != nil {
			return failf(exitCheck, "%v: the proof holds against the chain's latest state, which is not rendered", guard)
		}
		c.printf("leaves   read here: every check passes")
	}
	if *out != "" {
		if err := os.WriteFile(*out, raw, 0o600); err != nil {
			return err
		}
	}
	if *stateOut != "" {
		if err := os.WriteFile(*stateOut, tip.Beef, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// verdict holds a proof's bytes to a state and prints what it proves.
// asked, when set, is the question the proof must answer.
func (c *cli) verdict(raw []byte, st *zonerec.State, asked *zonerec.Proof) error {
	p, err := zonerec.DecodeProof(raw)
	if err != nil {
		return verifyf("the proof does not decode (%s): %v", zonerec.Reason(err), err)
	}
	if asked != nil && (p.Whole != asked.Whole || !p.Name.Equal(asked.Name) || p.Type != asked.Type || !bytes.Equal(p.Scope, asked.Scope)) {
		return verifyf("the proof answers another question than the one asked")
	}
	about := p.Name.String()
	if !p.Whole {
		about += " " + present.TypeName(p.Type)
		if len(p.Scope) > 0 {
			about += " scope " + hex.EncodeToString(p.Scope)
		}
	}
	root := st.Root()
	if err := p.Verify(root, st.Count()); err != nil {
		return verifyf("the proof about %s does not hold against the state: %v", about, err)
	}
	if len(p.Present) == 0 {
		c.printf("absent   %s: no such record set among the state's %d leaves", about, st.Count())
	} else {
		c.printf("present  %s", about)
		for _, x := range p.Present {
			for _, line := range viewLeaf(x.Leaf).lines("  ") {
				c.printf("%s", line)
			}
		}
	}
	c.printf("verified against root %s, count %d", hex.EncodeToString(root[:]), st.Count())
	return nil
}
