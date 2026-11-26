package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bstore/chaincfg"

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

// ask puts a question to ls_bdns on one host and returns the raw answer.
func ask(ctx context.Context, host string, q module.Query) (typ string, body []byte, err error) {
	raw, err := json.Marshal(lookup.Question{Service: zonerec.LookupService, Query: q})
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	results, err := (&hostset.Client{}).Do(ctx, host, func(h hostset.Host) (*http.Request, error) {
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(h.Base, "/")+"/lookup", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return "", nil, err
	}
	for _, r := range results {
		if r.Err != nil {
			continue
		}
		if r.Status != http.StatusOK {
			s := strings.TrimSpace(string(r.Body))
			if len(s) > 200 {
				s = s[:200] + "..."
			}
			return "", nil, fmt.Errorf("%s answered status %d: %s", host, r.Status, s)
		}
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(r.Body, &head); err != nil {
			return "", nil, fmt.Errorf("%s: the answer is not JSON: %w", host, err)
		}
		return head.Type, r.Body, nil
	}
	return "", nil, fmt.Errorf("%s did not answer", host)
}

// outputs is an output-list answer.
func outputs(ctx context.Context, host string, q module.Query) ([]lookup.Output, error) {
	typ, body, err := ask(ctx, host, q)
	if err != nil {
		return nil, err
	}
	if typ != lookup.TypeOutputList {
		return nil, fmt.Errorf("%s answered a %q, not an output list", host, typ)
	}
	var a lookup.Answer
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	return a.Outputs, nil
}

// freeform is a freeform answer's result, read into v; false for null.
func freeform(ctx context.Context, host string, q module.Query, v any) (bool, error) {
	typ, body, err := ask(ctx, host, q)
	if err != nil {
		return false, err
	}
	var a struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &a); err != nil || typ != "freeform" {
		return false, fmt.Errorf("%s answered a %q, not a freeform result", host, typ)
	}
	if len(a.Result) == 0 || string(a.Result) == "null" {
		return false, nil
	}
	return true, json.Unmarshal(a.Result, v)
}

// seen is one state as a host answered it: its token, and whether the
// token's BEEF proves it.
type seen struct {
	st     *zonerec.State
	tx     *transaction.Transaction
	vout   uint32
	beef   []byte
	mined  bool
	height uint32
}

func (s *seen) outpoint() transaction.Outpoint {
	return transaction.Outpoint{Txid: *s.tx.TxID(), Index: s.vout}
}

// readLog asks for the states from seq, at most limit, and decodes each
// token. It verifies nothing.
func readLog(ctx context.Context, host string, zone [32]byte, from uint64, limit int) ([]*seen, error) {
	outs, err := outputs(ctx, host, module.Query{Kind: module.KindLog, Zone: hex.EncodeToString(zone[:]), From: from, Limit: limit})
	if err != nil {
		return nil, err
	}
	var out []*seen
	for _, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil {
			return nil, verifyf("%s: a state's BEEF does not parse: %v", host, err)
		}
		st, vout, err := zonerec.ReadState(tx)
		if err != nil {
			return nil, verifyf("%s: a state's token does not read (%s): %v", host, zonerec.Reason(err), err)
		}
		if uint32(vout) != o.OutputIndex { //nolint:gosec // an output index
			return nil, verifyf("%s: the answer names output %d of %s, and its token is output %d", host, o.OutputIndex, tx.TxID(), vout)
		}
		out = append(out, &seen{st: st, tx: tx, vout: o.OutputIndex, beef: o.Beef})
	}
	return out, nil
}

// spends reports whether tx has an input that spends op.
func spends(tx *transaction.Transaction, op transaction.Outpoint) bool {
	for _, in := range tx.Inputs {
		if in.SourceTXID != nil && *in.SourceTXID == op.Txid && in.SourceTxOutIndex == op.Index {
			return true
		}
	}
	return false
}

// follows holds s to the chain's rules after prev (nil at seq 0): the
// chain's identifier, its place, continuity, the outpoint it spends, the
// lock, the signature, and its proof against the headers when it has one.
func follows(ctx context.Context, zone [32]byte, prev, s *seen, headers chaintracker.ChainTracker) error {
	st := s.st
	want := uint64(0)
	var before *zonerec.State
	spent := st.Anchor()
	if prev != nil {
		want, before, spent = prev.st.Seq()+1, prev.st, prev.outpoint()
	}
	what := fmt.Sprintf("the state at seq %d (token %s)", want, s.tx.TxID())
	switch {
	case st.ID() != zone:
		return verifyf("%s is of another chain", what)
	case st.Seq() != want:
		return verifyf("%s says seq %d", what, st.Seq())
	}
	if before != nil {
		if err := st.Follows(before); err != nil {
			return verifyf("%s does not follow the state before it (%s): %v", what, zonerec.Reason(err), err)
		}
	}
	if !spends(s.tx, spent) {
		return verifyf("%s does not spend %s", what, spent.String())
	}
	// The anchor is a chain output of the genesis key: read from the
	// transaction that holds it, which the first token's BEEF must carry.
	if prev == nil {
		for _, in := range s.tx.Inputs {
			if in.SourceTXID == nil || *in.SourceTXID != spent.Txid || in.SourceTxOutIndex != spent.Index {
				continue
			}
			src := in.SourceTransaction
			if src == nil {
				return verifyf("%s: the host's BEEF does not carry the transaction of its anchor, so its chain output cannot be checked", what)
			}
			key, err := zonerec.LockingKey(st.Chain.Derivation(zonerec.KeyIDChain), st.Genesis())
			if err != nil || int(spent.Index) >= len(src.Outputs) || src.Outputs[spent.Index].LockingScript == nil ||
				!bytes.Equal(*src.Outputs[spent.Index].LockingScript, zonerec.FundingScript(key)) {
				return verifyf("%s does not spend a chain output of its genesis key", what)
			}
		}
	}
	key, err := zonerec.LockingKey(st.Chain.Derivation(zonerec.KeyIDState), st.Owner())
	if err != nil {
		return verifyf("%s: its owner's key: %v", what, err)
	}
	script := []byte(*s.tx.Outputs[s.vout].LockingScript)
	if len(script) < 34 || script[0] != 33 || !bytes.Equal(script[1:34], key.Compressed()) {
		return verifyf("%s is not locked to its owner's state key", what)
	}
	if !zonerec.SignedBy(s.tx, int(s.vout), st.Chain, st.Signer(before), spent) {
		return verifyf("%s is not signed by the key that may sign it", what)
	}
	if mp := s.tx.MerklePath; mp != nil {
		ok, err := mp.Verify(ctx, s.tx.TxID(), headers)
		if err != nil {
			return fmt.Errorf("%s: checking its proof against the headers: %w", what, err)
		}
		if !ok {
			return verifyf("%s carries a proof the headers do not hold", what)
		}
		s.mined, s.height = true, mp.BlockHeight
	}
	return nil
}

// proves reports whether child's BEEF carries a proof of the state before
// it that the headers hold, and its height.
func proves(ctx context.Context, child *transaction.Transaction, prev *seen, headers chaintracker.ChainTracker) (uint32, bool) {
	op := prev.outpoint()
	for _, in := range child.Inputs {
		if in.SourceTXID == nil || *in.SourceTXID != op.Txid || in.SourceTxOutIndex != op.Index {
			continue
		}
		if in.SourceTransaction == nil || in.SourceTransaction.MerklePath == nil {
			return 0, false
		}
		mp := in.SourceTransaction.MerklePath
		if ok, err := mp.Verify(ctx, &op.Txid, headers); err != nil || !ok {
			return 0, false
		}
		return mp.BlockHeight, true
	}
	return 0, false
}

// reader reads one chain from one host.
type reader struct {
	host    string
	zone    [32]byte
	headers chaintracker.ChainTracker
	// proof, when set, asks the reader's own chain view whether a token
	// mined: a host may hold a mined token in the form it first took.
	proof func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error)
	chain []*seen
	// objects are the leaves read, by state data.
	objects map[[32]byte][]*zonerec.Leaf
}

// extend reads the states from seq on and verifies each after the one
// before it. A state is mined when its own BEEF proves it, when the state
// after it carries its proof, or when the reader's chain view has one. It
// returns the first seq that is new, replaced or newly known mined: the
// chain's length when nothing changed.
func (r *reader) extend(ctx context.Context, from uint64) (int, error) {
	if from > uint64(len(r.chain)) {
		from = uint64(len(r.chain))
	}
	first := len(r.chain)
	mark := func(i uint64) {
		if int(i) < first { //nolint:gosec // a slice index
			first = int(i) //nolint:gosec // a slice index
		}
	}
	for {
		page, err := readLog(ctx, r.host, r.zone, from, module.MaxAnswer)
		if err != nil {
			return first, err
		}
		for _, s := range page {
			var prev *seen
			if from > 0 {
				prev = r.chain[from-1]
			}
			if err := follows(ctx, r.zone, prev, s, r.headers); err != nil {
				return first, err
			}
			if prev != nil && !prev.mined {
				if height, ok := proves(ctx, s.tx, prev, r.headers); ok {
					prev.mined, prev.height = true, height
					mark(from - 1)
				}
			}
			if from < uint64(len(r.chain)) {
				old := r.chain[from]
				if *old.tx.TxID() == *s.tx.TxID() {
					if s.mined && !old.mined {
						old.mined, old.height, old.beef = true, s.height, s.beef
						mark(from)
					}
					from++
					continue
				}
				r.chain = r.chain[:from]
			}
			r.chain = append(r.chain, s)
			mark(from)
			from++
		}
		if len(page) < module.MaxAnswer {
			break
		}
	}
	if n := len(r.chain); n > 0 && !r.chain[n-1].mined && r.proof != nil {
		tip := r.chain[n-1]
		if mp, height, err := r.proof(ctx, tip.tx.TxID().String()); err == nil && mp != nil {
			tip.mined, tip.height = true, height
			mark(uint64(n - 1))
		}
	}
	return first, nil
}

// leaves reads a state's leaves object and holds it to the state: its
// pieces in order, each of this object, then checks C1 to C6.
func (r *reader) leaves(ctx context.Context, s *seen) ([]*zonerec.Leaf, error) {
	if l, ok := r.objects[s.st.Data()]; ok {
		return l, nil
	}
	seq := s.st.Seq()
	outs, err := outputs(ctx, r.host, module.Query{Kind: module.KindLeaves, Zone: hex.EncodeToString(r.zone[:]), Seq: &seq})
	if err != nil {
		return nil, err
	}
	what := fmt.Sprintf("the leaves of seq %d", seq)
	var object []byte
	for i, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil || int(o.OutputIndex) >= len(tx.Outputs) || tx.Outputs[o.OutputIndex].LockingScript == nil {
			return nil, verifyf("%s: piece %d does not parse", what, i)
		}
		rec, ok := pushdrop.FirstPush(*tx.Outputs[o.OutputIndex].LockingScript)
		if !ok {
			return nil, verifyf("%s: piece %d is not a record", what, i)
		}
		p, err := zonerec.DecodePiece(rec)
		if err != nil {
			return nil, verifyf("%s: piece %d (%s): %v", what, i, zonerec.Reason(err), err)
		}
		if p.Zone != r.zone || p.Data != s.st.Data() || p.Size != s.st.Size() || p.Index != uint64(i) { //nolint:gosec // a slice index
			return nil, verifyf("%s: piece %d is not that piece of the state's object", what, i)
		}
		object = append(object, p.Bytes...)
	}
	l, err := s.st.Check(object)
	if err != nil {
		label := zonerec.Reason(err)
		return nil, verifyf("%s do not hold to the state, check %s (%s): %v", what, checkNumber(label), label, err)
	}
	if r.objects == nil {
		r.objects = map[[32]byte][]*zonerec.Leaf{}
	}
	r.objects[s.st.Data()] = l
	return l, nil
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
}

// eventAt is the event of the state at seq i.
func (r *reader) eventAt(ctx context.Context, i int) (*event, error) {
	s := r.chain[i]
	if _, critical := s.st.UnknownCritical(func(uint64) bool { return false }); critical {
		return nil, failf(exitFailed, "the state at seq %d has a critical extension this version does not know: it cannot be read", i)
	}
	cur, err := r.leaves(ctx, s)
	if err != nil {
		return nil, err
	}
	var prev []*zonerec.Leaf
	if i > 0 {
		if prev, err = r.leaves(ctx, r.chain[i-1]); err != nil {
			return nil, err
		}
	}
	return &event{Zone: hex.EncodeToString(r.zone[:]), Seq: s.st.Seq(), Txid: s.tx.TxID().String(), Mined: s.mined, change: diff(prev, cur)}, nil
}

// source is what a read command needs of a home: the hosts and the
// headers. A read takes no lock on the home and spends nothing.
type source struct {
	hosts   []string
	headers chaintracker.ChainTracker
	proof   func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error)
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
func (c *cli) source(ctx context.Context, f *readFlags) (*source, error) {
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
	s := &source{hosts: cfg.Hosts, headers: view.Headers, proof: view.Chain.Proof}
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
	// A name the home keeps: its state is read, not opened.
	h := &home{c: c, dir: *f.home, cfg: cfg, st: &State{Chains: map[string]*Chain{}}}
	if raw, err := os.ReadFile(statePath(*f.home)); err == nil {
		if err := json.Unmarshal(raw, h.st); err != nil {
			return nil, fmt.Errorf("%s: %w", statePath(*f.home), err)
		}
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

// read reads and verifies the whole chain from the first host that
// answers. A host that answers what does not verify ends the read.
func (s *source) read(ctx context.Context) (*reader, error) {
	var errs []error
	for _, host := range s.hosts {
		r := &reader{host: host, zone: s.zone, headers: s.headers, proof: s.proof}
		if _, err := r.extend(ctx, 0); err != nil {
			var e *exitError
			if errors.As(err, &e) {
				return nil, fmt.Errorf("%s: %w", host, err)
			}
			errs = append(errs, err)
			continue
		}
		if len(r.chain) == 0 {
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
state (checks C1 to C6).`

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
	s := r.chain[len(r.chain)-1]
	st := s.st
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
		Count    uint64     `json:"count"`
		Root     string     `json:"root"`
		Accepts  []string   `json:"accepts,omitempty"`
		Base     string     `json:"base,omitempty"`
		Serial   uint32     `json:"serial,omitempty"`
		Critical *uint64    `json:"critical,omitempty"`
		Leaves   []leafView `json:"leaves"`
	}{Zone: hex.EncodeToString(r.zone[:]), Chain: string(st.Chain), Topic: zonerec.Topic(r.zone), Host: r.host, Seq: st.Seq(),
		Token: s.outpoint().String(), Mined: s.mined, Height: s.height, Lapse: st.Lapse(), Genesis: hex.EncodeToString(st.Genesis()),
		Owner: hex.EncodeToString(st.Owner()), Count: st.Count(), Root: hex.EncodeToString(root[:]), Leaves: []leafView{}}
	if st.Set != nil {
		for _, a := range st.Set.Accepts {
			view.Accepts = append(view.Accepts, hex.EncodeToString(a[:]))
		}
	} else {
		view.Base, view.Serial = hex.EncodeToString(st.Origin.Base[:]), st.Origin.Serial
	}
	if kind, critical := st.UnknownCritical(func(uint64) bool { return false }); critical {
		view.Critical = &kind
	} else {
		leaves, err := r.leaves(ctx, s)
		if err != nil {
			return err
		}
		view.Leaves = viewLeaves(leaves)
	}
	if *asJSON {
		enc := json.NewEncoder(c.out)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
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
	if st.Set != nil {
		c.printf("%-8s %s", "accepts", strings.Join(view.Accepts, " "))
	} else {
		c.printf("%-8s %s", "base", view.Base)
		c.printf("%-8s %d", "serial", view.Serial)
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
	return nil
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
	start := len(r.chain)
	if *from < uint64(start) {
		start = int(*from) //nolint:gosec // below the chain's length
	}
	for i := start; i < len(r.chain); i++ {
		s := r.chain[i]
		ev, err := r.eventAt(ctx, i)
		if err != nil {
			return err
		}
		owner := hex.EncodeToString(s.st.Owner())
		if *asJSON {
			if err := enc.Encode(struct {
				*event
				Owner  string `json:"owner"`
				Height uint32 `json:"height,omitempty"`
			}{ev, owner, s.height}); err != nil {
				return err
			}
			continue
		}
		mined := "unmined"
		if s.mined {
			mined = fmt.Sprintf("mined at %d", s.height)
		}
		c.printf("seq %d  %s  %s  owner %s  +%d -%d ~%d", ev.Seq, ev.Txid, mined, owner, len(ev.Added), len(ev.Removed), len(ev.Changed))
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
			at := uint64(len(r.chain))
			if at > 0 && !r.chain[at-1].mined {
				at--
			}
			var err error
			if first, err = r.extend(ctx, at); err != nil {
				return err
			}
		}
		for i := first; i < len(r.chain); i++ {
			if uint64(i) < *from { //nolint:gosec // a slice index
				continue
			}
			ev, err := r.eventAt(ctx, i)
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

const proveSynopsis = `prove [-zone ID | -origin ID] [-scope ORIGIN] [-host URL] [-out FILE] [-state-out FILE] NAME [TYPE]
       bdns prove -verify FILE -state FILE

Ask a host for a proof that the record set of a name and type is in the
latest state, or is not (with no type: every record set of the name), and
verify it here against the root and count of the state, itself verified
as bdns show verifies it. -out keeps the proof's bytes and -state-out the
state token's BEEF; -verify checks a kept proof against a kept state.
Exits 6 when the proof does not hold.`

func (c *cli) cmdProve(ctx context.Context, args []string) error {
	fs := c.readFlagSet("prove", proveSynopsis)
	scope := fs.String("scope", "", "the leaf's scope: an origin's identifier")
	out := fs.String("out", "", "write the proof's bytes to this file")
	stateOut := fs.String("state-out", "", "write the state token's BEEF to this file")
	verify := fs.String("verify", "", "check the proof in this file")
	stateIn := fs.String("state", "", "with -verify: the state token's BEEF")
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
		id, ok := parseID(*scope)
		if !ok || id == ([32]byte{}) || q.Type == 0 {
			return usagef("-scope is an origin's identifier, and goes with a type")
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
		ok, err := freeform(ctx, r.host, q, &ans)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s holds nothing it believes of the chain", r.host)
		}
		if tip := r.chain[len(r.chain)-1]; ans.Token == tip.outpoint().String() {
			break
		}
		// The chain moved between the two questions: read it again, once.
		if try > 0 {
			return verifyf("%s proves against token %s, which is not the latest state it answers", r.host, ans.Token)
		}
		if _, err := r.extend(ctx, uint64(len(r.chain)-1)); err != nil {
			return err
		}
	}
	tip := r.chain[len(r.chain)-1]
	if !ans.Renderable || ans.Proof == "" {
		return fmt.Errorf("%s gives no proof against seq %d: the state has a critical extension it does not know", r.host, tip.st.Seq())
	}
	raw, err := base64.StdEncoding.DecodeString(ans.Proof)
	if err != nil {
		return verifyf("%s: the proof is not base64: %v", r.host, err)
	}
	mined := "not mined"
	if tip.mined {
		mined = fmt.Sprintf("mined at height %d", tip.height)
	}
	c.printf("state    %s seq %d, token %s, %s", q.Zone, tip.st.Seq(), tip.tx.TxID(), mined)
	if err := c.verdict(raw, tip.st, &zonerec.Proof{Whole: q.Type == 0, Name: name, Type: q.Type, Scope: scopeID}); err != nil {
		return err
	}
	if *out != "" {
		if err := os.WriteFile(*out, raw, 0o600); err != nil {
			return err
		}
	}
	if *stateOut != "" {
		if err := os.WriteFile(*stateOut, tip.beef, 0o600); err != nil {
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
