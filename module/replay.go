package module

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/guard"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/replay"

	"github.com/lightwebinc/bdns/zonerec"
)

// Ordered replay (bcommon module.Replayer): how this host repairs what it
// missed on a chain's topic from a sibling host, as spec section 12.5 says a
// host joins a chain ("from seq 0, each state's pieces and then its token in
// its mined shape"), never by a synchronization of unspent outputs. The
// questions are ls_bdns's own (spec section 13), asked of the peer's
// ls_bdns; everything answered is admitted here through the host's ordinary
// path, so every rule of section 12 holds. A walk's questions are written as
// bcommon's walk writes them, every value a string, and typed before they
// are asked, since ls_bdns reads from, limit and seq as numbers.
//
// A walk is three phases, each finished before the next reads the index:
//
//  1. states: the peer's log from the last state this host keeps (the one
//     before it while that state is not known mined), a page at a time. A
//     host keeps a chain from seq 0 with no gap, so what it lacks is every
//     state above its own latest. For each, in seq order: the pieces of its
//     leaves object this host does not hold (leaves at that seq), as the
//     peer answered them; for a signed origin state, the pieces of its
//     signatures object this host does not hold (sigs at that seq); and
//     then its token. A mined token is answered in
//     the BEEF of the token and its parent, which the walk assembles with
//     minimal paths: the parent is the state before, from the peer's log,
//     from what the peer's answer carries, or from this host's storage; at
//     seq 0 it is the chain tree, from what the peer's answer carries or
//     from the chain view (BDNS_CHAIN). An unmined token, which only the
//     peer's latest state can be, is answered as the peer gave it. A mined
//     state the peer holds where this host holds an unmined latest state is
//     answered too: admission replaces the unmined one by it;
//  2. members: the peer's live members, a page at a time;
//  3. records: likewise its live challenges, findings and host records,
//     which a host admits only while it holds the member that names what
//     each is about.
//
// Everything is held to the topic's admission rules before it is answered
// (zonerec.Admit, against what this host holds), so a peer's bad answer is
// not submitted: a state or a piece is answered when the rules admit it or
// would once what the same answer carries before it is admitted, a record
// only when they admit it now. The walk stops a chain at the first state it
// cannot answer and counts it as a gap, since every later state needs it.
//
// What is not replayed: a chain's first token when neither the peer's
// answer carries its chain tree nor a chain view is configured; a state
// whose leaves object the peer does not answer whole; a mined state where
// this host holds another mined state at the same seq (a host does not
// follow a reorganization); a record past its expiry, or one this host
// holds a later record in the place of.
//
// A signed origin state's signatures object is answered when the peer
// answers it whole, and the state's token is answered after it. Admission
// does not need the object (spec sections 12.2 and 12.5), so a peer that
// does not answer it whole does not stop the chain: the token is answered
// all the same, with a note. A later walk asks again for the signatures
// objects of the signed states this host keeps without them (heal), and
// answers the pieces the rules admit now.

// KindsReplayed are the kinds a walk answers objects as.
var KindsReplayed = []string{replay.KindToken, string(zonerec.KindLeaves), string(zonerec.KindMemberRecord),
	string(zonerec.KindChallengeRecord), string(zonerec.KindFindingRecord), string(zonerec.KindHostRecord)}

// The most outputs a walk asks one question for: states of a log page, and
// records of a records page.
const (
	ReplayStates  = 64
	ReplayRecords = 256
)

var _ bmodule.Replayer = (*Service)(nil)

// Replay implements bcommon module.Replayer for the tm_bdns_ topics this
// host carries.
func (s *Service) Replay(ctx context.Context, r *bmodule.ReplayRequest) (*bmodule.ReplayAnswer, error) {
	s.mu.Lock()
	c, restored := s.byTopic[r.Topic], s.storage != nil
	s.mu.Unlock()
	if c == nil {
		return nil, bmodule.ErrNoReplay
	}
	if !restored {
		return nil, errors.New("ls_bdns: the index is not restored yet")
	}
	rr := *r
	rr.Ask = typedAsk(r.Ask)
	return replay.New(&rr).Run(ctx, s.replayStates(c), s.replayRecords(c, "members", KindMembers),
		s.replayRecords(c, "records", KindChallenges, KindFindings, KindHosts))
}

// typedAsk asks a walk's question as ls_bdns reads it: the walk writes
// every member as a string, and from, limit and seq are numbers.
func typedAsk(ask bmodule.Ask) bmodule.Ask {
	return func(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
		var m map[string]string
		if err := json.Unmarshal(q.Query, &m); err != nil {
			return nil, fmt.Errorf("ls_bdns: a replay question: %w", err)
		}
		out := Query{Kind: m["kind"], Zone: m["zone"]}
		for k, v := range m {
			var err error
			switch k {
			case "kind", "zone":
			case "from":
				out.From, err = strconv.ParseUint(v, 10, 64)
			case "limit":
				out.Limit, err = strconv.Atoi(v)
			case "seq":
				var seq uint64
				seq, err = strconv.ParseUint(v, 10, 64)
				out.Seq = &seq
			default:
				err = errors.New("not a member a replay asks")
			}
			if err != nil {
				return nil, fmt.Errorf("ls_bdns: a replay question's %s: %w", k, err)
			}
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		return ask(ctx, &lookup.LookupQuestion{Service: q.Service, Query: raw})
	}
}

// admissible holds a submission to the topic's admission rules against
// what this host holds, admitting nothing. With later, a refusal the host
// may lift (zonerec.Later: the state before or the leaves not held yet,
// which the same answer carries first) passes.
func (s *Service) admissible(ctx context.Context, c *chain, beef []byte, later bool) error {
	_, err := zonerec.Admit(ctx, beef, nil, zonerec.Admitter{Zone: c.zone, Headers: s.headers, MaxBEEF: s.maxBEEF, Now: s.now, View: c,
		Heights: s.heights})
	if err != nil && later && zonerec.Later(err) {
		return nil
	}
	return err
}

// keptSig is a kept signed state's seq and signatures object.
type keptSig struct {
	seq uint64
	key objKey
}

// keptSigs are the signed states the host keeps of c from seq from, in seq
// order, with their signatures objects.
func (s *Service) keptSigs(c *chain, from uint64) []keptSig {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []keptSig
	for seq := from; seq < uint64(len(c.states)); seq++ {
		if k, ok := c.states[seq].sigs(); ok {
			out = append(out, keptSig{seq, k})
		}
	}
	return out
}

// keptStates are the tokens of the states the host keeps of c, by seq, and
// whether the last is known mined.
func (s *Service) keptStates(c *chain) (ops []transaction.Outpoint, tipMined bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ops = make([]transaction.Outpoint, 0, len(c.states))
	for _, r := range c.states {
		ops = append(ops, r.op)
	}
	if n := len(c.states); n > 0 {
		tipMined = c.states[n-1].mined
	}
	return ops, tipMined
}

// storedToken reads a kept state's token from the host's storage, as the
// engine stores it; nil when the storage does not give it.
func (s *Service) storedToken(ctx context.Context, c *chain, op transaction.Outpoint) (*transaction.Transaction, error) {
	s.mu.Lock()
	storage := s.storage
	s.mu.Unlock()
	if storage == nil {
		return nil, nil
	}
	o, err := storage.FindOutput(ctx, &op, c.topic)
	if err != nil || o == nil || o.Beef == nil {
		return nil, err
	}
	tx, err := chaintoken.Stored(o.Beef, maxStored)
	if err != nil {
		return nil, err
	}
	if *tx.TxID() != op.Txid {
		return nil, errors.New("the stored BEEF's subject is not the token")
	}
	return tx, nil
}

// tree reads a chain tree from the chain view, with its proof, held to the
// txid asked for.
func (s *Service) tree(ctx context.Context, txid chainhash.Hash) (*transaction.Transaction, error) {
	if s.trees == nil {
		return nil, errors.New("no chain view is configured (BDNS_CHAIN), and no host keeps a chain tree")
	}
	raw, err := s.trees.TxRaw(ctx, txid.String())
	if err != nil {
		return nil, err
	}
	tx, err := guard.ParseTransaction(raw, guard.DefaultBound)
	if err != nil {
		return nil, err
	}
	if *tx.TxID() != txid {
		return nil, fmt.Errorf("the chain view answered transaction %s", tx.TxID())
	}
	mp, _, err := s.trees.Proof(ctx, txid.String())
	if err != nil {
		return nil, fmt.Errorf("its proof: %w", err)
	}
	if mp == nil {
		return nil, errors.New("the chain view gives no proof")
	}
	tx.MerklePath = mp
	return tx, nil
}

// ---- phase 1: states, each after its leaves

func (s *Service) replayStates(c *chain) replay.Phase {
	zone := hex.EncodeToString(c.zone[:])
	return replay.Phase{Name: "states",
		Items: func(context.Context, *replay.Walk) ([]string, error) { return []string{zone}, nil },
		Do: func(ctx context.Context, w *replay.Walk, _ string, page *string) (bool, error) {
			x := &chainWalk{s: s, c: c, w: w, zone: zone, name: "chain " + zone[:12], pieces: map[objKey]map[uint64]chainhash.Hash{}}
			return x.run(ctx, page)
		}}
}

// leavesPage is the page of a call that stopped before it asked for the
// leaves of the state at a seq: the next call asks for them first, so that
// a call of one question still answers something. It names the object the
// state commits to ("leaves:<seq>:<data hex>:<size>"), so the peer's answer
// does not choose it. sigsPage is the same for a signed origin state's
// signatures object ("sigs:<seq>:<sigs hex>:<sigsize>").
const (
	leavesPage = "leaves:"
	sigsPage   = "sigs:"
	// healPage resumes heal at a seq ("heal:<seq>").
	healPage = "heal:"
)

// ReplayHeal is the most signatures objects one call of a walk asks for
// in heal, so that a peer that lacks them does not take every question.
const ReplayHeal = 16

func parseLeavesPage(at string) (seq uint64, key objKey, err error) {
	f := strings.Split(at, ":")
	if len(f) != 3 {
		return 0, key, errors.New("not seq:data:size")
	}
	if seq, err = strconv.ParseUint(f[0], 10, 64); err != nil {
		return 0, key, err
	}
	data, err := hex.DecodeString(f[1])
	if err != nil || len(data) != 32 {
		return 0, key, errors.New("data is 64 hexadecimal digits")
	}
	copy(key.data[:], data)
	key.size, err = strconv.ParseUint(f[2], 10, 64)
	return seq, key, err
}

// chainWalk is one call's work on one chain.
type chainWalk struct {
	s          *Service
	c          *chain
	w          *replay.Walk
	zone, name string
	// held are the host's kept states when the call began, by seq, and
	// tipMined whether the last is known mined.
	held     []transaction.Outpoint
	tipMined bool
	// pieces are the pieces this call answered, by object and index.
	pieces map[objKey]map[uint64]chainhash.Hash
	// short are the signatures objects the peer did not answer whole in
	// this call: they are not asked for again in it.
	short map[objKey]bool
}

// run answers the states the peer holds above this host's, each after its
// leaves. done is false, with replay.ErrBudget, when the call's bound
// stopped it.
func (x *chainWalk) run(ctx context.Context, page *string) (bool, error) {
	x.held, x.tipMined = x.s.keptStates(x.c)
	n := uint64(len(x.held))
	if at, ok := strings.CutPrefix(*page, healPage); ok {
		from, err := strconv.ParseUint(at, 10, 64)
		if err != nil {
			return false, fmt.Errorf("ls_bdns: a replay page %q", *page)
		}
		return x.heal(ctx, from, page)
	}
	if done, err := x.states(ctx, n, page); err != nil || !done {
		return done, err
	}
	*page = ""
	return x.heal(ctx, 0, page)
}

// states is run's first part: the states the peer holds above this host's,
// each after its objects. n is how many states the host keeps.
func (x *chainWalk) states(ctx context.Context, n uint64, page *string) (bool, error) {
	if kind, at, ok := pageOf(*page); ok {
		seq, key, err := parseLeavesPage(at)
		if err != nil {
			return false, fmt.Errorf("ls_bdns: a replay page %q", *page)
		}
		if seq > n {
			x.w.Gap(fmt.Sprintf("%s: the state at seq %d was offered and is not held; the chain waits for the next walk", x.name, seq-1))
			return true, nil
		}
		if kind == KindLeaves {
			whole, err := x.leaves(ctx, seq, key, nil)
			if err != nil || !whole {
				return err == nil, err
			}
		} else if err := x.sigs(ctx, seq, key, nil, false); err != nil {
			return false, err
		}
		*page = ""
	}
	var seq uint64
	if n > 0 {
		// From the host's latest state, whose token from the peer is the
		// parent of the next; from the one before while the latest is not
		// known mined, since the peer may hold a mined state in its place.
		seq = n - 1
		if !x.tipMined && seq > 0 {
			seq--
		}
	}
	var prev *replay.Output
	for {
		outs, err := x.w.Ask(ctx, zonerec.LookupService, map[string]string{"kind": KindLog, "zone": x.zone,
			"from": strconv.FormatUint(seq, 10), "limit": strconv.Itoa(ReplayStates)})
		if err != nil {
			return false, err
		}
		for _, o := range outs {
			st, at, err := zonerec.ReadState(o.Tx)
			if err != nil || at != int(o.Vout) || st.ID() != x.c.zone || st.Seq() != seq {
				x.w.Gap(fmt.Sprintf("%s: the peer's log does not answer the chain's state at seq %d", x.name, seq))
				return true, nil
			}
			if !x.w.SentNow(o.Txid) && (seq >= n || x.held[seq].Txid != o.Txid) {
				ok, err := x.state(ctx, o, st, prev, page)
				if err != nil || !ok {
					return err == nil, err
				}
			}
			prev, seq = o, seq+1
		}
		if len(outs) < ReplayStates {
			return true, nil
		}
	}
}

// heal is run's second part: for the signed states this host keeps from
// seq from whose signatures object it does not hold whole, in seq order,
// the pieces the peer answers (sigs at that seq) that the rules admit now.
// Admission does not need the object, so a state may be kept without it
// (replayed from a peer that lacked it, or a piece refused); this is how
// the host gets it later. A piece is answered only while its writer may
// still write (rule 10 of spec section 12.2): the owner of the chain's
// latest state, or the one before while that state is unmined and not
// past its lapse. Pieces written by an owner the chain has since passed
// from are refused (writer) and noted. At most ReplayHeal objects are
// asked for in a call; *page says where the next call resumes.
func (x *chainWalk) heal(ctx context.Context, from uint64, page *string) (bool, error) {
	asked := 0
	for _, k := range x.s.keptSigs(x.c, from) {
		if x.whole(k.key) || x.short[k.key] {
			continue
		}
		if asked == ReplayHeal {
			*page = fmt.Sprintf("%s%d", healPage, k.seq)
			return false, nil
		}
		asked++
		*page = fmt.Sprintf("%s%d", healPage, k.seq)
		if err := x.sigs(ctx, k.seq, k.key, nil, true); err != nil {
			return false, err
		}
		*page = fmt.Sprintf("%s%d", healPage, k.seq+1)
	}
	*page = ""
	return true, nil
}

// state answers one state the peer holds and this host does not: the
// pieces of its leaves this host lacks, then its token. ok is false when
// the chain stops here for this walk.
func (x *chainWalk) state(ctx context.Context, o *replay.Output, st *zonerec.State, prev *replay.Output, page *string) (ok bool, err error) {
	seq, n := st.Seq(), uint64(len(x.held))
	mined := o.Tx.MerklePath != nil
	what := fmt.Sprintf("%s: token %s (seq %d)", x.name, o.Txid, seq)
	if seq < n && (seq != n-1 || x.tipMined || !mined) {
		// Another state than the one kept here. Admission replaces only an
		// unmined latest state, and only by a mined one.
		note := fmt.Sprintf("%s: this host keeps %s there, and replay does not replace it", what, x.held[seq].Txid)
		if seq == n-1 && !mined {
			x.w.Note(note)
		} else {
			x.w.Gap(note)
		}
		return false, nil
	}
	if x.w.Sent(o.Txid) {
		x.w.Gap(what + " was offered and is not held; the chain waits for the next walk")
		return false, nil
	}
	want, err := x.w.Wanted(ctx, o.Txid)
	if err != nil {
		return false, err
	}
	if !want {
		x.w.Gap(what + ": the topic applied it and the index does not keep it")
		return false, nil
	}
	var after []chainhash.Hash
	if prev != nil {
		if !spendsTx(o.Tx, prev.Txid) {
			x.w.Gap(fmt.Sprintf("%s does not spend %s, the state the peer answers before it", what, prev.Txid))
			return false, nil
		}
		if x.w.SentNow(prev.Txid) {
			after = append(after, prev.Txid)
		}
	}
	// The token first, so that no piece is answered for a state whose token
	// cannot be: assembled, and held to the rules but for what the same
	// answer carries before it.
	beef := o.BEEF
	if mined {
		parent, why := x.parent(ctx, o, st, prev)
		if parent == nil {
			x.w.Gap(what + ": " + why)
			return false, nil
		}
		if beef, err = replay.TokenBEEF(o.Tx, parent); err != nil {
			x.w.Gap(fmt.Sprintf("%s: its BEEF: %v", what, err))
			return false, nil
		}
	}
	if err := x.s.admissible(ctx, x.c, beef, false); err != nil {
		// Of the refusals a host may lift, two are lifted by nothing this
		// answer carries: a proof this host's headers do not bear out, on a
		// token answered as mined, and a state before that is neither held
		// nor answered first.
		lifted := zonerec.Later(err) &&
			(!mined || !errors.Is(err, zonerec.ErrUnmined)) &&
			(len(after) > 0 || !errors.Is(err, zonerec.ErrOrphan))
		if !lifted {
			x.w.Gap(fmt.Sprintf("%s breaks the topic's rules here (%s): %v", what, zonerec.Reason(err), err))
			return false, nil
		}
	}
	key := objKey{st.Data(), st.Size()}
	if !x.whole(key) {
		whole, err := x.leaves(ctx, seq, key, after)
		if errors.Is(err, replay.ErrBudget) {
			*page = fmt.Sprintf("%s%d:%x:%d", leavesPage, seq, key.data, key.size)
		}
		if err != nil || !whole {
			return false, err
		}
	}
	keys := []objKey{key}
	if o := st.Origin; o != nil && o.Signed() {
		sk := objKey{o.DNSSEC.Sigs, o.DNSSEC.SigSize}
		if !x.whole(sk) && !x.short[sk] {
			err := x.sigs(ctx, seq, sk, after, false)
			if errors.Is(err, replay.ErrBudget) {
				*page = fmt.Sprintf("%s%d:%x:%d", sigsPage, seq, sk.data, sk.size)
			}
			if err != nil {
				return false, err
			}
		}
		keys = append(keys, sk)
	}
	for _, k := range keys {
		for i := uint64(0); i < zonerec.Pieces(k.size); i++ {
			if id, ok := x.pieces[k][i]; ok {
				after = append(after, id)
			}
		}
	}
	if err := x.w.Emit(bmodule.ReplayObject{Txid: o.Txid, BEEF: beef, Kind: replay.KindToken, After: after}); err != nil {
		return false, err
	}
	return true, nil
}

// spendsTx reports whether tx has an input that spends an output of txid.
func spendsTx(tx *transaction.Transaction, txid chainhash.Hash) bool {
	for _, in := range tx.Inputs {
		if in.SourceTXID != nil && *in.SourceTXID == txid {
			return true
		}
	}
	return false
}

// parent is the proven transaction a mined token is answered with: the
// state before it, or at seq 0 its chain tree. nil, and why, when nothing
// gives it proven.
func (x *chainWalk) parent(ctx context.Context, o *replay.Output, st *zonerec.State, prev *replay.Output) (*transaction.Transaction, string) {
	seq, n := st.Seq(), uint64(len(x.held))
	want := st.Anchor().Txid
	if seq > 0 {
		switch {
		case prev != nil:
			want = prev.Txid
		case seq-1 < n:
			want = x.held[seq-1].Txid
		default:
			return nil, "the state before it is neither answered by the peer nor held"
		}
		if prev != nil && prev.Tx.MerklePath != nil {
			return prev.Tx, ""
		}
	}
	// What the peer's answer carries beside the token.
	if w, err := chaintoken.ReadWire(o.BEEF, maxStored); err == nil {
		if e := w.Entry(want); e != nil && e.Bump >= 0 && e.Tx != nil && e.Tx.MerklePath != nil {
			return e.Tx, ""
		}
	}
	if seq == 0 {
		tx, err := x.s.tree(ctx, want)
		if err != nil {
			return nil, fmt.Sprintf("its parent, the chain tree %s: %v", want, err)
		}
		return tx, ""
	}
	if seq-1 < n && x.held[seq-1].Txid == want {
		tx, err := x.s.storedToken(ctx, x.c, x.held[seq-1])
		if err != nil {
			return nil, fmt.Sprintf("its parent %s in this host's storage: %v", want, err)
		}
		if tx != nil && tx.MerklePath != nil {
			return tx, ""
		}
	}
	return nil, fmt.Sprintf("its parent %s is proven neither in the peer's answers nor in this host's storage", want)
}

// whole reports whether every piece of an object is held or was answered in
// this call.
func (x *chainWalk) whole(k objKey) bool {
	for i := uint64(0); i < zonerec.Pieces(k.size); i++ {
		if _, ok := x.pieces[k][i]; !ok && !x.c.HasPiece(k.data, k.size, i) {
			return false
		}
	}
	return true
}

// pageOf reads a page that names an object: its question's kind, and the
// rest.
func pageOf(page string) (kind, at string, ok bool) {
	if at, ok := strings.CutPrefix(page, leavesPage); ok {
		return KindLeaves, at, true
	}
	if at, ok := strings.CutPrefix(page, sigsPage); ok {
		return KindSigs, at, true
	}
	return "", "", false
}

// leaves asks the peer for the leaves of its state at seq and answers each
// piece this host does not hold, as the peer gave it, after the objects
// after. key is the object the state commits to. whole is false, with a gap
// counted, when the object is then neither held nor answered whole.
func (x *chainWalk) leaves(ctx context.Context, seq uint64, key objKey, after []chainhash.Hash) (whole bool, err error) {
	what := fmt.Sprintf("%s: the leaves of the state at seq %d", x.name, seq)
	why, err := x.object(ctx, KindLeaves, what, seq, key, after, false)
	if err != nil {
		return false, err
	}
	if why != "" {
		x.w.Gap(why + "; the chain waits for the next walk")
		return false, nil
	}
	return true, nil
}

// sigs is leaves for a signed origin state's signatures object, key: the
// pieces of it this host does not hold, as the peer gave them, after the
// objects after. Admission does not need the object, so one the peer does
// not answer whole is noted, not counted as a gap, and the state's token is
// answered all the same. With now, for a state the host keeps, a piece is
// answered only when the rules admit it now (heal).
func (x *chainWalk) sigs(ctx context.Context, seq uint64, key objKey, after []chainhash.Hash, now bool) error {
	what := fmt.Sprintf("%s: the signatures object of the state at seq %d", x.name, seq)
	why, err := x.object(ctx, KindSigs, what, seq, key, after, now)
	if err != nil {
		return err
	}
	if why != "" {
		if x.short == nil {
			x.short = map[objKey]bool{}
		}
		x.short[key] = true
		x.w.Note(why + "; its state is answered without it")
	}
	return nil
}

// object asks the peer the question kind (leaves or sigs) of its state at
// seq and answers each piece of key this host does not hold, as the peer
// gave it, after the objects after. why is "" when the object is then held
// or answered whole, and otherwise says why not; what names the object. A
// piece is answered when the rules admit it, or, unless now, would once
// what the same answer carries before it is admitted.
func (x *chainWalk) object(ctx context.Context, kind, what string, seq uint64, key objKey, after []chainhash.Hash, now bool) (why string, err error) {
	outs, err := x.w.Ask(ctx, zonerec.LookupService, map[string]string{"kind": kind, "zone": x.zone, "seq": strconv.FormatUint(seq, 10)})
	if err != nil {
		return "", err
	}
	for _, o := range outs {
		p, err := pieceOf(o.Tx, transaction.Outpoint{Txid: o.Txid, Index: o.Vout})
		if err != nil || p.Zone != x.c.zone {
			continue
		}
		k := objKey{p.Data, p.Size}
		if k != key || x.c.HasPiece(p.Data, p.Size, p.Index) {
			continue
		}
		if _, ok := x.pieces[k][p.Index]; ok {
			continue
		}
		piece := fmt.Sprintf("%s: piece %d (%s)", what, p.Index, o.Txid)
		if x.w.Sent(o.Txid) {
			return piece + " was offered and is not held", nil
		}
		wanted, err := x.w.Wanted(ctx, o.Txid)
		if err != nil {
			return "", err
		}
		if !wanted {
			return piece + ": the topic applied it and the index does not hold it", nil
		}
		if err := x.s.admissible(ctx, x.c, o.BEEF, !now); err != nil {
			return fmt.Sprintf("%s breaks the topic's rules here (%s): %v", piece, zonerec.Reason(err), err), nil
		}
		if err := x.w.Emit(bmodule.ReplayObject{Txid: o.Txid, BEEF: o.BEEF, Kind: string(zonerec.KindLeaves), After: after}); err != nil {
			return "", err
		}
		if x.pieces[k] == nil {
			x.pieces[k] = map[uint64]chainhash.Hash{}
		}
		x.pieces[k][p.Index] = o.Txid
	}
	if !x.whole(key) {
		return what + ": the peer does not answer the whole object", nil
	}
	return "", nil
}

// ---- phases 2 and 3: the live records

// replayRecords is a phase over records questions: every live record the
// peer answers that this host does not keep and would admit now, a page at
// a time.
func (s *Service) replayRecords(c *chain, name string, kinds ...string) replay.Phase {
	zone := hex.EncodeToString(c.zone[:])
	return replay.Phase{Name: name,
		Items: func(context.Context, *replay.Walk) ([]string, error) { return kinds, nil },
		Do: func(ctx context.Context, w *replay.Walk, kind string, page *string) (bool, error) {
			var from uint64
			if *page != "" {
				var err error
				if from, err = strconv.ParseUint(*page, 10, 64); err != nil {
					return false, fmt.Errorf("ls_bdns: a replay page %q", *page)
				}
			}
			keep := func(o *replay.Output) bool { return s.replayable(ctx, c, w, recordKinds[kind], o) }
			for {
				outs, err := w.Each(ctx, string(recordKinds[kind]), zonerec.LookupService, map[string]string{"kind": kind, "zone": zone,
					"from": strconv.FormatUint(from, 10), "limit": strconv.Itoa(ReplayRecords)}, keep)
				if err != nil {
					return false, err
				}
				if len(outs) < ReplayRecords {
					return true, nil
				}
				from += ReplayRecords
				*page = strconv.FormatUint(from, 10)
			}
		}}
}

// replayable reports whether a record's carrier the peer answered is one to
// submit: a record of kind that this host does not keep and that the
// topic's rules admit now. One the rules refuse for another reason than
// its expiry or a record held in its place is counted as a gap.
func (s *Service) replayable(ctx context.Context, c *chain, w *replay.Walk, kind zonerec.Kind, o *replay.Output) bool {
	if o.Vout != 0 || len(o.Tx.Outputs) != 1 || o.Tx.Outputs[0] == nil || o.Tx.Outputs[0].LockingScript == nil {
		return false
	}
	k, err := zonerec.ReadKept(o.Tx.Outputs[0], transaction.Outpoint{Txid: o.Txid})
	if err != nil || k.Kind() != kind {
		return false
	}
	if have := c.Record(kind, k.Writer(), k.Name()); have != nil && have.Outpoint == k.Outpoint {
		return false
	}
	if w.Sent(o.Txid) {
		return false
	}
	if err := s.admissible(ctx, c, o.BEEF, false); err != nil {
		if !errors.Is(err, zonerec.ErrHeld) && !errors.Is(err, zonerec.ErrLapsed) {
			w.Gap(fmt.Sprintf("chain %s: the %s record %s breaks the topic's rules here (%s): %v", hex.EncodeToString(c.zone[:6]), kind, o.Txid, zonerec.Reason(err), err))
		}
		return false
	}
	return true
}
