package module

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/chaintoken"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/replay"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// Ordered replay (replay.go) between two hosts over ls_bdns's own
// questions: a host that holds none, some or all of a chain is leveled from
// a sibling, each state's leaves and then its token on its parent, then the
// members and the records that hang off them; everything answered is
// admitted by the topic's manager in the order given; bounded calls reach
// the same; a peer's refusal and a missing leaves object stop a chain
// without an error; a first token needs its chain tree.

// peer answers a node's lookup service as a host's lookup route does: a
// formula answer hydrated with each output's stored BEEF, and an error as
// the peer's refusal.
type peer struct {
	n *node
	// whole are BEEFs as they were submitted, by txid: the peer answers a
	// transaction it has one of so, a mined token with its parent. Any
	// other it answers as an engine stores it: a mined transaction alone,
	// with its proof.
	whole map[chainhash.Hash][]byte
	// refuse, when set, refuses the questions it reports.
	refuse func(Query) bool
	asked  []Query
}

func (p *peer) ask(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	var query Query
	if err := json.Unmarshal(q.Query, &query); err != nil {
		return nil, fmt.Errorf("%w: %v", bmodule.ErrRefused, err)
	}
	p.asked = append(p.asked, query)
	if p.refuse != nil && p.refuse(query) {
		return nil, fmt.Errorf("%w: not answered here", bmodule.ErrRefused)
	}
	a, err := p.n.m.LS.Lookup(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", bmodule.ErrRefused, err)
	}
	if a.Type != lookup.AnswerTypeFormula {
		return a, nil
	}
	out := &lookup.LookupAnswer{Type: lookup.AnswerTypeOutputList}
	for _, f := range a.Formulas {
		beef := p.whole[f.Outpoint.Txid]
		if beef == nil {
			beef = asStored(p.n.t, p.n.st.rows[*f.Outpoint].Beef)
		}
		out.Outputs = append(out.Outputs, &lookup.OutputListItem{Beef: beef, OutputIndex: f.Outpoint.Index})
	}
	return out, nil
}

// asStored is a BEEF as an engine stores its subject: a mined transaction
// alone with its proof, anything else as it arrived.
func asStored(t *testing.T, beef []byte) []byte {
	t.Helper()
	tx, err := chaintoken.Stored(beef, 0)
	if err != nil {
		t.Fatal(err)
	}
	if tx.MerklePath == nil {
		return beef
	}
	alone, err := transaction.NewTransactionFromBytes(tx.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	alone.MerklePath = tx.MerklePath
	out, err := alone.AtomicBEEF(false)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// applied reports whether the node's topic holds an output of txid.
func (n *node) applied(txid chainhash.Hash) bool {
	for op := range n.st.rows {
		if op.Txid == txid {
			return true
		}
	}
	return false
}

type walked struct {
	calls, gaps, questions, refused int
	kinds                           map[string]int
	notes                           []string
}

// replayInto runs one whole walk of into from a peer, submitting each
// answer's objects through into's topic manager in the order given, as the
// engine does: none is refused, none was applied already, none comes
// before its After, and a mined token past seq 0 comes in the BEEF of the
// token and its parent with that parent held.
func replayInto(t *testing.T, into *node, p *peer, maxQ, maxO int) walked {
	t.Helper()
	res := walked{kinds: map[string]int{}}
	var cursor any
	for {
		res.calls++
		if res.calls > 2000 {
			t.Fatal("the walk does not end")
		}
		a, err := into.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: into.tm.Topic, Peer: "a", Ask: p.ask, Cursor: cursor,
			MaxQuestions: maxQ, MaxObjects: maxO,
			Applied: func(_ context.Context, txid chainhash.Hash) (bool, error) { return into.applied(txid), nil }})
		if err != nil {
			t.Fatal(err)
		}
		if maxQ > 0 && a.Questions > maxQ || maxO > 0 && len(a.Objects) > maxO {
			t.Fatalf("a call asked %d and answered %d, bounds %d and %d", a.Questions, len(a.Objects), maxQ, maxO)
		}
		res.gaps += a.Gaps
		res.questions += a.Questions
		res.refused += a.Refused
		res.notes = append(res.notes, a.Notes...)
		admitted := map[chainhash.Hash]bool{}
		for _, o := range a.Objects {
			for _, dep := range o.After {
				if !admitted[dep] {
					t.Fatalf("%s %s submitted before %s, its After", o.Kind, o.Txid, dep)
				}
			}
			if into.applied(o.Txid) {
				t.Fatalf("%s %s answered though applied", o.Kind, o.Txid)
			}
			if o.Kind == replay.KindToken {
				wire, err := chaintoken.ReadWire(o.BEEF, 0)
				if err != nil {
					t.Fatal(err)
				}
				tx := wire.SubjectTx()
				st, _, err := zonerec.ReadState(tx)
				if err != nil || *tx.TxID() != o.Txid {
					t.Fatalf("token %s: %v", o.Txid, err)
				}
				if e := wire.Entry(o.Txid); e != nil && e.Bump >= 0 && st.Seq() > 0 {
					parent, err := wire.Token(tx)
					if err != nil {
						t.Fatalf("token %s: %v", o.Txid, err)
					}
					if !into.applied(parent.Txid) {
						t.Fatalf("token %s (seq %d) submitted before its parent is held", o.Txid, st.Seq())
					}
				}
			}
			if err := into.submit(nil, o.BEEF); err != nil {
				t.Fatalf("%s %s refused: %v (notes %v)", o.Kind, o.Txid, err, res.notes)
			}
			admitted[o.Txid] = true
			res.kinds[o.Kind]++
		}
		if a.Done {
			if a.Cursor != nil {
				t.Fatal("a finished walk carries a cursor")
			}
			return res
		}
		cursor = a.Cursor
	}
}

// treesOf is a chain view holding the given transactions.
type treesOf []*transaction.Transaction

func (ts treesOf) TxRaw(_ context.Context, txid string) ([]byte, error) {
	for _, tx := range ts {
		if tx.TxID().String() == txid {
			return tx.Bytes(), nil
		}
	}
	return nil, errors.New("not known")
}

func (ts treesOf) Proof(_ context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	for _, tx := range ts {
		if tx.TxID().String() == txid {
			return tx.MerklePath, tx.MerklePath.BlockHeight, nil
		}
	}
	return nil, 0, errors.New("not mined")
}

// made is one state as published: its leaves pieces and its token.
type made struct {
	st     *zonerec.State
	object []byte
	pieces []zonetest.Submission
	tx     *transaction.Transaction
	beef   []byte
}

// world is a chain in full on one host: five states (the third of a leaves
// object of two pieces, the fourth a change of owner, the fifth unmined),
// a member, and the host record, finding and challenge that hang off it.
type world struct {
	r       *zonetest.Rig
	states  []*made
	records []zonetest.Submission // the member first
}

// make mints a state's pieces, written by writer, and its token on parent,
// signed by writer.
func (w *world) make(seq uint64, owner, writer zonetest.Party, leaves []*zonerec.Leaf, until uint64, parent *transaction.Transaction, mined bool) *made {
	st, object := w.r.State(seq, owner, leaves, until)
	m := &made{st: st, object: object, pieces: w.r.Pieces(st, object, writer)}
	m.tx, m.beef = w.r.Token(st, parent, 0, writer, mined)
	w.states = append(w.states, m)
	return m
}

func bigLeaves(t *testing.T) []*zonerec.Leaf {
	t.Helper()
	var leaves []*zonerec.Leaf
	for i := 0; i < 12; i++ {
		l := &zonerec.Leaf{Name: zonerec.Name{"t" + string(rune('a'+i))}, Type: 16, TTL: 60}
		for j := 0; j < 3; j++ {
			l.Data = append(l.Data, zonerec.Data{zonerec.Raw(bytes.Repeat([]byte{byte(i), byte(j)}, 2000))})
		}
		if err := l.SortData(); err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, l)
	}
	zonerec.SortLeaves(leaves)
	return leaves
}

func buildWorld(t *testing.T, r *zonetest.Rig) *world {
	t.Helper()
	w := &world{r: r}
	s0 := w.make(0, r.Owner, r.Owner, zonetest.Leaves(1), lapse, r.Tree, true)
	s1 := w.make(1, r.Owner, r.Owner, zonetest.Leaves(2), lapse, s0.tx, true)
	s2 := w.make(2, r.Owner, r.Owner, bigLeaves(t), lapse, s1.tx, true)
	if len(s2.pieces) != 2 {
		t.Fatalf("%d pieces", len(s2.pieces))
	}
	s3 := w.make(3, r.Other, r.Owner, zonetest.Leaves(4), lapse+86400, s2.tx, true)
	w.make(4, r.Other, r.Other, zonetest.Leaves(5), lapse+86400, s3.tx, false)
	web, host, finder := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22), zonetest.NewParty(t, 24)
	www := zonerec.Name{"www"}
	exp := uint64(now + 600)
	w.records = []zonetest.Submission{r.Record(member(r.Zone, web, host, www, exp), web), r.Record(hostRec(host, 1, exp), host),
		r.Record(finding(r.Zone, finder, host, www, exp), finder), r.Record(challenge(r.Zone, web, www, exp), web)}
	return w
}

// publishTo submits the states from seq from up to seq to, each state's
// pieces and then its token.
func (w *world) publishTo(n *node, from, to int) {
	n.t.Helper()
	for _, m := range w.states[from : to+1] {
		for _, p := range m.pieces {
			n.must(p.Tx, p.BEEF)
		}
		n.must(m.tx, m.beef)
	}
}

func (w *world) recordsTo(n *node) {
	n.t.Helper()
	for _, s := range w.records {
		n.must(s.Tx, s.BEEF)
	}
}

// submitted are the tokens' BEEFs as they were published.
func (w *world) submitted() map[chainhash.Hash][]byte {
	out := map[chainhash.Hash][]byte{}
	for _, m := range w.states {
		out[*m.tx.TxID()] = m.beef
	}
	return out
}

// full is a host that holds the whole world.
func (w *world) full(t *testing.T) *node {
	t.Helper()
	a := newNode(t, w.r, nil, true)
	w.publishTo(a, 0, len(w.states)-1)
	w.recordsTo(a)
	return a
}

// level is "" when b answers the chain and its records as a does;
// otherwise what differs.
func level(t *testing.T, a, b *node) string {
	t.Helper()
	var diffs []string
	same := func(what string, x, y any) {
		if fmt.Sprint(x) != fmt.Sprint(y) {
			diffs = append(diffs, fmt.Sprintf("%s: %v, want %v", what, y, x))
		}
	}
	sa, sb := a.state(), b.state()
	switch {
	case sa == nil || sb == nil:
		same("state", sa, sb)
	default:
		same("state", []any{sa.Seq, sa.Token, sa.Renderable, sa.Check, sa.Held}, []any{sb.Seq, sb.Token, sb.Renderable, sb.Check, sb.Held})
	}
	la := outpoints(t, a.ask(Query{Kind: KindLog}))
	same("log", la, outpoints(t, b.ask(Query{Kind: KindLog})))
	for seq := range la {
		at := uint64(seq) //nolint:gosec // a small count
		if !bytes.Equal(a.object(&at), b.object(&at)) {
			diffs = append(diffs, fmt.Sprintf("the leaves object of seq %d differs", seq))
		}
	}
	for _, k := range []string{KindMembers, KindHosts, KindFindings, KindChallenges} {
		same(k, a.recs(Query{Kind: k}), b.recs(Query{Kind: k}))
	}
	return strings.Join(diffs, "\n")
}

// A host that holds nothing of a chain is leveled from a sibling, with the
// chain tree from its chain view; a second walk, and a walk the other way,
// replay nothing.
func TestReplayLevelsAHost(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		w := buildWorld(t, r)
		a := w.full(t)
		b := newNode(t, r, nil, true)
		b.m.LS.trees = treesOf{r.Tree}
		if level(t, a, b) == "" {
			t.Fatal("host B is level before any replay")
		}
		res := replayInto(t, b, &peer{n: a}, 0, 0)
		if d := level(t, a, b); d != "" {
			t.Fatalf("after the walk:\n%s\nnotes %v", d, res.notes)
		}
		if res.kinds["token"] != 5 || res.kinds["leaves"] != 6 || res.kinds["member"] != 1 || res.kinds["host"] != 1 ||
			res.kinds["finding"] != 1 || res.kinds["challenge"] != 1 || res.gaps != 0 || res.refused != 0 {
			t.Fatalf("replayed %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
		}
		for k := range res.kinds {
			known := false
			for _, x := range KindsReplayed {
				known = known || x == k
			}
			if !known {
				t.Fatalf("kind %q is not one of KindsReplayed", k)
			}
		}
		if again := replayInto(t, b, &peer{n: a}, 0, 0); len(again.kinds) != 0 || again.gaps != 0 {
			t.Fatalf("a second walk replayed %v, gaps %d, notes %v", again.kinds, again.gaps, again.notes)
		}
		if back := replayInto(t, a, &peer{n: b}, 0, 0); len(back.kinds) != 0 || back.gaps != 0 {
			t.Fatalf("A replayed %v from B, gaps %d, notes %v", back.kinds, back.gaps, back.notes)
		}
	}
}

// A host that holds the first states takes only the later ones, and needs
// no chain view for them; a host that holds everything takes nothing, for
// one question about the chain and one for each kind of record.
func TestReplaySomeAndAll(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 1)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if d := level(t, a, b); d != "" {
		t.Fatalf("after the walk:\n%s\nnotes %v", d, res.notes)
	}
	if res.kinds["token"] != 3 || res.kinds["leaves"] != 4 || res.gaps != 0 {
		t.Fatalf("replayed %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
	p := &peer{n: a}
	if all := replayInto(t, b, p, 0, 0); len(all.kinds) != 0 || all.gaps != 0 || all.questions != 5 || all.calls != 1 {
		t.Fatalf("a level host: %+v, asked %+v", all, p.asked)
	}
}

// A host that missed a state in the middle (one piece of its leaves and its
// token), while the pieces of the state after it arrived and its token was
// refused for the gap: the walk answers the missing piece, then the tokens
// in order, and no piece the host holds.
func TestReplayGapInTheMiddle(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 1)
	s2, s3 := w.states[2], w.states[3]
	b.must(s2.pieces[1].Tx, s2.pieces[1].BEEF)
	for _, p := range s3.pieces {
		b.must(p.Tx, p.BEEF)
	}
	b.notYet("orphan", s3.tx, s3.beef)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if d := level(t, a, b); d != "" {
		t.Fatalf("after the walk:\n%s\nnotes %v", d, res.notes)
	}
	if res.kinds["token"] != 3 || res.kinds["leaves"] != 2 || res.gaps != 0 {
		t.Fatalf("replayed %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
}

// One question and one object a call, and two and one, level the host all
// the same, over as many calls as there are objects at least.
func TestReplayBounded(t *testing.T) {
	for _, bounds := range [][2]int{{1, 1}, {2, 1}, {3, 4}} {
		r := zonetest.NewRig(t, zonerec.ChainRecordSet)
		w := buildWorld(t, r)
		a := w.full(t)
		b := newNode(t, r, nil, true)
		b.m.LS.trees = treesOf{r.Tree}
		res := replayInto(t, b, &peer{n: a}, bounds[0], bounds[1])
		if d := level(t, a, b); d != "" {
			t.Fatalf("bounds %v, after the walk (%d calls):\n%s\nnotes %v", bounds, res.calls, d, res.notes)
		}
		if res.gaps != 0 || res.calls < 15/bounds[1] || res.calls < 2 {
			t.Fatalf("bounds %v: %d calls for fifteen objects, gaps %d, notes %v", bounds, res.calls, res.gaps, res.notes)
		}
	}
}

// A peer that refuses every question ends the walk with nothing answered
// and no error. One that refuses the leaves stops the chain with a gap and
// no token; the records, which need no state, are still answered.
func TestReplayRefusingPeer(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	b.m.LS.trees = treesOf{r.Tree}
	res := replayInto(t, b, &peer{n: a, refuse: func(Query) bool { return true }}, 0, 0)
	if len(res.kinds) != 0 || res.refused != 5 || res.questions != 5 || res.gaps != 0 || b.m.LS.States() != 0 {
		t.Fatalf("from a peer that refuses: %+v", res)
	}
	res = replayInto(t, b, &peer{n: a, refuse: func(q Query) bool { return q.Kind == KindLeaves }}, 0, 0)
	if res.kinds["token"] != 0 || res.kinds["leaves"] != 0 || res.gaps != 1 || res.refused != 1 || res.kinds["member"] != 1 || b.m.LS.States() != 0 {
		t.Fatalf("from a peer that refuses the leaves: %+v", res)
	}
	// The same peer answering: the host is leveled.
	if res = replayInto(t, b, &peer{n: a}, 0, 0); level(t, a, b) != "" {
		t.Fatalf("%+v: %s", res, level(t, a, b))
	}
}

// A topic the module does not carry is not replayed, and nothing is
// replayed before the index is restored.
func TestReplayRefusesAnotherTopic(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	a := newNode(t, r, nil, true)
	p := &peer{n: a}
	for _, topic := range []string{"tm_bdns_" + strings.Repeat("a", 28), "tm_bweb_x", ""} {
		if _, err := a.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: topic, Ask: p.ask}); !errors.Is(err, bmodule.ErrNoReplay) {
			t.Fatalf("%q: %v", topic, err)
		}
	}
	cold := newNode(t, r, nil, false)
	if _, err := cold.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: cold.tm.Topic, Ask: p.ask}); err == nil || errors.Is(err, bmodule.ErrNoReplay) {
		t.Fatalf("a walk before the restore: %v", err)
	}
	if len(p.asked) != 0 {
		t.Fatalf("asked %+v", p.asked)
	}
}

// A chain's first token needs its parent, the chain tree, which an engine
// does not store beside the token: with no chain view the chain is a gap
// and nothing of it is answered, not its leaves either; with one, or from
// a peer whose answer carries the tree, the host is leveled.
func TestReplayFirstToken(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if res.kinds["token"] != 0 || res.kinds["leaves"] != 0 || res.gaps != 1 || b.m.LS.States() != 0 || b.m.LS.Pieces() != 0 {
		t.Fatalf("with no chain view: %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
	b.m.LS.trees = treesOf{r.Tree}
	res = replayInto(t, b, &peer{n: a}, 0, 0)
	if d := level(t, a, b); d != "" || res.kinds["token"] != 5 {
		t.Fatalf("with a chain view (%v, notes %v): %s", res.kinds, res.notes, d)
	}
	c := newNode(t, r, nil, true)
	res = replayInto(t, c, &peer{n: a, whole: w.submitted()}, 0, 0)
	if d := level(t, a, c); d != "" || res.gaps != 0 {
		t.Fatalf("from a peer that answers the tree (%v, notes %v): %s", res.kinds, res.notes, d)
	}
}

// A host whose latest state is an unmined one that never mined takes the
// mined state the peer holds in its place, and what follows it. A host
// that holds another mined state there is not changed: a gap.
func TestReplayMinedReplacesUnmined(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := &world{r: r}
	s0 := w.make(0, r.Owner, r.Owner, zonetest.Leaves(1), lapse, r.Tree, true)
	s1 := w.make(1, r.Owner, r.Owner, zonetest.Leaves(3), lapse, s0.tx, true)
	w.make(2, r.Owner, r.Owner, zonetest.Leaves(4), lapse, s1.tx, true)
	a := w.full(t)

	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 0)
	rival := &world{r: r}
	lost := rival.make(1, r.Other, r.Owner, zonetest.Leaves(2), lapse, s0.tx, false) // a change of owner that never mines
	rival.publishTo(b, 0, 0)
	b.wantState(1, lost.tx, false)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if d := level(t, a, b); d != "" || res.kinds["token"] != 2 || res.gaps != 0 {
		t.Fatalf("over an unmined rival (%v, gaps %d, notes %v): %s", res.kinds, res.gaps, res.notes, d)
	}

	c := newNode(t, r, nil, true)
	w.publishTo(c, 0, 0)
	fork := &world{r: r}
	kept := fork.make(1, r.Owner, r.Owner, zonetest.Leaves(9), lapse, s0.tx, true)
	fork.publishTo(c, 0, 0)
	res = replayInto(t, c, &peer{n: a}, 0, 0)
	if len(res.kinds) != 0 || res.gaps != 1 {
		t.Fatalf("over a mined rival: %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
	c.wantState(1, kept.tx, true)
}

// A mined token is answered with its parent proven. A peer whose storage
// still holds that parent as it arrived, unmined, gives no proof of it: the
// parent is answered as the peer holds it and the token after it is a gap,
// until the peer's answer carries the proof.
func TestReplayUnprovenParent(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := &world{r: r}
	s0 := w.make(0, r.Owner, r.Owner, zonetest.Leaves(1), lapse, r.Tree, true)
	s1 := w.make(1, r.Owner, r.Owner, zonetest.Leaves(2), lapse, s0.tx, false)
	a := newNode(t, r, nil, true)
	w.publishTo(a, 0, 1)
	r.C.Mine(s1.tx)
	w.make(2, r.Owner, r.Owner, zonetest.Leaves(3), lapse, s1.tx, true)
	w.publishTo(a, 2, 2)

	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 0)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if res.kinds["token"] != 1 || res.gaps != 1 || b.m.LS.States() != 2 {
		t.Fatalf("%v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
	if res = replayInto(t, b, &peer{n: a}, 0, 0); len(res.kinds) != 0 || res.gaps != 1 {
		t.Fatalf("a second walk: %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
	res = replayInto(t, b, &peer{n: a, whole: w.submitted()}, 0, 0)
	if d := level(t, a, b); d != "" || res.kinds["token"] != 1 || res.gaps != 0 {
		t.Fatalf("with the proof (%v, gaps %d, notes %v): %s", res.kinds, res.gaps, res.notes, d)
	}
}

// Records: the members are answered and admitted before the records that
// need them; a record this host holds a later one in the place of is not
// answered, and is no gap.
func TestReplayRecords(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, len(w.states)-1)
	web, host := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22)
	later := b.admit(member(r.Zone, web, host, zonerec.Name{"www"}, now+900), web)
	p := &peer{n: a}
	var cursor any
	var order []string
	for {
		ans, err := b.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: b.tm.Topic, Ask: p.ask, Cursor: cursor,
			Applied: func(_ context.Context, txid chainhash.Hash) (bool, error) { return b.applied(txid), nil }})
		if err != nil || ans.Gaps != 0 {
			t.Fatalf("%v, %+v", err, ans)
		}
		for _, o := range ans.Objects {
			order = append(order, o.Kind)
			if err := b.submit(nil, o.BEEF); err != nil {
				t.Fatalf("%s %s refused: %v", o.Kind, o.Txid, err)
			}
		}
		if ans.Done {
			break
		}
		cursor = ans.Cursor
	}
	if strings.Join(order, " ") != "challenge finding host" {
		t.Fatalf("answered %v", order)
	}
	b.wantRecs(Query{Kind: KindMembers}, later)
	for _, k := range []string{KindHosts, KindFindings, KindChallenges} {
		if fmt.Sprint(a.recs(Query{Kind: k})) != fmt.Sprint(b.recs(Query{Kind: k})) {
			t.Fatalf("%s differ", k)
		}
	}
	// A host with no member takes the member in a call of its own, before
	// the records that need it.
	c := newNode(t, r, nil, true)
	w.publishTo(c, 0, len(w.states)-1)
	first, err := c.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: c.tm.Topic, Ask: p.ask})
	if err != nil || first.Done || len(first.Objects) != 1 || first.Objects[0].Kind != "member" {
		t.Fatalf("%v, %+v", err, first)
	}
	if res := replayInto(t, c, p, 0, 0); level(t, a, c) != "" || res.gaps != 0 {
		t.Fatalf("%+v: %s", res, level(t, a, c))
	}
}

// The walk's questions reach the peer as ls_bdns reads them: numbers as
// numbers, and nothing a peer's ParseQuery refuses.
func TestReplayQuestions(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	w := buildWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 2)
	var raw []string
	p := &peer{n: a}
	ask := func(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
		if q.Service != zonerec.LookupService {
			t.Fatalf("asked %s", q.Service)
		}
		if _, err := ParseQuery(q.Query); err != nil {
			t.Fatalf("%s: %v", q.Query, err)
		}
		raw = append(raw, string(q.Query))
		return p.ask(ctx, q)
	}
	if _, err := b.m.LS.Replay(context.Background(), &bmodule.ReplayRequest{Topic: b.tm.Topic, Ask: ask}); err != nil {
		t.Fatal(err)
	}
	zone := fmt.Sprintf("%x", r.Zone[:])
	want := []string{
		`{"kind":"log","zone":"` + zone + `","from":2,"limit":64}`,
		`{"kind":"leaves","zone":"` + zone + `","seq":3}`,
		`{"kind":"leaves","zone":"` + zone + `","seq":4}`,
	}
	if strings.Join(raw, "\n") != strings.Join(want, "\n") {
		t.Fatalf("asked\n%s", strings.Join(raw, "\n"))
	}
}
