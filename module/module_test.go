package module

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/indverify"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

type fakeHost struct {
	mu      sync.Mutex
	logs    []string
	counter map[string]float64
}

func (h *fakeHost) Log(msg string, _ map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, msg)
}
func (h *fakeHost) Metrics() bmodule.Metrics { return h }
func (h *fakeHost) Inc(name string, labels map[string]string, by float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.counter == nil {
		h.counter = map[string]float64{}
	}
	k := name
	for _, v := range labels {
		k += "/" + v
	}
	h.counter[k] += by
}
func (h *fakeHost) Preset(string, map[string]string) {}
func (h *fakeHost) Gauge(string, func() float64)     {}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

var start = time.Unix(1795549580, 0)

// lapse is an hour after the tests' clock starts.
const lapse = 1795549580 + 3600

// store is the engine's outputs table, as far as the module reads it.
type store struct {
	rows  map[transaction.Outpoint]*bmodule.Output
	score float64
}

func (s *store) FindOutput(_ context.Context, op *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	r := s.rows[*op]
	if r == nil || (topic != "" && r.Topic != topic) {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

func (s *store) unspent() []bmodule.Output {
	var out []bmodule.Output
	for _, r := range s.rows {
		if !r.Spent {
			out = append(out, *r)
		}
	}
	return out
}

// node is one host: the module mounted for the rig's chain, and an
// engine's part played by hand: a submission through the topic manager,
// its inputs marked spent, its admitted outputs stored and then handed to
// the lookup service.
type node struct {
	t     *testing.T
	r     *zonetest.Rig
	h     *fakeHost
	m     *Mounted
	tm    *TopicManager
	st    *store
	clock time.Time
}

// newNode mounts the module over st (nil is an empty store). With restore
// it runs the lookup service's restore, as a host does at startup.
func newNode(t *testing.T, r *zonetest.Rig, st *store, restore bool) *node {
	t.Helper()
	if st == nil {
		st = &store{rows: map[transaction.Outpoint]*bmodule.Output{}}
	}
	n := &node{t: t, r: r, h: &fakeHost{}, st: st, clock: start}
	c := &Config{Zones: [][32]byte{r.Zone}, HeadersURL: "supplied", MaxBEEF: zonerec.DefaultMaxBEEF}
	m, err := Mount(n.h, c, r.C, func() time.Time { return n.clock })
	if err != nil {
		t.Fatal(err)
	}
	n.m, n.tm = m, m.Module.Topics[zonerec.Topic(r.Zone)].(*TopicManager)
	if restore {
		if _, err := m.LS.Restore(context.Background(), st.unspent(), st); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func atomicOf(t *testing.T, beef []byte, txid *chainhash.Hash) []byte {
	t.Helper()
	if len(beef) > 4 && bytes.Equal(beef[:4], []byte{1, 1, 1, 1}) {
		return beef
	}
	b, err := transaction.NewBeefFromBytes(beef)
	if err != nil {
		t.Fatal(err)
	}
	out, err := b.AtomicBytes(txid)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// submit plays the engine for one submission.
func (n *node) submit(tx *transaction.Transaction, beef []byte) error {
	n.t.Helper()
	ctx := bmodule.WithSubmission(context.Background(), beef)
	w, err := chaintoken.ReadWire(beef, 0)
	if err == nil {
		tx = w.SubjectTx() // the transaction as submitted
	}
	var held []uint32
	for i, in := range tx.Inputs {
		if n.st.rows[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}] != nil {
			held = append(held, uint32(i)) //nolint:gosec // a small count
		}
	}
	ai, err := n.tm.IdentifyAdmissibleOutputs(ctx, nil, nil, held)
	if err != nil {
		return err
	}
	atomic := atomicOf(n.t, beef, tx.TxID())
	for _, i := range ai.CoinsToRetain {
		in := tx.Inputs[i]
		n.st.rows[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}].Spent = true
	}
	for _, i := range ai.OutputsToAdmit {
		op := transaction.Outpoint{Txid: *tx.TxID(), Index: i}
		n.st.score++
		row := &bmodule.Output{Outpoint: op, Topic: n.tm.Topic, Beef: atomic, Score: n.st.score, OutputScript: tx.Outputs[i].LockingScript}
		if tx.MerklePath != nil {
			row.BlockHeight = tx.MerklePath.BlockHeight
		}
		n.st.rows[op] = row
		if err := n.m.LS.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{Mode: bmodule.AdmitWholeTx, Outpoint: op,
			Topic: n.tm.Topic, AtomicBEEF: atomic}); err != nil {
			n.t.Fatal(err)
		}
	}
	return nil
}

func (n *node) must(tx *transaction.Transaction, beef []byte) {
	n.t.Helper()
	if err := n.submit(tx, beef); err != nil {
		n.t.Fatal(err)
	}
}

// refused holds a submission to a refusal with label.
func (n *node) refused(label string, tx *transaction.Transaction, beef []byte) {
	n.t.Helper()
	err := n.submit(tx, beef)
	var r *Refused
	if !errors.As(err, &r) || r.Reason != label {
		n.t.Fatalf("got %v, want a refusal labeled %s", err, label)
	}
}

func (n *node) pieces(st *zonerec.State, object []byte, writer zonetest.Party) {
	n.t.Helper()
	for _, p := range n.r.Pieces(st, object, writer) {
		n.must(p.Tx, p.BEEF)
	}
}

// publish submits st's leaves pieces, written by signer, then its token.
func (n *node) publish(st *zonerec.State, object []byte, parent *transaction.Transaction, vout uint32, signer zonetest.Party, mined bool) *transaction.Transaction {
	n.t.Helper()
	n.pieces(st, object, signer)
	tx, beef := n.r.Token(st, parent, vout, signer, mined)
	n.must(tx, beef)
	return tx
}

// genesis publishes the chain's first state, mined.
func (n *node) genesis() *transaction.Transaction {
	n.t.Helper()
	st, object := n.r.State(0, n.r.Owner, zonetest.Leaves(1), lapse)
	return n.publish(st, object, n.r.Tree, 0, n.r.Owner, true)
}

func (n *node) ask(q Query) *lookup.LookupAnswer {
	n.t.Helper()
	q.Zone = hex.EncodeToString(n.r.Zone[:])
	raw, _ := json.Marshal(q)
	a, err := n.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: zonerec.LookupService, Query: raw})
	if err != nil {
		n.t.Fatal(err)
	}
	return a
}

// state is the state answer, nil when the host answers from no state.
func (n *node) state() *StateAnswer {
	n.t.Helper()
	a := n.ask(Query{Kind: KindState})
	if a.Type != lookup.AnswerTypeFreeform {
		n.t.Fatalf("a %s answer", a.Type)
	}
	if a.Result == nil {
		return nil
	}
	s := a.Result.(StateAnswer)
	return &s
}

func (n *node) wantState(seq uint64, tx *transaction.Transaction, mined bool) *StateAnswer {
	n.t.Helper()
	s := n.state()
	if s == nil || s.Seq != seq || s.Token != (&transaction.Outpoint{Txid: *tx.TxID()}).String() || s.Mined != mined {
		n.t.Fatalf("state %+v, want seq %d of %s, mined %v", s, seq, tx.TxID(), mined)
	}
	return s
}

func outpoints(t *testing.T, a *lookup.LookupAnswer) []transaction.Outpoint {
	t.Helper()
	if a.Type != lookup.AnswerTypeFormula {
		t.Fatalf("a %s answer", a.Type)
	}
	var out []transaction.Outpoint
	for _, f := range a.Formulas {
		out = append(out, *f.Outpoint)
	}
	return out
}

func (n *node) wantLog(from uint64, limit int, txs ...*transaction.Transaction) {
	n.t.Helper()
	got := outpoints(n.t, n.ask(Query{Kind: KindLog, From: from, Limit: limit}))
	if len(got) != len(txs) {
		n.t.Fatalf("log from %d: %v", from, got)
	}
	for i, tx := range txs {
		if got[i] != (transaction.Outpoint{Txid: *tx.TxID()}) {
			n.t.Fatalf("log from %d: entry %d is %s", from, i, got[i].String())
		}
	}
}

// object reads a state's leaves object as a client does: the leaves
// answer's outputs, each read from the host's storage, joined.
func (n *node) object(seq *uint64) []byte {
	n.t.Helper()
	var out []byte
	for _, op := range outpoints(n.t, n.ask(Query{Kind: KindLeaves, Seq: seq})) {
		row := n.st.rows[op]
		tx, err := chaintoken.Stored(row.Beef, 0)
		if err != nil {
			n.t.Fatal(err)
		}
		rec, _ := pushdrop.FirstPush(*tx.Outputs[op.Index].LockingScript)
		p, err := zonerec.DecodePiece(rec)
		if err != nil {
			n.t.Fatal(err)
		}
		out = append(out, p.Bytes...)
	}
	return out
}

// proof asks for a proof and holds it to the state it names, with the
// codec's verifier and with the independent one.
func (n *node) proof(q Query, st *zonerec.State) *zonerec.Proof {
	n.t.Helper()
	q.Kind = KindProof
	a := n.ask(q).Result.(ProofAnswer)
	root := st.Root()
	if !a.Renderable || a.Seq != st.Seq() || a.Count == nil || *a.Count != st.Count() || a.Root != hex.EncodeToString(root[:]) {
		n.t.Fatalf("proof answer %+v", a)
	}
	raw, err := base64.StdEncoding.DecodeString(a.Proof)
	if err != nil {
		n.t.Fatal(err)
	}
	p, err := zonerec.DecodeProof(raw)
	if err != nil {
		n.t.Fatal(err)
	}
	if err := p.Verify(st.Root(), st.Count()); err != nil {
		n.t.Fatalf("the proof does not hold: %v", err)
	}
	if !indverify.Holds(zonetest.IndProof(p), st.Root(), st.Count()) {
		n.t.Fatal("the independent verifier refuses the proof")
	}
	if p.Verify([32]byte{1}, st.Count()) == nil || indverify.Holds(zonetest.IndProof(p), [32]byte{1}, st.Count()) {
		n.t.Fatal("the proof holds under another root")
	}
	return p
}

// A chain from seq 0: mined, then unmined and answered at once, then a
// successor that proves it, a change of owner signed by the owner before,
// and a state by the new owner.
func TestChain(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		if n.state() != nil || len(outpoints(t, n.ask(Query{Kind: KindLog}))) != 0 {
			t.Fatal("an empty chain is answered")
		}
		tx0 := n.genesis()
		n.wantState(0, tx0, true)

		st1, o1 := r.State(1, r.Owner, zonetest.Leaves(2), lapse)
		tx1 := n.publish(st1, o1, tx0, 0, r.Owner, false)
		if s := n.wantState(1, tx1, false); !s.Renderable || s.Held != 1 || s.Lapse != lapse || s.Chain != string(kind) {
			t.Fatalf("%+v", s)
		}
		// The same token again is admitted again and changes nothing.
		n.must(tx1, zonetest.BEEF(t, tx1))

		// Its successor carries it proven: the host learns it mined.
		r.C.Mine(tx1)
		st2, o2 := r.State(2, r.Owner, zonetest.Leaves(3), lapse)
		tx2 := n.publish(st2, o2, tx1, 0, r.Owner, true)
		n.wantState(2, tx2, true)
		n.clock = start.Add(2 * time.Hour)
		n.wantLog(0, 0, tx0, tx1, tx2) // seq 1 is past its lapse time, and mined

		// A change of owner is signed by the owner before it.
		st3, o3 := r.State(3, r.Other, zonetest.Leaves(4), lapse+86400)
		n.pieces(st3, o3, r.Owner)
		bad, badBEEF := r.Token(st3, tx2, 0, r.Other, true)
		n.refused("signature", bad, badBEEF)
		tx3, beef3 := r.Token(st3, tx2, 0, r.Owner, true)
		n.must(tx3, beef3)
		st4, o4 := r.State(4, r.Other, zonetest.Leaves(5), lapse+86400)
		for _, p := range r.Pieces(st4, o4, r.Owner) {
			n.refused("writer", p.Tx, p.BEEF) // the owner before no longer writes
		}
		tx4 := n.publish(st4, o4, tx3, 0, r.Other, false)
		n.wantState(4, tx4, false)
		n.wantLog(0, 0, tx0, tx1, tx2, tx3, tx4)
		n.wantLog(3, 0, tx3, tx4)
		n.wantLog(1, 2, tx1, tx2)
		n.wantLog(9, 0)
		if !bytes.Equal(n.object(nil), o4) {
			t.Fatal("the latest leaves object is not the one published")
		}
		one := uint64(1)
		if !bytes.Equal(n.object(&one), o1) {
			t.Fatal("the leaves object of seq 1 is not the one published")
		}
		nine := uint64(9)
		if n.object(&nine) != nil {
			t.Fatal("leaves of a state the host does not keep")
		}
		if got := n.h.counter["bdns_admitted_total/"+string(kind)]; got != 6 {
			t.Fatalf("%v tokens counted", got)
		}

		// A restart rebuilds the same chain from the host's rows.
		again := newNode(t, r, n.st, true)
		again.clock = n.clock
		again.wantState(4, tx4, false)
		again.wantLog(0, 0, tx0, tx1, tx2, tx3, tx4)
		if !bytes.Equal(again.object(&one), o1) {
			t.Fatal("after a restart, the leaves object of seq 1")
		}
		st5, o5 := r.State(5, r.Other, zonetest.Leaves(6), lapse+86400)
		r.C.Mine(tx4)
		again.wantState(5, again.publish(st5, o5, tx4, 0, r.Other, true), true)
	}
}

// A host that has not restored keeps a piece's bytes itself.
func TestBeforeRestore(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, false)
	tx0 := n.genesis()
	n.wantState(0, tx0, true)
	st, _ := r.State(0, r.Owner, zonetest.Leaves(1), lapse)
	n.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st)
}

func rawToken(t *testing.T, key zonetest.Party, kind zonerec.Chain, rec []byte) *script.Script {
	t.Helper()
	k, err := zonerec.LockingKey(kind.Derivation(zonerec.KeyIDState), key.ID)
	if err != nil {
		t.Fatal(err)
	}
	return script.NewFromBytes(zonerec.TokenScript(k, kind.Tag(), rec, bytes.Repeat([]byte{0x30}, 8)))
}

// Every rule's violation is refused with its label, and nothing of it is
// stored.
func TestRefusals(t *testing.T) {
	type sub = zonetest.Submission
	cbor := func(l *zonerec.Leaf) []*zonerec.Leaf {
		ls := append(zonetest.Leaves(2), l)
		zonerec.SortLeaves(ls)
		return ls
	}
	cases := []struct {
		label  string
		origin bool
		make   func(n *node, tx0 *transaction.Transaction) sub
	}{
		{"missing", false, func(n *node, tx0 *transaction.Transaction) sub {
			tx, beef := n.r.TokenWith(rawToken(n.t, n.r.Owner, n.r.Kind, []byte{0xa1, 0x00, 0x44, 'b', 'd', 'r', 0x01}), 1, tx0, 0, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"shape", false, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			lock, _ := zonerec.TokenLock(context.Background(), n.r.Owner.W, "bdns.test", st)
			tx, beef := n.r.TokenWith(lock, 2, tx0, 0, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"beef", false, func(n *node, tx0 *transaction.Transaction) sub { // a mined token in an Atomic BEEF
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			n.pieces(st, o, n.r.Owner)
			tx, _ := n.r.Token(st, tx0, 0, n.r.Owner, true)
			beef, err := tx.AtomicBEEF(false)
			if err != nil {
				n.t.Fatal(err)
			}
			return sub{Tx: tx, BEEF: beef}
		}},
		{"beef", false, func(n *node, tx0 *transaction.Transaction) sub { // an unmined token on an unmined one
			st1, o1 := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			tx1 := n.publish(st1, o1, tx0, 0, n.r.Owner, false)
			st2, o2 := n.r.State(2, n.r.Owner, zonetest.Leaves(3), lapse)
			n.pieces(st2, o2, n.r.Owner)
			tx, beef := n.r.Token(st2, tx1, 0, n.r.Owner, false)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"zone", false, func(n *node, _ *transaction.Transaction) sub { // another chain's first token
			other := zonetest.NewRig(n.t, zonerec.ChainOrigin)
			st, _ := other.State(0, other.Owner, zonetest.Leaves(8), lapse)
			tx, beef := other.Token(st, other.Tree, 0, other.Owner, false)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"lock", false, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.TokenWith(rawToken(n.t, n.r.Other, n.r.Kind, st.Record), 1, tx0, 0, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"token-input", false, func(n *node, _ *transaction.Transaction) sub { // seq 1 on a chain output
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, n.r.Tree, 1, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"anchor", false, func(n *node, _ *transaction.Transaction) sub { // seq 0 on another chain output
			st, _ := n.r.State(0, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, n.r.Tree, 1, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"continuity", false, func(n *node, tx0 *transaction.Transaction) sub { // seq 2 on seq 0
			st, _ := n.r.State(2, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"serial", true, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse, func(_ *zonerec.RecordSet, o *zonerec.Origin) { o.Serial = 1 })
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"recovery", true, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse, func(_ *zonerec.RecordSet, o *zonerec.Origin) { o.Recovery = bytes.Repeat([]byte{9}, 32) })
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"signature", false, func(n *node, tx0 *transaction.Transaction) sub { // signed by a key that is not the owner
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Other, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"unmined", false, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			n.r.C.Forget(tx.MerklePath.BlockHeight)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"unmined", false, func(n *node, tx0 *transaction.Transaction) sub { // an unmined token whose parent's block is gone
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(8), lapse)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, false)
			n.r.C.Forget(tx0.MerklePath.BlockHeight)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"lapsed", false, func(n *node, tx0 *transaction.Transaction) sub {
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(8), uint64(start.Unix())-1)
			n.pieces(st, o, n.r.Owner)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, false)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"orphan", false, func(n *node, tx0 *transaction.Transaction) sub { // seq 2, where the host holds no seq 1
			st1, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			tx1, _ := n.r.Token(st1, tx0, 0, n.r.Owner, true)
			st2, o2 := n.r.State(2, n.r.Owner, zonetest.Leaves(3), lapse)
			n.pieces(st2, o2, n.r.Owner)
			tx, beef := n.r.Token(st2, tx1, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"no-leaves", false, func(n *node, tx0 *transaction.Transaction) sub {
			st, _ := n.r.State(1, n.r.Owner, zonetest.Leaves(7), lapse)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"mismatch", false, func(n *node, tx0 *transaction.Transaction) sub { // pieces that do not hash to the state's data
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(7), lapse)
			wrong := append([]byte{}, o...)
			wrong[len(wrong)-1] ^= 1
			for _, p := range n.r.Carriers(zonerec.Cut(st, n.r.Owner.ID, wrong), n.r.Owner) {
				n.must(p.Tx, p.BEEF)
			}
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"cname", false, func(n *node, tx0 *transaction.Transaction) sub { // check C4: a CNAME at the apex
			st, o := n.r.State(1, n.r.Owner, cbor(&zonerec.Leaf{Type: zonerec.TypeCNAME, TTL: 60, Data: []zonerec.Data{{zonerec.Rel("www")}}}), lapse)
			n.pieces(st, o, n.r.Owner)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"renderer-type", true, func(n *node, tx0 *transaction.Transaction) sub { // check C3: a SOA leaf
			st, o := n.r.State(1, n.r.Owner, cbor(&zonerec.Leaf{Type: zonerec.TypeSOA, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{1})}}}), lapse)
			n.pieces(st, o, n.r.Owner)
			tx, beef := n.r.Token(st, tx0, 0, n.r.Owner, true)
			return sub{Tx: tx, BEEF: beef}
		}},
		{"writer", false, func(n *node, _ *transaction.Transaction) sub { // a piece by a key that is not the owner
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			return n.r.Pieces(st, o, n.r.Other)[0]
		}},
		{"zone", false, func(n *node, _ *transaction.Transaction) sub { // a piece of another chain
			other := zonetest.NewRig(n.t, zonerec.ChainOrigin)
			st, o := other.State(0, other.Owner, zonetest.Leaves(8), lapse)
			return other.Pieces(st, o, other.Owner)[0]
		}},
		{"mineable", false, func(n *node, _ *transaction.Transaction) sub {
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			p := n.r.Pieces(st, o, n.r.Owner)[0]
			p.Tx.LockTime = 0
			return sub{Tx: p.Tx, BEEF: zonetest.BEEF(n.t, p.Tx)}
		}},
		{"unlock", false, func(n *node, _ *transaction.Transaction) sub {
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			p := n.r.Pieces(st, o, n.r.Owner)[0]
			p.Tx.Inputs[0].UnlockingScript = script.NewFromBytes([]byte{script.OpTRUE})
			return sub{Tx: p.Tx, BEEF: zonetest.BEEF(n.t, p.Tx)}
		}},
		{"funding", false, func(n *node, _ *transaction.Transaction) sub { // funded by a chain output, not a leaves one
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			rec, _ := zonerec.Cut(st, n.r.Owner.ID, o)[0].Encode()
			tx, err := carrier.Mint(context.Background(), n.r.Owner.W, "bdns.test", zonetest.PieceParams(n.r.Kind), rec, n.r.Tree, 1)
			if err != nil {
				n.t.Fatal(err)
			}
			return sub{Tx: tx, BEEF: zonetest.BEEF(n.t, tx)}
		}},
		{"shape", false, func(n *node, _ *transaction.Transaction) sub { // a piece beside a second output
			st, o := n.r.State(1, n.r.Owner, zonetest.Leaves(2), lapse)
			p := n.r.Pieces(st, o, n.r.Owner)[0]
			p.Tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: script.NewFromBytes([]byte{script.OpTRUE})})
			return sub{Tx: p.Tx, BEEF: zonetest.BEEF(n.t, p.Tx)}
		}},
		{"unsupported", false, func(n *node, _ *transaction.Transaction) sub { // an attached record
			k, _ := zonerec.LockingKey(n.r.Kind.Derivation(zonerec.KeyIDAttach), n.r.Owner.ID)
			tx := transaction.NewTransaction()
			tx.AddInput(n.r.Coin())
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1,
				LockingScript: script.NewFromBytes(pushdrop.Script(k, [][]byte{zonerec.TagAttached, {0xa0}}, bytes.Repeat([]byte{0x30}, 8)))})
			n.r.C.Mine(tx)
			return sub{Tx: tx, BEEF: zonetest.BEEF(n.t, tx)}
		}},
		{"unsupported", false, func(n *node, _ *transaction.Transaction) sub { // a host record
			k, _ := zonerec.LockingKey(n.r.Kind.Derivation(zonerec.KeyIDHost), n.r.Owner.ID)
			tx := transaction.NewTransaction()
			tx.AddInput(n.r.Coin())
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1,
				LockingScript: script.NewFromBytes(pushdrop.Script(k, [][]byte{zonerec.TagHost, {0xa0}}, bytes.Repeat([]byte{0x30}, 8)))})
			n.r.C.Mine(tx)
			return sub{Tx: tx, BEEF: zonetest.BEEF(n.t, tx)}
		}},
		{"not-bdns", false, func(n *node, _ *transaction.Transaction) sub {
			tx := n.r.Coin().SourceTransaction
			return sub{Tx: tx, BEEF: zonetest.BEEF(n.t, tx)}
		}},
	}
	for _, c := range cases {
		kind := zonerec.ChainRecordSet
		if c.origin {
			kind = zonerec.ChainOrigin
		}
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		tx0 := n.genesis()
		s := c.make(n, tx0)
		rows, states := len(n.st.rows), n.m.LS.States()
		err := n.submit(s.Tx, s.BEEF)
		var ref *Refused
		if !errors.As(err, &ref) || ref.Reason != c.label {
			t.Fatalf("%s: got %v", c.label, err)
		}
		if len(n.st.rows) != rows || n.m.LS.States() != states {
			t.Fatalf("%s: a refused submission was stored", c.label)
		}
		if n.h.counter["bdns_refused_total/"+c.label] != 1 {
			t.Fatalf("%s: not counted", c.label)
		}
	}
	// A manager with no submission in its context fails; it does not refuse.
	n := newNode(t, zonetest.NewRig(t, zonerec.ChainRecordSet), nil, true)
	if _, err := n.tm.IdentifyAdmissibleOutputs(context.Background(), nil, nil, nil); !errors.Is(err, ErrNoSubmission) {
		t.Fatalf("%v", err)
	}
	if _, err := n.tm.Admit(context.Background(), []byte{1, 2, 3}, nil); err == nil || !strings.Contains(err.Error(), "beef") {
		t.Fatalf("garbage: %v", err)
	}
}

// Of two unmined successors of one state the first seen is kept; a mined
// state keeps its place against any rival.
func TestFork(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	stA, oA := r.State(1, r.Owner, zonetest.Leaves(2), lapse)
	txA := n.publish(stA, oA, tx0, 0, r.Owner, false)
	stB, oB := r.State(1, r.Owner, zonetest.Leaves(3), lapse)
	n.pieces(stB, oB, r.Owner)
	txB, beefB := r.Token(stB, tx0, 0, r.Owner, false)
	n.refused("fork", txB, beefB)
	n.wantState(1, txA, false)
	// Past the first one's lapse time the place is still taken for an
	// unmined rival, and the host answers the state before.
	n.clock = start.Add(2 * time.Hour)
	stC, oC := r.State(1, r.Owner, zonetest.Leaves(4), lapse+86400)
	n.pieces(stC, oC, r.Owner)
	txC, beefC := r.Token(stC, tx0, 0, r.Owner, false)
	n.refused("fork", txC, beefC)
	n.wantState(0, tx0, true)

	// A second first token is a rival too.
	st0, o0 := r.State(0, r.Owner, zonetest.Leaves(9), lapse)
	n.pieces(st0, o0, r.Owner)
	tx0b, beef0b := r.Token(st0, r.Tree, 0, r.Owner, true)
	n.refused("fork", tx0b, beef0b)

	// A mined state is never replaced.
	m := newNode(t, zonetest.NewRig(t, zonerec.ChainRecordSet), nil, true)
	g := m.genesis()
	st1, o1 := m.r.State(1, m.r.Owner, zonetest.Leaves(2), lapse)
	tx1 := m.publish(st1, o1, g, 0, m.r.Owner, true)
	st1b, o1b := m.r.State(1, m.r.Owner, zonetest.Leaves(3), lapse)
	m.pieces(st1b, o1b, m.r.Owner)
	tx1b, beef1b := m.r.Token(st1b, g, 0, m.r.Owner, true)
	m.refused("fork", tx1b, beef1b)
	m.wantState(1, tx1, true)
}

// An unmined state is answered at once and no longer once its lapse time
// has passed, unless the host learned its proof by then.
func TestLapse(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	st1, o1 := r.State(1, r.Owner, zonetest.Leaves(2), lapse)
	tx1 := n.publish(st1, o1, tx0, 0, r.Owner, false)
	n.wantState(1, tx1, false)
	n.clock = time.Unix(lapse, 0)
	n.wantState(1, tx1, false) // at its lapse time it still stands
	n.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st1)

	n.clock = time.Unix(lapse+1, 0)
	if s := n.wantState(0, tx0, true); s.Held != 1 {
		t.Fatalf("%+v", s)
	}
	n.wantLog(0, 0, tx0)
	st0, o0 := r.State(0, r.Owner, zonetest.Leaves(1), lapse)
	n.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st0)
	if !bytes.Equal(n.object(nil), o0) {
		t.Fatal("the leaves answered are not the state's before")
	}
	one := uint64(1)
	if n.object(&one) != nil {
		t.Fatal("leaves of a lapsed state")
	}

	// The host's storage learns the proof: the state is answered again.
	beef := r.Mine(tx1, tx0)
	n.st.rows[transaction.Outpoint{Txid: *tx1.TxID()}].Beef = atomicOf(t, beef, tx1.TxID())
	n.wantState(0, tx0, true) // asked a moment ago
	n.clock = n.clock.Add(askEvery)
	if s := n.wantState(1, tx1, true); s.Height != tx1.MerklePath.BlockHeight {
		t.Fatalf("%+v", s)
	}
	n.wantLog(0, 0, tx0, tx1)

	// A first state that lapses leaves nothing to answer.
	e := newNode(t, zonetest.NewRig(t, zonerec.ChainOrigin), nil, true)
	st, o := e.r.State(0, e.r.Owner, zonetest.Leaves(1), lapse)
	tx := e.publish(st, o, e.r.Tree, 0, e.r.Owner, false)
	e.wantState(0, tx, false)
	e.clock = time.Unix(lapse+1, 0)
	if e.state() != nil || e.ask(Query{Kind: KindProof, Name: &[]string{}}).Result != nil {
		t.Fatal("a lapsed first state is answered")
	}
}

// A mined successor replaces an unmined rival, at once and after a
// restart, where the rival is still among the host's rows.
func TestMinedReplacesUnmined(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	stA, oA := r.State(1, r.Other, zonetest.Leaves(2), lapse) // a change of owner that never mines
	n.pieces(stA, oA, r.Owner)
	txA, beefA := r.Token(stA, tx0, 0, r.Owner, false)
	n.must(txA, beefA)
	n.wantState(1, txA, false)

	stB, oB := r.State(1, r.Owner, zonetest.Leaves(3), lapse)
	txB := n.publish(stB, oB, tx0, 0, r.Owner, true) // the owner before the unmined change still writes
	n.wantState(1, txB, true)
	n.wantLog(0, 0, tx0, txB)
	if !bytes.Equal(n.object(nil), oB) {
		t.Fatal("the leaves answered are not the mined state's")
	}
	n.refused("fork", txA, beefA) // the rival does not come back

	again := newNode(t, r, n.st, true)
	again.wantState(1, txB, true)
	again.wantLog(0, 0, tx0, txB)
	st2, o2 := r.State(2, r.Owner, zonetest.Leaves(4), lapse)
	again.wantState(2, again.publish(st2, o2, txB, 0, r.Owner, false), false)
}

// A state with a critical extension the host does not know is admitted and
// kept, whatever its leaves say, and answered as not renderable.
func TestUnknownCritical(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	ext := func(critical bool) func(*zonerec.RecordSet, *zonerec.Origin) {
		return func(s *zonerec.RecordSet, _ *zonerec.Origin) {
			s.Extensions = []zonerec.Extension{{Kind: 9, Critical: critical, Body: []byte{1}}}
		}
	}
	leaves := append(zonetest.Leaves(2), &zonerec.Leaf{Type: zonerec.TypeSOA, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{1})}}})
	zonerec.SortLeaves(leaves)
	// The bytes are still held to the state.
	stX, oX := r.State(1, r.Owner, append(leaves[:1:1], leaves[2:]...), lapse, ext(true))
	wrong := append([]byte{}, oX...)
	wrong[0] ^= 1
	for _, p := range r.Carriers(zonerec.Cut(stX, r.Owner.ID, wrong), r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	txX, beefX := r.Token(stX, tx0, 0, r.Owner, true)
	n.refused("mismatch", txX, beefX)
	// The first piece of an object and an index is the one kept.
	for _, p := range r.Pieces(stX, oX, r.Owner) {
		n.refused("held", p.Tx, p.BEEF)
	}
	st1, o1 := r.State(1, r.Owner, leaves, lapse, ext(true))
	tx1 := n.publish(st1, o1, tx0, 0, r.Owner, true)
	s := n.wantState(1, tx1, true)
	if s.Renderable || s.Critical == nil || *s.Critical != 9 {
		t.Fatalf("%+v", s)
	}
	p := n.ask(Query{Kind: KindProof, Name: &[]string{"www"}, Type: zonerec.TypeA}).Result.(ProofAnswer)
	if p.Renderable || p.Proof != "" || p.Root != "" || p.Count != nil || p.Seq != 1 {
		t.Fatalf("%+v", p)
	}
	n.wantLog(0, 0, tx0, tx1)
	if !bytes.Equal(n.object(nil), o1) {
		t.Fatal("the leaves object is not kept")
	}
	// The chain goes on, and a state without the extension renders again.
	st2, o2 := r.State(2, r.Owner, zonetest.Leaves(3), lapse, ext(false))
	tx2 := n.publish(st2, o2, tx1, 0, r.Owner, true)
	if s := n.wantState(2, tx2, true); !s.Renderable || s.Critical != nil {
		t.Fatalf("%+v", s)
	}
	n.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st2)
	// The same leaves without the extension are refused by check C3. Their
	// object is the one seq 1 came with, so no piece is sent again.
	st3, _ := r.State(3, r.Owner, leaves, lapse)
	tx3, beef3 := r.Token(st3, tx2, 0, r.Owner, true)
	n.refused("renderer-type", tx3, beef3)
	again := newNode(t, r, n.st, true)
	again.wantLog(0, 0, tx0, tx1, tx2)
}

// Every proof question, against a record set and an origin: presence,
// absence, a whole name present and absent, a scope.
func TestProofs(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		leaves := zonetest.Leaves(1)
		scope := bytes.Repeat([]byte{7}, 32)
		if kind == zonerec.ChainRecordSet {
			scoped := zonetest.A(zonerec.Name{"www"}, 9)
			scoped.Scope = scope
			leaves = append(leaves, scoped)
			zonerec.SortLeaves(leaves)
		}
		st, o := r.State(0, r.Owner, leaves, lapse)
		n.publish(st, o, r.Tree, 0, r.Owner, true)
		name := func(l ...string) *[]string {
			if l == nil {
				l = []string{} // the apex: no labels, which is not no name
			}
			return &l
		}

		if p := n.proof(Query{Name: name("www"), Type: zonerec.TypeA}, st); len(p.Present) != 1 || p.Whole || p.Present[0].Leaf.Type != zonerec.TypeA {
			t.Fatalf("%+v", p)
		}
		if p := n.proof(Query{Name: name("www"), Type: zonerec.TypeMX}, st); len(p.Present) != 0 || p.Before == nil {
			t.Fatalf("%+v", p)
		}
		if p := n.proof(Query{Name: name("zzz"), Type: zonerec.TypeA}, st); len(p.Present) != 0 || p.After != nil {
			t.Fatalf("after every leaf: %+v", p)
		}
		whole := n.proof(Query{Name: name("www")}, st)
		if !whole.Whole || len(whole.Present) != len(leaves)-2 || whole.Before == nil || whole.After != nil {
			t.Fatalf("%+v", whole)
		}
		if p := n.proof(Query{Name: name()}, st); len(p.Present) != 1 || p.Before != nil || p.After == nil {
			t.Fatalf("the apex: %+v", p)
		}
		if p := n.proof(Query{Name: name("nope")}, st); len(p.Present) != 0 || p.Before == nil || p.After == nil {
			t.Fatalf("%+v", p)
		}
		if p := n.proof(Query{Name: name("a", "www")}, st); len(p.Present) != 0 {
			t.Fatalf("a name below one that is there: %+v", p)
		}
		sc := n.proof(Query{Name: name("www"), Type: zonerec.TypeA, Scope: hex.EncodeToString(scope)}, st)
		if want := kind == zonerec.ChainRecordSet; (len(sc.Present) == 1) != want {
			t.Fatalf("scope: %+v", sc)
		}

		// A whole name's proof with a leaf left out does not hold.
		cut := *whole
		cut.Present = whole.Present[1:]
		if cut.Verify(st.Root(), st.Count()) == nil || indverify.Holds(zonetest.IndProof(&cut), st.Root(), st.Count()) {
			t.Fatal("a whole name with a leaf left out holds")
		}
		cut = *whole
		cut.Before = nil
		if cut.Verify(st.Root(), st.Count()) == nil || indverify.Holds(zonetest.IndProof(&cut), st.Root(), st.Count()) {
			t.Fatal("a whole name with no leaf before holds")
		}
	}
}

// A leaves object of more than one piece is joined in order, however its
// pieces arrive, and is not there until every piece is.
func TestLargeObject(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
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
	st, o := r.State(1, r.Owner, leaves, lapse)
	subs := r.Pieces(st, o, r.Owner)
	if len(subs) != 2 || len(o) <= zonerec.MaxPiece {
		t.Fatalf("%d pieces of %d bytes", len(subs), len(o))
	}
	tx1, beef1 := r.Token(st, tx0, 0, r.Owner, true)
	n.must(subs[1].Tx, subs[1].BEEF)
	n.refused("no-leaves", tx1, beef1)
	n.must(subs[0].Tx, subs[0].BEEF)
	n.must(tx1, beef1)
	if !bytes.Equal(n.object(nil), o) {
		t.Fatal("the pieces do not join to the object")
	}
	n.proof(Query{Name: &[]string{"tc"}, Type: 16}, st)
	if n.m.LS.Pieces() != 3 || n.m.LS.States() != 2 {
		t.Fatalf("%d pieces, %d states", n.m.LS.Pieces(), n.m.LS.States())
	}
}

func TestQuestions(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	n.genesis()
	zone := hex.EncodeToString(r.Zone[:])
	for _, q := range []string{
		``, `[]`, `{"kind":"state"}`, `{"kind":"state","zone":"00"}`, `{"kind":"nope","zone":"` + zone + `"}`,
		`{"kind":"state","zone":"` + strings.ToUpper(zone) + `"}`, `{"kind":"state","zone":"` + zone + `","extra":1}`,
		`{"kind":"state","zone":"` + zone + `"} {}`, `{"kind":"log","zone":"` + zone + `","limit":1001}`,
		`{"kind":"log","zone":"` + zone + `","limit":-1}`, `{"kind":"proof","zone":"` + zone + `"}`,
		`{"kind":"proof","zone":"` + zone + `","name":["WWW"]}`, `{"kind":"proof","zone":"` + zone + `","name":["www"],"scope":"` + zone + `"}`,
		`{"kind":"proof","zone":"` + zone + `","name":["www"],"type":1,"scope":"07"}`,
		`{"kind":"proof","zone":"` + zone + `","name":["www"],"type":70000}`,
		`{"kind":"state","zone":"` + zone + `","pad":"` + strings.Repeat("x", MaxQuestion) + `"}`,
	} {
		if _, err := n.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: zonerec.LookupService, Query: []byte(q)}); err == nil ||
			!strings.HasPrefix(err.Error(), "ls_bdns: ") {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if _, err := n.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: "ls_other", Query: []byte(`{}`)}); err == nil {
		t.Fatal("another service's question")
	}
	// A chain the host does not carry is an empty answer.
	other := `"zone":"` + strings.Repeat("ab", 32) + `"`
	for kind, freeform := range map[string]bool{KindState: true, KindProof: true, KindLog: false, KindLeaves: false} {
		a, err := n.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: zonerec.LookupService,
			Query: []byte(`{"kind":"` + kind + `",` + other + `,"name":[]}`)})
		if err != nil || (freeform && (a.Type != lookup.AnswerTypeFreeform || a.Result != nil)) || (!freeform && len(a.Formulas) != 0) {
			t.Fatalf("%s: %+v %v", kind, a, err)
		}
	}
	if n.h.counter["bdns_lookups_total/"+KindState] != 1 {
		t.Fatalf("lookups counted: %v", n.h.counter)
	}
	if !strings.Contains(n.m.LS.GetDocumentation(), "ls_bdns") || n.m.LS.GetMetaData().Name != "ls_bdns" ||
		!strings.Contains(n.tm.GetDocumentation(), n.tm.Topic) || n.tm.GetMetaData().Name != n.tm.Topic {
		t.Fatal("documentation")
	}
	// An evicted state takes the chain back to the state before it.
	st1, o1 := r.State(1, r.Owner, zonetest.Leaves(2), lapse)
	tx1 := n.publish(st1, o1, n.txAt(0), 0, r.Owner, true)
	n.wantState(1, tx1, true)
	if err := n.m.LS.OutputEvicted(context.Background(), &transaction.Outpoint{Txid: *tx1.TxID()}); err != nil {
		t.Fatal(err)
	}
	if s := n.state(); s == nil || s.Seq != 0 {
		t.Fatalf("%+v", s)
	}
}

// txAt is the stored token transaction at seq.
func (n *node) txAt(seq uint64) *transaction.Transaction {
	n.t.Helper()
	ops := outpoints(n.t, n.ask(Query{Kind: KindLog, From: seq, Limit: 1}))
	if len(ops) != 1 {
		n.t.Fatalf("no state at seq %d", seq)
	}
	w, err := chaintoken.ReadWire(n.st.rows[ops[0]].Beef, 0)
	if err != nil {
		n.t.Fatal(err)
	}
	tx := w.SubjectTx()
	return tx
}

func TestConfig(t *testing.T) {
	a, b := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	c, err := ParseConfig(env(map[string]string{"BDNS_ZONES": " " + b + ", " + a + "," + b + ",", "BDNS_HEADERS_URL": "https://headers.example"}))
	if err != nil || len(c.Zones) != 2 || hex.EncodeToString(c.Zones[0][:]) != a || c.MaxBEEF != zonerec.DefaultMaxBEEF {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := ParseConfig(env(map[string]string{"OVERLAY_CHAIN_TRACKER_URL": "http://headers.example", "BDNS_MAX_BEEF": "1000000"})); err != nil ||
		c.HeadersURL != "http://headers.example" || c.MaxBEEF != 1000000 || len(c.Zones) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	// Two identifiers that share their first 16 bytes share a topic.
	twin := strings.Repeat("ab", 16) + strings.Repeat("ef", 16)
	for _, bad := range []map[string]string{
		{"BDNS_ZONES": a},
		{"BDNS_ZONES": "xyz", "BDNS_HEADERS_URL": "https://headers.example"},
		{"BDNS_ZONES": strings.ToUpper(a), "BDNS_HEADERS_URL": "https://headers.example"},
		{"BDNS_ZONES": a + "," + twin, "BDNS_HEADERS_URL": "https://headers.example"},
		{"BDNS_HEADERS_URL": "headers.example"},
		{"OVERLAY_CHAIN_TRACKER_URL": "whatsonchain"},
		{"BDNS_HEADERS_URL": "https://headers.example", "BDNS_MAX_BEEF": "1000"},
		{"BDNS_HEADERS_URL": "https://headers.example", "BDNS_MAX_BEEF": "many"},
	} {
		if _, err := ParseConfig(env(bad)); err == nil {
			t.Fatalf("%v parsed", bad)
		}
	}
	if err := CheckNoSync("tm_other=https://peer.example; tm_bdns_" + strings.Repeat("a", 28) + "=https://peer.example"); err == nil {
		t.Fatal("a synchronized bdns topic")
	}
	if CheckNoSync("tm_other=https://peer.example") != nil {
		t.Fatal("another topic's sync refused")
	}
	h := &fakeHost{}
	m, err := New(h, env(map[string]string{"BDNS_ZONES": a, "BDNS_HEADERS_URL": "https://headers.example"}))
	if err != nil || len(m.Module.Topics) != 1 || m.Module.Lookups[zonerec.LookupService] == nil {
		t.Fatalf("%v", err)
	}
	zone, _ := ParseZone(a)
	if m.Module.Topics[zonerec.Topic(zone)] == nil {
		t.Fatal("the topic is not the identifier's")
	}
	if _, err := New(h, nil); err == nil {
		t.Fatal("no environment")
	}
	if _, err := New(h, env(map[string]string{"OVERLAY_SYNC_PEERS": "tm_bdns_x=https://peer.example"})); err == nil {
		t.Fatal("sync was not checked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTopicManager(h, zonerec.Admitter{MaxBEEF: 1}); err == nil {
		t.Fatal("a bound below the floor")
	}
	if _, err := NewTopicManager(h, zonerec.Admitter{MaxBEEF: zonerec.DefaultMaxBEEF}); err == nil {
		t.Fatal("no view")
	}
}
