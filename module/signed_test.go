package module

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// Signed origin states on a host that knows kind 1 (spec sections 6.1,
// 12.2 and 12.5): admitted and checked as any other state, renderable,
// with the signatures object's pieces held, answered (sigs) and replayed,
// but not needed for admission.

// testDNSKEYs are a KSK and a ZSK, ascending, as key 19 holds them.
func testDNSKEYs(t *testing.T) [][]byte {
	t.Helper()
	var keys [][]byte
	for i, role := range []dnskey.Role{dnskey.KSK, dnskey.ZSK} {
		k, err := dnskey.FromHMAC([32]byte{byte(i + 1)}, role, 1)
		if err != nil {
			t.Fatal(err)
		}
		rd, err := k.RDATA()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, rd)
	}
	if string(keys[0]) > string(keys[1]) {
		keys[0], keys[1] = keys[1], keys[0]
	}
	return keys
}

// sigsBytes are n bytes standing for a signatures object: a host holds
// them to keys 20 and 21 and does not decode them.
func sigsBytes(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i*7) ^ b
	}
	return out
}

// signedState is the rig's origin at seq, signed over sigs.
func signedState(t *testing.T, r *zonetest.Rig, seq uint64, owner zonetest.Party, leaves []*zonerec.Leaf, until uint64, sigs []byte) (*zonerec.State, []byte) {
	t.Helper()
	keys := testDNSKEYs(t)
	return r.State(seq, owner, leaves, until, func(_ *zonerec.RecordSet, o *zonerec.Origin) {
		o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: sha256.Sum256(sigs), SigSize: uint64(len(sigs))})
	})
}

// sigsPieces are a signed state's signatures object's carriers.
func sigsPieces(r *zonetest.Rig, st *zonerec.State, sigs []byte, writer zonetest.Party) []zonetest.Submission {
	return r.Carriers(zonerec.CutSigs(st, writer.ID, sigs), writer)
}

// sigsOf reads a state's signatures object as a client does: the sigs
// answer's outputs, each read from the host's storage, joined.
func (n *node) sigsOf(seq *uint64) []byte {
	n.t.Helper()
	var out []byte
	for _, op := range outpoints(n.t, n.ask(Query{Kind: KindSigs, Seq: seq})) {
		tx, err := chaintoken.Stored(n.st.rows[op].Beef, 0)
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

func at(seq uint64) *uint64 { return &seq }

// A host that knows kind 1 admits a signed state as any other: it is
// renderable, a proof is given against it, and checks C2 to C7 apply to
// it. Its signatures object is not needed: the state is admitted with its
// leaves alone, and the object's pieces, sent after, are named and held.
// The leaves question answers the leaves object only; sigs answers the
// signatures object, nothing for a state that is not signed, and both
// stand after a restart.
func TestSignedStateAdmitted(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()

	sigs1 := sigsBytes(3*zonerec.MaxPiece-5, 1)
	st1, o1 := signedState(t, r, 1, r.Owner, zonetest.Leaves(2), lapse, sigs1)
	tx1 := n.publish(st1, o1, tx0, 0, r.Owner, true)
	s := n.wantState(1, tx1, true)
	if !s.Renderable || s.Critical != nil || s.Check != "" {
		t.Fatalf("a signed state on a host that knows kind 1: %+v", s)
	}
	n.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st1)
	if got := n.sigsOf(nil); got != nil {
		t.Fatalf("sigs before any piece: %d bytes", len(got))
	}
	// The pieces come after the state: it names them, so none is loose.
	for _, p := range sigsPieces(r, st1, sigs1, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	if got := n.tm.h.View.Loose(); got != 0 {
		t.Fatalf("%d loose pieces", got)
	}
	if !bytes.Equal(n.sigsOf(nil), sigs1) || !bytes.Equal(n.sigsOf(at(1)), sigs1) {
		t.Fatal("sigs does not answer the signatures object")
	}
	if !bytes.Equal(n.object(nil), o1) {
		t.Fatal("leaves answers more than the leaves object")
	}
	if got := n.sigsOf(at(0)); got != nil {
		t.Fatal("sigs answers for a state that is not signed")
	}
	if got := outpoints(t, n.ask(Query{Kind: KindSigs, Seq: at(2)})); len(got) != 0 {
		t.Fatal("sigs answers above the latest state")
	}

	// A signed state is checked: one whose leaves fail C3 is marked, alone.
	bad := append(zonetest.Leaves(3), &zonerec.Leaf{Type: zonerec.TypeSOA, TTL: 60, Data: []zonerec.Data{{zonerec.Raw([]byte{1})}}})
	zonerec.SortLeaves(bad)
	sigs2 := sigsBytes(100, 2)
	st2, o2 := signedState(t, r, 2, r.Owner, bad, lapse, sigs2)
	tx2 := n.publish(st2, o2, tx1, 0, r.Owner, true)
	if s := n.wantState(2, tx2, true); s.Renderable || s.Critical != nil || s.Check == "" {
		t.Fatalf("a signed state that fails a check: %+v", s)
	}
	sigs3 := sigsBytes(200, 3)
	st3, o3 := signedState(t, r, 3, r.Owner, zonetest.Leaves(4), lapse, sigs3)
	for _, p := range sigsPieces(r, st3, sigs3, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	tx3 := n.publish(st3, o3, tx2, 0, r.Owner, true)
	if s := n.wantState(3, tx3, true); !s.Renderable || s.Critical != nil || s.Check != "" {
		t.Fatalf("the state after a marked one: %+v", s)
	}

	again := newNode(t, r, n.st, true)
	if s := again.wantState(3, tx3, true); !s.Renderable || s.Critical != nil {
		t.Fatalf("after a restart: %+v", s)
	}
	if got := again.tm.h.View.Loose(); got != 0 {
		t.Fatalf("%d loose pieces after a restart", got)
	}
	if !bytes.Equal(again.sigsOf(at(1)), sigs1) || !bytes.Equal(again.sigsOf(nil), sigs3) || again.sigsOf(at(2)) != nil {
		t.Fatal("sigs after a restart")
	}
	again.proof(Query{Name: &[]string{"www"}, Type: zonerec.TypeA}, st3)
}

// Kind 1 is known in an origin state only. A record set state with a
// critical extension of kind 1 stops its chain, as any unknown kind does,
// and so does an origin state with a critical extension of another kind.
func TestSignedKindOriginOnly(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	st, o := r.State(1, r.Owner, zonetest.Leaves(2), lapse, func(s *zonerec.RecordSet, _ *zonerec.Origin) {
		s.Extensions = []zonerec.Extension{{Kind: zonerec.ExtSigned, Critical: true}}
	})
	tx1 := n.publish(st, o, tx0, 0, r.Owner, true)
	if s := n.wantState(1, tx1, true); s.Renderable || s.Critical == nil || *s.Critical != zonerec.ExtSigned {
		t.Fatalf("kind 1 in a record set: %+v", s)
	}

	r = zonetest.NewRig(t, zonerec.ChainOrigin)
	n = newNode(t, r, nil, true)
	tx0 = n.genesis()
	sigs := sigsBytes(64, 4)
	keys := testDNSKEYs(t)
	st, o = r.State(1, r.Owner, zonetest.Leaves(2), lapse, func(_ *zonerec.RecordSet, o *zonerec.Origin) {
		o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: sha256.Sum256(sigs), SigSize: uint64(len(sigs))})
		o.Extensions = append(o.Extensions, zonerec.Extension{Kind: 9, Critical: true})
	})
	tx1 = n.publish(st, o, tx0, 0, r.Owner, true)
	if s := n.wantState(1, tx1, true); s.Renderable || s.Critical == nil || *s.Critical != 9 {
		t.Fatalf("kind 9 beside kind 1: %+v", s)
	}
	if again := newNode(t, r, n.st, true); again.state().Critical == nil {
		t.Fatal("kind 9 after a restart")
	}
}

// A mined signed state replaces an unmined one at its seq: the sigs
// question answers the mined state's object, and the pieces of the one it
// replaced count again against the pieces no kept state names, also after
// a restart.
func TestSignedMinedReplacesUnmined(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	sigsA := sigsBytes(2*zonerec.MaxPiece, 5)
	stA, oA := signedState(t, r, 1, r.Other, zonetest.Leaves(2), lapse, sigsA)
	for _, p := range sigsPieces(r, stA, sigsA, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	n.pieces(stA, oA, r.Owner)
	txA, beefA := r.Token(stA, tx0, 0, r.Owner, false)
	n.must(txA, beefA)
	n.wantState(1, txA, false)
	if !bytes.Equal(n.sigsOf(nil), sigsA) || n.tm.h.View.Loose() != 0 {
		t.Fatal("the unmined signed state's object")
	}

	sigsB := sigsBytes(150, 6)
	stB, oB := signedState(t, r, 1, r.Owner, zonetest.Leaves(3), lapse, sigsB)
	for _, p := range sigsPieces(r, stB, sigsB, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	txB := n.publish(stB, oB, tx0, 0, r.Owner, true)
	n.wantState(1, txB, true)
	if !bytes.Equal(n.sigsOf(nil), sigsB) {
		t.Fatal("sigs does not answer the mined state's object")
	}
	// A's leaves pieces and its two signatures pieces are no kept state's.
	want := len(r.Pieces(stA, oA, r.Owner)) + 2
	if got := n.tm.h.View.Loose(); got != want {
		t.Fatalf("%d loose pieces, want %d", got, want)
	}
	again := newNode(t, r, n.st, true)
	again.wantState(1, txB, true)
	if got := again.tm.h.View.Loose(); got != want || !bytes.Equal(again.sigsOf(nil), sigsB) {
		t.Fatalf("after a restart: %d loose pieces, want %d", got, want)
	}
}

// signedWorld is an origin chain of five states: seq 1 signed with an
// object of three pieces, seq 2 signed with one piece, seq 3 not signed,
// seq 4 signed and unmined.
func signedWorld(t *testing.T, r *zonetest.Rig) (*world, [][]byte) {
	t.Helper()
	w := &world{r: r}
	sigs := [][]byte{nil, sigsBytes(2*zonerec.MaxPiece+9, 7), sigsBytes(300, 8), nil, sigsBytes(500, 9)}
	parent := r.Tree
	for seq := range uint64(5) {
		st, object := r.State(seq, r.Owner, zonetest.Leaves(byte(seq+1)), lapse)
		if sigs[seq] != nil {
			st, object = signedState(t, r, seq, r.Owner, zonetest.Leaves(byte(seq+1)), lapse, sigs[seq])
		}
		m := &made{st: st, object: object, pieces: r.Pieces(st, object, r.Owner)}
		if sigs[seq] != nil {
			m.pieces = append(m.pieces, sigsPieces(r, st, sigs[seq], r.Owner)...)
		}
		m.tx, m.beef = r.Token(st, parent, 0, r.Owner, seq < 4)
		w.states = append(w.states, m)
		parent = m.tx
	}
	return w, sigs
}

// sameSigs is "" when b answers every signatures object a does.
func sameSigs(a, b *node, sigs [][]byte) string {
	var diffs []string
	for seq, want := range sigs {
		s := uint64(seq) //nolint:gosec // a small count
		if got := b.sigsOf(&s); !bytes.Equal(got, want) || !bytes.Equal(a.sigsOf(&s), want) {
			diffs = append(diffs, fmt.Sprintf("the signatures object of seq %d differs", seq))
		}
	}
	return strings.Join(diffs, "\n")
}

// A fresh host replays a signed chain from a sibling and ends with every
// signatures object, each piece before its state's token; bounded calls
// reach the same, resuming within an object.
func TestReplaySignedChain(t *testing.T) {
	for _, bounds := range [][2]int{{0, 0}, {1, 1}, {2, 1}, {3, 4}} {
		r := zonetest.NewRig(t, zonerec.ChainOrigin)
		w, sigs := signedWorld(t, r)
		a := w.full(t)
		b := newNode(t, r, nil, true)
		b.m.LS.trees = treesOf{r.Tree}
		res := replayInto(t, b, &peer{n: a}, bounds[0], bounds[1])
		if d := level(t, a, b); d != "" {
			t.Fatalf("bounds %v, after the walk:\n%s\nnotes %v", bounds, d, res.notes)
		}
		if d := sameSigs(a, b, sigs); d != "" {
			t.Fatalf("bounds %v: %s\nnotes %v", bounds, d, res.notes)
		}
		// Five leaves pieces, and 3 + 1 + 1 signatures pieces.
		if res.kinds["token"] != 5 || res.kinds["leaves"] != 10 || res.gaps != 0 {
			t.Fatalf("bounds %v: replayed %v, gaps %d, notes %v", bounds, res.kinds, res.gaps, res.notes)
		}
		if s := b.state(); !s.Renderable || s.Critical != nil {
			t.Fatalf("bounds %v: %+v", bounds, s)
		}
		if b.tm.h.View.Loose() != 0 {
			t.Fatalf("bounds %v: %d loose pieces", bounds, b.tm.h.View.Loose())
		}
		if again := replayInto(t, b, &peer{n: a}, 0, 0); len(again.kinds) != 0 || again.gaps != 0 {
			t.Fatalf("bounds %v: a second walk replayed %v, gaps %d", bounds, again.kinds, again.gaps)
		}
		restarted := newNode(t, r, b.st, true)
		if d := sameSigs(a, restarted, sigs); d != "" {
			t.Fatalf("bounds %v, after a restart: %s", bounds, d)
		}
	}
}

// A host that holds a signed chain's first states takes the rest, the
// signatures pieces it lacks among them, and no piece it holds.
func TestReplaySignedSome(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	w, sigs := signedWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	w.publishTo(b, 0, 0)
	// One piece of seq 1's signatures object arrived on its own.
	s1 := w.states[1]
	extra := s1.pieces[len(s1.pieces)-1]
	b.must(extra.Tx, extra.BEEF)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	if d := level(t, a, b) + sameSigs(a, b, sigs); d != "" {
		t.Fatalf("after the walk:\n%s\nnotes %v", d, res.notes)
	}
	if res.kinds["token"] != 4 || res.kinds["leaves"] != 8 || res.gaps != 0 {
		t.Fatalf("replayed %v, gaps %d, notes %v", res.kinds, res.gaps, res.notes)
	}
}

// Admission does not need the signatures object, so neither does replay:
// a peer that refuses sigs, or does not hold an object whole, still
// levels the chain, with a note for each object, and no gap. The objects
// come with a later walk (TestReplayHealsSigs).
func TestReplaySignedWithoutSigs(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	w, sigs := signedWorld(t, r)
	a := w.full(t)
	b := newNode(t, r, nil, true)
	b.m.LS.trees = treesOf{r.Tree}
	res := replayInto(t, b, &peer{n: a, refuse: func(q Query) bool { return q.Kind == KindSigs }}, 0, 0)
	if d := level(t, a, b); d != "" {
		t.Fatalf("after the walk:\n%s\nnotes %v", d, res.notes)
	}
	noted := 0
	for _, note := range res.notes {
		if strings.Contains(note, "answered without it") {
			noted++
		}
	}
	if res.kinds["token"] != 5 || res.kinds["leaves"] != 5 || res.gaps != 0 || res.refused != 3 || noted != 3 {
		t.Fatalf("replayed %v, gaps %d, refused %d, notes %v", res.kinds, res.gaps, res.refused, res.notes)
	}
	if b.sigsOf(at(1)) != nil {
		t.Fatal("an object the peer did not answer")
	}
	if s := b.state(); s.Renderable != a.state().Renderable {
		t.Fatalf("%+v", s)
	}

	// A peer that holds seq 1's object short of a piece.
	c := newNode(t, r, nil, true)
	short := newNode(t, r, nil, true)
	for i, m := range w.states {
		for j, p := range m.pieces {
			if i == 1 && j == len(m.pieces)-1 {
				continue
			}
			short.must(p.Tx, p.BEEF)
		}
		short.must(m.tx, m.beef)
	}
	c.m.LS.trees = treesOf{r.Tree}
	res = replayInto(t, c, &peer{n: short, whole: w.submitted()}, 0, 0)
	if d := level(t, short, c); d != "" || res.gaps != 0 || res.kinds["token"] != 5 {
		t.Fatalf("from a peer short of a piece (%v, gaps %d, notes %v): %s", res.kinds, res.gaps, res.notes, d)
	}
	if c.sigsOf(at(1)) != nil || !bytes.Equal(c.sigsOf(at(2)), sigs[2]) {
		t.Fatal("the objects the short peer holds whole")
	}
}

// A host that kept signed states without their signatures objects, having
// replayed from a peer that did not answer them, takes them on a later
// walk from a peer that does (heal), and holds them after a restart. A
// walk from a peer that does not answer them asks again, and a bounded
// walk reaches the same.
func TestReplayHealsSigs(t *testing.T) {
	for _, bounds := range [][2]int{{0, 0}, {1, 1}, {2, 3}} {
		r := zonetest.NewRig(t, zonerec.ChainOrigin)
		w, sigs := signedWorld(t, r)
		a := w.full(t)
		b := newNode(t, r, nil, true)
		b.m.LS.trees = treesOf{r.Tree}
		refuse := &peer{n: a, refuse: func(q Query) bool { return q.Kind == KindSigs }}
		replayInto(t, b, refuse, 0, 0)
		if b.sigsOf(at(1)) != nil || level(t, a, b) != "" {
			t.Fatalf("bounds %v: before the heal", bounds)
		}
		// Asked again of a peer that still refuses: noted, nothing answered.
		res := replayInto(t, b, refuse, bounds[0], bounds[1])
		if len(res.kinds) != 0 || res.gaps != 0 || res.refused != 3 {
			t.Fatalf("bounds %v: from a peer that refuses: %+v", bounds, res)
		}
		res = replayInto(t, b, &peer{n: a}, bounds[0], bounds[1])
		if d := sameSigs(a, b, sigs); d != "" || res.kinds["leaves"] != 5 || res.kinds["token"] != 0 || res.gaps != 0 {
			t.Fatalf("bounds %v: the heal: %s, replayed %v, gaps %d, notes %v", bounds, d, res.kinds, res.gaps, res.notes)
		}
		if again := replayInto(t, b, &peer{n: a}, 0, 0); len(again.kinds) != 0 || again.questions != 5 {
			t.Fatalf("bounds %v: a walk after the heal: %+v", bounds, again)
		}
		if d := sameSigs(a, newNode(t, r, b.st, true), sigs); d != "" {
			t.Fatalf("bounds %v, after a restart: %s", bounds, d)
		}
	}
}

// A late signatures piece passes rule 10 only while its writer may still
// write: after the chain passed to another owner, the old owner's pieces
// of a kept state are refused (writer), noted and not answered.
func TestReplayHealWriter(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	w := &world{r: r}
	sigs1 := sigsBytes(400, 11)
	s0 := w.make(0, r.Owner, r.Owner, zonetest.Leaves(1), lapse, r.Tree, true)
	st1, o1 := signedState(t, r, 1, r.Owner, zonetest.Leaves(2), lapse, sigs1)
	s1 := &made{st: st1, object: o1, pieces: append(r.Pieces(st1, o1, r.Owner), sigsPieces(r, st1, sigs1, r.Owner)...)}
	s1.tx, s1.beef = r.Token(st1, s0.tx, 0, r.Owner, true)
	w.states = append(w.states, s1)
	w.make(2, r.Other, r.Owner, zonetest.Leaves(3), lapse, s1.tx, true) // the chain passes to Other
	a := w.full(t)
	b := newNode(t, r, nil, true)
	b.m.LS.trees = treesOf{r.Tree}
	replayInto(t, b, &peer{n: a, refuse: func(q Query) bool { return q.Kind == KindSigs }}, 0, 0)
	res := replayInto(t, b, &peer{n: a}, 0, 0)
	writer := false
	for _, n := range res.notes {
		writer = writer || strings.Contains(n, "(writer)")
	}
	if len(res.kinds) != 0 || res.gaps != 0 || !writer || b.sigsOf(at(1)) != nil {
		t.Fatalf("pieces of a past owner: %+v", res)
	}
}

// Rule 17 over a signed origin (spec section 5.1): a cut's NS and DS need
// the guard while the state before or the state is signed, and dropping
// the signing needs it too; between unsigned states a cut stays
// unprotected, as version 2 decides. A restored host decides alike.
func TestGuardSignedCutAdmission(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	g := zonetest.NewParty(t, 31)
	keys := testDNSKEYs(t)
	signed := func(o *zonerec.Origin) { o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: [32]byte{1}, SigSize: 1}) }
	sign := func(_ *zonerec.RecordSet, o *zonerec.Origin) { signed(o) }
	ns := func(host string) *zonerec.Leaf {
		return &zonerec.Leaf{Name: zonerec.Name{"shop"}, Type: zonerec.TypeNS, TTL: 3600, Data: []zonerec.Data{{zonerec.Abs(host, "example", "net")}}}
	}
	ds := &zonerec.Leaf{Name: zonerec.Name{"shop"}, Type: zonerec.TypeDS, TTL: 3600,
		Data: []zonerec.Data{{zonerec.Raw(append([]byte{0x30, 0x39, 14, 4}, bytes.Repeat([]byte{7}, 48)...))}}}
	base, moved := withLeaves(ns("ns1"), ds), withLeaves(ns("evil"), ds)

	st0, o0 := r.State(0, r.Owner, base, lapse, setGuard(g.ID))
	tx0 := n.publish(st0, o0, r.Tree, 0, r.Owner, true)
	tx1 := n.guarded(1, tx0, moved, g.ID, nil) // unsigned to unsigned: version 2
	n.wantCheck(1, tx1, "")
	tx2 := n.guarded(2, tx1, base, g.ID, nil, sign) // turned on, the cut moved
	n.wantCheck(2, tx2, "guard")
	tx3 := n.guarded(3, tx2, base, g.ID, &g, sign) // the same, by the guard
	n.wantCheck(3, tx3, "")
	tx4 := n.guarded(4, tx3, moved, g.ID, nil, sign) // signed, the cut moved
	n.wantCheck(4, tx4, "guard")
	tx5 := n.guarded(5, tx4, withLeaves(ns("ns1")), g.ID, nil, sign) // signed, the DS dropped
	n.wantCheck(5, tx5, "guard")
	tx6 := n.guarded(6, tx5, base, g.ID, nil) // the signing dropped
	n.wantCheck(6, tx6, "guard")
	tx7 := n.guarded(7, tx6, moved, g.ID, nil) // still against seq 3, signed
	n.wantCheck(7, tx7, "guard")
	tx8 := n.guarded(8, tx7, moved, g.ID, &g, sign) // signed, the cut moved, by the guard
	n.wantCheck(8, tx8, "")
	tx9 := n.guarded(9, tx8, withLeaves(ns("evil"), ds, caaLeaf(300)), g.ID, nil, sign) // a CAA added
	n.wantCheck(9, tx9, "guard")
	tx10 := n.guarded(10, tx9, withLeaves(ns("evil"), ds), g.ID, nil, func(_ *zonerec.RecordSet, o *zonerec.Origin) {
		signed(o)
		o.DNSSEC.SigSize = 2
	}) // signed again: nothing protected changed
	n.wantCheck(10, tx10, "")

	again := newNode(t, r, n.st, true)
	again.wantCheck(10, tx10, "")
	tx11 := again.guarded(11, tx10, base, g.ID, nil, sign)
	again.wantCheck(11, tx11, "guard")
}
