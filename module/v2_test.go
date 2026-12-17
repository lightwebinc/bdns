package module

import (
	"context"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// now is the tests' clock in Unix seconds.
const now = 1795549580

func member(zone [32]byte, writer, host zonetest.Party, name zonerec.Name, expiry uint64) *zonerec.Attached {
	body, _ := (&zonerec.Member{Host: host.ID}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindMember, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

func finding(zone [32]byte, writer, host zonetest.Party, name zonerec.Name, expiry uint64) *zonerec.Attached {
	body, _ := (&zonerec.Finding{Host: host.ID}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindFinding, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

func challenge(zone [32]byte, writer zonetest.Party, name zonerec.Name, expiry uint64) *zonerec.Attached {
	body, _ := (&zonerec.Challenge{Texts: []string{"tok-1"}}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindChallenge, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

func hostRec(host zonetest.Party, last byte, expiry uint64) *zonerec.Host {
	return &zonerec.Host{Host: host.ID, Addresses: [][]byte{{192, 0, 2, last}}, Port: 443, Protocols: []string{"h2"},
		CA: "ca.example.org", Methods: []string{"dns-01"}, Expiry: expiry}
}

func (n *node) rec(rec any, writer zonetest.Party) zonetest.Submission {
	n.t.Helper()
	return n.r.Record(rec, writer)
}

func (n *node) admit(rec any, writer zonetest.Party) zonetest.Submission {
	n.t.Helper()
	s := n.rec(rec, writer)
	n.must(s.Tx, s.BEEF)
	return s
}

func (n *node) refuse(label string, rec any, writer zonetest.Party) {
	n.t.Helper()
	s := n.rec(rec, writer)
	// A record the host may admit later (a member not held yet, a bound
	// full for now, an expiry the clock has not come near) is not final.
	if label == "unnamed" || label == "full" || label == "expiry" {
		n.notYet(label, s.Tx, s.BEEF)
		return
	}
	n.refused(label, s.Tx, s.BEEF)
}

// carrierAbove builds carriers of rec until one's txid, in display form,
// is above (or with below, under) have's.
func (n *node) carrierAbove(rec any, writer zonetest.Party, have zonetest.Submission, below bool) zonetest.Submission {
	n.t.Helper()
	for range 64 {
		s := n.rec(rec, writer)
		if (s.Tx.TxID().String() > have.Tx.TxID().String()) != below {
			return s
		}
	}
	n.t.Fatal("no carrier on that side of the txid")
	return zonetest.Submission{}
}

// heldEqual has a carrier of rec, as late as have and of a higher txid,
// refused as held.
func (n *node) heldEqual(rec any, writer zonetest.Party, have zonetest.Submission) {
	n.t.Helper()
	s := n.carrierAbove(rec, writer, have, false)
	n.refused("held", s.Tx, s.BEEF)
}

// recs asks a records question and returns the outpoints answered.
func (n *node) recs(q Query) []transaction.Outpoint {
	n.t.Helper()
	return outpoints(n.t, n.ask(q))
}

func (n *node) wantRecs(q Query, subs ...zonetest.Submission) {
	n.t.Helper()
	got := n.recs(q)
	if len(got) != len(subs) {
		n.t.Fatalf("%+v: %d records, want %d", q, len(got), len(subs))
	}
	for i, s := range subs {
		if got[i] != (transaction.Outpoint{Txid: *s.Tx.TxID()}) {
			n.t.Fatalf("%+v: record %d is %s", q, i, got[i].String())
		}
	}
}

// Members, host records, findings and challenges on a zone's topic, for
// both chains: admitted on sight, each refusal of spec section 12.7, kept
// by writer, kind and name, replaced only by a later expiry (or the same
// one and a lower txid), answered while
// live, dropped at expiry, and rebuilt at a restore.
func TestRecords(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		web, host, other, finder := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22), zonetest.NewParty(t, 23), zonetest.NewParty(t, 24)
		www := zonerec.Name{"www"}
		exp := uint64(now + 600)

		// A host record, a finding and a challenge need a live member first.
		n.refuse("unnamed", hostRec(host, 1, exp), host)
		n.refuse("unnamed", challenge(r.Zone, web, www, exp), web)
		n.refuse("unnamed", finding(r.Zone, finder, host, www, exp), finder)

		m1 := n.admit(member(r.Zone, web, host, www, exp), web)
		h1 := n.admit(hostRec(host, 1, exp), host)
		f1 := n.admit(finding(r.Zone, finder, host, www, exp), finder)
		c1 := n.admit(challenge(r.Zone, web, www, exp), web)
		n.refuse("unnamed", finding(r.Zone, finder, other, www, exp), finder)                // names a host no member at www names
		n.refuse("unnamed", finding(r.Zone, finder, host, zonerec.Name{"api"}, exp), finder) // no member at api
		n.refuse("unnamed", challenge(r.Zone, finder, www, exp), finder)                     // not a member of www
		n.refuse("unnamed", hostRec(other, 2, exp), other)

		// The same carrier again changes nothing.
		n.must(m1.Tx, m1.BEEF)

		// One live record for a writer, kind and name: as late is held, later
		// replaces.
		n.heldEqual(member(r.Zone, web, host, www, exp), web, m1)
		n.refuse("held", member(r.Zone, web, host, www, exp-1), web)
		n.heldEqual(hostRec(host, 9, exp), host, h1)
		m2 := n.admit(member(r.Zone, web, host, www, exp+60), web)
		h2 := n.admit(hostRec(host, 3, exp+60), host)
		mo := n.admit(member(r.Zone, other, other, www, exp), other)

		// Refusals of the record and its carrier.
		n.refuse("expiry", member(r.Zone, web, host, zonerec.Name{"a"}, now+zonerec.AheadMember+1), web)
		n.refuse("expiry", challenge(r.Zone, web, www, now+zonerec.AheadChallenge+1), web)
		n.refuse("expiry", hostRec(host, 4, now+zonerec.AheadHost+1), host)
		n.admit(member(r.Zone, web, host, zonerec.Name{"a"}, now+zonerec.AheadMember), web)
		n.refuse("lapsed", member(r.Zone, web, host, zonerec.Name{"b"}, now-1), web)
		n.refuse("zone", member([32]byte{9}, web, host, zonerec.Name{"b"}, exp), web)
		odd := member(r.Zone, web, host, zonerec.Name{"b"}, exp)
		odd.Kind, odd.Body = zonerec.KindNameserver, []byte{1}
		n.refuse("unsupported", odd, web)
		// A record whose writer is another key than the carrier's.
		n.refuse("lock", member(r.Zone, web, host, zonerec.Name{"b"}, exp), other)
		// A carrier whose record was changed after it was signed.
		s := n.rec(member(r.Zone, web, host, zonerec.Name{"b"}, exp), web)
		forged, _ := member(r.Zone, web, other, zonerec.Name{"b"}, exp).Encode()
		key, _ := zonerec.LockingKey(zonerec.MemberDerivation(zonerec.KeyIDAttach), web.ID)
		fields, _ := pushdrop.Fields(*s.Tx.Outputs[0].LockingScript)
		s.Tx.Outputs[0].LockingScript = script.NewFromBytes(pushdrop.Script(key, [][]byte{forged}, fields[1]))
		n.refused("signature", s.Tx, zonetest.BEEF(t, s.Tx))
		// A host record beside another output.
		s = n.rec(hostRec(host, 5, exp+120), host)
		s.Tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: script.NewFromBytes([]byte{script.OpTRUE})})
		n.refused("shape", s.Tx, zonetest.BEEF(t, s.Tx))

		// The lookup answers the live records, by name and by host, in the
		// order of their writers' keys at one name.
		atWWW := []zonetest.Submission{m2, mo}
		if string(other.ID) < string(web.ID) {
			atWWW = []zonetest.Submission{mo, m2}
		}
		n.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}}, atWWW...)
		if len(n.recs(Query{Kind: KindMembers})) != 3 {
			t.Fatalf("%s: members", kind)
		}
		n.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}, Host: hex.EncodeToString(host.ID)}, m2)
		n.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}, From: 1, Limit: 1}, atWWW[1])
		n.wantRecs(Query{Kind: KindHosts}, h2)
		n.wantRecs(Query{Kind: KindHosts, Name: &[]string{"www"}}, h2)
		n.wantRecs(Query{Kind: KindHosts, Name: &[]string{"api"}})
		n.wantRecs(Query{Kind: KindFindings, Name: &[]string{"www"}}, f1)
		n.wantRecs(Query{Kind: KindChallenges, Name: &[]string{"www"}}, c1)
		_ = h1

		// A restored host answers the same, the replaced records left out.
		again := newNode(t, r, n.st, true)
		again.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}}, atWWW...)
		again.wantRecs(Query{Kind: KindHosts}, h2)
		again.wantRecs(Query{Kind: KindFindings}, f1)
		again.wantRecs(Query{Kind: KindChallenges}, c1)
		if got := n.m.LS.Records(zonerec.KindMemberRecord); got != 3 {
			t.Fatalf("%s: %d live members", kind, got)
		}

		// At expiry a record is no longer answered, and is dropped.
		n.clock = start.Add(601 * time.Second)
		n.wantRecs(Query{Kind: KindChallenges})
		n.wantRecs(Query{Kind: KindFindings})
		n.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}}, m2)
		if n.h.counter["bdns_expired_total/challenge"] != 1 || n.h.counter["bdns_expired_total/member"] != 1 {
			t.Fatalf("%s: expired %v", kind, n.h.counter)
		}
		n.clock = start.Add(700 * time.Second)
		n.m.LS.Prune()
		n.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}})
		n.wantRecs(Query{Kind: KindHosts})
		if n.m.LS.Records(zonerec.KindMemberRecord) != 1 { // the member at a, an hour ahead
			t.Fatalf("%s: live members", kind)
		}
		if newNode(t, r, n.st, false).m.LS.Records(zonerec.KindMemberRecord) != 0 {
			t.Fatal("a fresh node keeps records")
		}
		late := newNode(t, r, n.st, false)
		late.clock = n.clock
		if _, err := late.m.LS.Restore(context.Background(), n.st.unspent(), n.st); err != nil {
			t.Fatal(err)
		}
		late.wantRecs(Query{Kind: KindMembers, Name: &[]string{"www"}})
		late.wantRecs(Query{Kind: KindHosts})
		for _, k := range []zonerec.Kind{zonerec.KindMemberRecord, zonerec.KindHostRecord, zonerec.KindFindingRecord, zonerec.KindChallengeRecord} {
			if n.h.counter["bdns_admitted_total/"+string(k)] == 0 {
				t.Fatalf("%s: no %s counted", kind, k)
			}
		}
		if n.h.counter["bdns_refused_total/unnamed"] != 7 || n.h.counter["bdns_refused_total/held"] != 3 {
			t.Fatalf("%s: refusals %v", kind, n.h.counter)
		}
	}
}

// The carrier of a replaced record, and of one dropped at its expiry, is
// deleted from the host's storage at the next Prune, so a restore does not
// read it again; a host that had no storage yet when it replaced a record
// deletes the carrier after its restore finds it.
func TestCarriersDeleted(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	web, host := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22)
	www := zonerec.Name{"www"}
	exp := uint64(now + 600)
	op := func(s zonetest.Submission) transaction.Outpoint { return transaction.Outpoint{Txid: *s.Tx.TxID()} }
	n := newNode(t, r, nil, true)
	m1 := n.admit(member(r.Zone, web, host, www, exp), web)
	c1 := n.admit(challenge(r.Zone, web, www, exp), web)
	m2 := n.admit(member(r.Zone, web, host, www, exp+60), web)
	n.m.LS.Prune()
	if len(n.st.deleted) != 1 || n.st.deleted[0] != op(m1) || n.h.counter["bdns_carriers_deleted_total/ok"] != 1 {
		t.Fatalf("after a replacement: deleted %v, want %s", n.st.deleted, op(m1).String())
	}
	n.clock = start.Add(601 * time.Second)
	n.m.LS.Prune()
	if len(n.st.deleted) != 2 || n.st.deleted[1] != op(c1) {
		t.Fatalf("after an expiry: deleted %v, want %s", n.st.deleted, op(c1).String())
	}
	n.wantRecs(Query{Kind: KindMembers}, m2)

	// No storage before a restore: the restore finds the replaced carrier.
	early := newNode(t, r, nil, false)
	e1 := early.admit(member(r.Zone, web, host, www, exp), web)
	e2 := early.admit(member(r.Zone, web, host, www, exp+60), web)
	early.m.LS.Prune()
	if len(early.st.deleted) != 0 {
		t.Fatalf("deleted before a restore: %v", early.st.deleted)
	}
	again := newNode(t, r, early.st, true)
	again.m.LS.Prune()
	if len(early.st.deleted) != 1 || early.st.deleted[0] != op(e1) {
		t.Fatalf("after a restore: deleted %v, want %s", early.st.deleted, op(e1).String())
	}
	again.wantRecs(Query{Kind: KindMembers}, e2)
	if _, held := early.st.rows[op(e1)]; held {
		t.Fatal("the replaced carrier is still stored")
	}
}

// Two carriers of one place with one expiry: the lower txid is kept,
// whichever came first, on a live host and after a restart; the other's
// carrier is deleted, and the kept one never is.
func TestEqualExpiry(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	web, host := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22)
	www := zonerec.Name{"www"}
	exp := uint64(now + 600)
	n := newNode(t, r, nil, true)
	hi := n.admit(member(r.Zone, web, host, www, exp), web)
	lo := n.carrierAbove(member(r.Zone, web, host, www, exp), web, hi, true)
	n.must(lo.Tx, lo.BEEF)
	n.wantRecs(Query{Kind: KindMembers}, lo)
	// The other order: the higher txid is held.
	n.refused("held", hi.Tx, hi.BEEF)
	n.wantRecs(Query{Kind: KindMembers}, lo)
	// A restart with both carriers stored keeps the same one.
	again := newNode(t, r, n.st, true)
	again.wantRecs(Query{Kind: KindMembers}, lo)
	n.m.LS.Prune()
	again.m.LS.Prune()
	hiOp, loOp := transaction.Outpoint{Txid: *hi.Tx.TxID()}, transaction.Outpoint{Txid: *lo.Tx.TxID()}
	for _, d := range n.st.deleted {
		if d == loOp {
			t.Fatal("the kept carrier was deleted")
		}
	}
	if len(n.st.deleted) != 1 || n.st.deleted[0] != hiOp {
		t.Fatalf("deleted %v, want %s", n.st.deleted, hiOp.String())
	}
	late := newNode(t, r, n.st, true)
	late.wantRecs(Query{Kind: KindMembers}, lo)
}

// A writer has at most 16 live findings on a topic; renewing one of them
// is not a seventeenth.
func TestFindingsBound(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	web, host, finder := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22), zonetest.NewParty(t, 24)
	exp := uint64(now + 600)
	for i := 0; i <= zonerec.MaxFindings; i++ {
		n.admit(member(r.Zone, web, host, zonerec.Name{fmt.Sprintf("n%d", i)}, now+3000), web)
	}
	for i := 0; i < zonerec.MaxFindings; i++ {
		n.admit(finding(r.Zone, finder, host, zonerec.Name{fmt.Sprintf("n%d", i)}, exp), finder)
	}
	n.refuse("full", finding(r.Zone, finder, host, zonerec.Name{fmt.Sprintf("n%d", zonerec.MaxFindings)}, exp), finder)
	n.admit(finding(r.Zone, finder, host, zonerec.Name{"n0"}, exp+1), finder)
	// Another writer has a bound of its own.
	n.admit(finding(r.Zone, web, host, zonerec.Name{fmt.Sprintf("n%d", zonerec.MaxFindings)}, exp), web)
	// Once one lapses there is room again.
	n.clock = start.Add(601 * time.Second)
	n.admit(finding(r.Zone, finder, host, zonerec.Name{"n0"}, exp+2), finder)
}

func setGuard(g []byte) func(*zonerec.RecordSet, *zonerec.Origin) {
	return func(s *zonerec.RecordSet, o *zonerec.Origin) {
		if o != nil {
			o.Guard = g
		} else {
			s.Guard = g
		}
	}
}

func caaLeaf(ttl uint32) *zonerec.Leaf {
	return &zonerec.Leaf{Name: zonerec.Name{"www"}, Type: zonerec.TypeCAA, TTL: ttl,
		Data: []zonerec.Data{{zonerec.Raw([]byte("\x00\x05issue\"ca.example.org\""))}}}
}

func withLeaves(more ...*zonerec.Leaf) []*zonerec.Leaf {
	out := append(zonetest.Leaves(1), more...)
	zonerec.SortLeaves(out)
	return out
}

// guarded publishes the state at seq after prev with leaves and guard g,
// signed by signer's guard key when signer is not nil, mined; more changes
// the state further.
func (n *node) guarded(seq uint64, prev *transaction.Transaction, leaves []*zonerec.Leaf, g []byte, signer *zonetest.Party,
	more ...func(*zonerec.RecordSet, *zonerec.Origin)) *transaction.Transaction {
	n.t.Helper()
	change := append([]func(*zonerec.RecordSet, *zonerec.Origin){setGuard(g)}, more...)
	st, object := n.r.State(seq, n.r.Owner, leaves, lapse, change...)
	if signer != nil {
		sig, err := zonerec.GuardSign(context.Background(), signer.W, "bdns.test", st, transaction.Outpoint{Txid: *prev.TxID(), Index: 0})
		if err != nil {
			n.t.Fatal(err)
		}
		st, object = n.r.State(seq, n.r.Owner, leaves, lapse, append(change, func(s *zonerec.RecordSet, o *zonerec.Origin) {
			if o != nil {
				o.GuardSig = sig
			} else {
				s.GuardSig = sig
			}
		})...)
	}
	// An object an earlier state brought is held already: the token alone.
	if !n.tm.h.View.HasPiece(st.Data(), st.Size(), 0) {
		n.pieces(st, object, n.r.Owner)
	}
	tx, beef := n.r.Token(st, prev, 0, n.r.Owner, true)
	n.must(tx, beef)
	return tx
}

// wantCheck holds the latest state to seq and its verdict.
func (n *node) wantCheck(seq uint64, tx *transaction.Transaction, check string) {
	n.t.Helper()
	s := n.wantState(seq, tx, true)
	if s.Check != check || s.Renderable != (check == "") {
		n.t.Fatalf("seq %d: %+v, want check %q", seq, s, check)
	}
}

// Rule 17 at admission, both chains: a guarded change passes signed and is
// marked unsigned; the guard rotates under the old guard's signature; a
// marked state is never the reference, so an unsigned change written twice
// is marked twice; and a restored host decides alike.
func TestGuardAdmission(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		g, g2 := zonetest.NewParty(t, 31), zonetest.NewParty(t, 32)
		base, changed := withLeaves(caaLeaf(300)), withLeaves(caaLeaf(60))
		st0, o0 := r.State(0, r.Owner, base, lapse, setGuard(g.ID))
		tx0 := n.publish(st0, o0, r.Tree, 0, r.Owner, true)
		n.wantCheck(0, tx0, "")

		tx1 := n.guarded(1, tx0, changed, g.ID, &g) // signed: passes
		n.wantCheck(1, tx1, "")
		tx2 := n.guarded(2, tx1, base, g.ID, nil) // unsigned change back: marked
		n.wantCheck(2, tx2, "guard")
		tx3 := n.guarded(3, tx2, base, g.ID, nil) // the same again: against seq 1, still a change
		n.wantCheck(3, tx3, "guard")
		tx4 := n.guarded(4, tx3, changed, g.ID, nil) // what seq 1 holds: nothing changed
		n.wantCheck(4, tx4, "")
		tx5 := n.guarded(5, tx4, changed, g2.ID, &g2) // a new guard signs its own rotation: marked
		n.wantCheck(5, tx5, "guard")
		tx6 := n.guarded(6, tx5, changed, g2.ID, &g) // the old guard signs it: passes
		n.wantCheck(6, tx6, "")
		tx7 := n.guarded(7, tx6, base, g2.ID, &g) // the old guard no longer counts
		n.wantCheck(7, tx7, "guard")
		tx8 := n.guarded(8, tx7, base, g2.ID, &g2)
		n.wantCheck(8, tx8, "")
		if n.h.counter["bdns_unrenderable_total/guard"] != 4 {
			t.Fatalf("%s: %v", kind, n.h.counter)
		}

		// A restored host learns every verdict back from the leaves it holds,
		// in order, and admits the next state against the same reference.
		again := newNode(t, r, n.st, true)
		again.wantCheck(8, tx8, "")
		tx9 := again.guarded(9, tx8, changed, g2.ID, nil)
		again.wantCheck(9, tx9, "guard")
		tx10 := again.guarded(10, tx9, base, g2.ID, nil) // against seq 8
		again.wantCheck(10, tx10, "")
	}
}

// The bypass rule 17 closes: a state that makes a protected change and also
// fails C2 to C7 carries rule 16's label, is never the reference, and a
// clean state after it that keeps the change is marked guard. A restored host
// decides alike.
func TestGuardNotBypassedByUnrenderable(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		n := newNode(t, r, nil, true)
		g := zonetest.NewParty(t, 31)
		base, changed := withLeaves(caaLeaf(300)), withLeaves(caaLeaf(60))
		cname := &zonerec.Leaf{Type: zonerec.TypeCNAME, TTL: 60, Data: []zonerec.Data{{zonerec.Rel("www")}}}
		bad := withLeaves(caaLeaf(60), cname)
		st0, o0 := r.State(0, r.Owner, base, lapse, setGuard(g.ID))
		tx0 := n.publish(st0, o0, r.Tree, 0, r.Owner, true)

		tx1 := n.guarded(1, tx0, bad, g.ID, nil)
		n.wantCheck(1, tx1, "cname") // both apply: rule 16's label
		tx2 := n.guarded(2, tx1, changed, g.ID, nil)
		n.wantCheck(2, tx2, "guard") // compared with seq 0, not seq 1

		again := newNode(t, r, n.st, true)
		again.wantCheck(2, tx2, "guard")
		tx3 := again.guarded(3, tx2, changed, g.ID, nil)
		again.wantCheck(3, tx3, "guard")
		tx4 := again.guarded(4, tx3, base, g.ID, nil)
		again.wantCheck(4, tx4, "")
	}
}

// A chain that never names a guard reads no leaves for the guard check: a
// restored host reads only the latest state's leaves, as before version 2.
func TestGuardFreeChainReadsOneObject(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx := n.genesis()
	for seq := uint64(1); seq <= 4; seq++ {
		st, o := r.State(seq, r.Owner, zonetest.Leaves(byte(seq+1)), lapse)
		tx = n.publish(st, o, tx, 0, r.Owner, true)
	}
	again := newNode(t, r, n.st, true)
	before := n.st.finds
	again.wantState(4, tx, true)
	if got := n.st.finds - before; got > 2 {
		t.Fatalf("%d storage reads to answer the latest state", got)
	}
	// A guard signature with no guard before marks the state.
	st, o := r.State(5, r.Owner, zonetest.Leaves(9), lapse, func(s *zonerec.RecordSet, _ *zonerec.Origin) {
		s.GuardSig = []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}
	})
	tx5 := again.publish(st, o, tx, 0, r.Owner, true)
	again.wantCheck(5, tx5, "guard")
}

// stored is the record a records answer's outpoint carries, read as a
// renderer reads it: the output from the hydrated BEEF.
func (n *node) stored(op transaction.Outpoint) *zonerec.Kept {
	n.t.Helper()
	tx, err := chaintoken.Stored(n.st.rows[op].Beef, 0)
	if err != nil {
		n.t.Fatal(err)
	}
	k, err := zonerec.ReadKept(tx.Outputs[op.Index], op)
	if err != nil {
		n.t.Fatal(err)
	}
	return k
}

// The answer's outputs carry the records themselves.
func TestRecordsReadBack(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	web, host := zonetest.NewParty(t, 21), zonetest.NewParty(t, 22)
	n.admit(member(r.Zone, web, host, zonerec.Name{"www"}, now+60), web)
	n.admit(hostRec(host, 7, now+60), host)
	m := n.stored(n.recs(Query{Kind: KindMembers})[0])
	h := n.stored(n.recs(Query{Kind: KindHosts})[0])
	if !m.Name().Equal(zonerec.Name{"www"}) || string(m.Names) != string(host.ID) || h.Host == nil || h.Host.Addresses[0][3] != 7 {
		t.Fatalf("%+v %+v", m, h)
	}
	for _, q := range []string{
		`{"kind":"challenges","zone":"%s","host":"` + hex.EncodeToString(host.ID) + `"}`,
		`{"kind":"members","zone":"%s","host":"02"}`,
		`{"kind":"hosts","zone":"%s","name":["A"]}`,
	} {
		if _, err := ParseQuery([]byte(fmt.Sprintf(q, hex.EncodeToString(r.Zone[:])))); err == nil {
			t.Fatalf("%s: no error", q)
		}
	}
}
