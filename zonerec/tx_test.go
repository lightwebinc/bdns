package zonerec_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

const lapse = 1795549580

func TestTokens(t *testing.T) {
	for _, kind := range zonerec.Chains {
		r := zonetest.NewRig(t, kind)
		st0, _ := r.State(0, r.Owner, zonetest.Leaves(1), lapse)
		tx0, _ := r.Token(st0, r.Tree, 0, r.Owner, true)
		got, at, err := zonerec.ReadState(tx0)
		if err != nil || at != 0 || got.Chain != kind || got.ID() != r.Zone || got.Seq() != 0 || !bytes.Equal(got.Record, st0.Record) {
			t.Fatalf("%s: %+v %v", kind, got, err)
		}
		if zonerec.Classify(*tx0.Outputs[0].LockingScript) != zonerec.Claim(kind) || !bytes.Equal(kind.Tag(), map[zonerec.Chain][]byte{
			zonerec.ChainRecordSet: zonerec.TagRecordSet, zonerec.ChainOrigin: zonerec.TagOrigin}[kind]) {
			t.Fatalf("%s: tag", kind)
		}
		if c, ok := zonerec.ChainOf(r.Zone, r.Owner.ID, got.Anchor().Txid, 0); !ok || c != kind {
			t.Fatalf("%s: chain of its identifier: %s", kind, c)
		}
		if _, ok := zonerec.ChainOf(r.Zone, r.Other.ID, got.Anchor().Txid, 0); ok {
			t.Fatal("another key's identifier")
		}
		anchor := got.Anchor()
		if !zonerec.SignedBy(tx0, 0, kind, r.Owner.ID, anchor) || zonerec.SignedBy(tx0, 0, kind, r.Other.ID, anchor) ||
			zonerec.SignedBy(tx0, 1, kind, r.Owner.ID, anchor) || zonerec.SignedBy(nil, 0, kind, r.Owner.ID, anchor) ||
			zonerec.SignedBy(tx0, 0, kind, []byte{2}, anchor) {
			t.Fatal("the token's signature")
		}
		// The signature covers the outpoint spent: it holds for no other.
		if zonerec.SignedBy(tx0, 0, kind, r.Owner.ID, transaction.Outpoint{Txid: anchor.Txid, Index: 1}) ||
			zonerec.SignedBy(tx0, 0, kind, r.Owner.ID, transaction.Outpoint{Index: anchor.Index}) {
			t.Fatal("the signature holds for another outpoint")
		}
		if want := append(append(append([]byte{}, kind.Tag()...), st0.Record...), append(anchor.Txid[:], 0, 0, 0, 0)...); !bytes.Equal(zonerec.Signed(kind.Tag(), st0.Record, anchor), want) {
			t.Fatal("the signed bytes are not tag, record, txid, index")
		}
		// A change of owner: locked to the new owner, signed by the one before.
		st1, object := r.State(1, r.Other, zonetest.Leaves(2), lapse)
		tx1, _ := r.Token(st1, tx0, 0, r.Owner, true)
		got1, _, err := zonerec.ReadState(tx1)
		if err != nil || !bytes.Equal(got1.Owner(), r.Other.ID) || !bytes.Equal(got1.Signer(got), r.Owner.ID) || !bytes.Equal(got.Signer(nil), r.Owner.ID) {
			t.Fatalf("%v", err)
		}
		spent := transaction.Outpoint{Txid: *tx0.TxID()}
		if !zonerec.SignedBy(tx1, 0, kind, r.Owner.ID, spent) || zonerec.SignedBy(tx1, 0, kind, r.Other.ID, spent) {
			t.Fatal("a change of owner is signed by the owner before")
		}
		key, _ := zonerec.LockingKey(kind.Derivation(zonerec.KeyIDState), r.Other.ID)
		if !bytes.HasPrefix(*tx1.Outputs[0].LockingScript, append([]byte{33}, key.Compressed()...)) {
			t.Fatal("a change of owner is locked to the new owner")
		}
		if err := got1.Follows(got); err != nil {
			t.Fatal(err)
		}
		if zonerec.Reason(got.Follows(got1)) != "continuity" || zonerec.Reason(got1.Follows(nil)) != "continuity" || zonerec.Reason(got1.Follows(got1)) != "continuity" {
			t.Fatal("continuity")
		}
		if leaves, err := got1.Check(object); err != nil || uint64(len(leaves)) != got1.Count() || got1.Size() != uint64(len(object)) ||
			got1.Lapse() != lapse || got1.Root() == [32]byte{} || got1.Data() == [32]byte{} {
			t.Fatalf("%v", err)
		}
		if _, unknown := got1.UnknownCritical(nil); unknown {
			t.Fatal("no extension is unknown")
		}

		// What is not one token.
		two := transaction.NewTransaction()
		two.AddOutput(tx0.Outputs[0])
		two.AddOutput(tx1.Outputs[0])
		if _, _, err := zonerec.ReadState(two); zonerec.Reason(err) != "shape" {
			t.Fatalf("two tokens: %v", err)
		}
		if _, _, err := zonerec.ReadState(r.Tree); zonerec.Reason(err) != "not-bdns" {
			t.Fatalf("no token: %v", err)
		}
		if _, _, err := zonerec.ReadState(nil); zonerec.Reason(err) != "shape" {
			t.Fatalf("no transaction: %v", err)
		}
		if zonerec.Classify(*r.Tree.Outputs[0].LockingScript) != zonerec.ClaimFunding || zonerec.Classify([]byte{script.OpTRUE}) != zonerec.ClaimNone {
			t.Fatal("classify")
		}
		if _, err := zonerec.TokenLock(context.Background(), nil, "bdns.test", st0, anchor); err == nil {
			t.Fatal("a token with no signer")
		}
		if _, err := zonerec.LockingKey(kind.Derivation(zonerec.KeyIDState), []byte{1}); zonerec.Reason(err) != "key" {
			t.Fatalf("%v", err)
		}
	}
	// A state of one chain does not follow a state of the other.
	a, b := zonetest.NewRig(t, zonerec.ChainRecordSet), zonetest.NewRig(t, zonerec.ChainOrigin)
	sa, _ := a.State(0, a.Owner, nil, lapse)
	sb, _ := b.State(1, b.Owner, nil, lapse)
	if zonerec.Reason(sb.Follows(sa)) != "continuity" {
		t.Fatal("a state follows another chain's")
	}
}

// Admission with no view of the topic, or a bound below the floor, is the
// host's fault, not the submission's.
func TestAdmitHostConfig(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainRecordSet)
	st, _ := r.State(0, r.Owner, zonetest.Leaves(1), lapse)
	_, beef := r.Token(st, r.Tree, 0, r.Owner, true)
	if _, err := zonerec.Admit(context.Background(), beef, nil, zonerec.Admitter{Zone: r.Zone, Headers: r.C}); zonerec.Reason(err) != "host-config" {
		t.Fatalf("%v", err)
	}
	if _, err := zonerec.Admit(context.Background(), beef, nil, zonerec.Admitter{Zone: r.Zone, Headers: r.C, MaxBEEF: 1}); zonerec.Reason(err) != "host-config" {
		t.Fatalf("%v", err)
	}
}
