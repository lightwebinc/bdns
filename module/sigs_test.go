package module

import (
	"crypto/sha256"
	"testing"

	"github.com/lightwebinc/bdns/internal/dnskey"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// A host admits and holds a signed origin state's signatures object's
// pieces as it holds leaves pieces (spec sections 6.1 and 12.5): up to 4
// MiB in 32 pieces, counted against the bound of pieces no kept state
// names until the state that commits to them is kept, also after a
// restart. An object over 4 MiB is not an origin's.
func TestSignaturesPiecesHeld(t *testing.T) {
	r := zonetest.NewRig(t, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()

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
	// The pieces carry bytes: what they decode to is the renderer's.
	sigs := make([]byte, zonerec.MaxSigSize)
	for i := range sigs {
		sigs[i] = byte(i * 7)
	}
	st, object := r.State(1, r.Owner, zonetest.Leaves(2), lapse, func(_ *zonerec.RecordSet, o *zonerec.Origin) {
		o.SetDNSSEC(&zonerec.DNSSEC{DNSKEYs: keys, Sigs: sha256.Sum256(sigs), SigSize: uint64(len(sigs))})
	})

	pieces := zonerec.CutSigs(st, r.Owner.ID, sigs)
	if len(pieces) != zonerec.MaxSigPieces {
		t.Fatalf("%d pieces", len(pieces))
	}
	for _, p := range r.Carriers(pieces, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	if got := n.tm.h.View.Loose(); got != zonerec.MaxSigPieces {
		t.Fatalf("%d loose pieces before the state", got)
	}
	over := zonerec.CutSigs(st, r.Owner.ID, make([]byte, zonerec.MaxSigSize+1))
	if _, err := over[0].Encode(); zonerec.Reason(err) != "piece" {
		t.Fatalf("an origin's object over 4 MiB: %v", err)
	}

	n.pieces(st, object, r.Owner)
	tx1, beef1 := r.Token(st, tx0, 0, r.Owner, true)
	n.must(tx1, beef1)
	if got := n.tm.h.View.Loose(); got != 0 {
		t.Fatalf("%d loose pieces after the signed state is kept", got)
	}
	if got, err := n.tm.h.View.Object(t.Context(), sha256.Sum256(sigs), uint64(len(sigs))); err != nil || string(got) != string(sigs) {
		t.Fatalf("the host does not give the object back: %v", err)
	}
	if got := newNode(t, r, n.st, true).tm.h.View.Loose(); got != 0 {
		t.Fatalf("%d loose pieces after a restart", got)
	}
}
