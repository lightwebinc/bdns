package module

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// No question panics the reader or the service; what the reader accepts it
// accepts again once written back, and the service answers it.
func FuzzParseQuery(f *testing.F) {
	t := &testing.T{}
	r := zonetest.NewRig(f, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	n.genesis()
	zone := hex.EncodeToString(r.Zone[:])
	for _, q := range []string{
		`{"kind":"state","zone":"` + zone + `"}`,
		`{"kind":"log","zone":"` + zone + `","from":0,"limit":10}`,
		`{"kind":"leaves","zone":"` + zone + `","seq":0}`,
		`{"kind":"proof","zone":"` + zone + `","name":["www"],"type":1}`,
		`{"kind":"proof","zone":"` + zone + `","name":[]}`,
		`{"kind":"proof","zone":"` + zone + `","name":["www"],"type":1,"scope":"` + strings.Repeat("07", 32) + `"}`,
		`{"kind":"state","zone":"` + strings.Repeat("ab", 32) + `"}`,
		`{}`, `null`, `[]`, `{"kind":"state","zone":"` + zone + `"}{}`,
		`{"KIND":"state","zone":"` + zone + `"}`, `{"kind":"state","Zone":"` + zone + `"}`,
		`{"kind":"state","zone":"` + zone + `","kind":"log"}`, `{"kind":"state","zone":"` + zone + `","zone":"` + zone + `"}`,
		`{"kind":"proof","zone":"` + zone + `","name":["www"],"name":[]}`,
	} {
		f.Add([]byte(q))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		q, err := ParseQuery(raw)
		a, lerr := n.m.LS.Lookup(context.Background(), &lookup.LookupQuestion{Service: zonerec.LookupService, Query: raw})
		if err != nil {
			if !strings.HasPrefix(err.Error(), "ls_bdns: ") || lerr == nil {
				t.Fatalf("a refused question: %v, %v", err, lerr)
			}
			return
		}
		if lerr != nil || a == nil {
			t.Fatalf("an accepted question is not answered: %v", lerr)
		}
		// What is accepted has only the known members, spelled exactly, once
		// each: read strictly, it is the same question.
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		for k := range m {
			if !queryMembers[k] {
				t.Fatalf("an accepted question has a member %q", k)
			}
		}
		again, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseQuery(again); err != nil {
			t.Fatalf("an accepted question, written back, is refused: %v", err)
		}
	})
}

// No submission panics admission: it is admitted, refused with a label, or
// (never, for these bytes) the host's own failure.
func FuzzAdmit(f *testing.F) {
	t := &testing.T{}
	r := zonetest.NewRig(f, zonerec.ChainRecordSet)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	st1, o1 := r.State(1, r.Owner, zonetest.Leaves(2), lapse)
	for _, p := range r.Pieces(st1, o1, r.Owner) {
		f.Add(p.BEEF)
	}
	_, unmined := r.Token(st1, tx0, 0, r.Owner, false)
	f.Add(unmined)
	st1b, _ := r.State(1, r.Other, zonetest.Leaves(3), lapse)
	_, mined := r.Token(st1b, tx0, 0, r.Owner, true)
	f.Add(mined)
	f.Add(zonetest.BEEF(f, r.Tree))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, err := n.tm.Admit(context.Background(), raw, nil)
		var ref *Refused
		if err != nil && !errors.As(err, &ref) {
			t.Fatalf("neither admitted nor refused: %v", err)
		}
		_, _ = n.tm.Admit(context.Background(), raw, []int{0, 1, 99})
	})
}

// No submission panics admission on an origin chain whose host holds a
// signed state: a signed token, its leaves and signatures pieces, and the
// next signed state's, as seeds.
func FuzzAdmitSigned(f *testing.F) {
	t := &testing.T{}
	r := zonetest.NewRig(f, zonerec.ChainOrigin)
	n := newNode(t, r, nil, true)
	tx0 := n.genesis()
	sigs1 := sigsBytes(zonerec.MaxPiece+3, 1)
	st1, o1 := signedState(t, r, 1, r.Owner, zonetest.Leaves(2), lapse, sigs1)
	for _, p := range sigsPieces(r, st1, sigs1, r.Owner) {
		n.must(p.Tx, p.BEEF)
	}
	tx1 := n.publish(st1, o1, tx0, 0, r.Owner, true)
	sigs2 := sigsBytes(90, 2)
	st2, o2 := signedState(t, r, 2, r.Owner, zonetest.Leaves(3), lapse, sigs2)
	for _, p := range append(r.Pieces(st2, o2, r.Owner), sigsPieces(r, st2, sigs2, r.Owner)...) {
		f.Add(p.BEEF)
	}
	_, unmined := r.Token(st2, tx1, 0, r.Owner, false)
	f.Add(unmined)
	_, mined := r.Token(st2, tx1, 0, r.Owner, true)
	f.Add(mined)
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, err := n.tm.Admit(context.Background(), raw, nil)
		var ref *Refused
		if err != nil && !errors.As(err, &ref) {
			t.Fatalf("neither admitted nor refused: %v", err)
		}
	})
}
