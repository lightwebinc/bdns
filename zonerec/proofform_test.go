package zonerec

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/indverify"
)

// holds is whether either verifier holds the proof: a tampered proof must
// fail both.
func holds(p *Proof, root [32]byte, count uint64) bool {
	return p.Verify(root, count) == nil || indverify.Holds(indProof(p), root, count)
}

// both is whether both verifiers hold the proof.
func both(p *Proof, root [32]byte, count uint64) bool {
	return p.Verify(root, count) == nil && indverify.Holds(indProof(p), root, count)
}

func roundTrip(t *testing.T, p *Proof) *Proof {
	t.Helper()
	enc, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeProof(enc)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Encode()
	if err != nil || !bytes.Equal(again, enc) {
		t.Fatalf("a proof does not encode back to itself: %v", err)
	}
	return back
}

// Every name and every key of a state, there or not, has a proof that
// both verifiers hold after a round trip through its byte form.
func TestProofForm(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for n := 0; n < 30; n++ {
		leaves := randomLeaves(r, n)
		tr := tree(t, leaves)
		root, count := tr.Root(), tr.Count()
		names := []Name{nil, {"nope"}, {"zzzz", "zzzz"}, {"*"}}
		for _, l := range leaves {
			names = append(names, l.Name, append(Name{"a"}, l.Name...))
		}
		for _, name := range names {
			if name.Check() != nil {
				continue
			}
			p, err := tr.ProveName(name)
			if err != nil {
				t.Fatal(err)
			}
			p = roundTrip(t, p)
			if !both(p, root, count) {
				t.Fatalf("%d leaves, name %s: %v", n, name, p.Verify(root, count))
			}
			at := 0
			for _, l := range leaves {
				if l.Name.Equal(name) {
					at++
				}
			}
			if len(p.Present) != at {
				t.Fatalf("name %s: %d of %d leaves", name, len(p.Present), at)
			}
			// The count is the signed state's: a path alone does not fix it
			// (spec section 4), so only another root is tried here.
			if holds(p, h32(1), count) {
				t.Fatalf("name %s holds under another root", name)
			}
		}
		for _, l := range leaves {
			p, err := tr.ProveKey(l.Name, l.Type, l.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if p = roundTrip(t, p); !both(p, root, count) || len(p.Present) != 1 || p.Before != nil || p.After != nil {
				t.Fatalf("a key that is there: %v", p.Verify(root, count))
			}
			typ := l.Type%MaxType + 1
			if _, there := tr.Find(LeafKey(l.Name, typ, l.Scope)); there {
				continue
			}
			p, err = tr.ProveKey(l.Name, typ, l.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if p = roundTrip(t, p); !both(p, root, count) || len(p.Present) != 0 {
				t.Fatalf("a key that is not there: %v", p.Verify(root, count))
			}
		}
	}
}

func TestProofFormTampered(t *testing.T) {
	leaves := setLeaves()
	tr := tree(t, leaves)
	root, count := tr.Root(), tr.Count()
	www, err := tr.ProveName(Name{"www"})
	if err != nil || len(www.Present) != 2 || www.Before == nil || www.After == nil || !both(www, root, count) {
		t.Fatalf("%+v %v", www, err)
	}
	for what, change := range map[string]func(p *Proof){
		"a leaf left out at the start":    func(p *Proof) { p.Present = p.Present[1:] },
		"a leaf left out at the end":      func(p *Proof) { p.Present = p.Present[:1] },
		"no leaf before":                  func(p *Proof) { p.Before = nil },
		"no leaf after":                   func(p *Proof) { p.After = nil },
		"the leaf before is not next":     func(p *Proof) { p.Before, _ = tr.Prove(int(p.Before.Index) - 1) },
		"the leaf after is not next":      func(p *Proof) { p.After, _ = tr.Prove(int(p.After.Index) + 1) },
		"the leaves in another order":     func(p *Proof) { p.Present = []*Presence{p.Present[1], p.Present[0]} },
		"another name":                    func(p *Proof) { p.Name = Name{"mail"} },
		"a neighbor inside the name":      func(p *Proof) { p.After = p.Present[1]; p.Present = p.Present[:1] },
		"one key with two leaves":         func(p *Proof) { p.Whole, p.Type = false, TypeA },
		"one key with neighbors":          func(p *Proof) { p.Whole, p.Type, p.Present = false, TypeA, p.Present[:1] },
		"one key under another type":      func(p *Proof) { p.Whole, p.Type, p.Present, p.Before, p.After = false, TypeMX, p.Present[:1], nil, nil },
		"present leaves given as absence": func(p *Proof) { p.Present = nil },
	} {
		bad := *www
		change(&bad)
		if holds(&bad, root, count) {
			t.Errorf("%s holds", what)
		}
	}
	// A name's leaves at either end of the state need no neighbor there.
	first, err := tr.ProveName(leaves[0].Name)
	if err != nil || first.Before != nil || !both(first, root, count) {
		t.Fatalf("%+v %v", first, err)
	}
	last, err := tr.ProveName(leaves[len(leaves)-1].Name)
	if err != nil || last.After != nil || !both(last, root, count) {
		t.Fatalf("%+v %v", last, err)
	}
	var none *Proof
	if Reason(none.Verify(root, count)) != "proof" || Reason((&Proof{Name: Name{"UP"}}).Verify(root, count)) != "label" {
		t.Fatal("no proof, or a refused name, holds")
	}
	if _, err := tr.ProveName(Name{"UP"}); Reason(err) != "label" {
		t.Fatalf("%v", err)
	}
	if _, err := tr.ProveKey(Name{"UP"}, 1, nil); Reason(err) != "label" {
		t.Fatalf("%v", err)
	}

	// A name of more leaves than a proof carries is refused.
	var many []*Leaf
	for typ := uint16(100); typ < 100+MaxProofLeaves+1; typ++ {
		many = append(many, typed(Name{"big"}, typ, nil))
	}
	SortLeaves(many)
	if _, err := tree(t, many).ProveName(Name{"big"}); Reason(err) != "too-large" {
		t.Fatalf("%v", err)
	}
}

func TestDecodeProofRefusals(t *testing.T) {
	tr := tree(t, setLeaves())
	p, _ := tr.ProveName(Name{"www"})
	enc, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProof(append(enc, 0)); Reason(err) != "cbor" {
		t.Fatalf("bytes after it: %v", err)
	}
	if _, err := DecodeProof(make([]byte, MaxProof+1)); Reason(err) != "too-large" {
		t.Fatalf("%v", err)
	}
	for what, raw := range map[string][]byte{
		"not an array":           {0x00},
		"six items":              {0x86, 0, 0x80, 0, 0x40, 0x80, 0xf6},
		"another form":           {0x87, 2, 0x80, 1, 0x40, 0x80, 0xf6, 0xf6},
		"a whole name's type":    {0x87, 1, 0x80, 1, 0x40, 0x80, 0xf6, 0xf6},
		"a key of type 0":        {0x87, 0, 0x80, 0, 0x40, 0x80, 0xf6, 0xf6},
		"a leaf that is not":     {0x87, 0, 0x80, 1, 0x40, 0x81, 0x00, 0xf6, 0xf6},
		"a neighbor that is not": {0x87, 0, 0x80, 1, 0x40, 0x80, 0x00, 0xf6},
	} {
		if _, err := DecodeProof(raw); err == nil || Reason(err) == "other" {
			t.Errorf("%s: %v", what, err)
		}
	}
	if _, err := DecodeProof([]byte{0x87, 0, 0x80, 1, 0x40, 0x80, 0xf6, 0xf6}); err != nil {
		t.Fatalf("the smallest proof: %v", err)
	}
	if _, err := (&Proof{Present: []*Presence{{}}}).Encode(); Reason(err) != "proof" {
		t.Fatalf("%v", err)
	}
}

func TestPiece(t *testing.T) {
	s, object := recordSet(t)
	st, err := NewState(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	pieces := Cut(st, s.Owner, object)
	if len(pieces) != 1 || pieces[0].Index != 0 || !bytes.Equal(pieces[0].Bytes, object) {
		t.Fatalf("%d pieces", len(pieces))
	}
	enc, err := pieces[0].Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePiece(enc)
	if err != nil || back.Chain != ChainRecordSet || back.Zone != s.ID || back.Data != s.Data || back.Size != s.Size {
		t.Fatalf("%+v %v", back, err)
	}
	if Classify(pushScript(enc)) != ClaimPiece {
		t.Fatal("a piece is not classified as one")
	}
	big := bytes.Repeat([]byte{7}, 2*MaxPiece+5)
	if Pieces(uint64(len(big))) != 3 || Pieces(MaxPiece) != 1 || Pieces(MaxPiece+1) != 2 || Pieces(1) != 1 {
		t.Fatal("pieces")
	}
	s.Size = uint64(len(big))
	st, _ = NewState(s, nil)
	cut := Cut(st, s.Owner, big)
	if len(cut) != 3 || len(cut[0].Bytes) != MaxPiece || len(cut[2].Bytes) != 5 {
		t.Fatalf("%d pieces", len(cut))
	}
	for _, p := range cut {
		if _, err := p.Encode(); err != nil {
			t.Fatal(err)
		}
	}
	for what, c := range map[string]struct {
		change func(p *Piece)
		label  string
	}{
		"a short middle piece":     {func(p *Piece) { p.Bytes = p.Bytes[:10] }, "piece"},
		"an index past the object": {func(p *Piece) { p.Index = 3 }, "piece"},
		"another genesis key":      {func(p *Piece) { p.Genesis = key33(5) }, "id"},
		"another anchor":           {func(p *Piece) { p.AnchorVout++ }, "id"},
		"the anyone key as writer": {func(p *Piece) { p.Writer = AnyoneKey }, "key"},
		"no bytes":                 {func(p *Piece) { p.Bytes = nil }, "range"},
		"an object over the bound": {func(p *Piece) { p.Size = MaxSetSize + 1 }, "range"},
		"an index over the bound":  {func(p *Piece) { p.Index = MaxSetSize / MaxPiece }, "range"},
	} {
		bad := *cut[0]
		c.change(&bad)
		if _, err := bad.Encode(); Reason(err) != c.label {
			t.Errorf("%s: %v", what, err)
		}
	}
	// An origin's leaves object has its own bound.
	o, own := origin(t)
	ost, _ := NewState(nil, o)
	op := Cut(ost, o.Owner, own)[0]
	if back, err := DecodePiece(mustEncode(t, op)); err != nil || back.Chain != ChainOrigin {
		t.Fatalf("%v", err)
	}
	op.Size = MaxOriginSize + 1
	if _, err := op.Encode(); Reason(err) != "piece" {
		t.Fatalf("%v", err)
	}
}

func mustEncode(t *testing.T, p *Piece) []byte {
	t.Helper()
	b, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pushScript is <key> OP_CHECKSIG <payload> as a carrier's output starts.
func pushScript(payload []byte) []byte {
	k, err := LockingKey(ChainRecordSet.Derivation(KeyIDLeaves), key33(3))
	if err != nil {
		panic(err)
	}
	return pushdrop.Script(k, [][]byte{payload}, bytes.Repeat([]byte{0x30}, 8))
}
