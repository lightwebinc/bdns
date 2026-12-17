// Package zonetest builds bdns's transactions for tests: real keys, real
// signatures, each mined transaction in a block of its own against a stub
// header source. Nothing here is for real use.
package zonetest

import (
	"bytes"
	"context"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/indverify"
	"github.com/lightwebinc/bdns/zonerec"
)

// Chain is a stub header source: each transaction mined in a block of its
// own beside a fixed sibling, as bcommon's testchain does.
type Chain struct {
	height uint32
	roots  map[uint32]chainhash.Hash
}

func newChain(height uint32) *Chain {
	return &Chain{height: height, roots: map[uint32]chainhash.Hash{}}
}

// IsValidRootForHeight implements chaintracker.ChainTracker.
func (c *Chain) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, h uint32) (bool, error) {
	r, ok := c.roots[h]
	return ok && r == *root, nil
}

// CurrentHeight implements chaintracker.ChainTracker.
func (c *Chain) CurrentHeight(context.Context) (uint32, error) { return c.height, nil }

// Mine gives tx a proof in a block of its own at the next height.
func (c *Chain) Mine(tx *transaction.Transaction) {
	c.height++
	txid := tx.TxID()
	sibling := chainhash.Hash(bytes.Repeat([]byte{0x33}, 32))
	isTxid := true
	tx.MerklePath = transaction.NewMerklePath(c.height, [][]*transaction.PathElement{{
		{Offset: 0, Hash: &sibling},
		{Offset: 1, Hash: txid, Txid: &isTxid},
	}})
	root, err := tx.MerklePath.ComputeRoot(txid)
	if err != nil {
		panic(err)
	}
	c.roots[c.height] = *root
}

// Forget drops a block's root, so a proof in it no longer verifies.
func (c *Chain) Forget(height uint32) { delete(c.roots, height) }

// Party is a key and its wallet.
type Party struct {
	W  wallet.Interface
	ID []byte
}

// NewParty is the key of the scalar b repeated.
func NewParty(t testing.TB, b byte) Party {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	return Party{W: w, ID: k.PubKey().Compressed()}
}

// Lock is d's PushDrop of fields under p's key.
func Lock(t testing.TB, p Party, d pushdrop.Derivation, fields [][]byte, sign bool) *script.Script {
	t.Helper()
	s, err := d.Lock(context.Background(), p.W, "bdns.test", fields, sign)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Spend is an input spending parent's output vout, with parent linked so a
// BEEF of the spender carries it.
func Spend(parent *transaction.Transaction, vout uint32) *transaction.TransactionInput {
	return &transaction.TransactionInput{SourceTXID: parent.TxID(), SourceTxOutIndex: vout, SourceTransaction: parent,
		SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScript: &script.Script{}}
}

// Rig is one chain: its owner, a second key, the owner's chain tree and
// the identifier its first output gives.
type Rig struct {
	T            testing.TB
	C            *Chain
	Kind         zonerec.Chain
	Owner, Other Party
	Tree         *transaction.Transaction
	Zone         [32]byte
	coins        byte
}

// NewRig is a chain of kind whose chain tree, of two outputs, is mined.
func NewRig(t testing.TB, kind zonerec.Chain) *Rig { return NewRigAt(t, kind, 900_000) }

// NewRigAt is NewRig on a chain whose tip is at height before anything is
// mined: a low height is a regtest or development chain's.
func NewRigAt(t testing.TB, kind zonerec.Chain, height uint32) *Rig {
	r := &Rig{T: t, C: newChain(height), Kind: kind, Owner: NewParty(t, 7), Other: NewParty(t, 5)}
	r.Tree = transaction.NewTransaction()
	r.Tree.AddInput(r.Coin())
	for i := 0; i < 2; i++ {
		r.Tree.AddOutput(&transaction.TransactionOutput{Satoshis: 1,
			LockingScript: Lock(t, r.Owner, kind.Derivation(zonerec.KeyIDChain), [][]byte{zonerec.TagFunding}, false)})
	}
	r.C.Mine(r.Tree)
	r.Zone = r.id(0)
	return r
}

func (r *Rig) id(vout uint32) [32]byte {
	if r.Kind == zonerec.ChainOrigin {
		return zonerec.OriginID(r.Owner.ID, [32]byte(*r.Tree.TxID()), vout)
	}
	return zonerec.RecordSetID(r.Owner.ID, [32]byte(*r.Tree.TxID()), vout)
}

// Coin is an input spending a mined transaction of one output that pays a
// fee: an unmined token's BEEF carries what every input spends.
func (r *Rig) Coin() *transaction.TransactionInput {
	r.coins++
	src := transaction.NewTransaction()
	id := chainhash.Hash(bytes.Repeat([]byte{r.coins}, 32))
	src.AddInput(&transaction.TransactionInput{SourceTXID: &id, SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScript: &script.Script{}})
	src.AddOutput(&transaction.TransactionOutput{Satoshis: 1000, LockingScript: script.NewFromBytes([]byte{script.OpTRUE})})
	r.C.Mine(src)
	return Spend(src, 0)
}

// A is a leaf of one address record at name.
func A(name zonerec.Name, last byte) *zonerec.Leaf {
	return &zonerec.Leaf{Name: name, Type: zonerec.TypeA, TTL: 300, Data: []zonerec.Data{{zonerec.Raw([]byte{192, 0, 2, last})}}}
}

// Leaves are a small zone: the apex, mail and www, in key order.
func Leaves(last byte) []*zonerec.Leaf {
	l := []*zonerec.Leaf{A(nil, last), A(zonerec.Name{"mail"}, last), A(zonerec.Name{"www"}, last),
		{Name: zonerec.Name{"www"}, Type: zonerec.TypeAAAA, TTL: 300, Data: []zonerec.Data{{zonerec.Raw(append(make([]byte, 15), last))}}}}
	zonerec.SortLeaves(l)
	return l
}

// State is the rig's chain at seq with leaves, owned by owner, and its
// leaves object. Its lapse time is lapse.
func (r *Rig) State(seq uint64, owner Party, leaves []*zonerec.Leaf, lapse uint64, change ...func(*zonerec.RecordSet, *zonerec.Origin)) (*zonerec.State, []byte) {
	r.T.Helper()
	var set *zonerec.RecordSet
	var origin *zonerec.Origin
	var object []byte
	var err error
	if r.Kind == zonerec.ChainOrigin {
		origin = &zonerec.Origin{ID: r.Zone, Seq: seq, Genesis: r.Owner.ID, Owner: owner.ID, AnchorTxid: [32]byte(*r.Tree.TxID()),
			Base: [32]byte{1}, Secret: [32]byte{2}, Serial: uint32(seq) + 1, Lapse: lapse} //nolint:gosec // a small seq
		object, err = origin.Commit(leaves)
	} else {
		set = &zonerec.RecordSet{ID: r.Zone, Seq: seq, Genesis: r.Owner.ID, Owner: owner.ID, AnchorTxid: [32]byte(*r.Tree.TxID()), Lapse: lapse}
		object, err = set.Commit(leaves)
	}
	if err != nil {
		r.T.Fatal(err)
	}
	for _, f := range change {
		f(set, origin)
	}
	st, err := zonerec.NewState(set, origin)
	if err != nil {
		r.T.Fatal(err)
	}
	return st, object
}

// Token mints st's token spending parent's output vout, signed by signer,
// who also unlocks that output (the owner before, or at seq 0 the genesis
// key's chain output): the transaction and its BEEF, mined (the token and
// its parent) or unmined (the token and what its inputs spend).
func (r *Rig) Token(st *zonerec.State, parent *transaction.Transaction, vout uint32, signer Party, mined bool) (*transaction.Transaction, []byte) {
	r.T.Helper()
	ctx := context.Background()
	lock, err := zonerec.TokenLock(ctx, signer.W, "bdns.test", st, transaction.Outpoint{Txid: *parent.TxID(), Index: vout})
	if err != nil {
		r.T.Fatal(err)
	}
	keyID := zonerec.KeyIDState
	if st.Seq() == 0 {
		keyID = zonerec.KeyIDChain
	}
	return r.build(lock, 1, parent, vout, mined, r.Kind.Derivation(keyID).Unlocker(ctx, signer.W, "bdns.test"))
}

// TokenWith is Token for an output script and value of the caller's, its
// inputs left unsigned.
func (r *Rig) TokenWith(lock *script.Script, sats uint64, parent *transaction.Transaction, vout uint32, mined bool) (*transaction.Transaction, []byte) {
	r.T.Helper()
	return r.build(lock, sats, parent, vout, mined, nil)
}

func (r *Rig) build(lock *script.Script, sats uint64, parent *transaction.Transaction, vout uint32, mined bool,
	unlock transaction.UnlockingScriptTemplate) (*transaction.Transaction, []byte) {
	r.T.Helper()
	tx := transaction.NewTransaction()
	in := Spend(parent, vout)
	in.UnlockingScriptTemplate = unlock
	tx.AddInput(in)
	tx.AddInput(r.Coin())
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: lock})
	if err := tx.Sign(); err != nil {
		r.T.Fatal(err)
	}
	if mined {
		return tx, r.Mine(tx, parent)
	}
	return tx, BEEF(r.T, tx)
}

// BEEF is tx's BEEF with what its inputs link.
func BEEF(t testing.TB, tx *transaction.Transaction) []byte {
	t.Helper()
	beef, err := tx.BEEF()
	if err != nil {
		t.Fatal(err)
	}
	return beef
}

// Mine mines a token and returns its mined BEEF with parent.
func (r *Rig) Mine(tx, parent *transaction.Transaction) []byte {
	r.T.Helper()
	r.C.Mine(tx)
	beef, err := chaintoken.TokenBEEF(tx, parent)
	if err != nil {
		r.T.Fatal(err)
	}
	return beef
}

// Submission is one transaction and the BEEF it is submitted in.
type Submission struct {
	Tx   *transaction.Transaction
	BEEF []byte
}

// PieceParams are the carrier parameters of a chain's leaves pieces.
func PieceParams(kind zonerec.Chain) carrier.Params {
	return carrier.Params{Derivation: kind.Derivation(zonerec.KeyIDLeaves), FundingTag: zonerec.TagFunding,
		ValidatePayload: func(p []byte) error { _, err := zonerec.DecodePiece(p); return err }}
}

// Pieces mints the carriers of st's leaves object, written by writer and
// funded by a mined tree of its own.
func (r *Rig) Pieces(st *zonerec.State, object []byte, writer Party) []Submission {
	r.T.Helper()
	return r.Carriers(zonerec.Cut(st, writer.ID, object), writer)
}

// Carriers mints one carrier for each piece, signed by writer.
func (r *Rig) Carriers(pieces []*zonerec.Piece, writer Party) []Submission {
	r.T.Helper()
	recs := make([][]byte, len(pieces))
	for i, p := range pieces {
		rec, err := p.Encode()
		if err != nil {
			r.T.Fatal(err)
		}
		recs[i] = rec
	}
	return r.Mint(PieceParams(r.Kind), recs, writer)
}

// RecordParams are the carrier parameters of attached records (keyID
// zonerec.KeyIDAttach) or host records (zonerec.KeyIDHost).
func RecordParams(keyID string) carrier.Params {
	validate := func(p []byte) error { _, err := zonerec.DecodeAttached(p); return err }
	if keyID == zonerec.KeyIDHost {
		validate = func(p []byte) error { _, err := zonerec.DecodeHost(p); return err }
	}
	return carrier.Params{Derivation: zonerec.MemberDerivation(keyID), FundingTag: zonerec.TagFunding, ValidatePayload: validate}
}

// Record mints one carrier of an attached record, or of a host record,
// signed by writer and funded by a mined tree of its own.
func (r *Rig) Record(rec any, writer Party) Submission {
	r.T.Helper()
	var raw []byte
	var err error
	keyID := zonerec.KeyIDAttach
	switch x := rec.(type) {
	case *zonerec.Attached:
		raw, err = x.Encode()
	case *zonerec.Host:
		raw, err = x.Encode()
		keyID = zonerec.KeyIDHost
	default:
		r.T.Fatalf("not a record: %T", rec)
	}
	if err != nil {
		r.T.Fatal(err)
	}
	return r.Mint(RecordParams(keyID), [][]byte{raw}, writer)[0]
}

// Mint mints one carrier of params for each record, signed by writer and
// funded by one mined tree of its own.
func (r *Rig) Mint(params carrier.Params, recs [][]byte, writer Party) []Submission {
	r.T.Helper()
	ctx := context.Background()
	fl, err := carrier.FundingLock(ctx, writer.W, "bdns.test", params)
	if err != nil {
		r.T.Fatal(err)
	}
	tree := transaction.NewTransaction()
	tree.AddInput(r.Coin())
	for range recs {
		tree.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fl})
	}
	r.C.Mine(tree)
	var out []Submission
	for i, rec := range recs {
		tx, err := carrier.Mint(ctx, writer.W, "bdns.test", params, rec, tree, uint32(i)) //nolint:gosec // a small count
		if err != nil {
			r.T.Fatal(err)
		}
		out = append(out, Submission{Tx: tx, BEEF: BEEF(r.T, tx)})
	}
	return out
}

// Ind is a leaf as the independent verifier reads it.
func Ind(l *zonerec.Leaf) *indverify.Leaf {
	out := &indverify.Leaf{Name: l.Name, Type: l.Type, TTL: l.TTL, Scope: l.Scope}
	for _, d := range l.Data {
		var parts []indverify.Part
		for _, p := range d {
			parts = append(parts, indverify.Part{IsName: p.IsName, Absolute: p.Absolute, Name: p.Name, Bytes: p.Bytes})
		}
		out.Data = append(out.Data, parts)
	}
	return out
}

func indPresence(p *zonerec.Presence) *indverify.Presence {
	if p == nil {
		return nil
	}
	return &indverify.Presence{Leaf: Ind(p.Leaf), Index: p.Index, Path: p.Path}
}

// IndProof is a proof as the independent verifier reads it.
func IndProof(p *zonerec.Proof) *indverify.Proof {
	out := &indverify.Proof{Whole: p.Whole, Name: p.Name, Type: p.Type, Scope: p.Scope,
		Before: indPresence(p.Before), After: indPresence(p.After)}
	for _, x := range p.Present {
		out.Present = append(out.Present, indPresence(x))
	}
	return out
}
