package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// A host that lacks earlier states of a chain refuses the latest as
// orphan (spec section 12.2, rule 12). Before the latest state is sent to
// such a host, it is brought level: the host is asked what it holds (the
// state question), and every state after that is sent in its mined form,
// oldest first, each after its leaves pieces.
//
// The home keeps only the latest two tokens. An earlier token is read
// from the chain view by walking back from the earliest one kept: each
// token spends the one before it (rule 6), and each step is held to the
// chain (the state at one seq less, of the same chain, that the next
// follows). Its proof is the chain view's, checked against the headers.
//
// The pieces of a state come, in order, from the carriers the home keeps
// (the latest two states), from another configured host that holds the
// state (the same carriers, so no conflict and no cost). Failing those
// the token is sent alone, since the host may hold the object from an
// earlier state; with confirm -repiece, a token the host refuses then has
// its pieces minted again from the object under objects/, each spending a
// new leaves output, kept under pieces/ so no later run mints them again.

// maxLevel bounds how many states one host is sent to bring it level.
const maxLevel = 1000

// levelOne is one earlier state sent to bring a host level.
type levelOne struct {
	seq    uint64
	pieces [][]byte
	// from says where the pieces came from.
	from string
}

// pastTx is the chain's token at seq, read from what the home keeps or
// walked back through the chain view, and proven unless it is the latest
// state and unmined.
func (h *home) pastTx(ctx context.Context, id string, c *Chain, seq uint64) (*transaction.Transaction, error) {
	if seq > c.Tip.Seq {
		return nil, fmt.Errorf("seq %d is after the latest state, seq %d", seq, c.Tip.Seq)
	}
	if h.past == nil {
		h.past = map[string]map[uint64]*transaction.Transaction{}
	}
	m := h.past[id]
	// Read again from the tip when the chain moved since: what is kept is
	// walked back from the tip and must reach it.
	if t := m[c.Tip.Seq]; t == nil || t.TxID().String() != c.Tip.Txid {
		m = nil
	}
	if m == nil {
		m = map[uint64]*transaction.Transaction{}
		tx, err := c.Tip.tx()
		if err != nil {
			return nil, err
		}
		m[c.Tip.Seq] = tx
		if p := c.Prev; p != nil && p.Seq+1 == c.Tip.Seq {
			if tx, err = p.tx(); err != nil {
				return nil, err
			}
			m[p.Seq] = tx
		}
		h.past[id] = m
	}
	if m[seq] == nil {
		zone, _ := parseID(id)
		lo := c.Tip.Seq
		for lo > 0 && m[lo-1] != nil {
			lo--
		}
		if lo-seq > maxLevel {
			return nil, fmt.Errorf("seq %d is %d states before the earliest the home keeps: at most %d are read back", seq, lo-seq, maxLevel)
		}
		for lo > seq {
			if m[lo] == nil {
				return nil, fmt.Errorf("the token at seq %d is not read", lo)
			}
			parent, err := h.parentToken(ctx, zone, m[lo], lo)
			if err != nil {
				return nil, err
			}
			lo--
			m[lo] = parent
		}
	}
	tx := m[seq]
	if tx.MerklePath == nil && seq < c.Tip.Seq {
		mp, _, err := h.proof(ctx, tx.TxID().String())
		if err != nil {
			return nil, err
		}
		if mp == nil {
			return nil, fmt.Errorf("the token at seq %d (%s) has no proof in the chain view: it is not mined", seq, tx.TxID())
		}
		tx.MerklePath = mp
	}
	return tx, nil
}

// parentToken is the token that child, the state at seq, spends: read
// from the chain view, held to its txid, and to the chain.
func (h *home) parentToken(ctx context.Context, zone [32]byte, child *transaction.Transaction, seq uint64) (*transaction.Transaction, error) {
	if seq == 0 {
		return nil, errors.New("the first state spends no token")
	}
	if child == nil {
		return nil, fmt.Errorf("the token at seq %d is not read", seq)
	}
	cst, _, err := zonerec.ReadState(child)
	if err != nil {
		return nil, verifyf("token %s does not read as a state (%s): %v", child.TxID(), zonerec.Reason(err), err)
	}
	var errs []error
	for _, in := range child.Inputs {
		if in.SourceTXID == nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		raw, err := h.view.Chain.TxRaw(cctx, in.SourceTXID.String())
		cancel()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		tx, err := transaction.NewTransactionFromBytes(raw)
		if err != nil || *tx.TxID() != *in.SourceTXID {
			return nil, verifyf("the chain view's transaction %s is not that transaction", in.SourceTXID)
		}
		st, vout, err := zonerec.ReadState(tx)
		if err != nil || uint32(vout) != in.SourceTxOutIndex || st.ID() != zone || st.Seq()+1 != seq { //nolint:gosec // an output index
			continue // a fee input
		}
		if err := cst.Follows(st); err != nil {
			return nil, verifyf("the state at seq %d (token %s) does not follow the token it spends, %s (%s): %v", seq, child.TxID(), tx.TxID(), zonerec.Reason(err), err)
		}
		return tx, nil
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("the token before seq %d, from the chain view: %w", seq, errors.Join(errs...))
	}
	return nil, verifyf("token %s (seq %d) spends no state at seq %d of its chain", child.TxID(), seq, seq-1)
}

// anchorTx is the transaction a chain's first token spends, proven.
func (h *home) anchorTx(ctx context.Context, c *Chain) (*transaction.Transaction, error) {
	for _, s := range h.st.Splits {
		if s.Txid == c.Anchor && s.BumpHex != "" {
			return s.tx()
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := h.view.Chain.TxRaw(cctx, c.Anchor)
	if err != nil {
		return nil, fmt.Errorf("the chain's anchor %s, from the chain view: %w", c.Anchor, err)
	}
	tx, err := transaction.NewTransactionFromBytes(raw)
	if err != nil || tx.TxID().String() != c.Anchor {
		return nil, verifyf("the chain view's transaction %s is not that transaction", c.Anchor)
	}
	mp, _, err := h.proof(ctx, c.Anchor)
	if err != nil {
		return nil, err
	}
	if mp == nil {
		return nil, fmt.Errorf("the chain's anchor %s has no proof in the chain view", c.Anchor)
	}
	tx.MerklePath = mp
	return tx, nil
}

// minedAt is the mined form of the state at seq: its token and the
// transaction it spends, each proven.
func (h *home) minedAt(ctx context.Context, id string, c *Chain, seq uint64) (*transaction.Transaction, []byte, error) {
	tx, err := h.pastTx(ctx, id, c, seq)
	if err != nil {
		return nil, nil, err
	}
	var parent *transaction.Transaction
	if seq == 0 {
		parent, err = h.anchorTx(ctx, c)
	} else {
		parent, err = h.pastTx(ctx, id, c, seq-1)
	}
	if err != nil {
		return nil, nil, err
	}
	beef, err := chaintoken.TokenBEEF(tx, parent)
	if err != nil {
		return nil, nil, err
	}
	if len(beef) > zonerec.MaxTokenBEEF {
		return nil, nil, fmt.Errorf("the mined form of seq %d is %d bytes, over the %d a host admits", seq, len(beef), zonerec.MaxTokenBEEF)
	}
	return tx, beef, nil
}

// heldAt reads what a host holds of a chain: the seq of the first state
// it lacks, measured against this home's chain. A host that holds a
// different token at its latest seq (one this home dropped) is sent this
// home's, mined, at that seq: a mined token is admitted over an unmined
// one (rule 13).
func (h *home) heldAt(ctx context.Context, host, id string, c *Chain) (uint64, error) {
	var ans module.StateAnswer
	ok, err := chainread.Freeform(ctx, host, module.Query{Kind: module.KindState, Zone: id}, &ans)
	if err != nil {
		return 0, fmt.Errorf("asking what it holds: %w", err)
	}
	if !ok {
		return 0, nil
	}
	if ans.Seq >= c.Tip.Seq {
		return c.Tip.Seq, nil
	}
	tx, err := h.pastTx(ctx, id, c, ans.Seq)
	if err != nil {
		return 0, err
	}
	if txid, _, _ := strings.Cut(ans.Token, "."); txid != tx.TxID().String() {
		return ans.Seq, nil
	}
	return ans.Seq + 1, nil
}

// level brings one host level with the chain up to the state before the
// latest, and reports what it sent. A host that took the state before the
// latest is not asked.
func (h *home) level(ctx context.Context, host, id string, c *Chain) ([]*levelOne, error) {
	t := c.Tip
	if t.Seq == 0 || (c.Prev != nil && (contains(c.Prev.Seen, host) || contains(c.Prev.Taken, host))) {
		return nil, nil
	}
	start, err := h.heldAt(ctx, host, id, c)
	if err != nil || start >= t.Seq {
		return nil, err
	}
	if t.Seq-start > maxLevel {
		return nil, fmt.Errorf("it lacks %d states, from seq %d: at most %d are sent in one run", t.Seq-start, start, maxLevel)
	}
	zone, _ := parseID(id)
	topic := zonerec.Topic(zone)
	// The objects the host holds the pieces of: that of the state it
	// holds last, and of each state sent here.
	objects := map[[32]byte]uint64{}
	note := func(st *zonerec.State) { objects[st.Data()] = st.Size() }
	if start > 0 {
		tx, err := h.pastTx(ctx, id, c, start-1)
		if err != nil {
			return nil, err
		}
		if st, _, err := zonerec.ReadState(tx); err == nil {
			note(st)
		}
	}
	var sent []*levelOne
	for seq := start; seq < t.Seq; seq++ {
		tx, beef, err := h.minedAt(ctx, id, c, seq)
		if err != nil {
			return sent, fmt.Errorf("seq %d: %w", seq, err)
		}
		st, _, err := zonerec.ReadState(tx)
		if err != nil {
			return sent, verifyf("seq %d: token %s does not read as a state: %v", seq, tx.TxID(), err)
		}
		one := &levelOne{seq: seq}
		if size, ok := objects[st.Data()]; !ok || size != st.Size() {
			if one.pieces, one.from, err = h.piecesOf(ctx, host, id, c, st); err != nil {
				return sent, fmt.Errorf("seq %d: %w", seq, err)
			}
		}
		for i, raw := range one.pieces {
			if _, err := submit(ctx, host, topic, raw); err != nil && !strings.Contains(err.Error(), "refused, held") {
				return sent, fmt.Errorf("seq %d: leaves piece %d of %d: %w", seq, i+1, len(one.pieces), err)
			}
		}
		held, err := submit(ctx, host, topic, beef)
		if err != nil && one.pieces == nil && one.from != "" && h.repiece {
			// The token went alone, in case the host holds the object from
			// an earlier state; refused, its pieces are minted again (once:
			// kept under pieces/ for the next run) and it goes once more.
			if one.pieces, err = h.repieceOf(ctx, c, st); err != nil {
				return sent, fmt.Errorf("seq %d: %w", seq, err)
			}
			one.from = ""
			for i, raw := range one.pieces {
				if _, err := submit(ctx, host, topic, raw); err != nil && !strings.Contains(err.Error(), "refused, held") {
					return sent, fmt.Errorf("seq %d: leaves piece %d of %d, minted again: %w", seq, i+1, len(one.pieces), err)
				}
			}
			held, err = submit(ctx, host, topic, beef)
		}
		if err != nil {
			if one.pieces == nil && one.from != "" {
				err = fmt.Errorf("%w (%s)", err, one.from)
			}
			return sent, fmt.Errorf("seq %d: token %s: %w", seq, tx.TxID(), err)
		}
		if held {
			seen, err := chainread.ReadLog(ctx, host, zone, seq, 1)
			if err != nil || len(seen) != 1 || *seen[0].Tx.TxID() != *tx.TxID() {
				return sent, fmt.Errorf("seq %d: token %s: it admitted nothing and does not answer the token", seq, tx.TxID())
			}
		}
		note(st)
		sent = append(sent, one)
	}
	return sent, nil
}

// piecesOf are the carriers of a state's leaves pieces for one host: the
// home's own (a latest state's, or ones minted again on an earlier run),
// or another host's. None found is not
// an error, since the host may hold the object from an earlier state: the
// text then says why there are none, for the host's refusal.
func (h *home) piecesOf(ctx context.Context, host, id string, c *Chain, st *zonerec.State) ([][]byte, string, error) {
	for _, t := range []*Token{c.Tip, c.Prev} {
		if t == nil || t.Seq != st.Seq() {
			continue
		}
		if len(t.Pieces) == 0 {
			return nil, "", nil // an earlier state brought the object
		}
		var out [][]byte
		for _, p := range t.Pieces {
			raw, err := os.ReadFile(h.piecePath(p))
			if err != nil {
				out = nil
				break
			}
			out = append(out, raw)
		}
		if out != nil {
			return out, "the home's", nil
		}
	}
	data := st.Data()
	if out, ok := h.keptPieces(c.Repieced[hex.EncodeToString(data[:])]); ok {
		return out, "the home's, minted again before", nil
	}
	zone, _ := parseID(id)
	seq := st.Seq()
	for _, other := range h.cfg.Hosts {
		if other == host {
			continue
		}
		outs, err := chainread.Outputs(ctx, other, module.Query{Kind: module.KindLeaves, Zone: id, Seq: &seq})
		if err != nil || len(outs) == 0 {
			continue
		}
		if out, ok := peerPieces(zone, st, outs); ok {
			return out, "host " + other + "'s", nil
		}
	}
	return nil, "its leaves pieces are not kept here and no other host gave them: if the host lacks them, bdns confirm -repiece mints them again from objects/, one leaves output each", nil
}

// keptPieces reads carriers kept under pieces/, all or none.
func (h *home) keptPieces(ids []string) ([][]byte, bool) {
	if len(ids) == 0 {
		return nil, false
	}
	var out [][]byte
	for _, p := range ids {
		raw, err := os.ReadFile(h.piecePath(p))
		if err != nil {
			return nil, false
		}
		out = append(out, raw)
	}
	return out, true
}

// peerPieces are another host's carriers of a state's pieces, held to the
// state (each piece's chain, data, size and index, and the object they
// join to) and each rebuilt in the shape a host admits: the carrier and
// its funding tree with the tree's minimal path.
func peerPieces(zone [32]byte, st *zonerec.State, outs []lookup.Output) ([][]byte, bool) {
	if uint64(len(outs)) != zonerec.Pieces(st.Size()) {
		return nil, false
	}
	var object []byte
	var raws [][]byte
	for i, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil || int(o.OutputIndex) >= len(tx.Outputs) || tx.Outputs[o.OutputIndex].LockingScript == nil || len(tx.Inputs) != 1 {
			return nil, false
		}
		rec, ok := pushdrop.FirstPush(*tx.Outputs[o.OutputIndex].LockingScript)
		if !ok {
			return nil, false
		}
		p, err := zonerec.DecodePiece(rec)
		if err != nil || p.Zone != zone || p.Data != st.Data() || p.Size != st.Size() || p.Index != uint64(i) { //nolint:gosec // a slice index
			return nil, false
		}
		object = append(object, p.Bytes...)
		tree := tx.Inputs[0].SourceTransaction
		if tree == nil || tree.MerklePath == nil {
			return nil, false
		}
		if tree.MerklePath, err = chaintoken.Minimal(tree.MerklePath, *tree.TxID()); err != nil {
			return nil, false
		}
		raw, err := tx.BEEF()
		if err != nil || len(raw) > zonerec.MaxPieceBEEF {
			return nil, false
		}
		raws = append(raws, raw)
	}
	if sum := sha256.Sum256(object); sum != st.Data() || uint64(len(object)) != st.Size() {
		return nil, false
	}
	return raws, true
}

// repieceOf mints a state's pieces again from the object under objects/,
// each on a carrier that spends a new leaves output. The carriers are
// written under pieces/ and recorded with the outputs they spend before
// anything is sent, so a later run sends the same carriers again and
// spends nothing more.
func (h *home) repieceOf(ctx context.Context, c *Chain, st *zonerec.State) ([][]byte, error) {
	kind := c.kind()
	data := st.Data()
	object, err := os.ReadFile(h.objectPath(hex.EncodeToString(data[:])))
	if err != nil {
		return nil, fmt.Errorf("its leaves object is not kept here, so its pieces cannot be minted again: %w", err)
	}
	if sum := sha256.Sum256(object); sum != data || uint64(len(object)) != st.Size() {
		return nil, fmt.Errorf("objects/%s is not the object the state commits to", hex.EncodeToString(data[:]))
	}
	ps := zonerec.Cut(st, h.genesis(), object)
	refs, err := h.peek(ctx, leavesLot(kind), len(ps))
	if err != nil {
		return nil, err
	}
	var out [][]byte
	var ids []string
	for i, p := range ps {
		rec, err := p.Encode()
		if err != nil {
			return nil, err
		}
		tree, err := refs[i].split.tx()
		if err != nil {
			return nil, err
		}
		tx, err := carrier.Mint(ctx, h.pub, Originator, pieceParams(kind), rec, tree, refs[i].vout)
		if err != nil {
			return nil, fmt.Errorf("a leaves piece: %w", err)
		}
		raw, err := tx.BEEF()
		if err != nil {
			return nil, err
		}
		if err := h.writeBlob(h.piecePath(tx.TxID().String()), raw); err != nil {
			return nil, err
		}
		out, ids = append(out, raw), append(ids, tx.TxID().String())
	}
	for _, r := range refs {
		use(r)
	}
	if c.Repieced == nil {
		c.Repieced = map[string][]string{}
	}
	c.Repieced[hex.EncodeToString(data[:])] = ids
	if err := h.save(); err != nil {
		return nil, err
	}
	return out, nil
}
