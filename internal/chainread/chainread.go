// Package chainread reads a bdns chain from an overlay host and believes
// nothing the host says: every token is decoded and held to the chain's
// rules from seq 0, and every leaves object to the state that commits to
// it. The command's reads and the renderer both use it.
package chainread

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// VerifyError is what a host answered that does not verify.
type VerifyError struct{ err error }

func (e *VerifyError) Error() string { return e.err.Error() }
func (e *VerifyError) Unwrap() error { return e.err }

func verifyf(format string, args ...any) error {
	return &VerifyError{err: fmt.Errorf(format, args...)}
}

// CheckError is a state whose leaves object is its own (check C1 holds)
// and fails one of checks C2 to C7: the chain goes on through it, and it
// is not rendered (spec section 12.2).
type CheckError struct {
	Seq uint64
	// Number is the check, "C2" to "C7"; Label its label.
	Number, Label string
	err           error
}

func (e *CheckError) Error() string {
	return fmt.Sprintf("the state at seq %d fails check %s (%s): %v", e.Seq, e.Number, e.Label, e.err)
}
func (e *CheckError) Unwrap() error { return e.err }

// CheckNumber is the check of spec section 8 a label is refused by.
func CheckNumber(label string) string {
	switch label {
	case "scope":
		return "C2"
	case "renderer-type":
		return "C3"
	case "cname":
		return "C4"
	case "cut":
		return "C5"
	case "no-name":
		return "C6"
	case "member-rule":
		return "C7"
	}
	return "C1"
}

// NoLookupError is a host that does not answer the lookup service: it
// answers /lookup with 404 or 405, as an overlay-bridge facade does (it
// takes submissions and answers no lookup).
type NoLookupError struct {
	Host   string
	Status int
}

func (e *NoLookupError) Error() string {
	return fmt.Sprintf("%s answered status %d at /lookup: this host answers no %s lookup (an overlay-bridge facade, or an engine without the bdns module), so a read needs an overlay engine that runs %s", e.Host, e.Status, zonerec.LookupService, zonerec.LookupService)
}

// Ask puts a question to ls_bdns on one host and returns the raw answer.
func Ask(ctx context.Context, host string, q module.Query) (typ string, body []byte, err error) {
	raw, err := json.Marshal(lookup.Question{Service: zonerec.LookupService, Query: q})
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	results, err := (&hostset.Client{}).Do(ctx, host, func(h hostset.Host) (*http.Request, error) {
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(h.Base, "/")+"/lookup", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return "", nil, err
	}
	for _, r := range results {
		if r.Err != nil {
			continue
		}
		if r.Status == http.StatusNotFound || r.Status == http.StatusMethodNotAllowed {
			return "", nil, &NoLookupError{Host: host, Status: r.Status}
		}
		if r.Status != http.StatusOK {
			s := strings.TrimSpace(string(r.Body))
			if len(s) > 200 {
				s = s[:200] + "..."
			}
			return "", nil, fmt.Errorf("%s answered status %d: %s", host, r.Status, s)
		}
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(r.Body, &head); err != nil {
			return "", nil, fmt.Errorf("%s: the answer is not JSON: %w", host, err)
		}
		return head.Type, r.Body, nil
	}
	return "", nil, fmt.Errorf("%s did not answer", host)
}

// Outputs is an output-list answer.
func Outputs(ctx context.Context, host string, q module.Query) ([]lookup.Output, error) {
	typ, body, err := Ask(ctx, host, q)
	if err != nil {
		return nil, err
	}
	if typ != lookup.TypeOutputList {
		return nil, fmt.Errorf("%s answered a %q, not an output list", host, typ)
	}
	var a lookup.Answer
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	return a.Outputs, nil
}

// Freeform is a freeform answer's result, read into v; false for null.
func Freeform(ctx context.Context, host string, q module.Query, v any) (bool, error) {
	typ, body, err := Ask(ctx, host, q)
	if err != nil {
		return false, err
	}
	var a struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &a); err != nil || typ != "freeform" {
		return false, fmt.Errorf("%s answered a %q, not a freeform result", host, typ)
	}
	if len(a.Result) == 0 || string(a.Result) == "null" {
		return false, nil
	}
	return true, json.Unmarshal(a.Result, v)
}

// Seen is one state as a host answered it: its token, and whether the
// token's BEEF proves it.
type Seen struct {
	St     *zonerec.State
	Tx     *transaction.Transaction
	Vout   uint32
	Beef   []byte
	Mined  bool
	Height uint32
}

// Outpoint is the token's outpoint.
func (s *Seen) Outpoint() transaction.Outpoint {
	return transaction.Outpoint{Txid: *s.Tx.TxID(), Index: s.Vout}
}

// ReadLog asks for the states from seq, at most limit, and decodes each
// token. It verifies nothing.
func ReadLog(ctx context.Context, host string, zone [32]byte, from uint64, limit int) ([]*Seen, error) {
	outs, err := Outputs(ctx, host, module.Query{Kind: module.KindLog, Zone: hex.EncodeToString(zone[:]), From: from, Limit: limit})
	if err != nil {
		return nil, err
	}
	var out []*Seen
	for _, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil {
			return nil, verifyf("%s: a state's BEEF does not parse: %v", host, err)
		}
		st, vout, err := zonerec.ReadState(tx)
		if err != nil {
			return nil, verifyf("%s: a state's token does not read (%s): %v", host, zonerec.Reason(err), err)
		}
		if uint32(vout) != o.OutputIndex { //nolint:gosec // an output index
			return nil, verifyf("%s: the answer names output %d of %s, and its token is output %d", host, o.OutputIndex, tx.TxID(), vout)
		}
		out = append(out, &Seen{St: st, Tx: tx, Vout: o.OutputIndex, Beef: o.Beef})
	}
	return out, nil
}

// spends reports whether tx has an input that spends op.
func spends(tx *transaction.Transaction, op transaction.Outpoint) bool {
	for _, in := range tx.Inputs {
		if in.SourceTXID != nil && *in.SourceTXID == op.Txid && in.SourceTxOutIndex == op.Index {
			return true
		}
	}
	return false
}

// follows holds s to the chain's rules after prev (nil at seq 0): the
// chain's identifier, its place, continuity, the outpoint it spends, the
// lock, the signature, and its proof against the headers when it has one.
func follows(ctx context.Context, zone [32]byte, prev, s *Seen, headers chaintracker.ChainTracker, txRaw func(ctx context.Context, txid string) ([]byte, error)) error {
	st := s.St
	want := uint64(0)
	var before *zonerec.State
	spent := st.Anchor()
	if prev != nil {
		want, before, spent = prev.St.Seq()+1, prev.St, prev.Outpoint()
	}
	what := fmt.Sprintf("the state at seq %d (token %s)", want, s.Tx.TxID())
	switch {
	case st.ID() != zone:
		return verifyf("%s is of another chain", what)
	case st.Seq() != want:
		return verifyf("%s says seq %d", what, st.Seq())
	}
	if before != nil {
		if err := st.Follows(before); err != nil {
			return verifyf("%s does not follow the state before it (%s): %v", what, zonerec.Reason(err), err)
		}
	}
	if !spends(s.Tx, spent) {
		return verifyf("%s does not spend %s", what, spent.String())
	}
	// The anchor is a chain output of the genesis key: read from the
	// transaction that holds it. The first token's BEEF carries it while
	// the token is unmined; a host that took the token mined may keep the
	// proven token alone (a BEEF needs no ancestor of a proven
	// transaction), and the reader's own chain view is asked for it then,
	// held to the anchor's txid.
	if prev == nil {
		for _, in := range s.Tx.Inputs {
			if in.SourceTXID == nil || *in.SourceTXID != spent.Txid || in.SourceTxOutIndex != spent.Index {
				continue
			}
			src := in.SourceTransaction
			if src == nil {
				if txRaw == nil {
					return verifyf("%s: the host's BEEF does not carry the transaction of its anchor and no chain view is named to read it from, so its chain output cannot be checked", what)
				}
				raw, err := txRaw(ctx, spent.Txid.String())
				if err != nil {
					return fmt.Errorf("%s: the transaction of its anchor, from the chain view: %w", what, err)
				}
				t, err := transaction.NewTransactionFromBytes(raw)
				if err != nil || *t.TxID() != spent.Txid {
					return verifyf("%s: the chain view's transaction of its anchor is not %s", what, spent.Txid)
				}
				src = t
			}
			key, err := zonerec.LockingKey(st.Chain.Derivation(zonerec.KeyIDChain), st.Genesis())
			if err != nil || int(spent.Index) >= len(src.Outputs) || src.Outputs[spent.Index].LockingScript == nil ||
				!bytes.Equal(*src.Outputs[spent.Index].LockingScript, zonerec.FundingScript(key)) {
				return verifyf("%s does not spend a chain output of its genesis key", what)
			}
		}
	}
	key, err := zonerec.LockingKey(st.Chain.Derivation(zonerec.KeyIDState), st.Owner())
	if err != nil {
		return verifyf("%s: its owner's key: %v", what, err)
	}
	script := []byte(*s.Tx.Outputs[s.Vout].LockingScript)
	if len(script) < 34 || script[0] != 33 || !bytes.Equal(script[1:34], key.Compressed()) {
		return verifyf("%s is not locked to its owner's state key", what)
	}
	if !zonerec.SignedBy(s.Tx, int(s.Vout), st.Chain, st.Signer(before), spent) {
		return verifyf("%s is not signed by the key that may sign it", what)
	}
	if mp := s.Tx.MerklePath; mp != nil {
		ok, err := mp.Verify(ctx, s.Tx.TxID(), headers)
		if err != nil {
			return fmt.Errorf("%s: checking its proof against the headers: %w", what, err)
		}
		if !ok {
			return verifyf("%s carries a proof the headers do not hold", what)
		}
		s.Mined, s.Height = true, mp.BlockHeight
	}
	return nil
}

// proves reports whether child's BEEF carries a proof of the state before
// it that the headers hold, and its height.
func proves(ctx context.Context, child *transaction.Transaction, prev *Seen, headers chaintracker.ChainTracker) (uint32, bool) {
	op := prev.Outpoint()
	for _, in := range child.Inputs {
		if in.SourceTXID == nil || *in.SourceTXID != op.Txid || in.SourceTxOutIndex != op.Index {
			continue
		}
		if in.SourceTransaction == nil || in.SourceTransaction.MerklePath == nil {
			return 0, false
		}
		mp := in.SourceTransaction.MerklePath
		if ok, err := mp.Verify(ctx, &op.Txid, headers); err != nil || !ok {
			return 0, false
		}
		return mp.BlockHeight, true
	}
	return 0, false
}

// Reader reads one chain from one host.
type Reader struct {
	Host    string
	Zone    [32]byte
	Headers chaintracker.ChainTracker
	// Proof, when set, asks the reader's own chain view whether a token
	// mined: a host may hold a mined token in the form it first took.
	Proof func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error)
	// TxRaw, when set, reads a transaction from the reader's own chain
	// view: the anchor's, when the host's BEEF of the first token leaves
	// it out.
	TxRaw func(ctx context.Context, txid string) ([]byte, error)
	// Chain is the states read and verified, from seq 0.
	Chain []*Seen
	// objects are the leaves read, by state data.
	objects map[[32]byte]read
	// marks are the guard check's verdicts, by token: true for a state the
	// guard check or checks C2 to C7 marked (Guard).
	marks map[transaction.Outpoint]bool
}

// read is a leaves object read and held to its state: its leaves, and
// the check of C2 to C7 they fail, if one.
type read struct {
	leaves []*zonerec.Leaf
	check  *CheckError
}

// Extend reads the states from seq on and verifies each after the one
// before it. A state is mined when its own BEEF proves it, when the state
// after it carries its proof, or when the reader's chain view has one. It
// returns the first seq that is new, replaced or newly known mined: the
// chain's length when nothing changed.
func (r *Reader) Extend(ctx context.Context, from uint64) (int, error) {
	if from > uint64(len(r.Chain)) {
		from = uint64(len(r.Chain))
	}
	first := len(r.Chain)
	mark := func(i uint64) {
		if int(i) < first { //nolint:gosec // a slice index
			first = int(i) //nolint:gosec // a slice index
		}
	}
	for {
		page, err := ReadLog(ctx, r.Host, r.Zone, from, module.MaxAnswer)
		if err != nil {
			return first, err
		}
		for _, s := range page {
			var prev *Seen
			if from > 0 {
				prev = r.Chain[from-1]
			}
			if err := follows(ctx, r.Zone, prev, s, r.Headers, r.TxRaw); err != nil {
				return first, err
			}
			if prev != nil && !prev.Mined {
				if height, ok := proves(ctx, s.Tx, prev, r.Headers); ok {
					prev.Mined, prev.Height = true, height
					mark(from - 1)
				}
			}
			if from < uint64(len(r.Chain)) {
				old := r.Chain[from]
				if *old.Tx.TxID() == *s.Tx.TxID() {
					if s.Mined && !old.Mined {
						old.Mined, old.Height, old.Beef = true, s.Height, s.Beef
						mark(from)
					}
					from++
					continue
				}
				r.Chain = r.Chain[:from]
			}
			r.Chain = append(r.Chain, s)
			mark(from)
			from++
		}
		if len(page) < module.MaxAnswer {
			break
		}
	}
	// A host may hold a mined token in the unmined form it first took, and
	// the next state mined and alone, which proves nothing of it: the
	// chain view is asked once for each state still unmined, the latest
	// and any before it, and its proof held to the headers.
	if r.Proof != nil {
		for i, s := range r.Chain {
			if s.Mined {
				continue
			}
			txid := s.Tx.TxID()
			mp, height, err := r.Proof(ctx, txid.String())
			if err != nil || mp == nil {
				continue
			}
			if ok, err := mp.Verify(ctx, txid, r.Headers); err != nil || !ok {
				continue
			}
			s.Mined, s.Height = true, height
			mark(uint64(i)) //nolint:gosec // a slice index
		}
	}
	return first, nil
}

// Leaves reads a state's leaves object and holds it to the state: its
// pieces in order, each of this object, then checks C1 to C7. A state that
// fails one of C2 to C7 is a *CheckError; one that fails C1 a VerifyError.
func (r *Reader) Leaves(ctx context.Context, s *Seen) ([]*zonerec.Leaf, error) {
	l, check, err := r.Opened(ctx, s)
	switch {
	case err != nil:
		return nil, err
	case check != nil:
		return nil, check
	}
	return l, nil
}

// Opened is Leaves that also gives the leaves of a state that fails one of
// checks C2 to C7, with the *CheckError: what the chain holds at that
// state, which is not rendered. A state's object that is not its own (C1)
// is an error.
func (r *Reader) Opened(ctx context.Context, s *Seen) ([]*zonerec.Leaf, *CheckError, error) {
	key := s.St.Data()
	if o, ok := r.objects[key]; ok {
		if o.check != nil && o.check.Seq != s.St.Seq() {
			// Another state of the same object: the same verdict, its own seq.
			c := *o.check
			c.Seq = s.St.Seq()
			return o.leaves, &c, nil
		}
		return o.leaves, o.check, nil
	}
	seq := s.St.Seq()
	outs, err := Outputs(ctx, r.Host, module.Query{Kind: module.KindLeaves, Zone: hex.EncodeToString(r.Zone[:]), Seq: &seq})
	if err != nil {
		return nil, nil, err
	}
	what := fmt.Sprintf("the leaves of seq %d", seq)
	object, err := joinPieces(outs, r.Zone, s.St.Data(), s.St.Size(), what)
	if err != nil {
		return nil, nil, err
	}
	l, err := s.St.Check(object)
	var check *CheckError
	if f, ok := zonerec.Failed(err); ok {
		check = &CheckError{Seq: seq, Number: f.Number, Label: f.Label(), err: f.Err}
	} else if err != nil {
		label := zonerec.Reason(err)
		return nil, nil, verifyf("%s do not hold to the state, check C1 (%s): %v", what, label, err)
	}
	if r.objects == nil {
		r.objects = map[[32]byte]read{}
	}
	r.objects[key] = read{leaves: l, check: check}
	return l, check, nil
}

// joinPieces joins the pieces a host answered for one object of zone, of
// data and size, in index order. A piece that is not that piece of that
// object is a VerifyError. It does not hold the bytes to data: the state's
// own check does.
func joinPieces(outs []lookup.Output, zone, data [32]byte, size uint64, what string) ([]byte, error) {
	var object []byte
	for i, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil || int(o.OutputIndex) >= len(tx.Outputs) || tx.Outputs[o.OutputIndex].LockingScript == nil {
			return nil, verifyf("%s: piece %d does not parse", what, i)
		}
		rec, ok := pushdrop.FirstPush(*tx.Outputs[o.OutputIndex].LockingScript)
		if !ok {
			return nil, verifyf("%s: piece %d is not a record", what, i)
		}
		p, err := zonerec.DecodePiece(rec)
		if err != nil {
			return nil, verifyf("%s: piece %d (%s): %v", what, i, zonerec.Reason(err), err)
		}
		if p.Zone != zone || p.Data != data || p.Size != size || p.Index != uint64(i) { //nolint:gosec // a slice index
			return nil, verifyf("%s: piece %d is not that piece of the state's object", what, i)
		}
		object = append(object, p.Bytes...)
	}
	return object, nil
}

// Forget drops the leaves read for every object but those named: a reader
// that runs for long keeps only what it still answers from.
func (r *Reader) Forget(keep ...[32]byte) {
	kept := map[[32]byte]read{}
	for _, k := range keep {
		if o, ok := r.objects[k]; ok {
			kept[k] = o
		}
	}
	r.objects = kept
}
