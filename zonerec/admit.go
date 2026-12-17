package zonerec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/spv"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// The transaction refusals (docs/spec.md section 12), beside the record
// refusals. A transaction is refused for the first rule it breaks.
var (
	ErrShape       = errors.New("zonerec: transaction has the wrong shape")
	ErrBEEF        = chaintoken.ErrBEEF
	ErrZone        = errors.New("zonerec: record is not for this topic's chain")
	ErrLock        = errors.New("zonerec: output script is not the canonical one for its key")
	ErrTokenInput  = errors.New("zonerec: token does not spend its predecessor, or its chain tree at seq 0")
	ErrAnchor      = errors.New("zonerec: anchor is not the outpoint the first token spends")
	ErrContinuity  = errors.New("zonerec: state does not follow its predecessor")
	ErrSerial      = errors.New("zonerec: serial is not greater than the previous state's")
	ErrRecovery    = errors.New("zonerec: recovery differs from the previous state's")
	ErrFieldSig    = errors.New("zonerec: field signature is not strict or does not verify under its signer")
	ErrUnmined     = errors.New("zonerec: proof does not verify against the host's headers")
	ErrScript      = errors.New("zonerec: an unmined token's input does not unlock the output it spends")
	ErrLapsed      = errors.New("zonerec: an unmined state's lapse time has passed")
	ErrOrphan      = errors.New("zonerec: the host does not hold the state this one follows")
	ErrFork        = errors.New("zonerec: the host holds another successor of the same state")
	ErrNoLeaves    = errors.New("zonerec: the host does not hold the state's whole leaves object")
	ErrPiece       = errors.New("zonerec: a leaves piece is not a piece of its object")
	ErrMineable    = errors.New("zonerec: carrier is mineable")
	ErrUnlock      = errors.New("zonerec: unlocking script is not one canonical signature push")
	ErrFunding     = errors.New("zonerec: carrier does not spend a funding output of its key, or does not carry its value")
	ErrWriter      = errors.New("zonerec: a leaves piece's writer may not sign the chain's next state")
	ErrHeld        = errors.New("zonerec: the host already holds a piece of this place, or a record of the same writer, kind and name as late")
	ErrFull        = errors.New("zonerec: the host holds its bound of pieces that no kept state names, or of the writer's live findings")
	ErrUnsupported = errors.New("zonerec: a retired tag, or an attached record of a kind this version does not admit")
	ErrExpiry      = errors.New("zonerec: a record's expiry is further ahead of the host's clock than its kind's bound")
	ErrUnnamed     = errors.New("zonerec: no live member names what the record is about")
	ErrNotBdns     = errors.New("zonerec: transaction is not for this topic")
	ErrHostConfig  = errors.New("zonerec: host configuration or previous coins out of range")
)

// later marks a refusal as not final where its reason is final elsewhere:
// an unmined state past its lapse time (mined, it is admitted), and a fork
// against a rival that is not mined (mined, this one replaces it).
type later struct{ error }

func (l later) Unwrap() error { return l.error }

// Later reports whether a refusal is of something the host may admit
// later, not a final verdict on the object: a proof the host's headers do
// not reach yet (ErrUnmined), a state or a leaves object not held yet
// (ErrOrphan, ErrNoLeaves), a leaves object whose held pieces do not match
// the state (ErrMismatch: a piece with other bytes holds the place until
// its carrier is swept), a writer a later state may name (ErrWriter), a
// bound that is full for now (ErrFull), an expiry the clock has not come
// near yet (ErrExpiry), a member not held yet (ErrUnnamed), an unmined
// state past its lapse time, and a fork against an unmined rival. A host
// answers these "send it again", and catch-up asks again; every other
// refusal is final for what the topic holds.
func Later(err error) bool {
	var l later
	if errors.As(err, &l) {
		return true
	}
	for _, e := range []error{ErrUnmined, ErrOrphan, ErrNoLeaves, ErrMismatch, ErrWriter, ErrFull, ErrExpiry, ErrUnnamed} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Bounds on what a host admits.
const (
	MaxTokenBEEF   = 196608 // a token with its parent, or with what its inputs spend
	MaxPieceBEEF   = 196608 // a leaves piece's carrier and its funding tree
	MaxLoosePieces = 256    // pieces a chain holds that no kept state names
	MaxRecordBEEF  = 196608 // an attached or host record's carrier and its funding tree
	MaxFindings    = 16     // live findings one writer may have on a topic
	DefaultMaxBEEF = 262144
)

// Kind is what an admitted transaction is to the topic.
type Kind string

// The kinds.
const (
	KindRecordSet Kind = "record-set"
	KindOrigin    Kind = "origin"
	KindLeaves    Kind = "leaves"
	// The records of spec section 12.7, each on a carrier.
	KindMemberRecord    Kind = "member"
	KindFindingRecord   Kind = "finding"
	KindChallengeRecord Kind = "challenge"
	KindHostRecord      Kind = "host"
)

// Kinds lists them, for a host's metrics.
var Kinds = []Kind{KindRecordSet, KindOrigin, KindLeaves, KindMemberRecord, KindFindingRecord, KindChallengeRecord, KindHostRecord}

// RecordKinds are the kinds of record a carrier brings (spec section 12.7).
var RecordKinds = []Kind{KindMemberRecord, KindFindingRecord, KindChallengeRecord, KindHostRecord}

// Held is a state the host keeps: its token's outpoint, the state, and
// whether the host knows the token mined.
type Held struct {
	Outpoint transaction.Outpoint
	State    *State
	Mined    bool
}

// View is what admission reads of what the topic holds, and nothing more:
// the states kept and the leaves pieces held.
type View interface {
	// At is the state kept at seq, or nil.
	At(seq uint64) *Held
	// Tip is the kept state of the highest seq, or nil.
	Tip() *Held
	// HasPiece reports whether a piece of the object of data and size is
	// held at index.
	HasPiece(data [32]byte, size, index uint64) bool
	// Loose is how many pieces are held that no kept state names.
	Loose() int
	// Object is the leaves object of data and size joined from the pieces
	// held, or nil while a piece is missing. The bytes are not checked.
	Object(ctx context.Context, data [32]byte, size uint64) ([]byte, error)
	// GuardedBefore is the guarded state before a state at seq (spec section
	// 5.1): the latest kept state below seq that neither checks C2 to C7 nor
	// the guard check marked and that has no unknown critical extension, or
	// nil. A view may answer any kept state below seq when none of them names
	// a guard: the guard check then decides alike whichever it reads.
	GuardedBefore(ctx context.Context, seq uint64) (*Held, error)
	// Record is the record the topic keeps of kind, writer and name (for a
	// host record, of the host key writer; name is not read), or nil. It may
	// be one past its expiry that the view has not dropped yet.
	Record(kind Kind, writer []byte, name Name) *Kept
	// MembersOf are the members the topic keeps that name host, expired ones
	// perhaps among them.
	MembersOf(host []byte) []*Kept
	// Findings are the findings the topic keeps of writer, expired ones
	// perhaps among them.
	Findings(writer []byte) []*Kept
}

// Admitter is what admission needs beyond the submission: the topic's chain, a
// chain tracker over the host's headers, its BEEF bound (zero is the floor,
// DefaultMaxBEEF), its clock, its view of the topic and the activation
// heights of the network the host follows (nil is mainnet's).
type Admitter struct {
	Zone    [32]byte
	Headers chaintracker.ChainTracker
	MaxBEEF int
	Now     func() time.Time
	View    View
	// Heights set the era of each output an unmined token spends, from the
	// height of the block it was mined in: before Genesis a script element
	// is at most 520 bytes, and a signed origin state's record is longer.
	Heights *scriptflag.ActivationHeights
}

// Admission is what a host admits from one transaction.
type Admission struct {
	Kind    Kind
	Txid    [32]byte
	Outputs []int
	Retain  []int
	// For a token: the state, whether the token is proven, the outpoint it
	// spends (its predecessor, or its anchor at seq 0), the unmined rival it
	// replaces, an unknown critical extension's kind, and a failed check.
	State    *State
	Mined    bool
	Spends   transaction.Outpoint
	Replaces *transaction.Outpoint
	Critical *uint64
	// Check is the label of the check of C2 to C7 the state fails, else
	// "guard" when it fails the guard check, or "": such a state is admitted
	// and is not rendered (spec section 12.2, rules 16 and 17).
	Check string
	// For a leaves piece or a record: the piece and the funding outpoint.
	Piece   *Piece
	Funding transaction.Outpoint
	// For an attached or host record: the record. Replaces, above, is then
	// the kept record of the same writer, kind and name it replaces.
	Record *Kept
}

// Admit applies the rules to one submission: the BEEF as it arrived, and
// held, the indices of its inputs that spend an output the topic holds.
// held decides only what is retained (every one of them), never a verdict.
// SPV of the BEEF is the engine's and is assumed to have run.
func Admit(ctx context.Context, beef []byte, held []int, h Admitter) (*Admission, error) {
	bound := h.MaxBEEF
	if bound == 0 {
		bound = DefaultMaxBEEF
	}
	if bound < DefaultMaxBEEF {
		return nil, fmt.Errorf("%w: a BEEF bound of %d is below %d", ErrHostConfig, bound, DefaultMaxBEEF)
	}
	if h.View == nil {
		return nil, fmt.Errorf("%w: no view of the topic", ErrHostConfig)
	}
	w, err := chaintoken.ReadWire(beef, bound)
	if err != nil {
		return nil, err
	}
	for _, e := range w.Entries {
		if e.Tx == nil {
			continue
		}
		for _, o := range e.Tx.Outputs {
			if o != nil && o.Satoshis > MaxSafe {
				return nil, fmt.Errorf("%w: an output of %d satoshis", ErrBEEF, o.Satoshis)
			}
		}
	}
	tx := w.SubjectTx()
	retain, err := retained(tx, held)
	if err != nil {
		return nil, err
	}
	a, err := decide(ctx, w, tx, len(beef), h)
	if err != nil {
		return nil, err
	}
	a.Retain = retain
	return a, nil
}

func retained(tx *transaction.Transaction, held []int) ([]int, error) {
	seen := map[int]bool{}
	out := []int{}
	for _, i := range held {
		if i < 0 || i >= len(tx.Inputs) {
			return nil, fmt.Errorf("%w: previous coin names input %d of %d", ErrHostConfig, i, len(tx.Inputs))
		}
		if !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	sort.Ints(out)
	return out, nil
}

// decide classifies every output and applies the rules of the one kind
// they claim: a state token or a leaves piece.
func decide(ctx context.Context, w *chaintoken.Wire, tx *transaction.Transaction, size int, h Admitter) (*Admission, error) {
	a := &Admission{Txid: [32]byte(*tx.TxID())}
	var tokens, pieces, records []int
	retired := false
	for i, o := range tx.Outputs {
		if o == nil || o.LockingScript == nil {
			continue
		}
		switch Classify(*o.LockingScript) {
		case ClaimRecordSet, ClaimOrigin:
			tokens = append(tokens, i)
		case ClaimPiece:
			pieces = append(pieces, i)
		case ClaimAttached, ClaimHost:
			records = append(records, i)
		case ClaimRetired:
			retired = true
		}
	}
	switch {
	case retired:
		return nil, fmt.Errorf("%w: an output claims a retired tag", ErrUnsupported)
	case len(records) > 0 && (len(records) > 1 || len(tokens) > 0 || len(pieces) > 0):
		return nil, fmt.Errorf("%w: an attached or host record beside another claim", ErrShape)
	case len(records) == 1:
		return a, a.checkRecord(w, tx, Classify(*tx.Outputs[records[0]].LockingScript), size, h)
	case len(tokens) > 0 && len(pieces) > 0:
		return nil, fmt.Errorf("%w: outputs claim more than one kind", ErrShape)
	case len(tokens) > 1:
		return nil, fmt.Errorf("%w: %d tokens", ErrShape, len(tokens))
	case len(tokens) == 1:
		at := tokens[0]
		c := Chain(Classify(*tx.Outputs[at].LockingScript))
		if err := a.checkToken(ctx, w, tx, c, at, size, h); err != nil {
			return nil, err
		}
		a.Kind, a.Outputs = Kind(c), []int{at}
		return a, nil
	case len(pieces) > 0:
		return a, a.checkPiece(w, tx, size, h)
	}
	return nil, ErrNotBdns
}

// sources is the unmined shape: the token unproven, and beside it exactly
// the transactions its inputs spend, each carried whole and proven, every
// BUMP flagging exactly the txids of the transactions that name it.
func sources(w *chaintoken.Wire, tx *transaction.Transaction) ([]*chaintoken.Entry, error) {
	exact := fmt.Errorf("%w: an unmined token is the token and exactly the transactions its inputs spend, each proven", ErrBEEF)
	if w.AnyTxidOnly() {
		return nil, exact
	}
	txid := *tx.TxID()
	want := map[chainhash.Hash]bool{}
	for _, in := range tx.Inputs {
		want[*in.SourceTXID] = true
	}
	if len(w.Entries) != len(want)+1 {
		return nil, exact
	}
	var out []*chaintoken.Entry
	proves := map[int]map[chainhash.Hash]bool{}
	for i := range w.Entries {
		e := &w.Entries[i]
		if e.Txid == txid {
			continue
		}
		if !want[e.Txid] || e.Tx == nil || e.Bump < 0 {
			return nil, exact
		}
		delete(want, e.Txid)
		out = append(out, e)
		if proves[e.Bump] == nil {
			proves[e.Bump] = map[chainhash.Hash]bool{}
		}
		proves[e.Bump][e.Txid] = true
	}
	if len(want) != 0 || len(proves) != len(w.Bumps) {
		return nil, exact
	}
	for b, set := range proves {
		mp := w.Bumps[b]
		if len(mp.Path) == 0 {
			return nil, exact
		}
		flagged := 0
		for _, leaf := range mp.Path[0] {
			if leaf.Txid != nil && *leaf.Txid {
				if leaf.Hash == nil || !set[*leaf.Hash] {
					return nil, exact
				}
				flagged++
			}
		}
		if flagged != len(set) {
			return nil, exact
		}
	}
	return out, nil
}

// checkToken is a state token's rules, in the order of spec section 12.
func (a *Admission) checkToken(ctx context.Context, w *chaintoken.Wire, tx *transaction.Transaction, c Chain, at, size int, h Admitter) error {
	out := tx.Outputs[at]
	to, ok := chaintoken.ReadOutput(out, uint32(at), 2) //nolint:gosec // bounded by the transaction's outputs
	if !ok {
		return fmt.Errorf("%w: a token is two fields, a signature and 1 satoshi", ErrShape)
	}
	txid := *tx.TxID()
	self := w.Entry(txid)
	mined := self != nil && self.Bump >= 0
	var from []*chaintoken.Entry
	if mined {
		parent, err := w.Token(tx)
		if err != nil {
			return err
		}
		from = []*chaintoken.Entry{parent}
	} else {
		var err error
		if from, err = sources(w, tx); err != nil {
			return err
		}
	}
	if size > MaxTokenBEEF {
		return fmt.Errorf("%w: a token's BEEF of %d bytes", ErrBEEF, size)
	}
	s, err := DecodeState(c, to.Fields[1])
	if err != nil {
		return err
	}
	if s.ID() != h.Zone {
		return ErrZone
	}
	d := c.Derivation(KeyIDState)
	if !to.LockedTo(*out.LockingScript, mustLockingKey(d, s.Owner())) {
		return ErrLock
	}
	var prev *State
	if s.Seq() == 0 {
		if a.Spends, err = spendsAnchor(tx, s, from); err != nil {
			return err
		}
	} else {
		if prev, a.Spends, err = spendsToken(tx, c, from); err != nil {
			return err
		}
		if err := s.Follows(prev); err != nil {
			return err
		}
	}
	if !chaintoken.VerifyField(mustLockingKey(d, s.Signer(prev)), Signed(to.Fields[0], to.Fields[1], a.Spends), to.Signature) {
		return ErrFieldSig
	}
	if mined && !chaintoken.Mined(ctx, tx, h.Headers) {
		return ErrUnmined
	}
	for _, e := range from {
		if !chaintoken.Mined(ctx, e.Tx, h.Headers) {
			return ErrUnmined
		}
	}
	if !mined {
		// Nobody mined it, so nobody ran its scripts: without this anyone
		// could copy the owner's token output into a transaction of his own
		// that names the same input and unlocks nothing.
		if err := unlocks(ctx, tx, from, h.Heights); err != nil {
			return err
		}
		if past(h.Now, s.Lapse()) {
			return later{fmt.Errorf("%w: %d", ErrLapsed, s.Lapse())}
		}
	}
	a.State, a.Mined = s, mined

	// What the topic holds: the state before, a rival, the leaves object.
	if s.Seq() > 0 {
		if p := h.View.At(s.Seq() - 1); p == nil || p.Outpoint != a.Spends {
			return fmt.Errorf("%w: seq %d", ErrOrphan, s.Seq()-1)
		}
	}
	if cur := h.View.At(s.Seq()); cur != nil && cur.Outpoint.Txid != txid {
		if cur.Mined {
			return fmt.Errorf("%w: %s at seq %d", ErrFork, cur.Outpoint.Txid.String(), s.Seq())
		}
		if !mined {
			// Neither is mined: the one that is mined first wins.
			return later{fmt.Errorf("%w: %s at seq %d", ErrFork, cur.Outpoint.Txid.String(), s.Seq())}
		}
		rival := cur.Outpoint
		a.Replaces = &rival
	}
	object, err := h.View.Object(ctx, s.Data(), s.Size())
	if err != nil {
		return err
	}
	if object == nil {
		return ErrNoLeaves
	}
	// A host knows kind 1, signed, in an origin state (HostKnows): a signed
	// state is checked as any other, and its signatures object is not read
	// here (spec section 12.5): its pieces are held, not required.
	if kind, unknown := s.HostStops(); unknown {
		// The extension may change what the leaves mean, so only the bytes
		// are held to the state: the chain stays whole and is not rendered.
		if uint64(len(object)) != s.Size() || sha256.Sum256(object) != s.Data() {
			return fmt.Errorf("%w: the leaves object's bytes", ErrMismatch)
		}
		a.Critical = &kind
		return nil
	}
	// C1 refuses: the host does not hold the object the state commits to. C2
	// to C7 admit and mark: the chain stays whole, and this state alone is
	// not rendered.
	leaves, err := s.Check(object)
	if err != nil {
		f, ok := Failed(err)
		if !ok {
			return err
		}
		a.Check = f.Label()
	}
	// The guard check runs whether or not C2 to C7 marked the state; the
	// state carries their label when both apply (rule 17).
	guarded, err := guardCheck(ctx, h.View, s, leaves, a.Spends)
	if err != nil {
		return err
	}
	if a.Check == "" {
		a.Check = guarded
	}
	return nil
}

// guardCheck is rule 17: CheckGuard against the guarded state before that
// the view keeps, "guard" when it marks the state and "" when it passes. The
// reference's leaves are read only when the check needs them: it names a
// guard and the state carries no guard signature. An error is the host's:
// it cannot read what it keeps.
func guardCheck(ctx context.Context, v View, s *State, leaves []*Leaf, spent transaction.Outpoint) (string, error) {
	ref, err := v.GuardedBefore(ctx, s.Seq())
	if err != nil {
		return "", fmt.Errorf("zonerec: the guarded state before: %w", err)
	}
	var before *State
	var beforeLeaves []*Leaf
	if ref != nil {
		before = ref.State
		if before.Guard() != nil && s.GuardSig() == nil {
			if beforeLeaves, err = LeavesOf(ctx, v, before); err != nil {
				return "", fmt.Errorf("zonerec: the guarded state before: %w", err)
			}
		}
	}
	if err := CheckGuard(before, s, beforeLeaves, leaves, spent); err != nil {
		if !errors.Is(err, ErrGuard) {
			return "", err
		}
		return Reason(err), nil
	}
	return "", nil
}

// LeavesOf reads a kept state's leaves back through the view: its object,
// held to the state by check C1. A failure of C2 to C7 is not an error here.
func LeavesOf(ctx context.Context, v View, s *State) ([]*Leaf, error) {
	object, err := v.Object(ctx, s.Data(), s.Size())
	if err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("zonerec: the host cannot read a kept state's leaves object")
	}
	leaves, err := s.Check(object)
	if err != nil {
		if _, ok := Failed(err); !ok {
			return nil, err
		}
	}
	return leaves, nil
}

// spendsAnchor is the seq 0 input rule: the anchor's transaction is in the
// BEEF (ErrAnchor), exactly one input spends an output of it and that
// output is a chain output of the genesis key (ErrTokenInput), and its
// index is the anchor's (ErrAnchor).
func spendsAnchor(tx *transaction.Transaction, s *State, from []*chaintoken.Entry) (transaction.Outpoint, error) {
	anchor := s.Anchor()
	var tree *chaintoken.Entry
	for _, e := range from {
		if e.Txid == anchor.Txid {
			tree = e
		}
	}
	if tree == nil {
		return anchor, fmt.Errorf("%w: its transaction is not spent", ErrAnchor)
	}
	spends := chaintoken.Spends(tx, tree)
	if len(spends) != 1 {
		return anchor, fmt.Errorf("%w: seq 0 has %d inputs spending its chain tree, want one", ErrTokenInput, len(spends))
	}
	want := FundingScript(mustLockingKey(s.Chain.Derivation(KeyIDChain), s.Genesis()))
	if !bytes.Equal(*spends[0].Output.LockingScript, want) {
		return anchor, fmt.Errorf("%w: seq 0 does not spend a chain output of the genesis key", ErrTokenInput)
	}
	if spends[0].Vout != anchor.Index {
		return anchor, fmt.Errorf("%w: output %d is spent", ErrAnchor, spends[0].Vout)
	}
	return anchor, nil
}

// spendsToken is the input rule past seq 0: exactly one input spends a
// token output of the same chain among the transactions the BEEF carries,
// and that output reads as a state (ErrTokenInput).
func spendsToken(tx *transaction.Transaction, c Chain, from []*chaintoken.Entry) (*State, transaction.Outpoint, error) {
	var prev *State
	var op transaction.Outpoint
	n := 0
	for _, e := range from {
		for _, sp := range chaintoken.Spends(tx, e) {
			if Classify(*sp.Output.LockingScript) != Claim(c) {
				continue
			}
			n++
			if p, _, err := readToken(c, sp.Output, sp.Vout); err == nil {
				prev, op = p, transaction.Outpoint{Txid: e.Txid, Index: sp.Vout}
			}
		}
	}
	if n != 1 || prev == nil {
		return nil, op, fmt.Errorf("%w: the token before is not spent exactly once", ErrTokenInput)
	}
	return prev, op, nil
}

// checkPiece is a leaves piece's rules: bcommon's carrier rules with the
// piece as the record, then, against what the topic holds, the writer
// rule, that the piece's place is free, and the bound on pieces no kept
// state names.
func (a *Admission) checkPiece(w *chaintoken.Wire, tx *transaction.Transaction, size int, h Admitter) error {
	tree, rec, err := carried(w, tx, size, MaxPieceBEEF)
	if err != nil {
		return err
	}
	p, err := DecodePiece(rec)
	if err != nil {
		return err
	}
	if p.Zone != h.Zone {
		return ErrZone
	}
	funding, err := carrierSigned(tx, tree, mustLockingKey(p.Chain.Derivation(KeyIDLeaves), p.Writer), rec)
	if err != nil {
		return err
	}
	if !mayWrite(h.View, p, h.Now) {
		return ErrWriter
	}
	if h.View.HasPiece(p.Data, p.Size, p.Index) {
		return fmt.Errorf("%w: %d", ErrHeld, p.Index)
	}
	if h.View.Loose() >= MaxLoosePieces {
		return fmt.Errorf("%w: %d", ErrFull, MaxLoosePieces)
	}
	a.Kind, a.Piece, a.Outputs, a.Funding = KindLeaves, p, []int{0}, funding
	return nil
}

// carried is a carrier's first rules: exactly one input and one output
// (ErrShape), then the carrier and its funding tree with the tree's minimal
// path, within bound (ErrBEEF). It returns the tree and the record, the
// output's one field.
func carried(w *chaintoken.Wire, tx *transaction.Transaction, size, bound int) (*chaintoken.Entry, []byte, error) {
	if len(tx.Inputs) != 1 || len(tx.Outputs) != 1 {
		return nil, nil, fmt.Errorf("%w: %d inputs, %d outputs", ErrShape, len(tx.Inputs), len(tx.Outputs))
	}
	tree, err := w.Carrier(tx)
	if err != nil {
		return nil, nil, err
	}
	if size > bound {
		return nil, nil, fmt.Errorf("%w: a carrier's BEEF of %d bytes", ErrBEEF, size)
	}
	rec, _ := pushdrop.FirstPush(*tx.Outputs[0].LockingScript)
	return tree, rec, nil
}

// carrierSigned is a carrier's rules past its record, under the record's
// key: it may not be mined (ErrMineable), one canonical signature unlocks it
// (ErrUnlock), its output is the key's one-field signed PushDrop of rec
// (ErrLock) whose field signature verifies (ErrFieldSig), and it spends a
// funding output of the key and carries its value (ErrFunding). It returns
// the funding outpoint.
func carrierSigned(tx *transaction.Transaction, tree *chaintoken.Entry, key *ec.PublicKey, rec []byte) (transaction.Outpoint, error) {
	in, out := tx.Inputs[0], tx.Outputs[0]
	var none transaction.Outpoint
	if tx.LockTime < carrier.LockTime || in.SequenceNumber == transaction.MaxTxInSequenceNum {
		return none, ErrMineable
	}
	if err := carrier.CheckUnlocking(tx); err != nil {
		return none, fmt.Errorf("%w: %v", ErrUnlock, err)
	}
	fields, _ := pushdrop.Fields(*out.LockingScript)
	if len(fields) != 2 || !bytes.Equal(*out.LockingScript, pushdrop.Script(key, [][]byte{rec}, fields[1])) {
		return none, ErrLock
	}
	if !chaintoken.VerifyField(key, rec, fields[1]) {
		return none, ErrFieldSig
	}
	if int(in.SourceTxOutIndex) >= len(tree.Tx.Outputs) {
		return none, fmt.Errorf("%w: the funding tree has no such output", ErrFunding)
	}
	src := tree.Tx.Outputs[in.SourceTxOutIndex]
	if src == nil || src.LockingScript == nil || !bytes.Equal(*src.LockingScript, FundingScript(key)) {
		return none, ErrFunding
	}
	if src.Satoshis != out.Satoshis {
		return none, fmt.Errorf("%w: output %d of input %d", ErrFunding, out.Satoshis, src.Satoshis)
	}
	return transaction.Outpoint{Txid: tree.Txid, Index: in.SourceTxOutIndex}, nil
}

// past reports whether the host's clock is after a lapse time.
func past(now func() time.Time, lapse uint64) bool {
	if now == nil {
		now = time.Now
	}
	t := now().Unix()
	return t > 0 && uint64(t) > lapse
}

// unlocks runs every input of an unmined token against the output it
// spends, read from the transactions the BEEF carries, with go-sdk's script
// interpreter under the rules of the next block (spv.VerifyScripts). The
// proofs of those transactions are the unmined rule's, checked before.
// heights, nil for mainnet's, are the network's: each spent output's era
// follows the height its proof states, so a regtest output mined at a few
// hundred blocks is past Genesis there, and before it under mainnet's.
func unlocks(ctx context.Context, tx *transaction.Transaction, from []*chaintoken.Entry, heights *scriptflag.ActivationHeights) error {
	by := map[chainhash.Hash]*transaction.Transaction{}
	for _, e := range from {
		by[e.Txid] = e.Tx
	}
	for i, in := range tx.Inputs {
		src := by[*in.SourceTXID]
		if src == nil || uint64(in.SourceTxOutIndex) >= uint64(len(src.Outputs)) {
			return fmt.Errorf("%w: input %d spends no output the BEEF carries", ErrScript, i)
		}
		in.SourceTransaction = src
	}
	h := scriptflag.MainNetActivationHeights
	if heights != nil {
		h = *heights
	}
	// As spv.VerifyScripts, with the network's heights: the wrapped
	// GullibleHeadersClient still skips finality and maturity, which need
	// the chain tip.
	ok, err := spv.Verify(ctx, tx, spv.WithActivationHeights(&spv.GullibleHeadersClient{}, h), nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrScript, err)
	}
	if !ok {
		return ErrScript
	}
	return nil
}

// mayWrite is the writer rule: a key that may sign a successor of a state
// at the chain's tip. With no state held that is the genesis key; else the
// owner of the latest state, or, while that one is unmined and its lapse
// time has not passed, the owner of the state before it.
func mayWrite(v View, p *Piece, now func() time.Time) bool {
	tip := v.Tip()
	if tip == nil {
		return bytes.Equal(p.Writer, p.Genesis)
	}
	if bytes.Equal(p.Writer, tip.State.Owner()) {
		return true
	}
	if tip.Mined || past(now, tip.State.Lapse()) {
		return false
	}
	if tip.State.Seq() == 0 {
		return bytes.Equal(p.Writer, p.Genesis)
	}
	before := v.At(tip.State.Seq() - 1)
	return before != nil && bytes.Equal(p.Writer, before.State.Owner())
}
