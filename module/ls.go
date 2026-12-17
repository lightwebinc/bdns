package module

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/chaintoken"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/replay"

	"github.com/lightwebinc/bdns/zonerec"
)

// MaxAnswer bounds the outputs one answer lists.
const MaxAnswer = 1000

// MaxQuestion bounds a question's bytes.
const MaxQuestion = 4096

// maxStored bounds a stored BEEF the index reads back: the engine stored
// it, so this only stops a corrupt row.
const maxStored = 16 << 20

// askEvery is how often the host's storage is asked whether an unmined
// state has mined.
const askEvery = 30 * time.Second

// maxBuffered bounds the piece bytes the service keeps itself while the
// host's storage cannot be read (before a restore): only pieces no kept
// state names yet, which is what admission of their state needs.
const maxBuffered = 64 << 20

// stateRow is one kept state.
type stateRow struct {
	op       transaction.Outpoint
	st       *zonerec.State
	mined    bool
	height   uint32  // 0 while not known mined
	critical *uint64 // an unknown critical extension's kind
	// check is the label of the check of C2 to C7 the state fails, "" when
	// it fails none, nil while not yet known (after a restore, until a
	// question reads its leaves).
	check *string
	asked time.Time
}

func (r *stateRow) object() objKey { return objKey{r.st.Data(), r.st.Size()} }

// objects are the objects a state commits to: its leaves object, and a
// signed origin state's signatures object (spec section 6.1), whose pieces
// a host holds as it holds leaves pieces (section 12.5).
func (r *stateRow) objects() []objKey {
	out := []objKey{r.object()}
	if k, ok := r.sigs(); ok {
		out = append(out, k)
	}
	return out
}

// sigs is a signed origin state's signatures object; false for any other
// state.
func (r *stateRow) sigs() (objKey, bool) {
	if o := r.st.Origin; o != nil && o.Signed() {
		return objKey{o.DNSSEC.Sigs, o.DNSSEC.SigSize}, true
	}
	return objKey{}, false
}

// pieceRow is one leaves piece. Its bytes are kept only while the host's
// storage cannot be read and no kept state names its object.
type pieceRow struct {
	op    transaction.Outpoint
	bytes []byte
}

type objKey struct {
	data [32]byte
	size uint64
}

// treeBuild is one building of a state's leaves into a tree: whoever asks
// while it runs waits for it, and its outcome, a failure too, stands until
// the chain's states change.
type treeBuild struct {
	of   chainhash.Hash
	done chan struct{}
	tree *zonerec.Tree
	err  error
}

// chain is one carried chain: its kept states by seq, from 0 with no gap,
// all mined but perhaps the last; the unmined rivals a mined state
// replaced; and the leaves pieces held, by object and index.
type chain struct {
	s         *Service
	zone      [32]byte
	topic     string
	states    []*stateRow
	displaced map[chainhash.Hash]bool
	pieces    map[objKey]map[uint64]*pieceRow
	// named counts the kept states that commit to each object.
	named map[objKey]int
	build *treeBuild
	// checked are the verdicts of checks C2 to C7 and of the guard check the
	// topic's manager reached on tokens it admitted, until each is indexed.
	checked map[transaction.Outpoint]string
	// records are the attached and host records kept, one for each writer,
	// kind and name (spec section 12.7), until each one's expiry.
	records map[recKey]*zonerec.Kept
	// drops are the carriers of records replaced, or dropped at expiry,
	// that the host's storage still holds: deleted from it at the next
	// Prune, so a restore does not read them again. Each is numbered in the
	// order it was first queued (dropSeq).
	drops map[transaction.Outpoint]uint64
}

// dropSeq numbers the carriers queued for deletion, oldest lowest.
var dropSeq atomic.Uint64

// Bounds on deleting carriers: one delete's time, and the deletes kept for
// a later Prune after they failed (the oldest beyond it are given up, and
// the carrier is then read again at the next restore and queued again).
const (
	deleteTimeout = 5 * time.Second
	maxRetries    = 1024
)

// Deleter is a storage that can delete an output: what dropping a record's
// carrier needs beyond the contract's RestoreStorage. The Go overlay
// engine's restore storage has it. A host whose storage cannot delete
// keeps the carriers, unanswered, and reads each again at every restore.
type Deleter interface {
	DeleteOutput(ctx context.Context, outpoint *transaction.Outpoint, topic string) error
}

// drop queues a record's carrier for deletion. The caller holds s.mu, or
// owns c (a restore).
func (c *chain) drop(op transaction.Outpoint) {
	if _, ok := c.drops[op]; !ok {
		c.drops[op] = dropSeq.Add(1)
	}
}

// recKey is the place of a record: its kind, its writer and its name (none
// for a host record).
type recKey struct {
	kind   zonerec.Kind
	writer string
	name   string
}

func keyOf(kind zonerec.Kind, writer []byte, name zonerec.Name) recKey {
	return recKey{kind: kind, writer: string(writer), name: string(name.KeyPrefix())}
}

func keyOfKept(k *zonerec.Kept) recKey { return keyOf(k.Kind(), k.Writer(), k.Name()) }

// maxChecked bounds the verdicts kept for tokens not yet indexed: an engine
// indexes what its manager admitted at once, so few are ever waiting.
const maxChecked = 64

// Service is ls_bdns: every chain this host carries, indexed from what its
// topics admit, rebuilt from the host's rows at startup (Restore). Its one
// lock is never held across a read of the host's storage or headers.
type Service struct {
	host    bmodule.Host
	headers chaintracker.ChainTracker
	now     func() time.Time
	builds  atomic.Int64
	// maxBEEF is the bound a replay holds a submission to before it answers
	// it, zero for zonerec.DefaultMaxBEEF; trees is where a replay reads a
	// chain tree, nil for nowhere. Both are set before the service is used.
	maxBEEF int
	trees   replay.TreeSource
	// heights are the network's activation heights a replay's unmined
	// tokens are checked under, nil for mainnet's (UseHeights).
	heights *scriptflag.ActivationHeights

	mu       sync.Mutex
	chains   map[[32]byte]*chain
	byTopic  map[string]*chain
	storage  bmodule.RestoreStorage
	buffered int // piece bytes kept, at most maxBuffered
	// warnedNoDelete is set once a storage with no DeleteOutput was named.
	warnedNoDelete bool
}

var (
	_ bmodule.LookupService = (*Service)(nil)
	_ bmodule.Restorer      = (*Service)(nil)
	_ zonerec.View          = (*chain)(nil)
)

// NewService is an empty index. headers is what a stored proof is checked
// against; now is the clock a lapse time is read against, nil is time.Now.
func NewService(host bmodule.Host, headers chaintracker.ChainTracker, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{host: host, headers: headers, now: now, chains: map[[32]byte]*chain{}, byTopic: map[string]*chain{}}
}

// UseHeights sets the activation heights of the network the host follows,
// under which a replay checks an unmined token as its topic's manager does
// (zonerec.Admitter.Heights); nil is mainnet's. Call it before the service
// is used.
func (s *Service) UseHeights(h *scriptflag.ActivationHeights) { s.heights = h }

func newChain(s *Service, zone [32]byte) *chain {
	return &chain{s: s, zone: zone, topic: zonerec.Topic(zone), displaced: map[chainhash.Hash]bool{},
		pieces: map[objKey]map[uint64]*pieceRow{}, named: map[objKey]int{}, checked: map[transaction.Outpoint]string{},
		records: map[recKey]*zonerec.Kept{}, drops: map[transaction.Outpoint]uint64{}}
}

// admitted notes the check verdict the topic's manager reached on a token
// it admitted, for the index to take when it files the token.
func (c *chain) admitted(op transaction.Outpoint, check string) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if len(c.checked) >= maxChecked {
		clear(c.checked)
	}
	c.checked[op] = check
}

// Carry adds a chain the host carries and returns admission's view of it.
func (s *Service) Carry(zone [32]byte) zonerec.View {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.chains[zone]; c != nil {
		return c
	}
	c := newChain(s, zone)
	s.chains[zone], s.byTopic[c.topic] = c, c
	return c
}

// States is how many states the index keeps.
func (s *Service) States() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.chains {
		n += len(c.states)
	}
	return n
}

// Pieces is how many leaves pieces the index holds.
func (s *Service) Pieces() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.chains {
		for _, m := range c.pieces {
			n += len(m)
		}
	}
	return n
}

// Records is how many live records of kind the index keeps.
func (s *Service) Records(kind zonerec.Kind) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().Unix()
	n := 0
	for _, c := range s.chains {
		for k, r := range c.records {
			if k.kind == kind && r.Live(now) {
				n++
			}
		}
	}
	return n
}

// Prune drops every record past its expiry, counting each (spec section
// 12.7: a host keeps a record until its expiry), then deletes from the
// host's storage the carriers of the records dropped or replaced since the
// last Prune, oldest first. The deletes run with no lock held, each bounded
// by deleteTimeout; after one times out the rest wait for the next Prune,
// so a storage that hangs holds up no pruning. At most maxRetries deletes
// are kept to try again. A carrier of a record the index keeps is never
// deleted. Before a restore there is no storage to delete from, and
// nothing is queued: the restore finds the same carriers and queues them
// itself.
func (s *Service) Prune() {
	s.mu.Lock()
	for _, c := range s.chains {
		s.prune(c)
	}
	type drop struct {
		op    transaction.Outpoint
		topic string
		seq   uint64
	}
	var drops []drop
	del, ok := s.storage.(Deleter)
	for _, c := range s.chains {
		if ok {
			kept := map[transaction.Outpoint]bool{}
			for _, k := range c.records {
				kept[k.Outpoint] = true
			}
			for op, seq := range c.drops {
				if !kept[op] {
					drops = append(drops, drop{op, c.topic, seq})
				}
			}
		}
		clear(c.drops)
	}
	if s.storage != nil && !ok && !s.warnedNoDelete && s.host != nil {
		s.warnedNoDelete = true
		s.host.Log("ls_bdns cannot delete the carriers of replaced and expired records: the storage has no DeleteOutput", nil)
	}
	s.mu.Unlock()
	sort.Slice(drops, func(i, j int) bool { return drops[i].seq < drops[j].seq })
	var retry []drop
	for i, d := range drops {
		ctx, cancel := context.WithTimeout(context.Background(), deleteTimeout)
		err := del.DeleteOutput(ctx, &d.op, d.topic)
		cancel()
		result := "ok"
		if err != nil {
			result = "error"
			retry = append(retry, d)
		}
		if s.host != nil {
			if err != nil {
				s.host.Log("ls_bdns could not delete a record's carrier", map[string]any{"outpoint": d.op.String(), "topic": d.topic, "err": err.Error()})
			}
			s.host.Metrics().Inc("bdns_carriers_deleted_total", map[string]string{"result": result}, 1)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			retry = append(retry, drops[i+1:]...)
			break
		}
	}
	if len(retry) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The retries and what was queued meanwhile, at most maxRetries of them:
	// the oldest beyond it are given up.
	for _, d := range retry {
		if c := s.byTopic[d.topic]; c != nil {
			if _, ok := c.drops[d.op]; !ok {
				c.drops[d.op] = d.seq
			}
		}
	}
	total := 0
	for _, c := range s.chains {
		total += len(c.drops)
	}
	if total <= maxRetries {
		return
	}
	var all []drop
	for _, c := range s.chains {
		for op, seq := range c.drops {
			all = append(all, drop{op, c.topic, seq})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
	gone := all[:total-maxRetries]
	for _, d := range gone {
		delete(s.byTopic[d.topic].drops, d.op)
	}
	if s.host != nil {
		s.host.Log("ls_bdns gave up deleting record carriers: too many deletes failed", map[string]any{"given_up": len(gone), "kept": maxRetries})
	}
}

// prune drops c's records past their expiry. The caller holds s.mu.
func (s *Service) prune(c *chain) {
	now := s.now().Unix()
	for k, r := range c.records {
		if !r.Live(now) {
			delete(c.records, k)
			c.drop(r.Outpoint)
			if s.host != nil {
				s.host.Metrics().Inc("bdns_expired_total", map[string]string{"kind": string(k.kind)}, 1)
			}
		}
	}
}

// Buffered is how many piece bytes the service keeps itself.
func (s *Service) Buffered() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buffered
}

// Builds is how many times a state's leaves were built into a tree.
func (s *Service) Builds() int64 { return s.builds.Load() }

func (r *stateRow) held() *zonerec.Held {
	return &zonerec.Held{Outpoint: r.op, State: r.st, Mined: r.mined}
}

// At implements zonerec.View.
func (c *chain) At(seq uint64) *zonerec.Held {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if seq >= uint64(len(c.states)) {
		return nil
	}
	return c.states[seq].held()
}

// Tip implements zonerec.View.
func (c *chain) Tip() *zonerec.Held {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if len(c.states) == 0 {
		return nil
	}
	return c.states[len(c.states)-1].held()
}

// HasPiece implements zonerec.View.
func (c *chain) HasPiece(data [32]byte, size, index uint64) bool {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.pieces[objKey{data, size}][index] != nil
}

// Loose implements zonerec.View: the pieces of objects no kept state
// commits to.
func (c *chain) Loose() int {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	n := 0
	for k, m := range c.pieces {
		if c.named[k] == 0 {
			n += len(m)
		}
	}
	return n
}

// Object implements zonerec.View: the pieces of data and size, joined. The
// index is not locked while the host's storage is read.
func (c *chain) Object(ctx context.Context, data [32]byte, size uint64) ([]byte, error) {
	c.s.mu.Lock()
	rows := c.pieceRows(objKey{data, size})
	storage := c.s.storage
	c.s.mu.Unlock()
	if rows == nil {
		return nil, nil
	}
	out := make([]byte, 0, size)
	for _, r := range rows {
		b := r.bytes
		if b == nil {
			var err error
			if b, err = storedPiece(ctx, storage, r.op, c.topic); err != nil || b == nil {
				return nil, err
			}
		}
		out = append(out, b...)
	}
	return out, nil
}

// Record implements zonerec.View.
func (c *chain) Record(kind zonerec.Kind, writer []byte, name zonerec.Name) *zonerec.Kept {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if kind == zonerec.KindHostRecord {
		name = nil
	}
	return c.records[keyOf(kind, writer, name)]
}

// MembersOf implements zonerec.View.
func (c *chain) MembersOf(host []byte) []*zonerec.Kept {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	var out []*zonerec.Kept
	for k, r := range c.records {
		if k.kind == zonerec.KindMemberRecord && bytes.Equal(r.Names, host) {
			out = append(out, r)
		}
	}
	return out
}

// Findings implements zonerec.View.
func (c *chain) Findings(writer []byte) []*zonerec.Kept {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	var out []*zonerec.Kept
	for k, r := range c.records {
		if k.kind == zonerec.KindFindingRecord && k.writer == string(writer) {
			out = append(out, r)
		}
	}
	return out
}

// GuardedBefore implements zonerec.View: the latest kept state below seq
// that neither checks C2 to C7 nor the guard check marked, and that has no
// unknown critical extension. When no kept state below seq names a guard,
// the guard check decides alike whichever state it reads, so the state
// before is answered without reading any leaves. Otherwise the verdicts of
// those states are learned first, in seq order, as a restored host does not
// know them (verdicts).
func (c *chain) GuardedBefore(ctx context.Context, seq uint64) (*zonerec.Held, error) {
	c.s.mu.Lock()
	n := min(seq, uint64(len(c.states)))
	guarded := false
	for _, r := range c.states[:n] {
		guarded = guarded || r.st.Guard() != nil
	}
	if !guarded {
		defer c.s.mu.Unlock()
		if n == 0 {
			return nil, nil
		}
		return c.states[n-1].held(), nil
	}
	c.s.mu.Unlock()
	if err := c.s.verdicts(ctx, c, n); err != nil {
		return nil, err
	}
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	for i := min(n, uint64(len(c.states))); i > 0; i-- {
		if r := c.states[i-1]; reference(r) {
			return r.held(), nil
		}
	}
	return nil, nil
}

// reference reports whether a kept state may be the guarded state before
// the states after it: its verdict is known and clean, and it has no
// unknown critical extension, whose leaves this host cannot read. The
// caller holds s.mu.
func reference(r *stateRow) bool { return r.critical == nil && r.check != nil && *r.check == "" }

// verdicts learns the verdict, of checks C2 to C7 and of the guard check
// (spec section 12.2, rules 16 and 17), of each of the chain's first n
// states that a restore left unknown, reading their leaves outside the lock.
// While none of them names a guard or carries a guard signature the guard
// check passes each, so only the last one's own leaves are read, as before
// version 2. Otherwise every unknown one is checked in seq order, each
// against the latest clean state before it. A state with an unknown critical
// extension is neither checked nor a reference (spec section 12.4). The
// caller does not hold s.mu.
func (s *Service) verdicts(ctx context.Context, c *chain, n uint64) error {
	s.mu.Lock()
	rows := append([]*stateRow(nil), c.states[:min(n, uint64(len(c.states)))]...)
	known := make([]*string, len(rows))
	guarded := false
	for i, r := range rows {
		known[i] = r.check
		guarded = guarded || r.st.Guard() != nil || r.st.GuardSig() != nil
	}
	s.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	if !guarded {
		last := rows[len(rows)-1]
		if known[len(rows)-1] != nil || last.critical != nil {
			return nil
		}
		_, label, err := c.ownCheck(ctx, last.st)
		if err != nil {
			return err
		}
		s.setCheck(last, label)
		return nil
	}
	var ref *stateRow
	var refLeaves []*zonerec.Leaf
	refRead := false
	for i, r := range rows {
		if r.critical != nil {
			continue
		}
		if known[i] == nil {
			leaves, label, err := c.ownCheck(ctx, r.st)
			if err != nil {
				return err
			}
			var before *zonerec.State
			if ref != nil {
				before = ref.st
				if !refRead && before.Guard() != nil && r.st.GuardSig() == nil {
					if refLeaves, _, err = c.ownCheck(ctx, before); err != nil {
						return err
					}
					refRead = true
				}
			}
			spent := r.st.Anchor()
			if i > 0 {
				spent = rows[i-1].op
			}
			// Run whether or not C2 to C7 marked it; their label stands.
			if err := zonerec.CheckGuard(before, r.st, refLeaves, leaves, spent); err != nil && label == "" {
				label = zonerec.Reason(err)
			}
			s.setCheck(r, label)
			known[i] = &label
		}
		if *known[i] == "" {
			ref, refLeaves, refRead = r, nil, false
		}
	}
	return nil
}

// ownCheck reads a kept state's leaves back and applies checks C1 to C7:
// the leaves, and the label of the check of C2 to C7 they fail, or "". The
// caller does not hold s.mu.
func (c *chain) ownCheck(ctx context.Context, st *zonerec.State) ([]*zonerec.Leaf, string, error) {
	object, err := c.Object(ctx, st.Data(), st.Size())
	if err != nil {
		return nil, "", fmt.Errorf("ls_bdns: the leaves object: %w", err)
	}
	if object == nil {
		return nil, "", errors.New("ls_bdns: the host cannot read the state's leaves object")
	}
	leaves, err := st.Check(object)
	if err != nil {
		f, ok := zonerec.Failed(err)
		if !ok {
			return nil, "", fmt.Errorf("ls_bdns: the leaves object: %w", err)
		}
		return leaves, f.Label(), nil
	}
	return leaves, "", nil
}

func (s *Service) setCheck(r *stateRow, label string) {
	s.mu.Lock()
	r.check = &label
	s.mu.Unlock()
}

// pieceRows are an object's pieces in order, or nil while one is missing.
// The caller holds s.mu.
func (c *chain) pieceRows(k objKey) []pieceRow {
	m := c.pieces[k]
	n := zonerec.Pieces(k.size)
	if uint64(len(m)) < n {
		return nil
	}
	out := make([]pieceRow, 0, n)
	for i := uint64(0); i < n; i++ {
		r := m[i]
		if r == nil {
			return nil
		}
		out = append(out, *r)
	}
	return out
}

// storedPiece reads a piece's bytes back through the host's storage.
func storedPiece(ctx context.Context, storage bmodule.RestoreStorage, op transaction.Outpoint, topic string) ([]byte, error) {
	if storage == nil {
		return nil, nil
	}
	o, err := storage.FindOutput(ctx, &op, topic)
	if err != nil || o == nil || o.Beef == nil {
		return nil, err
	}
	tx, err := chaintoken.Stored(o.Beef, maxStored)
	if err != nil {
		return nil, err
	}
	p, err := pieceOf(tx, op)
	if err != nil {
		return nil, err
	}
	return p.Bytes, nil
}

func pieceOf(tx *transaction.Transaction, op transaction.Outpoint) (*zonerec.Piece, error) {
	if *tx.TxID() != op.Txid || int(op.Index) >= len(tx.Outputs) || tx.Outputs[op.Index].LockingScript == nil {
		return nil, errors.New("the BEEF's subject is not the outpoint's transaction")
	}
	rec, ok := pushdrop.FirstPush(*tx.Outputs[op.Index].LockingScript)
	if !ok {
		return nil, errors.New("not a record output")
	}
	return zonerec.DecodePiece(rec)
}

// AdmissionMode implements module.LookupService: the whole transaction,
// since a token's BEEF shows whether it and the state before it are proven.
func (*Service) AdmissionMode() bmodule.AdmissionMode { return bmodule.AdmitWholeTx }

// SpendNotificationMode implements module.LookupService: a chain's order
// is its states' seq, so no spend is read.
func (*Service) SpendNotificationMode() bmodule.SpendNotificationMode { return bmodule.SpendNone }

// OutputAdmittedByTopic implements module.LookupService. What a topic
// manager admitted is indexed; an output the index cannot place (which the
// manager would not have admitted) is logged and left out, never an error
// that would fail the engine's admission.
func (s *Service) OutputAdmittedByTopic(_ context.Context, p *bmodule.OutputAdmittedByTopic) error {
	s.mu.Lock()
	err := s.index(p.Outpoint, p.Topic, p.AtomicBEEF)
	s.mu.Unlock()
	if err != nil {
		s.host.Log("ls_bdns could not index an admitted output", map[string]any{"outpoint": p.Outpoint.String(), "topic": p.Topic, "err": err.Error()})
	}
	return nil
}

// OutputEvicted implements module.LookupService: a state or a piece the
// host no longer holds is never answered again. A state takes every state
// after it with it, since the chain is kept without a gap.
func (s *Service) OutputEvicted(_ context.Context, op *transaction.Outpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.chains {
		for i, r := range c.states {
			if r.op == *op {
				c.keep(c.states[:i])
				return nil
			}
		}
		for k, r := range c.records {
			if r.Outpoint == *op {
				delete(c.records, k)
				return nil
			}
		}
		for _, m := range c.pieces {
			for i, r := range m {
				if r.op == *op {
					s.buffered -= len(r.bytes)
					delete(m, i)
					return nil
				}
			}
		}
	}
	return nil
}

// keep sets the kept states: what they name is counted again, and a tree
// built for the old tip is forgotten. The caller holds s.mu.
func (c *chain) keep(states []*stateRow) {
	c.states, c.build = states, nil
	c.named = map[objKey]int{}
	for _, r := range states {
		c.name(r)
	}
}

// name counts a kept state's objects as named. Their pieces' bytes, kept
// for its admission, are dropped. The caller holds s.mu.
func (c *chain) name(r *stateRow) {
	for _, k := range r.objects() {
		c.named[k]++
		for _, p := range c.pieces[k] {
			if c.s != nil {
				c.s.buffered -= len(p.bytes)
			}
			p.bytes = nil
		}
	}
}

// subject reads an admitted output's BEEF and holds its subject to op.
func subject(beef []byte, op transaction.Outpoint) (*chaintoken.Wire, *transaction.Transaction, zonerec.Claim, error) {
	w, err := chaintoken.ReadWire(beef, maxStored)
	if err != nil {
		return nil, nil, "", err
	}
	tx := w.SubjectTx()
	if *tx.TxID() != op.Txid || int(op.Index) >= len(tx.Outputs) || tx.Outputs[op.Index].LockingScript == nil {
		return nil, nil, "", errors.New("the BEEF's subject is not the outpoint's transaction")
	}
	return w, tx, zonerec.Classify(*tx.Outputs[op.Index].LockingScript), nil
}

// index reads one admitted output and files it. The caller holds s.mu.
func (s *Service) index(op transaction.Outpoint, topic string, beef []byte) error {
	c := s.byTopic[topic]
	if c == nil {
		return fmt.Errorf("not a carried bdns topic: %s", topic)
	}
	w, tx, claim, err := subject(beef, op)
	if err != nil {
		return err
	}
	switch claim {
	case zonerec.ClaimPiece:
		return c.addPiece(tx, op, false)
	case zonerec.ClaimRecordSet, zonerec.ClaimOrigin:
		row, err := stateOf(w, tx, op)
		if err != nil {
			return err
		}
		return c.place(row, w, tx)
	case zonerec.ClaimAttached, zonerec.ClaimHost:
		s.prune(c)
		return c.addRecord(tx, op, false, s.now().Unix())
	}
	return fmt.Errorf("an output that claims %q", claim)
}

// addRecord files an attached or host record in its place, its writer's,
// kind's and name's, replacing a record there it supersedes (a later
// expiry, else the lower txid), as its manager admitted it (spec section
// 12.7). A restore applies the same rule, so the order of admission does
// not matter, and leaves out a record past its expiry. The caller holds
// s.mu.
func (c *chain) addRecord(tx *transaction.Transaction, op transaction.Outpoint, restoring bool, now int64) error {
	if *tx.TxID() != op.Txid || int(op.Index) >= len(tx.Outputs) {
		return errors.New("the BEEF's subject is not the outpoint's transaction")
	}
	k, err := zonerec.ReadKept(tx.Outputs[op.Index], op)
	if err != nil {
		return err
	}
	if k.Attached != nil && k.Attached.Zone != c.zone {
		return errors.New("a record of another chain")
	}
	if k.Kind() == "" {
		return fmt.Errorf("an attached record of kind %d", k.Attached.Kind)
	}
	// A carrier a restore leaves out, and one a record replaces, is queued
	// for deletion from the host's storage (Prune).
	if !k.Live(now) {
		if restoring {
			c.drop(op)
			return nil
		}
		return errors.New("a record past its expiry")
	}
	key := keyOfKept(k)
	have := c.records[key]
	// One rule for admission and a restore (zonerec.Supersedes): the later
	// expiry, else the lower txid, whatever order the carriers came in.
	if have != nil && have.Outpoint != op && have.Live(now) && !zonerec.Supersedes(k, have) {
		if !restoring {
			return fmt.Errorf("a record that %s supersedes in its place", have.Outpoint.String())
		}
		c.drop(op)
		return nil
	}
	if have != nil && have.Outpoint != op {
		c.drop(have.Outpoint)
	}
	c.records[key] = k
	return nil
}

// addPiece files a leaves piece. The first piece of an object and an index
// is the one kept: no later one takes the place of a piece a state was
// admitted with. At a restore, where the order of admission is not known,
// of two stored pieces of one place the one of the lowest txid is kept.
func (c *chain) addPiece(tx *transaction.Transaction, op transaction.Outpoint, restoring bool) error {
	p, err := pieceOf(tx, op)
	if err != nil {
		return err
	}
	if p.Zone != c.zone {
		return errors.New("a piece of another chain")
	}
	k := objKey{p.Data, p.Size}
	if c.pieces[k] == nil {
		c.pieces[k] = map[uint64]*pieceRow{}
	}
	if have := c.pieces[k][p.Index]; have != nil {
		switch {
		case have.op == op:
		case !restoring:
			return fmt.Errorf("a second piece %d of one object", p.Index)
		case bytes.Compare(op.Txid[:], have.op.Txid[:]) < 0 || (op.Txid == have.op.Txid && op.Index < have.op.Index):
			have.op = op
		}
		return nil
	}
	r := &pieceRow{op: op}
	// Until the host's storage can be read the bytes are kept for the
	// admission of the piece's state, within the bound.
	if s := c.s; s != nil && !restoring && s.storage == nil && c.named[k] == 0 && s.buffered+len(p.Bytes) <= maxBuffered {
		r.bytes = p.Bytes
		s.buffered += len(p.Bytes)
	}
	c.pieces[k][p.Index] = r
	return nil
}

// stateOf reads a token's row from its BEEF.
func stateOf(w *chaintoken.Wire, tx *transaction.Transaction, op transaction.Outpoint) (*stateRow, error) {
	st, at, err := zonerec.ReadState(tx)
	if err != nil {
		return nil, err
	}
	if uint32(at) != op.Index { //nolint:gosec // bounded by the transaction's outputs
		return nil, errors.New("the token is another output")
	}
	r := &stateRow{op: op, st: st}
	if e := w.Entry(op.Txid); e != nil && e.Bump >= 0 && tx.MerklePath != nil {
		r.mined, r.height = true, tx.MerklePath.BlockHeight
	}
	if k, unknown := st.HostStops(); unknown {
		r.critical = &k
	}
	return r, nil
}

// place files an admitted state by the rules its manager admitted it by:
// after the state before it, in an empty place or in an unmined rival's
// when this one is mined. The caller holds s.mu.
func (c *chain) place(r *stateRow, w *chaintoken.Wire, tx *transaction.Transaction) error {
	if r.st.ID() != c.zone {
		return errors.New("a state of another chain")
	}
	seq := r.st.Seq()
	if seq < uint64(len(c.states)) {
		cur := c.states[seq]
		if cur.op == r.op {
			// Admitted again: the same bytes, so the row stands.
			if r.mined && !cur.mined {
				cur.mined, cur.height = true, r.height
			}
			return nil
		}
		if cur.mined || !r.mined {
			return fmt.Errorf("a rival of %s at seq %d", cur.op.Txid.String(), seq)
		}
		for _, d := range c.states[seq:] {
			c.displaced[d.op.Txid] = true
		}
		c.keep(c.states[:seq])
	}
	if seq != uint64(len(c.states)) {
		return fmt.Errorf("seq %d after %d states", seq, len(c.states))
	}
	if seq > 0 {
		prev := c.states[seq-1]
		spends := false
		for _, in := range tx.Inputs {
			spends = spends || (*in.SourceTXID == prev.op.Txid && in.SourceTxOutIndex == prev.op.Index)
		}
		if !spends {
			return fmt.Errorf("seq %d does not spend the state before it", seq)
		}
		// Every shape carries the state before proven, and the manager held
		// that proof to the headers.
		if e := w.Entry(prev.op.Txid); e != nil && e.Bump >= 0 && e.Tx != nil && e.Tx.MerklePath != nil && !prev.mined {
			prev.mined, prev.height = true, e.Tx.MerklePath.BlockHeight
		}
	}
	if l, ok := c.checked[r.op]; ok {
		r.check = &l
		delete(c.checked, r.op)
	}
	c.states, c.build = append(c.states, r), nil
	c.name(r)
	return nil
}

// candidate is a state found at a restore, before the kept chain is known.
type candidate struct {
	row    *stateRow
	inputs []transaction.Outpoint
	// proves are the blocks of the transactions its BEEF carries proven.
	proves map[chainhash.Hash]uint32
	score  float64
}

// Restore implements module.Restorer: the index from the host's unspent
// rows. A chain's spent tokens are not among them, so each unspent token is
// walked back to seq 0 through storage. Where two states stand at one seq
// (an unmined rival a mined state replaced stays in the host's storage)
// the mined one is kept, else the one admitted first. The new index is
// built beside the old one, with no lock held while storage is read, and
// then put in its place.
func (s *Service) Restore(ctx context.Context, outputs []bmodule.Output, storage bmodule.RestoreStorage) (int, error) {
	s.mu.Lock()
	fresh := map[string]*chain{}
	for topic, c := range s.byTopic {
		fresh[topic] = newChain(nil, c.zone)
	}
	s.mu.Unlock()
	found := map[*chain]map[transaction.Outpoint]*candidate{}
	for _, c := range fresh {
		found[c] = map[transaction.Outpoint]*candidate{}
	}
	sorted := append([]bmodule.Output(nil), outputs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Score < sorted[j].Score })
	n := 0
	for _, o := range sorted {
		c := fresh[o.Topic]
		if c == nil || o.Beef == nil {
			continue
		}
		if err := restore(ctx, c, found[c], o, storage, s.now().Unix()); err != nil {
			s.host.Log("ls_bdns could not restore a row", map[string]any{"outpoint": o.Outpoint.String(), "topic": o.Topic, "err": err.Error()})
			continue
		}
		n++
	}
	for c, set := range found {
		c.rebuild(set)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storage, s.buffered = storage, 0
	for topic, f := range fresh {
		if c := s.byTopic[topic]; c != nil {
			c.displaced, c.pieces, c.records = f.displaced, f.pieces, f.records
			for op := range f.drops {
				c.drop(op)
			}
			// A carrier queued before the restore that the restored index
			// keeps is never deleted.
			for _, k := range c.records {
				delete(c.drops, k.Outpoint)
			}
			c.keep(f.states)
		}
	}
	return n, nil
}

// restore files a piece, or walks a token back to seq 0, collecting every
// state on the way. c is a chain no one else reads yet.
func restore(ctx context.Context, c *chain, set map[transaction.Outpoint]*candidate, o bmodule.Output, storage bmodule.RestoreStorage, now int64) error {
	for o.Beef != nil {
		w, tx, claim, err := subject(o.Beef, o.Outpoint)
		if err != nil {
			return err
		}
		switch claim {
		case zonerec.ClaimPiece:
			return c.addPiece(tx, o.Outpoint, true)
		case zonerec.ClaimAttached, zonerec.ClaimHost:
			return c.addRecord(tx, o.Outpoint, true, now)
		}
		if claim != zonerec.ClaimRecordSet && claim != zonerec.ClaimOrigin {
			return fmt.Errorf("an output that claims %q", claim)
		}
		if set[o.Outpoint] != nil {
			return nil
		}
		row, err := stateOf(w, tx, o.Outpoint)
		if err != nil {
			return err
		}
		if row.st.ID() != c.zone {
			return errors.New("a state of another chain")
		}
		if o.BlockHeight != 0 {
			row.mined, row.height = true, o.BlockHeight
		}
		cd := &candidate{row: row, score: o.Score, proves: map[chainhash.Hash]uint32{}}
		for _, in := range tx.Inputs {
			cd.inputs = append(cd.inputs, transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex})
			if e := w.Entry(*in.SourceTXID); e != nil && e.Bump >= 0 && e.Tx != nil && e.Tx.MerklePath != nil {
				cd.proves[e.Txid] = e.Tx.MerklePath.BlockHeight
			}
		}
		set[o.Outpoint] = cd
		if row.st.Seq() == 0 || storage == nil {
			return nil
		}
		// The state before: the input that spends a token the host holds.
		o = bmodule.Output{}
		for _, in := range cd.inputs {
			if set[in] != nil {
				return nil
			}
			in := in
			po, err := storage.FindOutput(ctx, &in, c.topic)
			if err != nil {
				return err
			}
			if po != nil && po.Beef != nil && po.OutputScript != nil && zonerec.Classify(*po.OutputScript) == claim {
				o = *po
				break
			}
		}
	}
	return nil
}

// rebuild keeps one state at each seq from the candidates. c is a chain no
// one else reads yet.
func (c *chain) rebuild(set map[transaction.Outpoint]*candidate) {
	bySeq := map[uint64][]*candidate{}
	for _, cd := range set {
		bySeq[cd.row.st.Seq()] = append(bySeq[cd.row.st.Seq()], cd)
		// A state something follows is mined: its successor was admitted
		// only with it proven.
		for _, in := range cd.inputs {
			if p := set[in]; p != nil && p.row.st.Seq()+1 == cd.row.st.Seq() {
				p.row.mined = true
				if h := cd.proves[in.Txid]; h != 0 && p.row.height == 0 {
					p.row.height = h
				}
			}
		}
	}
	for seq := uint64(0); ; seq++ {
		var best *candidate
		for _, cd := range bySeq[seq] {
			if seq > 0 && !spendsOutpoint(cd.inputs, c.states[seq-1].op) {
				continue
			}
			switch {
			case best == nil, cd.row.mined && !best.row.mined:
				best = cd
			case cd.row.mined == best.row.mined && (cd.score < best.score ||
				(cd.score == best.score && bytes.Compare(cd.row.op.Txid[:], best.row.op.Txid[:]) < 0)):
				best = cd
			}
		}
		if best == nil {
			break
		}
		c.states = append(c.states, best.row)
	}
	kept := map[transaction.Outpoint]bool{}
	for _, r := range c.states {
		kept[r.op] = true
	}
	for op := range set {
		if !kept[op] {
			c.displaced[op.Txid] = true
		}
	}
}

func spendsOutpoint(inputs []transaction.Outpoint, op transaction.Outpoint) bool {
	for _, in := range inputs {
		if in == op {
			return true
		}
	}
	return false
}

// refresh asks the host's storage, at most every askEvery, whether the
// chain's unmined tip has mined, in case the host learned its proof. The
// caller does not hold s.mu: the index is locked to read the tip and again
// to mark it, never while storage or the headers are read, and the mark is
// applied only if the row is still the one kept at its seq.
func (s *Service) refresh(ctx context.Context, c *chain) {
	s.mu.Lock()
	n := len(c.states)
	if n == 0 || c.states[n-1].mined || s.storage == nil || s.now().Sub(c.states[n-1].asked) < askEvery {
		s.mu.Unlock()
		return
	}
	tip, storage := c.states[n-1], s.storage
	tip.asked = s.now()
	op, seq := tip.op, tip.st.Seq()
	s.mu.Unlock()

	o, err := storage.FindOutput(ctx, &op, c.topic)
	if err != nil || o == nil || o.Beef == nil {
		return
	}
	tx, err := chaintoken.Stored(o.Beef, maxStored)
	if err != nil || *tx.TxID() != op.Txid || !chaintoken.Mined(ctx, tx, s.headers) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq < uint64(len(c.states)) && c.states[seq] == tip {
		tip.mined, tip.height = true, tx.MerklePath.BlockHeight
	}
}

// latest is the state a question is answered from: the highest kept state
// that is believed, which is every mined state and an unmined one until its
// lapse time. The caller holds s.mu.
func (s *Service) latest(c *chain) *stateRow {
	n := len(c.states)
	if n == 0 {
		return nil
	}
	tip := c.states[n-1]
	now := s.now().Unix()
	if tip.mined || now <= 0 || uint64(now) <= tip.st.Lapse() {
		return tip
	}
	if n == 1 {
		return nil
	}
	return c.states[n-2]
}

// Query is a question to ls_bdns, as JSON. Kind is one of the Kinds; Zone
// is an identifier in lower-case hex.
type Query struct {
	Kind string `json:"kind"`
	Zone string `json:"zone"`
	// From and Limit page a log: states from seq From, at most Limit.
	From  uint64 `json:"from,omitempty"`
	Limit int    `json:"limit,omitempty"`
	// Seq names the state whose leaves are asked for; absent is the latest.
	Seq *uint64 `json:"seq,omitempty"`
	// Name, Type and Scope name what a proof is about: a name's labels,
	// leftmost first (no labels is the apex); a type, 0 or absent for the
	// whole name; a scope in hex, absent for none.
	Name  *[]string `json:"name,omitempty"`
	Type  uint16    `json:"type,omitempty"`
	Scope string    `json:"scope,omitempty"`
	// Host narrows a records question to the records about one host key,
	// in 66 lower-case hex digits: members and findings that name it, its
	// host record.
	Host string `json:"host,omitempty"`
}

// The kinds of question.
const (
	KindState  = "state"  // freeform: the latest state, whether it is mined and renderable
	KindLog    = "log"    // the chain's states from a seq onward, as outputs
	KindLeaves = "leaves" // a state's leaves object: its pieces in order, as outputs
	// KindSigs is a signed origin state's signatures object (spec section
	// 6.1): its pieces in order, as outputs. A question of its own, so that
	// leaves answers exactly the leaves object's pieces, as readers expect.
	KindSigs  = "sigs"
	KindProof = "proof" // freeform: a proof for a name and type, or a whole name, against the latest state
	// The live records of spec section 12.7, as outputs.
	KindMembers    = "members"
	KindHosts      = "hosts"
	KindFindings   = "findings"
	KindChallenges = "challenges"
)

// Kinds lists every kind, for documentation and metrics.
var Kinds = []string{KindState, KindLog, KindLeaves, KindSigs, KindProof, KindMembers, KindHosts, KindFindings, KindChallenges}

// recordKinds are the records each records question answers.
var recordKinds = map[string]zonerec.Kind{
	KindMembers: zonerec.KindMemberRecord, KindHosts: zonerec.KindHostRecord,
	KindFindings: zonerec.KindFindingRecord, KindChallenges: zonerec.KindChallengeRecord,
}

// StateAnswer is the state answer, and the head of the proof answer: which
// state the host answers from, and what a token's bytes do not show.
type StateAnswer struct {
	Zone  string `json:"zone"`
	Chain string `json:"chain"`
	Seq   uint64 `json:"seq"`
	// Token is the state's token, "<txid>.<vout>".
	Token string `json:"token"`
	// Mined says the host knows the token mined; Height is its block.
	Mined  bool   `json:"mined"`
	Height uint32 `json:"height,omitempty"`
	Lapse  uint64 `json:"lapse"`
	// Renderable is false when the state, or a state before it in the
	// chain, has a critical extension this host does not know (Critical is
	// the kind of the first such), or when the state itself fails one of
	// checks C2 to C7 or the guard check (Check is its label, C2 to C7's
	// when both apply).
	Renderable bool    `json:"renderable"`
	Critical   *uint64 `json:"critical,omitempty"`
	Check      string  `json:"check,omitempty"`
	// Held is the highest seq the host keeps: above Seq while an unmined
	// state past its lapse time is not answered.
	Held uint64 `json:"held"`
}

// ProofAnswer is the proof answer: the state, and when it is renderable
// its count and root and the proof's byte form (zonerec.Proof), in base64.
type ProofAnswer struct {
	StateAnswer
	Count *uint64 `json:"count,omitempty"`
	Root  string  `json:"root,omitempty"`
	Proof string  `json:"proof,omitempty"`
}

// ParseQuery reads a question: at most MaxQuestion bytes, one JSON object
// of the known members and nothing after it, a known kind, a zone, and
// what its kind needs.
func ParseQuery(raw []byte) (*Query, error) {
	if len(raw) > MaxQuestion {
		return nil, fmt.Errorf("ls_bdns: a question of more than %d bytes", MaxQuestion)
	}
	if err := members(raw); err != nil {
		return nil, err
	}
	var q Query
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, fmt.Errorf("ls_bdns: the query is not {kind, zone, from, limit, seq, name, type, scope, host}: %w", err)
	}
	if _, ok := ParseZone(q.Zone); !ok {
		return nil, errors.New("ls_bdns: a zone is 64 lower-case hex digits")
	}
	if q.Limit < 0 || q.Limit > MaxAnswer {
		return nil, fmt.Errorf("ls_bdns: limit is 0 to %d", MaxAnswer)
	}
	if q.Host != "" {
		b, err := hex.DecodeString(q.Host)
		if err != nil || strings.ToLower(q.Host) != q.Host || zonerec.CheckKey(b) != nil {
			return nil, errors.New("ls_bdns: a host is a key in 66 lower-case hex digits")
		}
		if q.Kind != KindMembers && q.Kind != KindFindings && q.Kind != KindHosts {
			return nil, fmt.Errorf("ls_bdns: %s takes no host", q.Kind)
		}
	}
	switch q.Kind {
	case KindState, KindLog, KindLeaves, KindSigs:
	case KindMembers, KindHosts, KindFindings, KindChallenges:
		if q.Name != nil {
			if err := zonerec.Name(*q.Name).Check(); err != nil {
				return nil, fmt.Errorf("ls_bdns: name: %w", err)
			}
		}
	case KindProof:
		if q.Name == nil {
			return nil, errors.New("ls_bdns: a proof needs a name, an array of labels")
		}
		if err := zonerec.Name(*q.Name).Check(); err != nil {
			return nil, fmt.Errorf("ls_bdns: name: %w", err)
		}
		if q.Type == 0 && q.Scope != "" {
			return nil, errors.New("ls_bdns: a whole name takes no scope")
		}
		if q.Scope != "" {
			if b, ok := ParseZone(q.Scope); !ok || b == [32]byte{} {
				return nil, errors.New("ls_bdns: a scope is 64 lower-case hex digits, not all zero")
			}
		}
	default:
		return nil, fmt.Errorf("ls_bdns: kind is one of %s", strings.Join(Kinds, ", "))
	}
	return &q, nil
}

// queryMembers are a question's members, spelled exactly so.
var queryMembers = map[string]bool{"kind": true, "zone": true, "from": true, "limit": true, "seq": true, "name": true, "type": true, "scope": true, "host": true}

// members holds a question to one JSON object whose members are each one
// of queryMembers, spelled exactly (encoding/json alone would take "KIND"
// for "kind"), none twice (it would take the last), with nothing after it.
func members(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	not := errors.New("ls_bdns: the query is not one JSON object {kind, zone, from, limit, seq, name, type, scope, host}")
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return not
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return not
		}
		if !queryMembers[k] {
			return fmt.Errorf("ls_bdns: the query has a member %q", k)
		}
		if seen[k] {
			return fmt.Errorf("ls_bdns: the query has the member %q twice", k)
		}
		seen[k] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return not
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return not
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("ls_bdns: bytes after the query")
	}
	return nil
}

// stopped is the kind of the first unknown critical extension among the
// chain's states up to r, or nil: such an extension stops the chain, not
// the state, so no state at or after it is renderable (spec section 12.4).
// The caller holds s.mu.
func (c *chain) stopped(r *stateRow) *uint64 {
	for _, x := range c.states {
		if x.critical != nil {
			return x.critical
		}
		if x == r {
			break
		}
	}
	return nil
}

// stateAnswer is the state answer of r, whose check verdict is known. The
// caller holds s.mu.
func (s *Service) stateAnswer(c *chain, r *stateRow) StateAnswer {
	critical := c.stopped(r)
	check := ""
	if critical == nil && r.check != nil {
		check = *r.check
	}
	return StateAnswer{Zone: hex.EncodeToString(c.zone[:]), Chain: string(r.st.Chain), Seq: r.st.Seq(), Token: r.op.String(),
		Mined: r.mined, Height: r.height, Lapse: r.st.Lapse(), Renderable: critical == nil && check == "", Critical: critical,
		Check: check, Held: uint64(len(c.states) - 1)}
}

// checkRow learns whether r fails one of checks C2 to C7 or the guard
// check, when that is not yet known (verdicts), its leaves read back outside
// the lock. A state with an unknown critical extension is not checked (spec
// section 12.4). The caller does not hold s.mu.
func (s *Service) checkRow(ctx context.Context, c *chain, r *stateRow) error {
	s.mu.Lock()
	known := r.check != nil || r.critical != nil
	s.mu.Unlock()
	if known {
		return nil
	}
	if err := s.verdicts(ctx, c, r.st.Seq()+1); err != nil {
		return err
	}
	s.mu.Lock()
	known = r.check != nil
	s.mu.Unlock()
	if known {
		return nil
	}
	// r left the chain meanwhile: its own checks alone.
	_, label, err := c.ownCheck(ctx, r.st)
	if err != nil {
		return err
	}
	s.setCheck(r, label)
	return nil
}

func formulas(ops []transaction.Outpoint) *lookup.LookupAnswer {
	ans := &lookup.LookupAnswer{Type: lookup.AnswerTypeFormula, Formulas: make([]lookup.LookupFormula, 0, len(ops))}
	for i := range ops {
		ans.Formulas = append(ans.Formulas, lookup.LookupFormula{Outpoint: &ops[i]})
	}
	return ans
}

// records answers a records question: the live records of its kind on the
// chain, narrowed to a name and a host when the question names them, in
// order (records names it), from the entry from, at most limit. The caller
// holds s.mu.
func (s *Service) records(c *chain, q *Query) *lookup.LookupAnswer {
	s.prune(c)
	kind := recordKinds[q.Kind]
	var host []byte
	if q.Host != "" {
		host, _ = hex.DecodeString(q.Host)
	}
	var name zonerec.Name
	if q.Name != nil {
		name = zonerec.Name(*q.Name)
	}
	now := s.now().Unix()
	// The hosts that live members at the name name, for a hosts question.
	var at map[string]bool
	if kind == zonerec.KindHostRecord && q.Name != nil {
		at = map[string]bool{}
		for k, r := range c.records {
			if k.kind == zonerec.KindMemberRecord && r.Live(now) && r.Name().Equal(name) {
				at[string(r.Names)] = true
			}
		}
	}
	var out []*zonerec.Kept
	for k, r := range c.records {
		switch {
		case k.kind != kind, !r.Live(now):
		case kind == zonerec.KindHostRecord && (host != nil && !bytes.Equal(r.Writer(), host) || at != nil && !at[k.writer]):
		case kind != zonerec.KindHostRecord && (q.Name != nil && !r.Name().Equal(name) || host != nil && !bytes.Equal(r.Names, host)):
		default:
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Name().KeyPrefix(), out[j].Name().KeyPrefix()
		if d := bytes.Compare(a, b); d != 0 {
			return d < 0
		}
		return bytes.Compare(out[i].Writer(), out[j].Writer()) < 0
	})
	limit := q.Limit
	if limit == 0 {
		limit = MaxAnswer
	}
	var ops []transaction.Outpoint
	for i := q.From; i < uint64(len(out)) && len(ops) < limit; i++ {
		ops = append(ops, out[i].Outpoint)
	}
	return formulas(ops)
}

// Lookup implements module.LookupService. log, leaves and the records
// questions are formula answers, outpoints the engine hydrates with their
// BEEF; state and proof are freeform. A chain the host does not carry, or
// holds nothing of, is an empty answer, never an error.
func (s *Service) Lookup(ctx context.Context, q *lookup.LookupQuestion) (*lookup.LookupAnswer, error) {
	if q == nil || q.Service != zonerec.LookupService {
		return nil, fmt.Errorf("ls_bdns: not a question for %s", zonerec.LookupService)
	}
	query, err := ParseQuery(q.Query)
	if err != nil {
		return nil, err
	}
	zone, _ := ParseZone(query.Zone)
	if s.host != nil {
		s.host.Metrics().Inc("bdns_lookups_total", map[string]string{"kind": query.Kind}, 1)
	}
	s.mu.Lock()
	c := s.chains[zone]
	if _, ok := recordKinds[query.Kind]; ok {
		defer s.mu.Unlock()
		if c == nil {
			return formulas(nil), nil
		}
		return s.records(c, query), nil
	}
	s.mu.Unlock()
	if c != nil {
		s.refresh(ctx, c)
	}
	s.mu.Lock()
	var latest *stateRow
	if c != nil {
		latest = s.latest(c)
	}
	if latest != nil && (query.Kind == KindState || query.Kind == KindProof) {
		s.mu.Unlock()
		if err := s.checkRow(ctx, c, latest); err != nil {
			return nil, err
		}
		s.mu.Lock()
		// The chain may have moved while the lock was let go: answer the
		// latest state as it is now, once it is checked too. Should it
		// move again meanwhile, the state checked first is answered.
		if now := s.latest(c); now != nil && now != latest {
			s.mu.Unlock()
			if err := s.checkRow(ctx, c, now); err != nil {
				return nil, err
			}
			s.mu.Lock()
			if s.latest(c) == now {
				latest = now
			}
		}
	}
	if latest == nil {
		s.mu.Unlock()
		if query.Kind == KindState || query.Kind == KindProof {
			return &lookup.LookupAnswer{Type: lookup.AnswerTypeFreeform, Result: nil}, nil
		}
		return formulas(nil), nil
	}
	switch query.Kind {
	case KindState:
		defer s.mu.Unlock()
		return &lookup.LookupAnswer{Type: lookup.AnswerTypeFreeform, Result: s.stateAnswer(c, latest)}, nil
	case KindLog:
		defer s.mu.Unlock()
		limit := query.Limit
		if limit == 0 {
			limit = MaxAnswer
		}
		var ops []transaction.Outpoint
		for seq := query.From; seq <= latest.st.Seq() && len(ops) < limit; seq++ {
			ops = append(ops, c.states[seq].op)
		}
		return formulas(ops), nil
	case KindLeaves, KindSigs:
		defer s.mu.Unlock()
		of := latest
		if query.Seq != nil {
			if *query.Seq > latest.st.Seq() {
				return formulas(nil), nil
			}
			of = c.states[*query.Seq]
		}
		key, ok := of.object(), true
		if query.Kind == KindSigs {
			key, ok = of.sigs()
		}
		var ops []transaction.Outpoint
		if ok {
			for _, r := range c.pieceRows(key) {
				ops = append(ops, r.op)
			}
		}
		return formulas(ops), nil
	}
	// A proof. The state's leaves are read and hashed outside the lock, once
	// for everyone who asks meanwhile; a failure stands, too, until the
	// chain's states change.
	ans := ProofAnswer{StateAnswer: s.stateAnswer(c, latest)}
	if !ans.Renderable {
		s.mu.Unlock()
		return &lookup.LookupAnswer{Type: lookup.AnswerTypeFreeform, Result: ans}, nil
	}
	b, mine := c.build, false
	if b == nil || b.of != latest.op.Txid {
		b, mine = &treeBuild{of: latest.op.Txid, done: make(chan struct{})}, true
		c.build = b
	}
	s.mu.Unlock()
	if mine {
		s.builds.Add(1)
		// Not the asker's context: its cancellation is not the state's failure.
		b.tree, b.err = c.leaves(context.WithoutCancel(ctx), latest)
		close(b.done)
	} else {
		select {
		case <-b.done:
		case <-ctx.Done():
			return nil, fmt.Errorf("ls_bdns: %w", ctx.Err())
		}
	}
	if b.err != nil {
		return nil, b.err
	}
	tree := b.tree
	var p *zonerec.Proof
	if query.Type == 0 {
		p, err = tree.ProveName(*query.Name)
	} else {
		var scope []byte
		if query.Scope != "" {
			scope, _ = hex.DecodeString(query.Scope)
		}
		p, err = tree.ProveKey(*query.Name, query.Type, scope)
	}
	if err != nil {
		return nil, fmt.Errorf("ls_bdns: %w", err)
	}
	enc, err := p.Encode()
	if err != nil {
		return nil, fmt.Errorf("ls_bdns: %w", err)
	}
	root := latest.st.Root()
	count := latest.st.Count()
	ans.Count, ans.Root, ans.Proof = &count, hex.EncodeToString(root[:]), base64.StdEncoding.EncodeToString(enc)
	return &lookup.LookupAnswer{Type: lookup.AnswerTypeFreeform, Result: ans}, nil
}

// leaves reads a state's leaves object back and hashes it into a tree,
// held again to the state it was admitted under.
func (c *chain) leaves(ctx context.Context, r *stateRow) (*zonerec.Tree, error) {
	object, err := c.Object(ctx, r.st.Data(), r.st.Size())
	if err != nil {
		return nil, fmt.Errorf("ls_bdns: the leaves object: %w", err)
	}
	if object == nil {
		return nil, errors.New("ls_bdns: the host cannot read the state's leaves object")
	}
	leaves, err := r.st.Check(object)
	if err != nil {
		return nil, fmt.Errorf("ls_bdns: the leaves object: %w", err)
	}
	return zonerec.NewTree(leaves)
}

// GetDocumentation implements module.LookupService.
func (*Service) GetDocumentation() string {
	return strings.Join([]string{
		"# " + zonerec.LookupService,
		"",
		"Answers every bdns chain this host carries (bdns docs/spec.md section 13). A query is JSON",
		"`{kind, zone, from, limit, seq, name, type, scope, host}`: `state` (freeform: the latest state the",
		"host answers from, whether its token is mined and whether it can be rendered), `log` (the chain's",
		"states from `from`, as outputs), `leaves` (the pieces of a state's leaves object in order, as",
		"outputs), `sigs` (the pieces of a signed origin state's signatures object in order, as outputs),",
		"`proof` (freeform: a proof of presence or absence for a name and type, or for a",
		"whole name, against the latest state), and `members`, `findings`, `challenges` and `hosts` (the",
		"live records on carriers, as outputs, at `name` and about `host` when the question names them;",
		"`hosts` with a `name` is the host records of the hosts the live members at that name name).",
	}, "\n")
}

// GetMetaData implements module.LookupService.
func (*Service) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: zonerec.LookupService, Description: "bdns chains: states, leaves, proofs, members and host records."}
}
