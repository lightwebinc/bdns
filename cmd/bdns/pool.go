package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/chaincfg"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/chainview"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"

	"github.com/lightwebinc/bdns/zonerec"
)

// The pool is every output a publishing command spends, made and mined
// ahead of time, so that a publish never makes its funding and never waits
// for a block:
//
//   - chain outputs, key id chain: one is a new chain's anchor and pays for
//     its first token;
//   - leaves outputs, key id leaves: one funds the carrier of each leaves
//     piece;
//   - fee coins, the wallet's own key: one pays for each later token;
//   - attach and host outputs, key ids attach and host under [1, "bdns
//     member"]: one funds the carrier of each attached record and each
//     host record a web host writes (webhost.go).
//
// bdns fund makes them all in one transaction, a split, paid for by a
// wallet coin. Its outputs are ready once it has a proof. The fee coins
// and the change are the wallet's (wallet/wallet.json) from then on; the
// chain and leaves outputs are counted here, in state.json.

// The lots of a split, by the chain's protocol their key is derived under.
const (
	lotChainSet     = "chain/record-set"
	lotChainOrigin  = "chain/origin"
	lotLeavesSet    = "leaves/record-set"
	lotLeavesOrigin = "leaves/origin"
	lotAttach       = "attach"
	lotHost         = "host"
	lotFees         = "fees"
)

// lotKinds ends with the fee coins, which are the wallet's and in no lot.
var lotKinds = []string{lotChainSet, lotChainOrigin, lotLeavesSet, lotLeavesOrigin, lotAttach, lotHost, lotFees}

var lotNames = map[string]string{lotChainSet: "record set chain outputs", lotChainOrigin: "origin chain outputs",
	lotLeavesSet: "record set leaves outputs", lotLeavesOrigin: "origin leaves outputs",
	lotAttach: "attach outputs", lotHost: "host outputs", lotFees: "fee coins"}

func leavesLot(k zonerec.Chain) string { return "leaves/" + string(k) }

// leavesSats is what a leaves output holds: a carrier is never mined, so
// its one satoshi is spent by nothing.
const leavesSats = 1

// Depths is how deep bdns fund builds the pool, and what its outputs hold.
type Depths struct {
	// ChainSats is what a chain output holds: a first token's satoshi and
	// its fee. FeeSats is what a fee coin holds.
	ChainSats uint64 `json:"chain_sats"`
	FeeSats   uint64 `json:"fee_sats"`
	// Fees is how many fee coins are kept: one for each state after a
	// chain's first.
	Fees int `json:"fees"`
	// LeavesOrigin and LeavesRecordSet are leaves outputs: one for each
	// 128 KiB of a state's leaves object.
	LeavesOrigin    int `json:"leaves_origin"`
	LeavesRecordSet int `json:"leaves_record_set"`
	// Attach and Host are a web host's: an attach output for each member,
	// finding or challenge written or renewed, a host output for each host
	// record. A publisher's home needs none.
	Attach int `json:"attach,omitempty"`
	Host   int `json:"host,omitempty"`
	// Origins and RecordSets are chain outputs: one for each new chain.
	Origins    int `json:"origins"`
	RecordSets int `json:"record_sets"`
}

var defaultDepths = Depths{ChainSats: 1000, FeeSats: 1000, Fees: 8, LeavesOrigin: 16, LeavesRecordSet: 16, Origins: 2, RecordSets: 1}

func (d *Depths) check() error {
	if *d == (Depths{}) {
		*d = defaultDepths
	}
	for _, n := range []int{d.Fees, d.LeavesOrigin, d.LeavesRecordSet, d.Origins, d.RecordSets, d.Attach, d.Host} {
		if n < 0 {
			return errors.New("pool: a depth is not negative")
		}
	}
	// One split holds them all, and every carrier's BEEF carries its split.
	if n := d.total(); n > 1000 {
		return fmt.Errorf("pool: %d outputs, at most 1000", n)
	}
	if d.ChainSats < 200 || d.FeeSats < 100 {
		return errors.New("pool: chain_sats is at least 200 and fee_sats at least 100")
	}
	return nil
}

// total is how many outputs a split to these depths holds at most.
func (d Depths) total() int {
	return d.Fees + d.LeavesOrigin + d.LeavesRecordSet + d.Origins + d.RecordSets + d.Attach + d.Host
}

func (d Depths) of(kind string) int {
	switch kind {
	case lotAttach:
		return d.Attach
	case lotHost:
		return d.Host
	case lotChainSet:
		return d.RecordSets
	case lotChainOrigin:
		return d.Origins
	case lotLeavesSet:
		return d.LeavesRecordSet
	case lotLeavesOrigin:
		return d.LeavesOrigin
	}
	return d.Fees
}

// Lot is a run of a split's outputs of one kind: Count outputs from First,
// of which the first Used were handed out. Free are those of them given
// back by a transaction that was dropped: they are handed out again first.
type Lot struct {
	Kind  string   `json:"kind"`
	First uint32   `json:"first"`
	Count uint32   `json:"count"`
	Used  uint32   `json:"used"`
	Free  []uint32 `json:"free,omitempty"`
	Sats  uint64   `json:"sats"`
}

// left is how many of the lot's outputs nothing has taken.
func (l *Lot) left() int { return int(l.Count-l.Used) + len(l.Free) }

// Intent is a wallet coin a command is about to take, and what for. It is
// saved before the coin leaves the wallet and dropped in the save that
// records the transaction the coin pays for, so a command stopped between
// the two leaves a record of the coin, and the next one returns it.
type Intent struct {
	Coin bwallet.Output `json:"coin"`
	For  string         `json:"for"`
}

// SpentElsewhere is an output a dropped transaction took that the network
// shows spent by another transaction.
type SpentElsewhere struct {
	Outpoint string `json:"outpoint"`
	By       string `json:"by,omitempty"`
	Dropped  string `json:"dropped"`
}

// Split is one transaction of bdns fund.
type Split struct {
	Tx
	// Coin is the wallet coin it spends, until it mined.
	Coin *bwallet.Output `json:"coin,omitempty"`
	Lots []*Lot          `json:"lots"`
	// Wallet are the outputs that pay the wallet's key, fee coins and
	// change: they enter the wallet when the split has its proof. The
	// first Fees of them are fee coins.
	Wallet []uint32 `json:"wallet,omitempty"`
	Fees   int      `json:"fees,omitempty"`
	// Withdraw marks a withdrawal (bdns withdraw): a payment of wallet coin
	// back to the home's BRC-100 wallet, recorded as a split with no lots
	// so that it is sent again, proven and refused as one is. Its change,
	// if any, is its one Wallet output; More are the coins it spends past
	// Coin, until it mined.
	Withdraw bool             `json:"withdraw,omitempty"`
	More     []bwallet.Output `json:"more,omitempty"`
	// Remit is a withdrawal's notice: what the wallet needs to take the
	// payment. It is in the record, which is saved before anything else
	// of a withdrawal exists, so a notice never names a payment this home
	// did not record.
	Remit *withdrawal `json:"remit,omitempty"`
}

// what names a recorded transaction in a message.
func (s *Split) what() string {
	if s.Withdraw {
		return "withdrawal"
	}
	return "split"
}

// coins are the wallet coins it spends, until it mined.
func (s *Split) coins() []bwallet.Output {
	var out []bwallet.Output
	if s.Coin != nil {
		out = append(out, *s.Coin)
	}
	return append(out, s.More...)
}

// ref is one pool output.
type ref struct {
	split *Split
	lot   *Lot
	vout  uint32
}

// depth is how many outputs of a kind are ready, and how many wait for a
// block.
type depth struct {
	Ready   int `json:"ready"`
	Pending int `json:"pending"`
}

// feeNeed is what a fee coin must hold to pay for a token whose record is
// n bytes: the record, and a transaction's inputs, outputs and signatures
// around it.
func (h *home) feeNeed(ctx context.Context, n int) uint64 {
	f, err := h.feePolicy(ctx).For(n + 600)
	if err != nil || f == 0 {
		return 1
	}
	return f
}

// depths counts the pool. A fee coin is a wallet coin that pays for a
// small token.
func (h *home) depths(ctx context.Context) map[string]depth {
	out := map[string]depth{}
	for _, s := range h.st.Splits {
		for _, l := range s.Lots {
			d := out[l.Kind]
			if s.BumpHex != "" {
				d.Ready += l.left()
			} else {
				d.Pending += l.left()
			}
			out[l.Kind] = d
		}
		// The change is no fee coin until it is the wallet's.
		if s.BumpHex == "" {
			d := out[lotFees]
			d.Pending += s.Fees
			out[lotFees] = d
		}
	}
	need, tip, d := h.feeNeed(ctx, 300), h.height(ctx), out[lotFees]
	for _, o := range h.coin.Outputs() {
		switch {
		case o.Satoshis < need:
		case o.Unproven || !o.Spendable(tip):
			d.Pending++
		default:
			d.Ready++
		}
	}
	out[lotFees] = d
	return out
}

func (h *home) depthLines(ctx context.Context) []string {
	d := h.depths(ctx)
	out := make([]string, 0, len(lotKinds)+1)
	for _, k := range lotKinds {
		out = append(out, fmt.Sprintf("%-26s %d ready, %d waiting for a block", lotNames[k], d[k].Ready, d[k].Pending))
	}
	return append(out, fmt.Sprintf("%-26s %d output(s), %d satoshis", "wallet", h.coin.Count(), h.coin.Balance()))
}

// shallow is the error of a pool that cannot give what a command needs.
func (h *home) shallow(ctx context.Context, kind string, need int) error {
	d := h.depths(ctx)[kind]
	return failf(exitPool, "the pool is too shallow: this needs %d of the %s and %d are ready (%d waiting for a block); run bdns fund\n  %s",
		need, lotNames[kind], d.Ready, d.Pending, strings.Join(h.depthLines(ctx), "\n  "))
}

// peek is the next n ready outputs of a kind, spent by nothing yet. The
// caller uses them once what it builds is checked.
func (h *home) peek(ctx context.Context, kind string, n int) ([]ref, error) {
	var out []ref
	for _, s := range h.st.Splits {
		if s.BumpHex == "" {
			continue
		}
		for _, l := range s.Lots {
			if l.Kind != kind {
				continue
			}
			for _, v := range l.Free {
				if len(out) < n {
					out = append(out, ref{split: s, lot: l, vout: v})
				}
			}
			for i := l.Used; i < l.Count && len(out) < n; i++ {
				out = append(out, ref{split: s, lot: l, vout: l.First + i})
			}
		}
	}
	if len(out) < n {
		return nil, h.shallow(ctx, kind, n)
	}
	return out, nil
}

// use marks an output taken: one that was given back, or the lot's next.
// peek hands a lot's outputs out in that order.
func use(r ref) {
	for i, v := range r.lot.Free {
		if v == r.vout {
			r.lot.Free = append(r.lot.Free[:i], r.lot.Free[i+1:]...)
			return
		}
	}
	r.lot.Used++
}

// free gives an output back to its lot.
func free(l *Lot, vout uint32) {
	for _, v := range l.Free {
		if v == vout {
			return
		}
	}
	if l.Used > 0 && vout == l.First+l.Used-1 {
		l.Used--
		return
	}
	l.Free = append(l.Free, vout)
}

// lotOf is the lot that holds an output of the pool.
func (h *home) lotOf(txid string, vout uint32) *Lot {
	for _, s := range h.st.Splits {
		if s.Txid != txid {
			continue
		}
		for _, l := range s.Lots {
			if vout >= l.First && vout < l.First+l.Count {
				return l
			}
		}
	}
	return nil
}

// testKill, in a test, stops a command where a kill would: after a coin
// left the wallet and before anything it pays for is recorded.
var testKill func(h *home, why string)

// walletAdd adds outputs to the wallet's coin; a test makes it fail.
var walletAdd = func(p *bwallet.Pool, outs ...bwallet.Output) (int, error) { return p.Add(outs...) }

// reserve takes the wallet coin want with take, which must choose it. The
// intent is saved in state.json before the coin leaves wallet.json, so the
// two files never both lack it: until the transaction it pays for is
// recorded, a stopped command leaves the intent, and the next open returns
// the coin (reconcile).
func (h *home) reserve(why string, want bwallet.Output, take func() (bwallet.Output, error)) (bwallet.Output, error) {
	h.st.Taken = append(h.st.Taken, &Intent{Coin: want, For: why})
	if err := h.save(); err != nil {
		h.unintend(want)
		return bwallet.Output{}, err
	}
	got, err := take()
	if err == nil && got.Outpoint() != want.Outpoint() {
		_ = h.coin.ReturnAll([]bwallet.Output{got})
		err = fmt.Errorf("the wallet gave coin %s, not %s", got.Outpoint(), want.Outpoint())
	}
	if err != nil {
		h.unintend(want)
		if serr := h.save(); serr != nil {
			return bwallet.Output{}, errors.Join(err, serr)
		}
		return bwallet.Output{}, err
	}
	if testKill != nil {
		testKill(h, why)
	}
	return got, nil
}

// unintend forgets the intent for a coin; the caller's save records it.
func (h *home) unintend(coin bwallet.Output) {
	for i, in := range h.st.Taken {
		if in.Coin.Outpoint() == coin.Outpoint() {
			h.st.Taken = append(h.st.Taken[:i], h.st.Taken[i+1:]...)
			return
		}
	}
}

// reconcile returns to the wallet each coin an earlier command took and
// recorded no signed transaction for. A coin the wallet still holds, or
// that a recorded transaction spends, is left as it is.
func (h *home) reconcile() error {
	if len(h.st.Taken) == 0 {
		return nil
	}
	recorded := map[string]bool{}
	for _, s := range h.st.Splits {
		for _, c := range s.coins() {
			recorded[c.Outpoint()] = true
		}
	}
	for _, c := range h.st.Chains {
		if c.Tip != nil && c.Tip.Coin != nil {
			recorded[c.Tip.Coin.Outpoint()] = true
		}
	}
	var back []bwallet.Output
	for _, in := range h.st.Taken {
		if !recorded[in.Coin.Outpoint()] {
			back = append(back, in.Coin)
			h.c.notef("coin %s, taken for a %s that was never recorded, is returned to the wallet", in.Coin.Outpoint(), in.For)
		}
	}
	if err := h.coin.ReturnAll(back); err != nil {
		return fmt.Errorf("returning coin to the wallet: %w", err)
	}
	h.st.Taken = nil
	return h.save()
}

// payer rebuilds a wallet coin's parent, with its proof.
func (h *home) payer(ctx context.Context) *producer.Payer {
	return &producer.Payer{Pool: h.coin, Keys: map[string]*bwallet.Signer{h.fund.IdentityHex(): h.fund},
		Settler: h.view.Settler, Chain: h.view.Chain, Async: true, Fees: h.feePolicy(ctx), Tip: h.height(ctx)}
}

// errOtherKey is a wallet coin paid to a key this home does not sign with.
var errOtherKey = errors.New("paid to another key")

// setAside keeps a taken coin out of the wallet for the rest of the run, so
// that the next choice is another coin. Its intent stays recorded: a
// stopped command leaves it to reconcile, and restoreAside returns it.
func (h *home) setAside(coin bwallet.Output, why error) {
	h.aside = append(h.aside, coin)
	h.c.notef("%v; it is left in the wallet and another coin is tried", why)
}

// dropSplit gives back the coins of a recorded split or withdrawal the
// network refused; a refused withdrawal's notice records the refusal, so
// that it is never handed to the wallet again. The caller drops the record
// and saves.
func (h *home) dropSplit(ctx context.Context, s *Split, cause error) error {
	var errs []error
	for _, c := range s.coins() {
		if err := h.giveBack(ctx, &c, s.Txid, cause); err != nil {
			errs = append(errs, err)
		}
	}
	if s.Withdraw {
		if err := h.withdrawalRefused(s.Txid, cause); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// restoreAside returns the coins set aside to the wallet.
func (h *home) restoreAside() error {
	if len(h.aside) == 0 {
		return nil
	}
	// A coin that did not go back keeps its intent, so the next command's
	// reconciliation returns it.
	if err := h.coin.ReturnAll(h.aside); err != nil {
		h.aside = nil
		return err
	}
	for _, c := range h.aside {
		h.unintend(c)
	}
	h.aside = nil
	return h.save()
}

// feeInput is a wallet coin as an input: its parent with a minimal proof,
// and the template that signs for it.
func (h *home) feeInput(ctx context.Context, coin bwallet.Output) (mint.Input, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	parent, err := h.payer(ctx).Parent(cctx, coin)
	if err != nil {
		return mint.Input{}, err
	}
	if parent.MerklePath == nil {
		return mint.Input{}, fmt.Errorf("wallet output %s has no proof", coin.Outpoint())
	}
	if parent.MerklePath, err = chaintoken.Minimal(parent.MerklePath, *parent.TxID()); err != nil {
		return mint.Input{}, fmt.Errorf("wallet output %s: its proof: %w", coin.Outpoint(), err)
	}
	// The coin is signed for with this home's key: one paid to another key
	// (the home's wallet or context changed since it was funded) would make
	// a transaction nobody takes.
	unlock := h.fund.FundUnlocker()
	want, err := h.fund.FundScript()
	if coin.Derivation != nil {
		unlock = h.fund.DerivedUnlocker(coin.Derivation)
		want, err = h.fund.DerivedScript(cctx, coin.Derivation)
	}
	if err != nil {
		return mint.Input{}, fmt.Errorf("wallet output %s: its key: %w", coin.Outpoint(), err)
	}
	if int(coin.Vout) >= len(parent.Outputs) || parent.Outputs[coin.Vout].LockingScript == nil || !parent.Outputs[coin.Vout].LockingScript.Equals(want) {
		return mint.Input{}, fmt.Errorf("%w: wallet output %s is not locked to the key this home signs with (%s), so the home's wallet or context changed since it was funded",
			errOtherKey, coin.Outpoint(), contextName(h.cfg.Context))
	}
	return mint.Input{Tx: parent, Vout: coin.Vout, Unlocker: unlock}, nil
}

// pieceParams are the carrier parameters of a chain's leaves pieces.
func pieceParams(kind zonerec.Chain) carrier.Params {
	return carrier.Params{Derivation: kind.Derivation(zonerec.KeyIDLeaves), FundingTag: zonerec.TagFunding,
		ValidatePayload: func(p []byte) error { _, err := zonerec.DecodePiece(p); return err }}
}

// lotLock is the script a lot's outputs are locked with.
func (h *home) lotLock(ctx context.Context, kind string) (*script.Script, error) {
	switch kind {
	case lotChainSet:
		return zonerec.ChainRecordSet.Derivation(zonerec.KeyIDChain).Lock(ctx, h.pub, Originator, [][]byte{zonerec.TagFunding}, false)
	case lotChainOrigin:
		return zonerec.ChainOrigin.Derivation(zonerec.KeyIDChain).Lock(ctx, h.pub, Originator, [][]byte{zonerec.TagFunding}, false)
	case lotLeavesSet:
		return carrier.FundingLock(ctx, h.pub, Originator, pieceParams(zonerec.ChainRecordSet))
	case lotLeavesOrigin:
		return carrier.FundingLock(ctx, h.pub, Originator, pieceParams(zonerec.ChainOrigin))
	case lotAttach:
		return carrier.FundingLock(ctx, h.pub, Originator, recordParams(zonerec.KeyIDAttach))
	case lotHost:
		return carrier.FundingLock(ctx, h.pub, Originator, recordParams(zonerec.KeyIDHost))
	}
	return h.fund.FundScript()
}

// refused reports a settlement leg's answer that these bytes never mine.
func refused(err error) bool {
	_, no := chainview.RefusedAnswer(err)
	return no || errors.Is(err, nodeapi.ErrDoubleSpent) || errors.Is(err, producer.ErrRefused)
}

// settle hands a transaction to the settlement leg and does not wait. A
// leg that already holds it has taken it.
func (h *home) settle(ctx context.Context, tx *transaction.Transaction) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err := h.view.Settler.Submit(ctx, tx)
	if err != nil && !refused(err) && strings.Contains(strings.ToLower(err.Error()), "already") {
		return nil
	}
	return err
}

// proof asks once whether txid is mined: its minimal path and height, or
// nil when it has no block yet.
func (h *home) proof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	mp, height, err := h.view.Chain.Proof(ctx, txid)
	if errors.Is(err, nodeapi.ErrNotMined) || (err == nil && mp == nil) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("the proof of %s: %w", txid, err)
	}
	id, err := chainHash(txid)
	if err != nil {
		return nil, 0, err
	}
	if mp, err = chaintoken.Minimal(mp, id); err != nil {
		return nil, 0, fmt.Errorf("the proof of %s: %w", txid, err)
	}
	return mp, height, nil
}

// toWallet adds outputs of a mined transaction of this home to the wallet.
// bump and height are its proof, which the caller records only once the
// outputs are in the wallet. An output the wallet holds is not added twice.
func (h *home) toWallet(t *Tx, bump string, height uint32, tx *transaction.Transaction, vouts []uint32) error {
	var outs []bwallet.Output
	for _, v := range vouts {
		o := tx.Outputs[v]
		outs = append(outs, bwallet.Output{TxID: t.Txid, Vout: v, Satoshis: o.Satoshis, LockingScript: o.LockingScript.String(),
			Height: height, Raw: t.RawHex, Bump: bump})
	}
	if len(outs) == 0 {
		return nil
	}
	_, err := walletAdd(h.coin, outs...)
	return err
}

// collect asks for the proof of each split that has none. A split with a
// proof is ready once its fee coins and change are in the wallet: one whose
// outputs could not be added stays pending and is asked about again. With
// resend, a split with no block is handed to the settlement leg again, and
// one that will never mine is dropped and its coin returned, unless the
// network shows the coin spent.
func (h *home) collect(ctx context.Context, resend bool) error {
	var kept []*Split
	var errs []error
	changed := false
	for _, s := range h.st.Splits {
		kept = append(kept, s)
		if s.BumpHex != "" {
			continue
		}
		mp, height, err := h.proof(ctx, s.Txid)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if mp == nil {
			if !resend {
				continue
			}
			tx, err := transaction.NewTransactionFromHex(s.RawHex)
			if err == nil {
				err = h.settle(ctx, tx)
			}
			if err != nil && refused(err) {
				if rerr := h.dropSplit(ctx, s, err); rerr != nil {
					errs = append(errs, rerr)
					continue
				}
				kept, changed = kept[:len(kept)-1], true
				errs = append(errs, fmt.Errorf("%s %s was refused and is dropped: %w", s.what(), s.Txid, err))
			} else if err != nil {
				errs = append(errs, fmt.Errorf("%s %s: %w", s.what(), s.Txid, err))
			}
			continue
		}
		tx, err := s.tx()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		bump := funding.BumpHex(mp)
		if err := h.toWallet(&s.Tx, bump, height, tx, s.Wallet); err != nil {
			errs = append(errs, fmt.Errorf("%s %s mined, and its outputs did not enter the wallet (asked again on the next run): %w", s.what(), s.Txid, err))
			continue
		}
		s.BumpHex, s.Height, s.Coin, s.More, changed = bump, height, nil, nil, true
		if s.Withdraw {
			h.c.notef("withdrawal %s mined at height %d", s.Txid, height)
		} else {
			h.c.notef("split %s mined at height %d: its outputs are ready", s.Txid, height)
		}
	}
	h.st.Splits = kept
	// A payment taken before its block (fund -beef, fund -pay) waits in the
	// pool as unproven: its proof is collected here, as a split's is, or its
	// coins would never become spendable.
	if h.coin != nil {
		for _, txid := range h.coin.UnprovenTxids() {
			mp, height, err := h.proof(ctx, txid)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if mp == nil {
				continue
			}
			if n, err := h.coin.Prove(txid, mp.Hex(), height); err != nil {
				errs = append(errs, fmt.Errorf("payment %s mined, and its proof was not recorded (asked again on the next run): %w", txid, err))
			} else if n > 0 {
				h.c.notef("payment %s mined at height %d: %d coin(s) ready", txid, height, n)
			}
		}
	}
	if changed {
		if err := h.save(); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

// pending reports a split, or a payment the pool holds, that has no proof
// yet.
func (h *home) pending() bool {
	for _, s := range h.st.Splits {
		if s.BumpHex == "" {
			return true
		}
	}
	return h.coin != nil && len(h.coin.UnprovenTxids()) > 0
}

// topUp builds, records and sends one split that brings the pool to want,
// from the wallet's largest coin. It returns nil when the pool is deep
// enough already.
func (h *home) topUp(ctx context.Context, want Depths) (*Split, error) {
	for {
		s, err := h.topUpOnce(ctx, want)
		if errors.Is(err, errOtherKey) {
			continue
		}
		return s, errors.Join(err, h.restoreAside())
	}
}

// topUpOnce is topUp with the wallet's largest coin as it stands. A coin
// paid to another key is set aside and the error is errOtherKey.
func (h *home) topUpOnce(ctx context.Context, want Depths) (*Split, error) {
	have := h.depths(ctx)
	short := map[string]int{}
	total := uint64(0)
	for _, k := range lotKinds[:len(lotKinds)-1] {
		if n := want.of(k) - have[k].Ready - have[k].Pending; n > 0 {
			short[k] = n
			sats := uint64(leavesSats)
			if k == lotChainSet || k == lotChainOrigin {
				sats = want.ChainSats
			}
			total += uint64(n) * sats
		}
	}
	// The coin the split spends is not one of the fee coins it leaves.
	tip := h.height(ctx)
	var best *bwallet.Output
	for _, o := range h.coin.Outputs() {
		if !o.Unproven && o.Spendable(tip) && (best == nil || o.Satoshis > best.Satoshis) {
			best = &o
		}
	}
	fees := want.Fees - have[lotFees].Ready - have[lotFees].Pending
	if best != nil && best.Satoshis >= h.feeNeed(ctx, 300) {
		fees++
	}
	if fees > 0 {
		short[lotFees] = fees
		total += uint64(fees) * want.FeeSats //nolint:gosec // a small count
	}
	if total == 0 {
		return nil, nil
	}
	policy := h.paymentFees(ctx)
	room, err := policy.For(200 + 45*(len(lotKinds)+want.total()))
	if err != nil {
		return nil, err
	}
	if best == nil || best.Satoshis < total+room {
		addr, _ := h.fund.FundAddress(h.cfg.Network == "main")
		return nil, failf(exitPool, "the wallet has no mined coin of %d satoshis to build the pool from: pay %s, then bdns fund -txid or -beef\n  %s",
			total+room, addr, strings.Join(h.depthLines(ctx), "\n  "))
	}
	// The largest coin: the oldest of at least its value.
	coin, err := h.reserve("split", *best, func() (bwallet.Output, error) { return h.coin.TakeAtLeast(tip, best.Satoshis, nil) })
	if err != nil {
		return nil, err
	}
	back := func(err error) (*Split, error) {
		_ = h.coin.Return(coin)
		h.unintend(coin)
		if serr := h.save(); serr != nil {
			err = errors.Join(err, serr)
		}
		return nil, err
	}
	in, err := h.feeInput(ctx, coin)
	if errors.Is(err, errOtherKey) {
		h.setAside(coin, err)
		return nil, err
	}
	if err != nil {
		return back(err)
	}
	tx := transaction.NewTransaction()
	tx.AddInput(&transaction.TransactionInput{SourceTXID: in.Tx.TxID(), SourceTxOutIndex: in.Vout, SourceTransaction: in.Tx,
		SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScriptTemplate: in.Unlocker})
	s := &Split{Coin: &coin}
	for _, k := range lotKinds {
		n := short[k]
		if n == 0 {
			continue
		}
		lock, err := h.lotLock(ctx, k)
		if err != nil {
			return back(err)
		}
		sats := uint64(leavesSats)
		switch k {
		case lotChainSet, lotChainOrigin:
			sats = want.ChainSats
		case lotFees:
			sats = want.FeeSats
		}
		first := uint32(len(tx.Outputs)) //nolint:gosec // at most 1,000 outputs
		for i := 0; i < n; i++ {
			if k == lotFees {
				s.Wallet = append(s.Wallet, uint32(len(tx.Outputs))) //nolint:gosec // at most 1,000 outputs
				s.Fees++
			}
			tx.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: lock})
		}
		if k != lotFees {
			s.Lots = append(s.Lots, &Lot{Kind: k, First: first, Count: uint32(n), Sats: sats}) //nolint:gosec // a small count
		}
	}
	// The fee is measured on the signed transaction with its change output;
	// change under the dust threshold is left to the fee.
	change, err := h.fund.FundScript()
	if err != nil {
		return back(err)
	}
	dust := policy.Dust
	if dust == 0 {
		dust = policy.Floor
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 0, LockingScript: change})
	if err := tx.Sign(); err != nil {
		return back(err)
	}
	fee, err := policy.For(tx.Size() + 4)
	if err != nil {
		return back(err)
	}
	last := len(tx.Outputs) - 1
	if coin.Satoshis < total+fee {
		return back(fmt.Errorf("the coin %s cannot pay for the split and its fee of %d satoshis", coin.Outpoint(), fee))
	}
	if rest := coin.Satoshis - total - fee; rest >= dust && rest > 0 {
		tx.Outputs[last].Satoshis = rest
		s.Wallet = append(s.Wallet, uint32(last)) //nolint:gosec // at most 1,000 outputs
	} else {
		tx.Outputs = tx.Outputs[:last]
	}
	if err := tx.Sign(); err != nil {
		return back(err)
	}
	// The split is recorded with its coin in the save that drops the intent.
	s.Txid, s.RawHex = tx.TxID().String(), hex.EncodeToString(tx.Bytes())
	h.unintend(coin)
	h.st.Splits = append(h.st.Splits, s)
	if err := h.save(); err != nil {
		h.st.Splits = h.st.Splits[:len(h.st.Splits)-1]
		return back(err)
	}
	if err := h.settle(ctx, tx); err != nil {
		if refused(err) {
			if rerr := h.giveBack(ctx, &coin, s.Txid, err); rerr != nil {
				return s, errors.Join(fmt.Errorf("the split was refused: %w", err), rerr)
			}
			h.st.Splits = h.st.Splits[:len(h.st.Splits)-1]
			if serr := h.save(); serr != nil {
				return nil, serr
			}
			return nil, fmt.Errorf("the split was refused: %w", err)
		}
		return s, fmt.Errorf("split %s is recorded and was not sent (bdns fund sends it again): %w", s.Txid, err)
	}
	return s, nil
}

const fundSynopsis = `fund [-txid TXID | -beef FILE | -pay S [-wallet URL] | -blocks N | -from H] [-wait D] [depth flags]

Take a payment to the fund address into the wallet, then build the pool:
one transaction, a split, that turns a wallet coin into the ready outputs
the publishing commands spend. The outputs are ready once the split has a
block; a publish takes them and never waits for one. With no flags fund
tops the pool up from the coin the wallet holds and prints the pool.

-pay S has a BRC-100 wallet pay S satoshis to the fund address and takes
the payment at once, with no address to copy: the home's wallet_url, or
-wallet URL (BSV Desktop: json+http://127.0.0.1:3321). The wallet asks its
user before it pays, picks the coins and keeps its own change. A payment
the wallet made from coin that has not mined yet is taken once it has a
block, with fund -txid and the txid printed.

-blocks and -from are coinbase: only on a regtest chain you run.`

func (c *cli) cmdFund(ctx context.Context, args []string) error {
	fs := c.flagSet("fund", fundSynopsis)
	txid := fs.String("txid", "", "a mined payment to the fund address")
	pay := fs.Uint64("pay", 0, "have a BRC-100 wallet pay this many satoshis to the fund address")
	payWallet := fs.String("wallet", "", "with -pay: the wallet that pays (default the home's wallet_url)")
	beef := fs.String("beef", "", `a payment as BEEF, a file or "-" for standard input`)
	refuse := fs.Bool("refuse-unmined", false, "with -beef, take a mined payment only")
	blocks := fs.Int("blocks", 0, "blocks to mine to the fund address (regtest, settle rpc:URL)")
	from := fs.Uint("from", 0, "first block height to take coinbase from (regtest)")
	to := fs.Uint("to", 0, "last block height to take coinbase from (default the tip)")
	noSplit := fs.Bool("no-split", false, "take the payment and build nothing")
	wait := fs.Duration("wait", 0, "wait this long for the split's block (default: do not wait)")
	sets := fs.Int("record-sets", -1, "record set chain outputs to keep ready (default pool.record_sets)")
	origins := fs.Int("origins", -1, "origin chain outputs to keep ready (default pool.origins)")
	leavesSet := fs.Int("leaves-record-set", -1, "record set leaves outputs to keep ready (default pool.leaves_record_set)")
	leavesOrigin := fs.Int("leaves-origin", -1, "origin leaves outputs to keep ready (default pool.leaves_origin)")
	fees := fs.Int("fees", -1, "fee coins to keep ready (default pool.fees)")
	attach := fs.Int("attach", -1, "attach outputs to keep ready, a web host's (default pool.attach)")
	hostOuts := fs.Int("host", -1, "host outputs to keep ready, a web host's (default pool.host)")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("fund takes flags only")
	}
	ways := 0
	for _, on := range []bool{*txid != "", *beef != "", *pay != 0, *blocks != 0, *from != 0} {
		if on {
			ways++
		}
	}
	if ways > 1 || *blocks < 0 {
		return usagef("fund takes one of -txid, -beef, -pay, -blocks and -from")
	}
	if *payWallet != "" && *pay == 0 {
		return usagef("-wallet goes with -pay: the wallet that pays the fund address")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	want := h.cfg.Pool
	for _, o := range []struct {
		flag *int
		to   *int
	}{{sets, &want.RecordSets}, {origins, &want.Origins}, {leavesSet, &want.LeavesRecordSet}, {leavesOrigin, &want.LeavesOrigin}, {fees, &want.Fees},
		{attach, &want.Attach}, {hostOuts, &want.Host}} {
		if *o.flag >= 0 {
			*o.to = *o.flag
		}
	}
	if err := want.check(); err != nil {
		return usagef("%v", err)
	}
	switch {
	case *pay != 0:
		if err := c.fundFromWallet(ctx, h, *payWallet, *pay); err != nil {
			return err
		}
	case *txid != "" || *beef != "":
		var res chaincfg.Funded
		if *txid != "" {
			for _, s := range h.st.Splits {
				if strings.EqualFold(s.Txid, strings.TrimSpace(*txid)) {
					return usagef("%s is this home's own split: its outputs enter the wallet when it mines", s.Txid)
				}
			}
			res, err = h.view.FundTxid(ctx, h.fund, h.coin, *txid)
		} else {
			var raw []byte
			if raw, err = chaincfg.ReadBEEF(*beef, c.stdin); err == nil {
				res, err = h.view.FundBEEF(ctx, h.fund, h.coin, raw, *refuse)
			}
		}
		if errors.Is(err, chaincfg.ErrUnmined) {
			return failf(exitUnmined, "%v: take it once it has a block, or hand over the BEEF your wallet gave you (fund -beef)", err)
		}
		if err != nil {
			return err
		}
		mined := fmt.Sprintf("mined at height %d", res.Height)
		if !res.Mined {
			mined = "not mined yet (held until it mines)"
		}
		c.printf("%s %s: %d output(s) to the fund address, %d taken (%d satoshis), %d already held, %d spent",
			res.Txid, mined, res.Paying, res.Added, res.Satoshis, res.Held, res.Spent)
	case *blocks > 0:
		if h.view.RPC == nil || h.view.Asset == nil || h.cfg.Network != "regtest" {
			return usagef("fund -blocks is coinbase: only on a regtest chain you run, with settle rpc:URL and chain asset:URL")
		}
		n, _, err := bwallet.FundFromCoinbase(ctx, h.fund, h.coin, h.view.RPC, h.view.Asset, *blocks, 50)
		if err != nil {
			return err
		}
		c.printf("%d coinbase output(s) taken", n)
	case *from > 0:
		if h.view.Asset == nil || h.cfg.Network != "regtest" {
			return usagef("fund -from is coinbase: only on a regtest chain you run, with chain asset:URL")
		}
		top := uint32(*to) //nolint:gosec // a block height
		if top == 0 {
			if top = h.height(ctx); top == 0 {
				return errors.New("the header source does not answer the chain's height")
			}
		}
		n, err := bwallet.Rescan(ctx, h.fund, h.coin, h.view.Asset, uint32(*from), top) //nolint:gosec // a block height
		if err != nil {
			return err
		}
		c.printf("%d coinbase output(s) taken", n)
	}
	collected := h.collect(ctx, true)
	if collected != nil {
		c.notef("%v", collected)
	}
	var built error
	if !*noSplit {
		var s *Split
		if s, built = h.topUp(ctx, want); s != nil && built == nil {
			c.printf("split %s sent: its outputs are ready after its block", s.Txid)
		}
	}
	if built == nil && *wait > 0 && h.pending() {
		deadline := time.Now().Add(*wait)
		for h.pending() && time.Now().Before(deadline) && ctx.Err() == nil {
			select {
			case <-ctx.Done():
			case <-time.After(c.poll):
			}
			if err := h.collect(ctx, false); err != nil {
				c.notef("%v", err)
			}
		}
	}
	addr, err := h.fund.FundAddress(h.cfg.Network == "main")
	if err != nil {
		return err
	}
	c.printf("identity     %s", h.signer.IdentityHex())
	c.printf("publisher    %s", hex.EncodeToString(h.pubKey.Compressed()))
	c.printf("fund address %s", addr)
	// bdns never spends two homes' coin together; a payer's wallet can.
	c.notef("pay the fund address in a transaction that pays no other home, from coins never spent with another home's payment: either ties the two homes together on chain")
	for _, l := range h.depthLines(ctx) {
		c.printf("%s", l)
	}
	switch {
	case built != nil:
		return built
	case *wait > 0 && h.pending():
		return failf(exitUnmined, "a split or a payment has no block yet: its outputs are not ready (bdns fund or bdns pool asks again)")
	}
	return nil
}

const poolSynopsis = `pool [-json]

Print the pool's depths: for each kind of output a publishing command
spends, how many are ready and how many wait for a block.`

func (c *cli) cmdPool(ctx context.Context, args []string) error {
	fs := c.flagSet("pool", poolSynopsis)
	asJSON := fs.Bool("json", false, "print one JSON object")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("pool takes flags only")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	// A split that mined since the last command is ready now.
	if err := h.collect(ctx, false); err != nil {
		c.notef("%v", err)
	}
	if !*asJSON {
		for _, l := range h.depthLines(ctx) {
			c.printf("%s", l)
		}
		return nil
	}
	d := h.depths(ctx)
	view := struct {
		RecordSets      depth `json:"record_sets"`
		Origins         depth `json:"origins"`
		LeavesRecordSet depth `json:"leaves_record_set"`
		LeavesOrigin    depth `json:"leaves_origin"`
		Attach          depth `json:"attach"`
		Host            depth `json:"host"`
		Fees            depth `json:"fees"`
		Wallet          struct {
			Outputs  int    `json:"outputs"`
			Satoshis uint64 `json:"satoshis"`
		} `json:"wallet"`
	}{RecordSets: d[lotChainSet], Origins: d[lotChainOrigin], LeavesRecordSet: d[lotLeavesSet], LeavesOrigin: d[lotLeavesOrigin],
		Attach: d[lotAttach], Host: d[lotHost], Fees: d[lotFees]}
	view.Wallet.Outputs, view.Wallet.Satoshis = h.coin.Count(), h.coin.Balance()
	return json.NewEncoder(c.out).Encode(view)
}

// readFile reads a file a flag names.
func readFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, usagef("%v", err)
	}
	return raw, nil
}
