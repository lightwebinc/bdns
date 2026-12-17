package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"

	"github.com/lightwebinc/bdns/zonerec"
)

// publish signs the drafts' pieces and tokens with outputs of the pool,
// records them, and sends them: each token to the settlement leg, then
// each state to every host, its pieces first. It makes no funding and
// waits for no block: a pool too shallow is an error at once.
func (h *home) publish(ctx context.Context, drafts []*draft) error {
	// What the pool must give, asked for before anything is taken.
	needLeaves := map[string]int{}
	fees := 0
	for _, d := range drafts {
		needLeaves[leavesLot(d.kind)] += d.pieces + len(h.sigsPieces(d))
		if d.anchor == nil {
			fees++
		}
	}
	leaves := map[string][]ref{}
	for _, k := range []string{lotLeavesSet, lotLeavesOrigin} {
		if needLeaves[k] == 0 {
			continue
		}
		refs, err := h.peek(ctx, k, needLeaves[k])
		if err != nil {
			return err
		}
		leaves[k] = refs
	}
	if fees > h.depths(ctx)[lotFees].Ready {
		return h.shallow(ctx, lotFees, fees)
	}
	policy := h.feePolicy(ctx)
	change, err := h.fund.FundScript()
	if err != nil {
		return err
	}
	var coins []bwallet.Output
	var used []ref
	back := func(err error) error {
		err = errors.Join(err, h.restoreAside())
		for i := len(used) - 1; i >= 0; i-- {
			free(used[i].lot, used[i].vout)
		}
		if len(coins) == 0 {
			return err
		}
		// The coins first, then their intents: a stop between the two
		// leaves an intent for a coin the wallet holds, which costs nothing.
		_ = h.coin.ReturnAll(coins)
		for _, c := range coins {
			h.unintend(c)
		}
		if serr := h.save(); serr != nil {
			err = errors.Join(err, serr)
		}
		return err
	}
	spend := func(d *draft, r ref) {
		use(r)
		used = append(used, r)
		d.took = append(d.took, fmt.Sprintf("%s.%d", r.split.Txid, r.vout))
	}
	// The fee coins first, each recorded as taken before it leaves the
	// wallet: no pool output is marked spent until the last of those saves,
	// so a command stopped here leaves nothing but coins to return.
	for i := 0; i < len(drafts); i++ {
		d := drafts[i]
		if d.anchor != nil {
			continue
		}
		// The smallest mined coin that pays the fee, the oldest of those.
		tip, need := h.height(ctx), h.feeNeed(ctx, len(d.state.Record))
		var want *bwallet.Output
		for _, o := range h.coin.Outputs() {
			if !o.Unproven && o.Spendable(tip) && o.Satoshis >= need && (want == nil || o.Satoshis < want.Satoshis) {
				want = &o
			}
		}
		if want == nil {
			return back(h.shallow(ctx, lotFees, fees))
		}
		coin, err := h.reserve("token", *want, func() (bwallet.Output, error) { return h.coin.TakeFitting(tip, need, nil) })
		if err != nil {
			return back(err)
		}
		if d.pay, err = h.feeInput(ctx, coin); errors.Is(err, errOtherKey) {
			// Not this home's to spend: the next smallest is tried.
			h.setAside(coin, err)
			i--
			continue
		}
		coins = append(coins, coin)
		d.coin = &coin
		if err != nil {
			return back(err)
		}
	}
	if err := h.restoreAside(); err != nil {
		return back(err)
	}
	for _, d := range drafts {
		// The leaves pieces, each on a carrier that spends one leaves
		// output, then a signed origin state's signatures pieces.
		k := leavesLot(d.kind)
		for _, p := range append(zonerec.Cut(d.state, h.genesis(), d.object)[:d.pieces], h.sigsPieces(d)...) {
			rec, err := p.Encode()
			if err != nil {
				return back(err)
			}
			r := leaves[k][0]
			leaves[k] = leaves[k][1:]
			tree, err := r.split.tx()
			if err != nil {
				return back(err)
			}
			tx, err := carrier.Mint(ctx, h.pub, Originator, pieceParams(d.kind), rec, tree, r.vout)
			if err != nil {
				return back(fmt.Errorf("%s: a leaves piece: %w", d.what(), err))
			}
			beef, err := tx.BEEF()
			if err != nil {
				return back(err)
			}
			if len(beef) > zonerec.MaxPieceBEEF {
				return back(fmt.Errorf("%s: a leaves piece's BEEF is %d bytes, over the %d a host admits", d.what(), len(beef), zonerec.MaxPieceBEEF))
			}
			d.carriers, d.carrierIDs = append(d.carriers, beef), append(d.carrierIDs, tx.TxID().String())
			spend(d, r)
		}
		// The token.
		if d.anchor != nil {
			tree, err := d.anchor.split.tx()
			if err != nil {
				return back(err)
			}
			lock, err := zonerec.TokenLock(ctx, h.pub, Originator, d.state, transaction.Outpoint{Txid: *tree.TxID(), Index: d.anchor.vout})
			if err != nil {
				return back(err)
			}
			// The first token is paid for by the chain output it spends.
			pay := mint.Input{Tx: tree, Vout: d.anchor.vout, Unlocker: d.kind.Derivation(zonerec.KeyIDChain).Unlocker(ctx, h.pub, Originator)}
			if d.tx, err = mint.Transition(lock, 1, nil, pay, change, policy); err != nil {
				return back(fmt.Errorf("%s: its chain output cannot pay for it (pool.chain_sats): %w", d.what(), err))
			}
			spend(d, *d.anchor)
		} else {
			lock, err := zonerec.TokenLock(ctx, h.pub, Originator, d.state, transaction.Outpoint{Txid: *d.prevTx.TxID(), Index: 0})
			if err != nil {
				return back(err)
			}
			pay := d.pay
			prev := mint.Input{Tx: d.prevTx, Vout: 0, Unlocker: d.kind.Derivation(zonerec.KeyIDState).Unlocker(ctx, h.pub, Originator)}
			if d.tx, err = mint.Transition(lock, 1, &prev, pay, change, policy); err != nil {
				return back(fmt.Errorf("%s: %w", d.what(), err))
			}
		}
		if d.beef, err = d.tx.BEEF(); err != nil {
			return back(err)
		}
		if len(d.beef) > zonerec.MaxTokenBEEF {
			return back(fmt.Errorf("%s: the token's BEEF is %d bytes, over the %d a host admits", d.what(), len(d.beef), zonerec.MaxTokenBEEF))
		}
	}

	// Recorded before anything is sent.
	oldKeys := h.st.DNSSEC
	undo := func() {
		h.st.DNSSEC = oldKeys
		for _, d := range drafts {
			if d.oldTip == nil {
				delete(h.st.Chains, d.id)
			} else {
				d.chain.Tip, d.chain.Prev = d.oldTip, d.oldPrev
			}
		}
	}
	for _, d := range drafts {
		if err := h.writeBlob(h.objectPath(d.data), d.object); err != nil {
			return back(err)
		}
		if d.sigs != nil {
			if err := h.writeBlob(h.objectPath(d.sigsData), d.sigs); err != nil {
				return back(err)
			}
		}
		for i, raw := range d.carriers {
			if err := h.writeBlob(h.piecePath(d.carrierIDs[i]), raw); err != nil {
				return back(err)
			}
		}
	}
	for _, d := range drafts {
		c := d.chain
		if c == nil {
			c = &Chain{Kind: string(d.kind), Domain: d.domain, Base: d.base, Anchor: d.anchor.split.Txid}
			d.chain, h.st.Chains[d.id] = c, c
		}
		d.oldTip, d.oldPrev = c.Tip, c.Prev
		c.Prev, c.Tip = c.Tip, &Token{Tx: Tx{Txid: d.tx.TxID().String(), RawHex: hex.EncodeToString(d.tx.Bytes())}, Seq: d.seq(), Data: d.data, Sigs: d.sigsData,
			BEEF: base64.StdEncoding.EncodeToString(d.beef), Pieces: d.carrierIDs, Coin: d.coin, Took: d.took}
		// A signed state's key set is the home's from the save that records it.
		if d.keys != nil {
			h.st.DNSSEC = d.keys
		}
		// Recorded with its coin in the save that drops the intent.
		if d.coin != nil {
			h.unintend(*d.coin)
		}
		if !contains(c.Objects, d.data) {
			c.Objects = append(c.Objects, d.data)
		}
	}
	if err := h.save(); err != nil {
		undo()
		return back(err)
	}
	// The pieces of the state two back are of no use to anyone now.
	for _, d := range drafts {
		if d.oldPrev != nil {
			for _, p := range d.oldPrev.Pieces {
				if d.oldTip == nil || !contains(d.oldTip.Pieces, p) {
					_ = os.Remove(h.piecePath(p))
				}
			}
		}
	}

	var lines []hostLine
	var errs []error
	for _, d := range drafts {
		if err := h.settle(ctx, d.tx); err != nil {
			if refused(err) {
				if d.keys != nil {
					// The state signed with the key set is gone: so is the key set.
					h.st.DNSSEC = oldKeys
				}
				if derr := h.drop(ctx, d.id, d.chain, err); derr != nil {
					errs = append(errs, derr)
				}
				errs = append(errs, fmt.Errorf("%s: token %s was refused and is dropped: %w", d.what(), d.tx.TxID(), err))
				continue
			}
			errs = append(errs, fmt.Errorf("%s: token %s is recorded and the settlement leg did not take it (bdns confirm sends it again): %w", d.what(), d.tx.TxID(), err))
			continue
		}
		// That a host is about to be sent the pieces is saved first: a
		// token dropped later does not give their leaves outputs back.
		d.chain.Tip.Settled, d.chain.Tip.Offered = true, len(h.cfg.Hosts) > 0
		h.c.printf("%s: token %s sent for mining", d.what(), d.tx.TxID())
		if err := h.save(); err != nil {
			errs = append(errs, err)
			continue
		}
		lines = append(lines, h.sendAll(ctx, d.id, d.chain)...)
	}
	if err := h.save(); err != nil {
		errs = append(errs, err)
	}
	rerr := h.report(lines)
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return rerr
}

// confirm carries a chain's latest state as far as it can go without
// waiting: a token with no block is sent again, to the settlement leg and
// to the hosts that have not taken it; one that mined gets its proof, its
// change enters the wallet, and its mined form goes to the hosts. It
// reports whether the token is mined.
func (h *home) confirm(ctx context.Context, id string, c *Chain) (bool, []hostLine, error) {
	t := c.Tip
	if t.BumpHex == "" {
		mp, height, err := h.proof(ctx, t.Txid)
		if err != nil {
			return false, nil, err
		}
		if mp == nil {
			raw, err := base64.StdEncoding.DecodeString(t.BEEF)
			if err != nil {
				return false, nil, fmt.Errorf("token %s in the state: %w", t.Txid, err)
			}
			tx, err := transaction.NewTransactionFromBEEF(raw)
			if err != nil {
				return false, nil, fmt.Errorf("token %s in the state: %w", t.Txid, err)
			}
			// Sent again once a run: the leg may have lost it.
			if !h.resent[t.Txid] {
				if err := h.settle(ctx, tx); err != nil {
					if refused(err) {
						if derr := h.drop(ctx, id, c, err); derr != nil {
							return false, nil, derr
						}
						return false, nil, fmt.Errorf("%s %s: token %s (seq %d) was refused and is dropped: %w", chainWord(c.kind()), short(id), t.Txid, t.Seq, err)
					}
					return false, nil, fmt.Errorf("token %s: the settlement leg did not take it: %w", t.Txid, err)
				}
				if h.resent == nil {
					h.resent = map[string]bool{}
				}
				h.resent[t.Txid], t.Settled = true, true
			}
			if !t.Offered && len(h.cfg.Hosts) > 0 {
				t.Offered = true
				if err := h.save(); err != nil {
					return false, nil, err
				}
			}
			lines := h.sendAll(ctx, id, c)
			return false, lines, h.save()
		}
		tx, err := transaction.NewTransactionFromHex(t.RawHex)
		if err != nil {
			return false, nil, fmt.Errorf("token %s in the state: %w", t.Txid, err)
		}
		// Its change is the wallet's, and proven. The token is recorded
		// mined only once the change is in the wallet.
		bump := funding.BumpHex(mp)
		fund, err := h.fund.FundScript()
		if err != nil {
			return false, nil, err
		}
		var change []uint32
		for i, o := range tx.Outputs {
			if i > 0 && o.LockingScript != nil && o.LockingScript.Equals(fund) {
				change = append(change, uint32(i)) //nolint:gosec // an output index
			}
		}
		if err := h.toWallet(&t.Tx, bump, height, tx, change); err != nil {
			return false, nil, fmt.Errorf("token %s mined, and its change did not enter the wallet (asked again on the next run): %w", t.Txid, err)
		}
		t.BumpHex, t.Height, t.BEEF, t.Coin, t.Settled = bump, height, "", nil, true
		if err := h.save(); err != nil {
			return false, nil, err
		}
		h.c.notef("%s %s: token %s (seq %d) mined at height %d", chainWord(c.kind()), short(id), t.Txid, t.Seq, height)
	}
	lines := h.sendAll(ctx, id, c)
	return true, lines, h.save()
}

// settled makes sure the chain's latest state is mined before the next is
// built on it (section 12.3: a state rests on at most one unmined token).
// It asks once, or with wait for that long, and a state with no block is
// an error of its own exit code. The hosts' answers to the mined form are
// notes: the next state's BEEF proves the token to them anyway.
func (h *home) settled(ctx context.Context, id string, c *Chain, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		mined, lines, err := h.confirm(ctx, id, c)
		if err != nil {
			return err
		}
		if c = h.st.Chains[id]; c == nil {
			return fmt.Errorf("chain %s is no longer held", id)
		}
		if mined {
			for _, l := range lines {
				if !l.ok {
					h.c.notef("host %s: %s: %s", l.host, l.what, l.text)
				}
			}
			return nil
		}
		if wait <= 0 || !time.Now().Before(deadline) || ctx.Err() != nil {
			return failf(exitUnmined, "%s %s: its latest state, seq %d (token %s), is not mined yet, and the next state is built on a mined one: "+
				"run this again after its block, or with -wait", chainWord(c.kind()), short(id), c.Tip.Seq, c.Tip.Txid)
		}
		select {
		case <-ctx.Done():
		case <-time.After(h.c.poll):
		}
	}
}

const confirmSynopsis = `confirm [-zone ID | -origin ID] [-wait D] [-repiece]

For each chain of the home (or the one named): when its latest token has
mined, record its proof and send its mined form to every host; when it has
not, send it again to the settlement leg and to the hosts that have not
taken it, and exit 3. A host that lacks earlier states is first sent each
of them, mined, oldest first. -repiece lets their leaves pieces be minted
again from objects/ when neither the home nor another host has them.`

func (c *cli) cmdConfirm(ctx context.Context, args []string) error {
	fs := c.flagSet("confirm", confirmSynopsis)
	zone := fs.String("zone", "", "a record set: its identifier, or an origin's domain")
	origin := fs.String("origin", "", "an origin: its identifier or its domain")
	wait := fs.Duration("wait", 0, "wait this long for a block (default: do not wait)")
	repiece := fs.Bool("repiece", false, "mint an earlier state's leaves pieces again, one leaves output each, for a host that lacks them")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("confirm takes flags only")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	h.repiece = *repiece
	var ids []string
	switch {
	case *zone != "" && *origin != "":
		return usagef("name -zone or -origin, not both")
	case *origin != "":
		id, _, err := h.resolve(*origin, zonerec.ChainOrigin)
		if err != nil {
			return err
		}
		ids = []string{id}
	case *zone != "":
		id, _, err := h.resolve(*zone, zonerec.ChainRecordSet)
		if err != nil {
			return err
		}
		ids = []string{id}
	default:
		ids = append(h.chainIDs(zonerec.ChainRecordSet), h.chainIDs(zonerec.ChainOrigin)...)
	}
	if len(ids) == 0 {
		return usagef("this home holds no chain: bdns create mints one")
	}
	deadline := time.Now().Add(*wait)
	var lines []hostLine
	var errs []error
	unmined := 0
	for _, id := range ids {
		for {
			ch := h.st.Chains[id]
			if ch == nil {
				break
			}
			mined, ls, err := h.confirm(ctx, id, ch)
			if err != nil {
				errs = append(errs, err)
				break
			}
			if mined || !time.Now().Before(deadline) || ctx.Err() != nil {
				lines = append(lines, ls...)
				if mined {
					c.printf("%s %s: seq %d, token %s, mined at height %d", chainWord(ch.kind()), short(id), ch.Tip.Seq, ch.Tip.Txid, ch.Tip.Height)
				} else {
					unmined++
					c.printf("%s %s: seq %d, token %s, not mined yet", chainWord(ch.kind()), short(id), ch.Tip.Seq, ch.Tip.Txid)
				}
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(c.poll):
			}
		}
	}
	rerr := h.report(lines)
	switch {
	case len(errs) > 0:
		return errors.Join(errs...)
	case unmined > 0:
		if rerr != nil {
			c.notef("%v", rerr)
		}
		return failf(exitUnmined, "%d state(s) have no block yet", unmined)
	}
	return rerr
}
