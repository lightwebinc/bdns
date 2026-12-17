package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/testchain"
)

// payer is a BRC-100 wallet for the tests: its createAction pays the one
// output asked for from a matured coinbase of its own key, signed and
// unmined, and answers the Atomic BEEF with the proven parent. refuse makes
// it answer an error instead.
type payer struct {
	wallet.Interface
	t      *testing.T
	chain  *testchain.Chain
	key    *ec.PrivateKey
	coins  []string
	refuse error
	asked  int
	// astray pays its own key instead of the script asked, so the payment
	// cannot be taken, and noTxid answers it with a zero txid.
	astray, noTxid bool
	last           string
}

func newPayer(t *testing.T, c *testchain.Chain) *payer {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	a, err := script.NewAddressFromPublicKey(k.PubKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]bool{}
	for _, id := range c.Txids() {
		before[id] = true
	}
	if _, err := c.Generate(2, a.AddressString); err != nil {
		t.Fatal(err)
	}
	var coins []string
	for _, id := range c.Txids() {
		if !before[id] {
			coins = append(coins, id)
		}
	}
	if _, err := c.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
		t.Fatal(err)
	}
	return &payer{t: t, chain: c, key: k, coins: coins}
}

func (p *payer) CreateAction(_ context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	p.asked++
	if p.refuse != nil {
		return nil, p.refuse
	}
	if len(args.Outputs) != 1 || len(p.coins) == 0 {
		return nil, errors.New("payer: one output, while coin lasts")
	}
	src := p.chain.Tx(p.coins[0])
	p.coins = p.coins[1:]
	mp, _, ok := p.chain.Proof(src.TxID().String())
	if !ok {
		return nil, errors.New("payer: no proof for its coin")
	}
	src.MerklePath = mp
	unlock, err := p2pkh.Unlock(p.key, nil)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	tx.AddInputFromTx(src, 0, unlock)
	o := args.Outputs[0]
	a, _ := script.NewAddressFromPublicKey(p.key.PubKey(), false)
	back, _ := p2pkh.Lock(a)
	to := script.NewFromBytes(o.LockingScript)
	if p.astray {
		to = back
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: o.Satoshis, LockingScript: to})
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: src.Outputs[0].Satoshis - o.Satoshis - 1000, LockingScript: back})
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, err
	}
	p.last = tx.TxID().String()
	if p.noTxid {
		return &wallet.CreateActionResult{Tx: beef}, nil
	}
	h, _ := chainhash.NewHashFromHex(p.last)
	return &wallet.CreateActionResult{Txid: *h, Tx: beef}, nil
}

// A wallet pays the fund address (fund -pay), the payment is taken and
// held until it mines, and the pool is built from it; a payment the wallet
// reports made but did not hand over points at fund -txid.
func TestFundPayFromWallet(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	w := newPayer(t, r.chain)
	old := openPayer
	var opened []string
	openPayer = func(url string) (wallet.Interface, error) { opened = append(opened, url); return w, nil }
	defer func() { openPayer = old }()
	const url = "json+http://127.0.0.1:3321"

	// Flag rules: -wallet goes with -pay; -pay with no wallet anywhere is refused.
	r.exits(exitUsage, "fund", "-wallet", url)
	r.exits(exitUsage, "fund", "-pay", "5000", "-txid", strings.Repeat("0", 64))
	r.exits(exitUsage, "fund", "-pay", "5000")
	r.exits(exitUsage, "fund", "-pay", "5000", "-wallet", "json+http://192.0.2.1:3321")

	r.chain.SetHold(true)
	out := r.ok("fund", "-pay", "200000", "-wallet", url, "-no-split")
	if !strings.Contains(out, "not mined yet (held until it mines)") || !strings.Contains(out, "paid by the wallet, 1 taken (200000 satoshis)") || len(opened) != 1 || opened[0] != url {
		t.Fatalf("fund -pay: %s (opened %v)", out, opened)
	}
	// Held until its block, then the pool is built from it.
	r.chain.Mine()
	r.chain.SetHold(false)
	if out, errw, code := r.run("fund", "-wait", "10s"); code != 0 || !strings.Contains(out, "split ") || !strings.Contains(errw, "coin(s) ready") {
		t.Fatalf("fund after the payment mined: exit %d\n%s%s", code, out, errw)
	}

	// The wallet's review error naming one txid: fund -txid is the way in.
	w.refuse = errors.New(`WERR_REVIEW_ACTIONS: broadcast of ` + strings.Repeat("ab", 32) + ` needs review`)
	if got := r.exits(exitUnmined, "fund", "-pay", "1000", "-wallet", url); !strings.Contains(got, "fund -txid "+strings.Repeat("ab", 32)) {
		t.Fatalf("a payment made and not handed over: %s", got)
	}
	// A payment the wallet answers with no txid and that is not taken: the
	// hint names it, from the BEEF.
	w.refuse, w.astray, w.noTxid = nil, true, true
	if got, errw, code := r.run("fund", "-pay", "1000", "-wallet", url); code == 0 || w.last == "" || !strings.Contains(got+errw, "fund -txid "+w.last) {
		t.Fatalf("a payment with no txid (%s): exit %d\n%s%s", w.last, code, got, errw)
	}
	w.astray, w.noTxid = false, false

	// Any other refusal is an error and names no txid.
	w.refuse = errors.New("insufficient funds: input " + strings.Repeat("cd", 32))
	out, errw, code := r.run("fund", "-pay", "1000", "-wallet", url)
	if code == 0 || strings.Contains(out+errw, "fund -txid "+strings.Repeat("cd", 32)) {
		t.Fatalf("a refused payment: %d %s%s", code, out, errw)
	}
}
