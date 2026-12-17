package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/chaincfg"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/walletfund"
	"github.com/lightwebinc/bcommon/wirewallet"
)

// payTimeout bounds the wallet's createAction: a spend waits on its user's
// approval, so it is long.
const payTimeout = 5 * time.Minute

// openPayer is the BRC-100 wallet at url, loopback only. Tests replace it.
var openPayer = func(url string) (wallet.Interface, error) {
	return jsonwallet.Open(Originator, url, payTimeout)
}

// fundFromWallet has a BRC-100 wallet pay sats to the home's fund address
// and takes the payment, as fund -beef does with the BEEF the wallet
// answers. The wallet is url, or the home's wallet_url.
//
// Why: a home funded by "pay the address, then fund -txid" needs a person
// to copy an address into a wallet and a txid back. The wallet the home
// may already sign with can make the payment itself, choose its coins and
// keep its change; bdns takes what it answers.
func (c *cli) fundFromWallet(ctx context.Context, h *home, url string, sats uint64) error {
	if url == "" {
		url = h.cfg.WalletURL
	}
	if url == "" {
		return usagef("-pay needs a wallet: -wallet URL, or a home with wallet_url")
	}
	if err := wirewallet.CheckURL(strings.TrimPrefix(url, jsonwallet.Scheme)); err != nil {
		return usagef("-wallet: %v", err)
	}
	w, err := openPayer(url)
	if err != nil {
		return fmt.Errorf("the wallet at %s: %w", url, err)
	}
	lock, err := h.fund.FundScript()
	if err != nil {
		return err
	}
	c.notef("asking the wallet at %s to pay %d satoshis to the fund address (it may ask you to approve)", url, sats)
	p, err := walletfund.Pay(ctx, w, Originator, lock, sats, "Fund a bdns pool")
	var pending *walletfund.PendingError
	if errors.As(err, &pending) {
		return failf(exitUnmined, "the wallet paid in %s but answered no transaction: take it once it has a block with bdns fund -txid %s", pending.Txid, pending.Txid)
	}
	if err != nil {
		return err
	}
	// A wallet may answer the transaction without its txid: the hints
	// below name the payment, so it is taken from the BEEF.
	if (p.Txid == "" || strings.Trim(p.Txid, "0") == "") && len(p.BEEF) > 0 {
		if _, _, id, perr := guard.ParseBEEF(p.BEEF, guard.DefaultBound); perr == nil && id != nil {
			p.Txid = id.String()
		}
	}
	res, err := h.view.FundBEEF(ctx, h.fund, h.coin, p.BEEF, false)
	if err != nil {
		// The wallet paid: the coin is at the fund address whatever the
		// import says. The usual reason is a payment from the wallet's own
		// change that has not mined, two unmined hops from a proof.
		if errors.Is(err, chaincfg.ErrUnmined) || strings.Contains(err.Error(), "parent") {
			return failf(exitUnmined, "the wallet paid in %s from coin that has not mined: take it once it has a block with bdns fund -txid %s", p.Txid, p.Txid)
		}
		return fmt.Errorf("the wallet paid in %s, and it was not taken (%w): take it with bdns fund -txid %s", p.Txid, err, p.Txid)
	}
	mined := fmt.Sprintf("mined at height %d", res.Height)
	if !res.Mined {
		mined = "not mined yet (held until it mines)"
	}
	c.printf("%s %s: paid by the wallet, %d taken (%d satoshis)", res.Txid, mined, res.Added, res.Satoshis)
	return nil
}
