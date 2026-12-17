package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/walletfund"
	"github.com/lightwebinc/bcommon/wirewallet"
)

const withdrawSynopsis = `withdraw [-wallet URL] [-sats N] [-yes]
withdraw -redeliver TXID [-wallet URL]

Pay this home's free wallet coin back to its BRC-100 wallet: the home's
wallet_url, or -wallet URL, on this machine (loopback only). The payment
is BRC-29 to that wallet's identity key, which the wallet is asked for:
withdraw takes no address and no key, so it pays no one else.

Only free coin is paid: mined wallet coins locked to this home's key.
Pool outputs (the chain, leaves, attach and host outputs), coins taken by
a command, and payments or change not mined yet stay. With no -sats every
free coin is paid, less the fee; -sats N pays N and keeps the change.

Without -yes it prints what it would pay and spends nothing. With -yes the
payment is recorded, and its notice written to withdrawals/TXID.json in
the home, before it is sent; then it is handed to the wallet
(internalizeAction). A hand-over that fails loses nothing: the coin is
paid on chain, and withdraw -redeliver TXID hands it over again.`

// withdrawal is a withdrawal's notice: what the wallet needs to take the
// payment, written before the payment is sent.
type withdrawal struct {
	Txid      string `json:"txid"`
	Wallet    string `json:"wallet"`
	Recipient string `json:"recipientIdentityKey"`
	Sender    string `json:"senderIdentityKey"`
	Prefix    string `json:"derivationPrefix"`
	Suffix    string `json:"derivationSuffix"`
	Satoshis  uint64 `json:"satoshis"`
	// BeefHex is the payment as Atomic BEEF; its output 0 pays the wallet.
	BeefHex   string `json:"beef"`
	Delivered bool   `json:"delivered,omitempty"`
	// Refused is why the network refused the payment: it never mines, and
	// the notice is not handed over again.
	Refused string    `json:"refused,omitempty"`
	At      time.Time `json:"at"`
}

var txidPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func withdrawalPath(dir, txid string) string {
	return filepath.Join(dir, "withdrawals", txid+".json")
}

func (h *home) writeWithdrawal(n *withdrawal) (string, error) {
	path := withdrawalPath(h.dir, n.Txid)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return "", err
	}
	return path, writeFile(path, append(raw, '\n'))
}

func (h *home) readWithdrawal(txid string) (*withdrawal, string, error) {
	if !txidPattern.MatchString(txid) {
		return nil, "", usagef("-redeliver takes a txid: 64 lower-case hex digits")
	}
	path := withdrawalPath(h.dir, txid)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, path, fmt.Errorf("no withdrawal %s in this home: %w", txid, err)
	}
	var n withdrawal
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, path, fmt.Errorf("%s: %w", path, err)
	}
	return &n, path, nil
}

// withdrawalRefused marks a withdrawal's notice refused, if it has one.
func (h *home) withdrawalRefused(txid string, cause error) error {
	n, _, err := h.readWithdrawal(txid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	n.Refused = cause.Error()
	_, err = h.writeWithdrawal(n)
	return err
}

// payWallet is the BRC-100 wallet a payment to or from this home goes
// through: flag, else the home's wallet_url; loopback only.
func payWallet(h *home, flag, use string) (string, wallet.Interface, error) {
	url := flag
	if url == "" {
		url = h.cfg.WalletURL
	}
	if url == "" {
		return "", nil, usagef("%s needs a wallet: -wallet URL, or a home with wallet_url", use)
	}
	if err := wirewallet.CheckURL(strings.TrimPrefix(url, jsonwallet.Scheme)); err != nil {
		return "", nil, usagef("-wallet: %v", err)
	}
	w, err := openPayer(url)
	if err != nil {
		return "", nil, fmt.Errorf("the wallet at %s: %w", url, err)
	}
	return url, w, nil
}

// derivationToken is a BRC-29 derivation part: padded base64, as a wallet
// re-encodes it.
func derivationToken() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

func (c *cli) cmdWithdraw(ctx context.Context, args []string) error {
	fs := c.flagSet("withdraw", withdrawSynopsis)
	walletURL := fs.String("wallet", "", "the wallet paid (default the home's wallet_url); loopback only")
	sats := fs.Uint64("sats", 0, "pay this many satoshis and keep the change (default every free coin, less the fee)")
	yes := fs.Bool("yes", false, "pay; without it, print what would be paid and spend nothing")
	redeliver := fs.String("redeliver", "", "hand an earlier withdrawal to the wallet again, by its txid; spends nothing")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("withdraw takes flags only: it pays the home's own wallet, never an address or a key")
	}
	if *redeliver != "" && (*sats != 0 || *yes) {
		return usagef("-redeliver spends nothing: it takes no -sats and no -yes")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	url, w, err := payWallet(h, *walletURL, "withdraw")
	if err != nil {
		return err
	}
	recipient, err := walletfund.Identity(ctx, w, Originator)
	if err != nil {
		return fmt.Errorf("the wallet at %s: %w", url, err)
	}
	if *redeliver != "" {
		return c.redeliverWithdrawal(ctx, h, w, url, recipient, *redeliver)
	}
	if *yes {
		// Held payments and splits that mined are taken in first.
		if err := h.collect(ctx, false); err != nil {
			c.notef("%v", err)
		}
	}
	return c.withdraw(ctx, h, w, url, recipient, *sats, *yes)
}

// withdraw builds, records, sends and hands over one withdrawal.
func (c *cli) withdraw(ctx context.Context, h *home, w wallet.Interface, url, recipient string, sats uint64, yes bool) error {
	tip := h.height(ctx)
	var free []bwallet.Output
	for _, o := range h.coin.Outputs() {
		if !o.Unproven && o.Spendable(tip) {
			free = append(free, o)
		}
	}
	sort.SliceStable(free, func(i, j int) bool { return free[i].Satoshis > free[j].Satoshis })
	policy := h.feePolicy(ctx)
	dust := policy.Dust
	if dust == 0 {
		dust = policy.Floor
	}
	// The coins, largest first, each checked to be this home's to sign
	// for: a coin paid to another key is left where it is.
	var coins []bwallet.Output
	var ins []mint.Input
	var total, fee uint64
	for _, o := range free {
		in, err := h.feeInput(ctx, o)
		if errors.Is(err, errOtherKey) {
			c.notef("%v: it is not withdrawn", err)
			continue
		}
		if err != nil {
			return err
		}
		coins, ins, total = append(coins, o), append(ins, in), total+o.Satoshis
		if fee, err = policy.For(withdrawalSize(len(ins), sats != 0)); err != nil {
			return err
		}
		if sats != 0 && total >= sats+fee {
			break
		}
	}
	switch {
	case len(coins) == 0:
		return failf(exitPool, "the wallet holds no free coin to withdraw (pool outputs and coin waiting for a block stay)\n  %s", strings.Join(h.depthLines(ctx), "\n  "))
	case sats == 0 && total <= fee+dust:
		return failf(exitPool, "the free coin, %d satoshis, does not pay its own fee of %d satoshis", total, fee)
	case sats != 0 && total < sats+fee:
		return failf(exitPool, "the free coin, %d satoshis, cannot pay %d satoshis and the fee of %d", total, sats, fee)
	}
	pay := sats
	if pay == 0 {
		pay = total - fee
	}
	if !yes {
		c.printf("would pay %d satoshis from %d free coin(s) to the wallet at %s (identity %s) as a BRC-29 payment, fee about %d satoshis", pay, len(coins), url, recipient, fee)
		c.printf("nothing was spent: run again with -yes")
		if n := len(h.coin.UnprovenTxids()); n > 0 {
			c.printf("coin from %d payment(s) not mined yet is not counted", n)
		}
		return nil
	}
	n := &withdrawal{Wallet: url, Recipient: recipient, Sender: h.fund.IdentityHex(), At: time.Now().UTC()}
	var err error
	if n.Prefix, err = derivationToken(); err != nil {
		return err
	}
	if n.Suffix, err = derivationToken(); err != nil {
		return err
	}
	dest, err := h.fund.PaymentDestination(ctx, recipient, n.Prefix, n.Suffix)
	if err != nil {
		return err
	}
	// Each coin is recorded as taken before it leaves the wallet, as every
	// spend's is: a command stopped here leaves only coins to return.
	var taken []bwallet.Output
	back := func(err error) error {
		var errs []error
		if rerr := h.coin.ReturnAll(taken); rerr != nil {
			errs = append(errs, rerr)
		}
		for _, t := range taken {
			h.unintend(t)
		}
		if serr := h.save(); serr != nil {
			errs = append(errs, serr)
		}
		return errors.Join(append([]error{err}, errs...)...)
	}
	for _, o := range coins {
		o := o
		got, err := h.reserve("withdrawal", o, func() (bwallet.Output, error) {
			ok, err := h.coin.Remove(o)
			if err == nil && !ok {
				err = fmt.Errorf("coin %s left the wallet", o.Outpoint())
			}
			return o, err
		})
		if err != nil {
			return back(err)
		}
		taken = append(taken, got)
	}
	tx := transaction.NewTransaction()
	for _, in := range ins {
		tx.AddInput(&transaction.TransactionInput{SourceTXID: in.Tx.TxID(), SourceTxOutIndex: in.Vout, SourceTransaction: in.Tx,
			SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScriptTemplate: in.Unlocker})
	}
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: pay, LockingScript: dest})
	s := &Split{Withdraw: true}
	if sats != 0 {
		change, err := h.fund.FundScript()
		if err != nil {
			return back(err)
		}
		tx.AddOutput(&transaction.TransactionOutput{LockingScript: change})
	}
	// The fee is measured on the signed transaction.
	if err := tx.Sign(); err != nil {
		return back(err)
	}
	if fee, err = policy.For(tx.Size() + 2*len(ins)); err != nil {
		return back(err)
	}
	if sats == 0 {
		if total < fee+dust {
			return back(failf(exitPool, "the free coin, %d satoshis, does not pay its own fee of %d satoshis", total, fee))
		}
		tx.Outputs[0].Satoshis = total - fee
	} else {
		if total < sats+fee {
			return back(failf(exitPool, "the free coin, %d satoshis, cannot pay %d satoshis and the fee of %d", total, sats, fee))
		}
		if rest := total - sats - fee; rest >= dust && rest > 0 {
			tx.Outputs[1].Satoshis = rest
			s.Wallet = []uint32{1}
		} else {
			tx.Outputs = tx.Outputs[:1]
		}
	}
	if err := tx.Sign(); err != nil {
		return back(err)
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return back(err)
	}
	// Recorded with its coins, and its notice written, before it is sent.
	s.Txid, s.RawHex = tx.TxID().String(), hex.EncodeToString(tx.Bytes())
	s.Coin, s.More = &taken[0], append([]bwallet.Output(nil), taken[1:]...)
	n.Txid, n.Satoshis, n.BeefHex = s.Txid, tx.Outputs[0].Satoshis, hex.EncodeToString(beef)
	path, err := h.writeWithdrawal(n)
	if err != nil {
		return back(fmt.Errorf("the withdrawal's notice: %w", err))
	}
	for _, t := range taken {
		h.unintend(t)
	}
	h.st.Splits = append(h.st.Splits, s)
	if err := h.save(); err != nil {
		h.st.Splits = h.st.Splits[:len(h.st.Splits)-1]
		_ = os.Remove(path)
		return back(err)
	}
	if err := h.settle(ctx, tx); err != nil {
		if refused(err) {
			rerr := h.dropSplit(ctx, s, err)
			h.st.Splits = h.st.Splits[:len(h.st.Splits)-1]
			return errors.Join(fmt.Errorf("the withdrawal was refused, and its coin is back in the wallet: %w", err), rerr, h.save())
		}
		return fmt.Errorf("withdrawal %s is recorded and was not sent (bdns fund sends it again; then bdns withdraw -redeliver %s): %w", s.Txid, s.Txid, err)
	}
	c.printf("%s: %d satoshis paid to the wallet at %s from %d coin(s), fee %d\n  notice %s", s.Txid, n.Satoshis, url, len(taken), total-n.Satoshis-changeOf(tx, s), path)
	return c.handOver(ctx, h, w, n)
}

// changeOf is what a withdrawal pays back to this home.
func changeOf(tx *transaction.Transaction, s *Split) uint64 {
	if len(s.Wallet) == 0 {
		return 0
	}
	return tx.Outputs[s.Wallet[0]].Satoshis
}

// withdrawalSize is a signed withdrawal's size, ahead of signing: n P2PKH
// inputs and one or two P2PKH outputs, with the two bytes the fee loop
// allows each signature.
func withdrawalSize(n int, change bool) int {
	outs := 1
	if change {
		outs = 2
	}
	return 10 + n*(148+2) + outs*34
}

// handOver gives the wallet the payment (internalizeAction) and records
// that it took it.
func (c *cli) handOver(ctx context.Context, h *home, w wallet.Interface, n *withdrawal) error {
	beef, err := hex.DecodeString(n.BeefHex)
	if err != nil {
		return fmt.Errorf("withdrawal %s: its notice: %w", n.Txid, err)
	}
	if err := walletfund.Remit(ctx, w, Originator, beef, 0, n.Prefix, n.Suffix, n.Sender, "Withdrawal from a bdns pool"); err != nil {
		return fmt.Errorf("withdrawal %s is paid on chain and the wallet did not take it (%w): nothing is lost; hand it over again with bdns withdraw -redeliver %s", n.Txid, err, n.Txid)
	}
	n.Delivered = true
	if _, err := h.writeWithdrawal(n); err != nil {
		c.notef("withdrawal %s: the wallet took it, and its notice could not record so: %v", n.Txid, err)
	}
	c.printf("the wallet took withdrawal %s", n.Txid)
	return nil
}

// redeliverWithdrawal hands an earlier withdrawal to the wallet again: the
// wallet it pays, and never one the network refused.
func (c *cli) redeliverWithdrawal(ctx context.Context, h *home, w wallet.Interface, url, recipient, txid string) error {
	n, path, err := h.readWithdrawal(txid)
	if err != nil {
		return err
	}
	if n.Refused != "" {
		return failf(exitUsage, "withdrawal %s was refused by the network (%s): it never mines, and its notice in %s is not handed over", txid, n.Refused, path)
	}
	if n.Recipient != recipient {
		return usagef("withdrawal %s pays the wallet whose identity key is %s, and the wallet at %s answers %s: hand it to that wallet", txid, n.Recipient, url, recipient)
	}
	if n.Delivered {
		c.notef("withdrawal %s was taken by the wallet before: handing it over again", txid)
	}
	return c.handOver(ctx, h, w, n)
}
