package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
)

// taker is a BRC-100 wallet that takes payments to its identity key: its
// internalizeAction checks, with the SDK's own derivation, that the output
// pays the BRC-29 key of the remittance, and keeps what it took. refuse
// makes it answer an error.
type taker struct {
	wallet.Interface
	t      *testing.T
	id     *ec.PrivateKey
	took   []uint64
	refuse error
}

func newTaker(t *testing.T) *taker {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &taker{t: t, id: k}
}

func (w *taker) GetPublicKey(_ context.Context, args wallet.GetPublicKeyArgs, _ string) (*wallet.GetPublicKeyResult, error) {
	if !args.IdentityKey {
		return nil, errors.New("taker: identity key only")
	}
	return &wallet.GetPublicKeyResult{PublicKey: w.id.PubKey()}, nil
}

func (w *taker) InternalizeAction(ctx context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	if w.refuse != nil {
		return nil, w.refuse
	}
	_, tx, _, err := guard.ParseBEEF(args.Tx, guard.DefaultBound)
	if err != nil || tx == nil || len(args.Outputs) != 1 || args.Outputs[0].PaymentRemittance == nil {
		return nil, errors.New("taker: one BRC-29 output in an Atomic BEEF")
	}
	o, r := args.Outputs[0], args.Outputs[0].PaymentRemittance
	sdk, err := wallet.NewWallet(w.id)
	if err != nil {
		return nil, err
	}
	forSelf := true
	keyID := bwallet.PaymentKeyID(base64.StdEncoding.EncodeToString(r.DerivationPrefix), base64.StdEncoding.EncodeToString(r.DerivationSuffix))
	pub, err := sdk.GetPublicKey(ctx, wallet.GetPublicKeyArgs{EncryptionArgs: wallet.EncryptionArgs{ProtocolID: bwallet.PaymentProtocol, KeyID: keyID,
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: r.SenderIdentityKey}}, ForSelf: &forSelf}, "")
	if err != nil {
		return nil, err
	}
	a, _ := script.NewAddressFromPublicKey(pub.PublicKey, false)
	want, _ := p2pkh.Lock(a)
	if int(o.OutputIndex) >= len(tx.Outputs) || !tx.Outputs[o.OutputIndex].LockingScript.Equals(want) {
		return nil, errors.New("taker: the output does not pay this wallet's key")
	}
	w.took = append(w.took, tx.Outputs[o.OutputIndex].Satoshis)
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

// The wallet's free coin goes back to the home's own wallet: a preview
// spends nothing; -sats pays that much and keeps the change; a hand-over
// the wallet refuses is redelivered from the notice; the pool's outputs
// are never paid; and no destination but the wallet is taken.
func TestWithdrawToTheWallet(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	w := newTaker(t)
	old := openPayer
	openPayer = func(string) (wallet.Interface, error) { return w, nil }
	defer func() { openPayer = old }()
	const url = "json+http://127.0.0.1:3321"
	lots := func() string {
		var keep []string
		for _, l := range strings.Split(r.ok("pool"), "\n") {
			if strings.Contains(l, " outputs ") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	walletLine := func() string {
		return regexp.MustCompile(`wallet +\d+ output\(s\), \d+ satoshis`).FindString(r.ok("pool"))
	}
	before, coin := lots(), walletLine()

	// No destination of the caller's choosing, and nothing spent without -yes.
	r.exits(exitUsage, "withdraw", "-wallet", url, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8")
	r.exits(exitUsage, "withdraw", "-yes")
	r.exits(exitUsage, "withdraw", "-wallet", "json+http://192.0.2.1:3321", "-yes")
	r.exits(exitUsage, "withdraw", "-wallet", url, "-redeliver", strings.Repeat("ab", 32), "-yes")
	if got := r.exits(exitUsage, "withdraw", "-wallet", url, "-sats", "1", "-yes"); !strings.Contains(got, "dust") {
		t.Fatalf("-sats under the dust: %s", got)
	}
	out := r.ok("withdraw", "-wallet", url, "-sats", "5000")
	if !strings.Contains(out, "would pay 5000 satoshis") || !strings.Contains(out, "nothing was spent") || walletLine() != coin || len(w.took) != 0 {
		t.Fatalf("a preview: %s", out)
	}

	// Paid on chain, and the wallet refuses the hand-over: nothing is lost.
	w.refuse = errors.New("taker: busy")
	_, errw, code := r.run("withdraw", "-wallet", url, "-sats", "5000", "-yes")
	m := regexp.MustCompile(`withdraw -redeliver ([0-9a-f]{64})`).FindStringSubmatch(errw)
	if code == 0 || m == nil {
		t.Fatalf("a hand-over the wallet refused: exit %d\n%s", code, errw)
	}
	txid := m[1]
	if r.chain.Tx(txid) == nil {
		t.Fatalf("withdrawal %s was not sent", txid)
	}
	if _, err := os.Stat(filepath.Join(r.home, "withdrawals", txid+".json")); err != nil {
		t.Fatalf("the notice: %v", err)
	}
	w.refuse = nil
	// Another wallet is refused the payment.
	other := newTaker(t)
	openPayer = func(string) (wallet.Interface, error) { return other, nil }
	r.exits(exitUsage, "withdraw", "-wallet", url, "-redeliver", txid)
	openPayer = func(string) (wallet.Interface, error) { return w, nil }
	if out := r.ok("withdraw", "-wallet", url, "-redeliver", txid); !strings.Contains(out, "the wallet took withdrawal "+txid) || len(w.took) != 1 || w.took[0] != 5000 {
		t.Fatalf("redeliver: %s (took %v)", out, w.took)
	}

	// A run stopped once a coin is taken, before the withdrawal is
	// recorded: the next command returns the coin, and nothing was paid.
	held := walletLine()
	testKill = func(h *home, why string) {
		if why != "withdrawal" {
			return
		}
		h.close()
		panic(killed{})
	}
	t.Cleanup(func() { testKill = nil })
	func() {
		defer func() {
			if _, ok := recover().(killed); !ok {
				t.Fatal("the withdrawal was not killed")
			}
		}()
		r.run("withdraw", "-wallet", url, "-sats", "5000", "-yes")
	}()
	testKill = nil
	if _, errw, code := r.run("pool"); code != 0 || !strings.Contains(errw, "taken for a withdrawal that was never recorded, is returned") {
		t.Fatalf("after a stopped withdrawal: exit %d %s", code, errw)
	}
	if got := walletLine(); got != held || len(w.took) != 1 {
		t.Fatalf("the wallet after a stopped withdrawal: %q, was %q (took %v)", got, held, w.took)
	}

	// A run stopped once the withdrawal is recorded, before its notice's
	// file is written and before it is sent: there is no file, the record
	// has the notice, and -redeliver sends the payment before it hands it
	// over.
	testKill = func(h *home, why string) {
		if why != "withdrawal recorded" {
			return
		}
		h.close()
		panic(killed{})
	}
	func() {
		defer func() {
			if _, ok := recover().(killed); !ok {
				t.Fatal("the withdrawal was not killed")
			}
		}()
		r.run("withdraw", "-wallet", url, "-sats", "7000", "-yes")
	}()
	testKill = nil
	st := r.state()
	rec := st.Splits[len(st.Splits)-1]
	if !rec.Withdraw || rec.Remit == nil || len(st.Taken) != 0 {
		t.Fatalf("after a stop past the record: %+v, taken %v", rec, st.Taken)
	}
	if _, err := os.Stat(filepath.Join(r.home, "withdrawals", rec.Txid+".json")); err == nil || r.chain.Tx(rec.Txid) != nil {
		t.Fatalf("a stopped withdrawal left a notice file (%v) or was sent", err)
	}
	if out := r.ok("withdraw", "-wallet", url, "-redeliver", rec.Txid); !strings.Contains(out, "the wallet took withdrawal "+rec.Txid) ||
		r.chain.Tx(rec.Txid) == nil || len(w.took) != 2 || w.took[1] != 7000 {
		t.Fatalf("redeliver of a recorded, unsent withdrawal: %s (took %v)", out, w.took)
	}
	// A notice's file with no record and no transaction on chain is no
	// evidence of a payment: it is not handed over.
	raw, err := os.ReadFile(filepath.Join(r.home, "withdrawals", txid+".json"))
	if err != nil {
		t.Fatal(err)
	}
	ghost := strings.Repeat("cd", 32)
	if err := os.WriteFile(filepath.Join(r.home, "withdrawals", ghost+".json"), []byte(strings.ReplaceAll(string(raw), txid, ghost)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := r.exits(exitUsage, "withdraw", "-wallet", url, "-redeliver", ghost); !strings.Contains(got, "recorded no withdrawal") || len(w.took) != 2 {
		t.Fatalf("a notice with no record: %s (took %v)", got, w.took)
	}

	// Every free coin, less the fee: the change of the first comes back
	// first, and the pool's outputs stay.
	out = r.ok("withdraw", "-wallet", url, "-yes")
	if !strings.Contains(out, "the wallet took withdrawal ") || len(w.took) != 3 || w.took[2] == 0 {
		t.Fatalf("withdraw all: %s (took %v)", out, w.took)
	}
	if got := walletLine(); !strings.HasPrefix(strings.Join(strings.Fields(got), " "), "wallet 0 output(s), 0 satoshis") {
		t.Fatalf("the wallet after withdraw all: %q", got)
	}
	if after := lots(); after != before {
		t.Fatalf("the pool's outputs moved:\nbefore\n%s\nafter\n%s", before, after)
	}
	if _, errw, code := r.run("withdraw", "-wallet", url, "-yes"); code != exitPool || !strings.Contains(errw, "no free coin") {
		t.Fatalf("with no free coin: exit %d %s", code, errw)
	}
}
