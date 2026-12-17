package main

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/mint"
)

// A payment's fee policy is the policy in force with the floor and the
// dust threshold at payFloor, unless the home's fee block sets them.
func TestPaymentFees(t *testing.T) {
	u := func(v uint64) *uint64 { return &v }
	for _, c := range []struct {
		name        string
		cfg         *feepolicy.Config
		in          mint.Fees
		floor, dust uint64
	}{
		{"the default policy", nil, mint.DefaultFees, 20, 20},
		{"an empty fee block", &feepolicy.Config{}, mint.DefaultFees, 20, 20},
		{"a floor the operator set stands", &feepolicy.Config{Floor: u(250)}, mint.Fees{Rate: mint.DefaultFees.Rate, Floor: 250, Dust: 100}, 250, 20},
		{"a dust the operator set stands", &feepolicy.Config{Dust: u(546)}, mint.Fees{Rate: mint.DefaultFees.Rate, Floor: 100, Dust: 546}, 20, 546},
		{"a policy under the floor is not raised", nil, mint.NetworkFees, 1, 1},
		{"dust of zero read as the floor", nil, mint.Fees{Rate: mint.DefaultFees.Rate, Floor: 100}, 20, 20},
	} {
		in := c.in
		h := &home{cfg: &Config{Fee: c.cfg}, fees: &in}
		got := h.paymentFees(context.Background())
		if got.Floor != c.floor || got.Dust != c.dust {
			t.Errorf("%s: floor %d dust %d, want %d and %d", c.name, got.Floor, got.Dust, c.floor, c.dust)
		}
		if got.Rate != c.in.Rate || got.MaxRate != c.in.MaxRate || got.Max != c.in.Max {
			t.Errorf("%s: the rate or its bounds moved: %+v", c.name, got)
		}
	}
	// One P2PKH input and one output, signed, with the two bytes the fee
	// loop allows the signature: 192 + 2 bytes at 100 satoshis per 1,000
	// is 20 satoshis (ceil 19.4). The default policy's floor made it 100.
	h := &home{cfg: &Config{}, fees: &mint.DefaultFees}
	if fee, err := h.paymentFees(context.Background()).For(192 + 2); err != nil || fee != 20 {
		t.Fatalf("a one-coin withdrawal's fee: %d, %v", fee, err)
	}
	if fee, _ := mint.DefaultFees.For(192 + 2); fee != 100 {
		t.Fatalf("the default policy's fee for it: %d", fee)
	}
}

// A withdrawal pays the network's rate and keeps its change: 20 satoshis
// from one coin costs 23 (one input, the payment and the change: 226 + 2
// bytes), and the rest of the coin stays the wallet's.
func TestWithdrawPaysTheRate(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	w := newTaker(t)
	old := openPayer
	openPayer = func(string) (wallet.Interface, error) { return w, nil }
	defer func() { openPayer = old }()
	const url = "json+http://127.0.0.1:3321"
	held := func() (n int, sats uint64) {
		m := regexp.MustCompile(`wallet +(\d+) output\(s\), (\d+) satoshis`).FindStringSubmatch(r.ok("pool"))
		if m == nil {
			t.Fatal("no wallet line")
		}
		n, _ = strconv.Atoi(m[1])
		sats, _ = strconv.ParseUint(m[2], 10, 64)
		return n, sats
	}
	n0, s0 := held()

	// Under the dust threshold of a payment, 20: refused, nothing spent.
	if got := r.exits(exitUsage, "withdraw", "-wallet", url, "-sats", "19", "-yes"); !strings.Contains(got, "dust threshold of 20") {
		t.Fatalf("-sats 19: %s", got)
	}
	// At it: paid, fee 23, and the change is a wallet coin again.
	out := r.ok("withdraw", "-wallet", url, "-sats", "20", "-yes")
	if !strings.Contains(out, "20 satoshis paid") || !strings.Contains(out, "from 1 coin(s), fee 23") {
		t.Fatalf("-sats 20: %s", out)
	}
	n1, s1 := held()
	if len(w.took) != 1 || w.took[0] != 20 || n1 != n0 || s1 != s0-20-23 {
		t.Fatalf("after 20 paid: took %v, wallet %d output(s) %d satoshis, was %d and %d", w.took, n1, s1, n0, s0)
	}

	// Everything: n1 inputs and one output, 10 + 148*n1 + 34 bytes signed
	// (a signature may be a byte shorter) and two bytes allowed each, at
	// 100 satoshis per 1,000 bytes; no floor of 100 under it.
	out = r.ok("withdraw", "-wallet", url, "-yes")
	m := regexp.MustCompile(`(\d+) satoshis paid .* from (\d+) coin\(s\), fee (\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("withdraw all: %s", out)
	}
	paid, _ := strconv.ParseUint(m[1], 10, 64)
	fee, _ := strconv.ParseUint(m[3], 10, 64)
	size := uint64(10 + 148*n1 + 34 + 2*n1)
	want := (size*100 + 999) / 1000
	if m[2] != strconv.Itoa(n1) || fee > want || fee+2 < want || paid != s1-fee || w.took[1] != paid {
		t.Fatalf("withdraw all: paid %d fee %d from %s coin(s), want fee about %d of %d satoshis in %d coin(s)", paid, fee, m[2], want, s1, n1)
	}
	if n2, s2 := held(); n2 != 0 || s2 != 0 {
		t.Fatalf("the wallet after: %d output(s), %d satoshis", n2, s2)
	}
}
