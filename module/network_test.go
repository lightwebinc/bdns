package module

import (
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// lowHeight is a development or regtest chain's tip, as devchain's: past
// Genesis and Chronicle on regtest, long before Genesis on mainnet.
const lowHeight = 700

// An unmined token that spends a signed origin state mined on a low-height
// chain runs the state's output, whose record is a push of more than 520
// bytes. Under the network's heights that output is past Genesis and the
// token is admitted; under mainnet's, the default, it is before Genesis,
// where an element is at most 520 bytes, and the token is refused.
func TestUnminedSpendsSignedStateLowChain(t *testing.T) {
	for _, c := range []struct {
		network string
		admit   bool
	}{{"regtest", true}, {"teratestnet", true}, {"", false}, {"main", false}, {"test", false}} {
		r := zonetest.NewRigAt(t, zonerec.ChainOrigin, lowHeight)
		n := newNodeOn(t, r, nil, true, c.network)
		tx0 := n.genesis()
		st1, o1 := signedState(t, r, 1, r.Owner, zonetest.Leaves(2), lapse, sigsBytes(150, 1))
		tx1 := n.publish(st1, o1, tx0, 0, r.Owner, true)
		n.wantState(1, tx1, true)
		if w := widest(t, tx1); w <= 520 || tx1.MerklePath.BlockHeight >= scriptflag.MainNetActivationHeights.Genesis {
			t.Fatalf("%q: the spent output's widest push is %d bytes, at height %d", c.network, w, tx1.MerklePath.BlockHeight)
		}

		st2, o2 := signedState(t, r, 2, r.Owner, zonetest.Leaves(3), lapse, sigsBytes(150, 2))
		n.pieces(st2, o2, r.Owner)
		tx2, beef2 := r.Token(st2, tx1, 0, r.Owner, false)
		if !c.admit {
			if err := n.submit(tx2, beef2); err == nil || !strings.Contains(err.Error(), "max allowed size 520") {
				t.Fatalf("%q: %v, want the 520-byte element limit", c.network, err)
			}
			n.refused("script", tx2, beef2)
			n.wantState(1, tx1, true)
			continue
		}
		n.must(tx2, beef2)
		n.wantState(2, tx2, false)
	}
}

// widest is the length of the longest push in tx's first output.
func widest(t *testing.T, tx *transaction.Transaction) int {
	t.Helper()
	chunks, err := tx.Outputs[0].LockingScript.Chunks()
	if err != nil {
		t.Fatal(err)
	}
	w := 0
	for _, c := range chunks {
		w = max(w, len(c.Data))
	}
	return w
}

func TestHeights(t *testing.T) {
	if h, err := Heights(""); err != nil || *h != scriptflag.MainNetActivationHeights {
		t.Fatalf("default: %+v %v", h, err)
	}
	if h, err := Heights("test"); err != nil || *h != scriptflag.TestNetActivationHeights {
		t.Fatalf("test: %+v %v", h, err)
	}
	// go-chaincfg RegressionNetParams, as Teranode runs regtest.
	if h, err := Heights("regtest"); err != nil || h.Genesis != 100 || h.Chronicle != 200 {
		t.Fatalf("regtest: %+v %v", h, err)
	}
	if _, err := Heights("stn"); err == nil {
		t.Fatal("an unknown network")
	}
	// The table is not handed out: a caller's change does not reach it.
	h, _ := Heights("main")
	h.Genesis = 0
	if again, _ := Heights("main"); again.Genesis != scriptflag.MainNetActivationHeights.Genesis {
		t.Fatal("Heights handed out the table")
	}
}
