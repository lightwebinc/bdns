package render

import (
	"context"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/zonerec"
)

// seen is a record set state at seq, with a token of its own.
func seen(seq uint64) *chainread.Seen {
	tx := transaction.NewTransaction()
	tx.LockTime = uint32(seq) + 1 //nolint:gosec // a test seq
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: &script.Script{}})
	return &chainread.Seen{St: &zonerec.State{Chain: zonerec.ChainRecordSet, Set: &zonerec.RecordSet{Seq: seq}}, Tx: tx, Mined: true}
}

func covering(s *chainread.Seen) *zonerec.Origin {
	o := &zonerec.Origin{}
	o.SetDNSSEC(&zonerec.DNSSEC{CoversTxid: [32]byte(*s.Tx.TxID()), CoversVout: s.Vout})
	return o
}

// A signed origin state renders the record set state it covers, and no
// other: not the latest when it covers an earlier one, and nothing when
// it covers a state the renderer does not believe or that is not in the
// chain.
func TestCovered(t *testing.T) {
	chain := []*chainread.Seen{seen(0), seen(1), seen(2), seen(3)}
	tipLeaves := []*zonerec.Leaf{{Name: zonerec.Name{"tip"}}}
	// The tip is seq 2: seq 3 is passed over at its lapse.
	sv := &view{tip: chain[2], leaves: tipLeaves, rd: &chainread.Reader{Chain: chain}, at: 2}

	st, leaves, reason, err := covered(context.Background(), sv, covering(chain[2]))
	if err != nil || st != chain[2] || len(leaves) != 1 || reason != "" {
		t.Fatalf("the tip: %v %v %q %v", st, leaves, reason, err)
	}
	if _, _, reason, err := covered(context.Background(), sv, covering(chain[3])); reason != ReasonDNSSEC || !strings.Contains(err.Error(), "past its lapse") {
		t.Fatalf("a state passed over: %q %v", reason, err)
	}
	if _, _, reason, err := covered(context.Background(), sv, covering(seen(9))); reason != ReasonDNSSEC || !strings.Contains(err.Error(), "not a state of the record set's chain") {
		t.Fatalf("a covers mismatch: %q %v", reason, err)
	}
	// A tip that fails a check is not rendered; a signed state that covers
	// it is not either, with the tip's reason.
	bad := &view{tip: chain[2], rd: sv.rd, at: 2, reason: ReasonCheck, err: &chainread.CheckError{Seq: 2}}
	if _, _, reason, _ := covered(context.Background(), bad, covering(chain[2])); reason != ReasonCheck {
		t.Fatalf("a failing tip: %q", reason)
	}
}
