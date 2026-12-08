package module

import (
	"context"
	"fmt"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/overlay"
	"github.com/bsv-blockchain/go-sdk/transaction"

	bmodule "github.com/lightwebinc/bcommon/module"

	"github.com/lightwebinc/bdns/zonerec"
)

// Refused is raised for every refusal, so the engine stores nothing and
// marks nothing spent (bcommon module.Refused). A refusal returned as
// empty instructions would be recorded as applied, and a later submission
// of the same txid never shown to a manager again.
//
// A host answers a final refusal as a refusal of the object (400), and
// catch-up does not ask for it again. One the host may admit later
// (zonerec.Later: a state refused while its leaves were still on their
// way, or while the host's headers lagged) is NotYet: answered "send it
// again" (503), and asked again by catch-up, so it does not stay refused.
type Refused = bmodule.Refused

// TopicManager is tm_bdns_<z>, one chain's topic. The rules are
// zonerec.Admit's, on the submission's own bytes, the host's headers and
// clock, and what section 12 lets a verdict read of the topic: the state
// before, a rival at the same seq, the guarded state before, the leaves
// pieces, and the attached and host records kept.
type TopicManager struct {
	Topic string
	Zone  [32]byte
	host  bmodule.Host
	h     zonerec.Admitter
}

var (
	_ bmodule.TopicManager    = (*TopicManager)(nil)
	_ bmodule.InputIdentifier = (*TopicManager)(nil)
)

// NewTopicManager makes the manager of one chain's topic. h carries the
// chain, the headers, the bound, the clock and the view of the topic.
func NewTopicManager(host bmodule.Host, h zonerec.Admitter) (*TopicManager, error) {
	if h.MaxBEEF < zonerec.DefaultMaxBEEF {
		return nil, fmt.Errorf("bdns: a BEEF bound of %d is below %d", h.MaxBEEF, zonerec.DefaultMaxBEEF)
	}
	if h.View == nil {
		return nil, fmt.Errorf("bdns: no view of the topic")
	}
	return &TopicManager{Topic: zonerec.Topic(h.Zone), Zone: h.Zone, host: host, h: h}, nil
}

// Admit applies the rules to the submission's bytes with the held inputs.
func (t *TopicManager) Admit(ctx context.Context, raw []byte, held []int) (overlay.AdmittanceInstructions, error) {
	a, err := zonerec.Admit(ctx, raw, held, t.h)
	if err != nil {
		reason := zonerec.Reason(err)
		if reason == "other" {
			return overlay.AdmittanceInstructions{}, err
		}
		t.host.Metrics().Inc("bdns_refused_total", map[string]string{"reason": reason}, 1)
		detail := strings.TrimPrefix(strings.TrimPrefix(err.Error(), "zonerec: "), "chaintoken: ")
		t.host.Log("tm_bdns refused", map[string]any{"topic": t.Topic, "reason": reason, "detail": detail})
		if reason == "host-config" {
			// A fault of this host (a bound below its floor, no view, a
			// previous coin out of range), not a verdict on the object.
			return overlay.AdmittanceInstructions{}, err
		}
		return overlay.AdmittanceInstructions{}, &Refused{App: "bdns", Reason: reason, Detail: detail, NotYet: zonerec.Later(err)}
	}
	t.host.Metrics().Inc("bdns_admitted_total", map[string]string{"kind": string(a.Kind)}, 1)
	if a.State != nil {
		if a.Check != "" {
			t.host.Metrics().Inc("bdns_unrenderable_total", map[string]string{"check": a.Check}, 1)
			t.host.Log("tm_bdns admitted a state that fails a check: it is kept and not rendered", map[string]any{"topic": t.Topic, "seq": a.State.Seq(), "check": a.Check})
		}
		if c, ok := t.h.View.(*chain); ok {
			for _, o := range a.Outputs {
				c.admitted(transaction.Outpoint{Txid: chainhash.Hash(a.Txid), Index: uint32(o)}, a.Check) //nolint:gosec // bounded by the transaction's outputs
			}
		}
	}
	ai := overlay.AdmittanceInstructions{OutputsToAdmit: make([]uint32, 0, len(a.Outputs)), CoinsToRetain: make([]uint32, 0, len(a.Retain))}
	for _, o := range a.Outputs {
		ai.OutputsToAdmit = append(ai.OutputsToAdmit, uint32(o)) //nolint:gosec // bounded by the transaction's outputs
	}
	for _, r := range a.Retain {
		ai.CoinsToRetain = append(ai.CoinsToRetain, uint32(r)) //nolint:gosec // bounded by the transaction's inputs
	}
	return ai, nil
}

// IdentifyAdmissibleOutputs implements bcommon's module.TopicManager over
// the submission's bytes in ctx: the rules read the wire form (which
// transactions a BEEF carries, with which proofs), which a parsed and
// merged BEEF no longer shows.
func (t *TopicManager) IdentifyAdmissibleOutputs(ctx context.Context, _ *transaction.Beef, _ *chainhash.Hash, previousCoins []uint32) (overlay.AdmittanceInstructions, error) {
	raw, ok := bmodule.Submission(ctx)
	if !ok {
		return overlay.AdmittanceInstructions{}, ErrNoSubmission
	}
	held := make([]int, 0, len(previousCoins))
	for _, c := range previousCoins {
		held = append(held, int(c))
	}
	return t.Admit(ctx, raw, held)
}

// IdentifyNeededInputs implements module.InputIdentifier: nothing, since a
// token carries what its inputs spend and a leaves piece its funding tree.
func (*TopicManager) IdentifyNeededInputs(context.Context, *transaction.Beef, *chainhash.Hash) ([]*transaction.Outpoint, error) {
	return nil, nil
}

// GetDocumentation implements module.TopicManager.
func (t *TopicManager) GetDocumentation() string {
	return strings.Join([]string{
		"# " + t.Topic,
		"",
		"One bdns chain (bdns docs/spec.md section 12): a record set's or an origin's state tokens, each",
		"following the one before it from seq 0, and the pieces of each state's leaves object on carriers.",
		"A state is admitted before it is mined while its lapse time has not passed; of two unmined",
		"successors of one state the first seen is kept, and a mined one replaces an unmined rival.",
		"A state that changes a protected name without its guard's signature is kept and not rendered.",
		"Members, findings, challenges and host records ride carriers too, honored on sight until their",
		"expiry: one live record for each writer, kind and name, replaced only by a later expiry (or the same one and a lower txid).",
		"Every refusal is raised.",
	}, "\n")
}

// GetMetaData implements module.TopicManager.
func (t *TopicManager) GetMetaData() *overlay.MetaData {
	return &overlay.MetaData{Name: t.Topic, Description: "Admits one bdns chain's states, their leaves, and its members and host records."}
}
