package chainread

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// Sigs asks host for the signatures object of the signed origin state s of
// chain zone (the lookup question sigs, spec section 13) and holds it to
// the state: its pieces in order, each of the object the state names (keys
// 20 and 21), then Origin.CheckSigs, whose refusal is a VerifyError. A host
// that does not hold the object whole answers nothing: nil, nil. Verifying
// the signatures is the caller's (spec section 6.1, "What a renderer
// checks").
func Sigs(ctx context.Context, host string, zone [32]byte, s *Seen) (*zonerec.Sigs, error) {
	o := s.St.Origin
	if o == nil || !o.Signed() {
		return nil, fmt.Errorf("the state at seq %d is not a signed origin state", s.St.Seq())
	}
	seq := s.St.Seq()
	outs, err := Outputs(ctx, host, module.Query{Kind: module.KindSigs, Zone: hex.EncodeToString(zone[:]), Seq: &seq})
	if err != nil {
		return nil, err
	}
	if len(outs) == 0 {
		return nil, nil
	}
	what := fmt.Sprintf("the signatures object of seq %d", seq)
	object, err := joinPieces(outs, zone, o.DNSSEC.Sigs, o.DNSSEC.SigSize, what)
	if err != nil {
		return nil, err
	}
	sigs, err := o.CheckSigs(object)
	if err != nil {
		return nil, verifyf("%s does not hold to the state (%s): %v", what, zonerec.Reason(err), err)
	}
	return sigs, nil
}
