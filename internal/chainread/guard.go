package chainread

import (
	"context"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bdns/zonerec"
)

// GuardError is a state the guard check marks (spec section 5.1): a
// protected name changed without the guard's signature, or a guard
// signature that does not verify. The chain goes on through it, and it is
// not rendered.
type GuardError struct {
	Seq uint64
	err error
}

func (e *GuardError) Error() string {
	return fmt.Sprintf("the state at seq %d fails the guard check: %v", e.Seq, e.err)
}
func (e *GuardError) Unwrap() error { return e.err }

// Guard runs the guard check over the chain up to and including the state
// at index i, and returns a *GuardError when that state is marked. Each
// state is judged against the guarded state before it: the latest earlier
// state that neither this check nor checks C2 to C7 marked. So every
// reader decides alike, whatever it rendered. Verdicts are kept by token,
// and a chain where no state up to i names a guard or carries a guard
// signature is passed without reading a leaf: the check then passes every
// state.
func (r *Reader) Guard(ctx context.Context, i int) error {
	if i < 0 || i >= len(r.Chain) {
		return nil
	}
	named := false
	for _, s := range r.Chain[:i+1] {
		if s.St.Guard() != nil || s.St.GuardSig() != nil {
			named = true
			break
		}
	}
	if !named {
		return nil
	}
	if r.marks == nil {
		r.marks = map[transaction.Outpoint]bool{}
	}
	// Only the states not judged yet are read, from the first of them, with
	// the guarded state before it as the reference.
	start := 0
	for start <= i {
		if _, ok := r.marks[r.Chain[start].Outpoint()]; !ok {
			break
		}
		start++
	}
	var ref *Seen
	var refLeaves []*zonerec.Leaf
	for k := start - 1; k >= 0; k-- {
		if !r.marks[r.Chain[k].Outpoint()] {
			ref = r.Chain[k]
			l, _, err := r.Opened(ctx, ref)
			if err != nil {
				return err
			}
			refLeaves = l
			break
		}
	}
	for j := start; j <= i; j++ {
		s := r.Chain[j]
		leaves, check, err := r.Opened(ctx, s)
		if err != nil {
			return err
		}
		// A state checks C2 to C7 mark is never the reference either.
		marked := check != nil
		if !marked {
			spent := s.St.Anchor()
			if j > 0 {
				spent = r.Chain[j-1].Outpoint()
			}
			var before *zonerec.State
			if ref != nil {
				before = ref.St
			}
			err := zonerec.CheckGuard(before, s.St, refLeaves, leaves, spent)
			if err != nil && !errors.Is(err, zonerec.ErrGuard) {
				return err
			}
			marked = err != nil
		}
		r.marks[s.Outpoint()] = marked
		if !marked {
			ref, refLeaves = s, leaves
		}
	}
	tip := r.Chain[i]
	if r.marks[tip.Outpoint()] {
		if _, check, err := r.Opened(ctx, tip); err != nil || check != nil {
			return err // a check error is the caller's to report, from Leaves
		}
		return &GuardError{Seq: tip.St.Seq(), err: zonerec.ErrGuard}
	}
	return nil
}
