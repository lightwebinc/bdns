package zonerec

import (
	"fmt"
	"testing"
)

// TestLater: which refusals a host may admit later, wrapped or not, and
// that the two a reason alone does not decide keep their label.
func TestLater(t *testing.T) {
	for _, e := range []error{ErrUnmined, ErrOrphan, ErrNoLeaves, ErrWriter, ErrFull, ErrExpiry, ErrUnnamed} {
		if !Later(e) || !Later(fmt.Errorf("%w: detail", e)) {
			t.Fatalf("%v is final", e)
		}
	}
	for _, e := range []error{ErrLapsed, ErrFork, ErrHeld, ErrMismatch, ErrFieldSig, ErrScript, ErrBEEF, ErrNotBdns, ErrHostConfig} {
		if Later(e) || Later(fmt.Errorf("%w: detail", e)) {
			t.Fatalf("%v is not final", e)
		}
	}
	for _, c := range []struct {
		err   error
		label string
	}{
		{later{fmt.Errorf("%w: 1", ErrLapsed)}, "lapsed"},
		{later{fmt.Errorf("%w: seq 1", ErrFork)}, "fork"},
	} {
		if !Later(c.err) || Reason(c.err) != c.label {
			t.Fatalf("%v: later %v, reason %s", c.err, Later(c.err), Reason(c.err))
		}
	}
}
