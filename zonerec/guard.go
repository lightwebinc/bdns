package zonerec

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// TypeCAA is the CAA record type (RFC 8659), a protected type.
const TypeCAA = 257

// LabelBinding is the first label of a binding to a bweb site, _bweb.<name>.
const LabelBinding = "_bweb"

// Protected reports whether a leaf is at a protected name in any state
// (docs/spec.md section 5.1): a binding (a name whose first label is _bweb,
// of any type), a CAA leaf, a member rule leaf, the NS leaf at the apex, or
// a TXT leaf at a wildcard name, which can answer for a _bweb name with no
// leaf of its own. These are version 2's, and all a record set or an
// unsigned origin protects.
func Protected(l *Leaf) bool {
	switch {
	case l.Type == TypeCAA, l.Type == TypeMemberRule:
		return true
	case l.Type == TypeNS && len(l.Name) == 0:
		return true
	case l.Type == TypeTXT && len(l.Name) > 0 && l.Name[0] == wildcard:
		return true
	}
	return len(l.Name) > 0 && l.Name[0] == LabelBinding
}

// ProtectedIn reports whether a leaf is protected in a state that is signed
// or not: Protected, and in a signed origin state an NS or DS leaf at any
// name below the apex too. In a signed origin a member rule stands at a cut
// (check C5, rule 6), and the NS and DS leaves there are the child zone's
// delegation: a thief of the owner's key alone, who signs with the ZSK that
// key derives, would otherwise move a guarded name by moving its cut.
func ProtectedIn(l *Leaf, signed bool) bool {
	if signed && len(l.Name) > 0 && (l.Type == TypeNS || l.Type == TypeDS) {
		return true
	}
	return Protected(l)
}

// stateSigned reports whether s is a signed origin state; false for nil.
func stateSigned(s *State) bool {
	return s != nil && s.Origin != nil && s.Origin.Signed()
}

// protectedLeaves is the encodings of the leaves protected when signed, in
// the order given (key order, for a state's leaves).
func protectedLeaves(leaves []*Leaf, signed bool) ([][]byte, error) {
	var out [][]byte
	for _, l := range leaves {
		if !ProtectedIn(l, signed) {
			continue
		}
		b, err := l.Encode()
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// ChangesProtected reports whether a state with guard and leaves, signed
// or not, changes a protected name from the state before, with
// beforeGuard, beforeLeaves and beforeSigned (docs/spec.md section 5.1):
//
//   - its guard differs;
//   - the state before is signed and it is not: dropping the keys would
//     drop the protection of every cut, so the signing protects itself as
//     the guard does;
//   - its protected leaves are not those of the state before, byte for
//     byte in key order. When either state is signed, both are read with
//     the signed set, so a change of a cut is a protected change in a state
//     that turns the signing on as in one that keeps it. Two unsigned states
//     are read with version 2's set alone.
func ChangesProtected(beforeGuard []byte, beforeLeaves []*Leaf, beforeSigned bool, guard []byte, leaves []*Leaf, signed bool) bool {
	if !bytes.Equal(beforeGuard, guard) || beforeSigned && !signed {
		return true
	}
	either := beforeSigned || signed
	a, err1 := protectedLeaves(beforeLeaves, either)
	b, err2 := protectedLeaves(leaves, either)
	if err1 != nil || err2 != nil || len(a) != len(b) {
		return true
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return true
		}
	}
	return false
}

// Guard is the state's guard key, nil when it names none.
func (s *State) Guard() []byte {
	if s.Origin != nil {
		return s.Origin.Guard
	}
	return s.Set.Guard
}

// GuardSig is the guard signature the state carries, nil when none.
func (s *State) GuardSig() []byte {
	if s.Origin != nil {
		return s.Origin.GuardSig
	}
	return s.Set.GuardSig
}

// GuardSigned is what a guard's field signature on s covers: Signed's bytes
// for the state's record written without its guard signature (key 14 of a
// record set, 18 of an origin), and the outpoint the token spends. The
// owner's signature then covers the record with it.
func GuardSigned(s *State, spent transaction.Outpoint) ([]byte, error) {
	var rec []byte
	var err error
	if s.Origin != nil {
		o := *s.Origin
		o.GuardSig = nil
		rec, err = o.Encode()
	} else {
		r := *s.Set
		r.GuardSig = nil
		rec, err = r.Encode()
	}
	if err != nil {
		return nil, err
	}
	return Signed(s.Chain.Tag(), rec, spent), nil
}

// GuardSign is a tool's: the guard's field signature on s, by the guard's
// wallet under its "guard" key of the chain's protocol, for the outpoint the
// token will spend. s.Record is not read; the caller sets the returned
// signature as the state's guard signature and encodes it again.
func GuardSign(ctx context.Context, guard wallet.Interface, originator string, s *State, spent transaction.Outpoint) ([]byte, error) {
	if guard == nil || s == nil {
		return nil, errors.New("zonerec: a guard signature needs a wallet and a state")
	}
	msg, err := GuardSigned(s, spent)
	if err != nil {
		return nil, err
	}
	d := s.Chain.Derivation(KeyIDGuard)
	sig, err := guard.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: pushdrop.Anyone()},
		Data:           msg,
	}, originator)
	if err != nil {
		return nil, err
	}
	return sig.Signature.Serialize(), nil
}

// CheckGuard is the guard check of spec section 5.1, a pure function of two
// states of one chain, their leaves (each state's own, as check C1 read
// them) and the outpoint the later token spends. before is the guarded
// state before s: the latest earlier state this check did not mark, which
// is the state before unless that one was marked; nil at seq 0. A caller
// keeps it for each chain, so a thief who writes an unsigned change twice
// is marked twice. It returns nil, or ErrGuard when:
//
//   - s carries a guard signature and the state before names no guard (none
//     can be checked);
//   - s carries a guard signature that is not strict low-S DER or does not
//     verify, over GuardSigned, under derive(guard before, "guard");
//   - s carries none, the state before names a guard, and s changes a
//     protected name (ChangesProtected, each state signed or not as it is
//     a signed origin state).
//
// The guard that counts is the guarded state before's, never the last state
// a node rendered, so every node decides alike. A host admits a state that fails
// and marks it not renderable (label guard), as it does for checks C2 to C7.
func CheckGuard(before, s *State, beforeLeaves, leaves []*Leaf, spent transaction.Outpoint) error {
	var guard []byte
	if before != nil {
		guard = before.Guard()
	}
	sig := s.GuardSig()
	if sig != nil {
		if guard == nil {
			return fmt.Errorf("%w: a guard signature with no guard before", ErrGuard)
		}
		msg, err := GuardSigned(s, spent)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrGuard, err)
		}
		key, err := LockingKey(s.Chain.Derivation(KeyIDGuard), guard)
		if err != nil || !chaintoken.VerifyField(key, msg, sig) {
			return fmt.Errorf("%w: the guard signature does not verify", ErrGuard)
		}
		return nil
	}
	if guard != nil && ChangesProtected(guard, beforeLeaves, stateSigned(before), s.Guard(), leaves, stateSigned(s)) {
		return fmt.Errorf("%w: seq %d", ErrGuard, s.Seq())
	}
	return nil
}
