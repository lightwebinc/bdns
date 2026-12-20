package zonerec

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/binding"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// TypeCAA is the CAA record type (RFC 8659), a protected type.
const TypeCAA = 257

// LabelBinding is the first label of a binding to a bweb site, _bweb.<name>.
const LabelBinding = "_bweb"

// Protected reports whether a leaf is protected whatever the state it
// stands in (docs/spec.md section 5.1): a binding (a name whose first label
// is a label of bcommon's binding registry, _bweb among them, of any
// type), a CAA leaf, a member rule leaf, an NS, DS or
// DNSKEY leaf at any name, any DNAME leaf, or any leaf at a wildcard name, which can
// answer for a binding name with no leaf of its own. NS and DS at a cut are a
// child zone's delegation: in a signed origin a member rule stands there
// (check C5, rule 6), so a thief of the owner's key alone, signing with the
// ZSK the same wallet derives, would otherwise move a guarded name by
// moving its cut. A DNSKEY leaf stands only at a cut, as the cut's keys
// (rule 8): every operator's server keeps them in its DNSKEY set, so a
// thief who added a ZSK of his own there could forge the child's answers.
// Glue depends on the NS leaves beside it: ProtectedIn is the whole rule.
func Protected(l *Leaf) bool {
	switch {
	case l.Type == TypeCAA, l.Type == TypeMemberRule:
		return true
	case l.Type == TypeNS, l.Type == TypeDS, l.Type == TypeDNSKEY:
		return true
	case len(l.Name) > 0 && l.Name[0] == wildcard:
		// A wildcard of any type can answer for a binding name with no
		// leaf of its own: a TXT directly, a CNAME by sending the reader
		// elsewhere.
		return true
	case l.Type == TypeDNAME:
		// A DNAME answers for every name below it, binding names among them.
		return true
	}
	return len(l.Name) > 0 && binding.IsBindingName(l.Name[0])
}

// ProtectedIn is the rule of spec section 5.1 for a change from the leaves
// before to the leaves after: a leaf is protected when Protected says so,
// or when it can answer for the address of a nameserver the zone names.
// A nameserver is in the zone when a record of an NS leaf, at the apex or
// at a cut, in either state, is a single name part relative to the origin
// (check C5, rule 3); call its name G. Then protected are:
//
//   - an A, AAAA or CNAME leaf at G, or at a wildcard name *.P with P an
//     ancestor of G (G less one or more first labels, the apex included);
//   - a DNAME leaf at an ancestor of G, which answers for every name below.
//
// Each state's NS leaves are protected, so the two states name the same
// nameservers unless the change is protected anyway; reading both only
// names in a refusal the glue an NS change leaves behind.
func ProtectedIn(before, after []*Leaf) func(*Leaf) bool {
	glue, above := map[string]bool{}, map[string]bool{}
	for _, ls := range [][]*Leaf{before, after} {
		for _, l := range ls {
			if l.Type != TypeNS {
				continue
			}
			for _, d := range l.Data {
				if len(d) != 1 || !d[0].IsName || d[0].Absolute {
					continue
				}
				g := d[0].Name
				glue[string(g.appendKey(nil))] = true
				for k := 1; k <= len(g); k++ {
					above[string(g[k:].appendKey(nil))] = true
				}
			}
		}
	}
	return func(l *Leaf) bool {
		if Protected(l) {
			return true
		}
		switch l.Type {
		case TypeA, TypeAAAA, TypeCNAME:
			if glue[string(l.Name.appendKey(nil))] {
				return true
			}
			return len(l.Name) > 0 && l.Name[0] == wildcard && above[string(l.Name[1:].appendKey(nil))]
		case TypeDNAME:
			return above[string(l.Name.appendKey(nil))]
		}
		return false
	}
}

// protectedLeaves is the encodings of the leaves protected says are, in the
// order given (key order, for a state's leaves).
func protectedLeaves(leaves []*Leaf, protected func(*Leaf) bool) ([][]byte, error) {
	var out [][]byte
	for _, l := range leaves {
		if !protected(l) {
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

// ChangesProtected reports whether a state with guard and leaves changes a
// protected name from the state before, with beforeGuard and beforeLeaves:
// its protected leaves (ProtectedIn) are not those of the state before,
// byte for byte in key order, or its guard differs.
func ChangesProtected(beforeGuard []byte, beforeLeaves []*Leaf, guard []byte, leaves []*Leaf) bool {
	if !bytes.Equal(beforeGuard, guard) {
		return true
	}
	p := ProtectedIn(beforeLeaves, leaves)
	a, err1 := protectedLeaves(beforeLeaves, p)
	b, err2 := protectedLeaves(leaves, p)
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
//     protected name (ChangesProtected).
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
	if guard != nil && ChangesProtected(guard, beforeLeaves, s.Guard(), leaves) {
		return fmt.Errorf("%w: seq %d", ErrGuard, s.Seq())
	}
	return nil
}
