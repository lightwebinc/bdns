package zonerec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// The record types the checks name.
const (
	TypeA          = 1
	TypeNS         = 2
	TypeCNAME      = 5
	TypeSOA        = 6
	TypePTR        = 12
	TypeMX         = 15
	TypeTXT        = 16
	TypeAAAA       = 28
	TypeSRV        = 33
	TypeDNAME      = 39
	TypeOPT        = 41
	TypeDS         = 43
	TypeRRSIG      = 46
	TypeNSEC       = 47
	TypeDNSKEY     = 48
	TypeNSEC3      = 50
	TypeNSEC3PARAM = 51
	TypeCDS        = 59
	TypeCDNSKEY    = 60
	TypeSVCB       = 64
	TypeHTTPS      = 65
	TypeTKEY       = 249
	TypeTSIG       = 250
)

// notData reports a type no leaf carries: one the renderer writes (SOA and
// the DNSSEC types), or one that is not zone data.
func notData(t uint16) bool {
	switch t {
	case TypeSOA, TypeRRSIG, TypeNSEC, TypeDNSKEY, TypeNSEC3, TypeNSEC3PARAM,
		TypeOPT, TypeCDS, TypeCDNSKEY, TypeTKEY, TypeTSIG:
		return true
	}
	return t >= 251 && t <= 255
}

func namesHost(t uint16) bool {
	switch t {
	case TypeNS, TypeCNAME, TypeMX, TypePTR, TypeSRV, TypeDNAME, TypeSVCB, TypeHTTPS:
		return true
	}
	return false
}

// scopesMeet reports whether two leaves can stand in one origin's answer:
// the same scope, or either one empty.
func scopesMeet(a, b []byte) bool { return len(a) == 0 || len(b) == 0 || bytes.Equal(a, b) }

// names reports whether an NS leaf names name as a nameserver: one of its
// records is a single name part relative to the origin, equal to name.
func (l *Leaf) names(name Name) bool {
	for _, d := range l.Data {
		if len(d) == 1 && d[0].IsName && !d[0].Absolute && d[0].Name.Equal(name) {
			return true
		}
	}
	return false
}

// CheckLeaves applies checks C3 to C7 of spec section 8 to one state's
// leaves, in that order, each over all the leaves in the order given, and
// returns the first refusal:
//
//	C3 ErrRendererType  a leaf of a type the renderer writes or that is not data
//	C4 ErrCNAME         a CNAME at the apex, of more than one record, or at a
//	                    name with another type under the same scope
//	C5 ErrCut           a leaf at or below a name with an NS leaf, off the apex
//	C6 ErrNoName        a record of a type that names a host with no name part
//	C7 ErrMemberRule    a member rule leaf that is malformed, at a wildcard,
//	                    or at a name with an A, AAAA or CNAME leaf under the
//	                    same scope
//
// C5 reads a delegation as cutting every leaf an origin could answer beside
// it: of the same scope, or with either scope empty. It lets through the NS
// leaves at the cut, DS at the cut, and A and AAAA leaves whose name an NS
// record of the cut gives as a single name part relative to the origin.
// CheckSignedLeaves also lets through a cut's keys (C3 and C5 rule 8).
func CheckLeaves(leaves []*Leaf) error { return checkLeaves(leaves, false, false) }

// CheckSignedLeaves is CheckLeaves for a signed origin state's own leaves
// (spec section 6.1): C5 also lets through a member rule at a cut's own
// name, whose members are the child zone's, and C3 and C5 a DNSKEY leaf of
// key 19's form there, the keys of the child zone's operators.
func CheckSignedLeaves(leaves []*Leaf) error { return checkLeaves(leaves, false, true) }

// CheckAnswer applies C3 to C7 to what an origin answers: the leaves are
// one zone, so C4 and C5 hold whatever scope a leaf was written with.
func CheckAnswer(leaves []*Leaf) error { return checkLeaves(leaves, true, false) }

// CheckSignedAnswer is CheckAnswer for what a signed origin answers, with
// CheckSignedLeaves's C5.
func CheckSignedAnswer(leaves []*Leaf) error { return checkLeaves(leaves, true, true) }

func checkLeaves(leaves []*Leaf, merged, signed bool) error {
	scope := func(l *Leaf) []byte {
		if merged {
			return nil
		}
		return l.Scope
	}
	// The NS leaves off the apex, by name, for C5; with the DS leaves off
	// the apex, for a cut's keys in C3.
	cuts, delegation := map[string][]*Leaf{}, map[string][]*Leaf{}
	for _, l := range leaves {
		if (l.Type == TypeNS || l.Type == TypeDS) && len(l.Name) > 0 {
			k := string(l.Name.appendKey(nil))
			delegation[k] = append(delegation[k], l)
			if l.Type == TypeNS {
				cuts[k] = append(cuts[k], l)
			}
		}
	}
	for i, l := range leaves {
		if notData(l.Type) && (!signed || !l.isCutKeys(delegation[string(l.Name.appendKey(nil))], merged)) {
			return fmt.Errorf("%w: leaf %d, %s type %d", ErrRendererType, i, l.Name, l.Type)
		}
	}
	// C4: per name and scope, whether a type other than CNAME is there.
	other := map[string]bool{}
	for _, l := range leaves {
		if l.Type != TypeCNAME {
			other[string(LeafKey(l.Name, 0, scope(l)))] = true
		}
	}
	for i, l := range leaves {
		if l.Type != TypeCNAME {
			continue
		}
		switch {
		case len(l.Name) == 0:
			return fmt.Errorf("%w: leaf %d is at the apex", ErrCNAME, i)
		case len(l.Data) != 1:
			return fmt.Errorf("%w: leaf %d, %s, holds %d records", ErrCNAME, i, l.Name, len(l.Data))
		case other[string(LeafKey(l.Name, 0, scope(l)))]:
			return fmt.Errorf("%w: leaf %d, %s, beside another type", ErrCNAME, i, l.Name)
		}
	}
	// C5.
	if len(cuts) > 0 {
		for i, l := range leaves {
			for j := range l.Name {
				if !l.underCut(cuts[string(l.Name[j:].appendKey(nil))], j, merged, signed) {
					continue
				}
				return fmt.Errorf("%w: leaf %d, %s type %d under %s", ErrCut, i, l.Name, l.Type, l.Name[j:])
			}
		}
	}
	for i, l := range leaves {
		if !namesHost(l.Type) {
			continue
		}
		for _, d := range l.Data {
			if !d.HasName() {
				return fmt.Errorf("%w: leaf %d, %s type %d", ErrNoName, i, l.Name, l.Type)
			}
		}
	}
	return checkMemberRules(leaves, scope)
}

// underCut reports whether the NS leaves of one name, at or above l's,
// refuse l. j is how many labels l's name has below that name (0: it is
// l's own); merged is whether every leaf is of one zone; signed is whether
// the leaves are a signed origin's, where a member rule at the cut's own
// name, and the binding one label below it (_bweb.<cut> TXT), are let
// through: the child zone's (spec section 6.1, "At a cut").
func (l *Leaf) underCut(ns []*Leaf, j int, merged, signed bool) bool {
	atCut := j == 0
	cut, glue := false, false
	for _, c := range ns {
		if !merged && !scopesMeet(c.Scope, l.Scope) {
			continue
		}
		cut = true
		glue = glue || c.names(l.Name)
	}
	switch {
	case !cut:
		return false
	case atCut && (l.Type == TypeNS || l.Type == TypeDS):
		return false
	case atCut && signed && (l.Type == TypeMemberRule || l.Type == TypeDNSKEY):
		return false
	case signed && l.IsCutBinding(j):
		return false
	case (l.Type == TypeA || l.Type == TypeAAAA) && glue:
		return false
	}
	return true
}

// IsCutBinding reports whether l is the binding of the name j labels above
// its own, a cut's name: a TXT leaf at _bweb.<cut>, j being 1. In a signed
// origin C5 lets it through below the cut; it is the child zone's, read by
// the renderer for the cut's members and never served in the parent.
func (l *Leaf) IsCutBinding(j int) bool {
	return j == 1 && l.Type == TypeTXT && len(l.Name) > 1 && l.Name[0] == LabelBinding
}

// isCutKeys reports whether l is a cut's keys (spec section 8, C5 rule 8):
// a DNSKEY leaf at a cut's own name whose every record is a ZSK of spec
// section 6.1's key 19 form (flags 256, protocol 3, algorithm 14, a 96-byte
// P-384 key), beside a DS set at that name whose every record is of
// algorithm 14. byName holds the NS and DS leaves off the apex, by name;
// a leaf of another scope does not count unless merged. In a signed origin
// C3 and C5 let it through: every operator's ZSK, which each operator's
// server keeps in its own DNSKEY set (RFC 8901 model 2). One algorithm,
// since every operator signs every set with each algorithm of its DNSKEY
// set (RFC 4035 section 2.2). The parent never serves it.
func (l *Leaf) isCutKeys(byName []*Leaf, merged bool) bool {
	if l.Type != TypeDNSKEY || len(l.Name) == 0 {
		return false
	}
	cut, ds := false, false
	for _, c := range byName {
		if !merged && !scopesMeet(c.Scope, l.Scope) {
			continue
		}
		switch c.Type {
		case TypeNS:
			cut = true
		case TypeDS:
			ds = true
			for _, d := range c.Data {
				if w := d.Wire(nil); len(w) < 3 || w[2] != AlgP384 {
					return false
				}
			}
		}
	}
	if !cut || !ds {
		return false
	}
	for _, d := range l.Data {
		w := d.Wire(nil)
		if CheckDNSKEY(w) != nil || binary.BigEndian.Uint16(w) != FlagsZSK {
			return false
		}
	}
	return true
}

// check is the checks of spec section 8 over a state's leaves object:
//
//	C1  the object is size bytes with the hash data (ErrMismatch), decodes
//	    (the decoder's own refusal), and holds count leaves under root
//	    (ErrMismatch)
//	C2  for an origin, no leaf has a scope (ErrScope)
//	C3 to C7  CheckLeaves, or CheckSignedLeaves when signed
func check(object []byte, own, signed bool, maxCount, maxSize int, data, root [32]byte, size, count uint64) ([]*Leaf, error) {
	if uint64(len(object)) != size {
		return nil, fmt.Errorf("%w: %d bytes, the state says %d", ErrMismatch, len(object), size)
	}
	if sha256.Sum256(object) != data {
		return nil, fmt.Errorf("%w: data", ErrMismatch)
	}
	leaves, err := DecodeLeaves(object, maxCount, maxSize)
	if err != nil {
		return nil, err
	}
	if uint64(len(leaves)) != count {
		return nil, fmt.Errorf("%w: %d leaves, the state says %d", ErrMismatch, len(leaves), count)
	}
	r, err := Root(leaves)
	if err != nil {
		return nil, err
	}
	if r != root {
		return nil, fmt.Errorf("%w: root", ErrMismatch)
	}
	if own {
		for i, l := range leaves {
			if len(l.Scope) != 0 {
				return leaves, &CheckFailure{Number: "C2", Err: fmt.Errorf("%w: own leaf %d", ErrScope, i)}
			}
		}
	}
	if err := checkLeaves(leaves, false, signed); err != nil {
		return leaves, &CheckFailure{Number: checkNumber(err), Err: err}
	}
	return leaves, nil
}

// CheckFailure is a refusal by one of checks C2 to C7 (spec section 8): the
// leaves object is the state's (C1 holds), and what it holds may not be
// rendered. A host admits such a state and keeps it for the chain's
// continuity (spec section 12.2).
type CheckFailure struct {
	// Number is the check, "C2" to "C7".
	Number string
	Err    error
}

func (e *CheckFailure) Error() string { return e.Err.Error() }
func (e *CheckFailure) Unwrap() error { return e.Err }

// Label is the check's label (Reason).
func (e *CheckFailure) Label() string { return Reason(e.Err) }

// Failed reports whether err is a refusal by one of checks C2 to C7, and
// which.
func Failed(err error) (*CheckFailure, bool) {
	var f *CheckFailure
	if errors.As(err, &f) {
		return f, true
	}
	return nil, false
}

// checkNumber is the check of CheckLeaves's refusal.
func checkNumber(err error) string {
	switch {
	case errors.Is(err, ErrRendererType):
		return "C3"
	case errors.Is(err, ErrCNAME):
		return "C4"
	case errors.Is(err, ErrCut):
		return "C5"
	case errors.Is(err, ErrMemberRule):
		return "C7"
	}
	return "C6"
}

// Check applies checks C1 and C3 to C7 of spec section 8 to the state and
// its leaves object, and returns the leaves or the first refusal. A refusal
// by C2 to C7 is a CheckFailure, returned with the leaves.
func (s *RecordSet) Check(object []byte) ([]*Leaf, error) {
	return check(object, false, false, MaxSetCount, MaxSetSize, s.Data, s.Root, s.Size, s.Count)
}

// Check applies checks C1 to C7 to an origin state and its own leaves
// object; for a signed state, C5 is CheckSignedLeaves's.
func (o *Origin) Check(object []byte) ([]*Leaf, error) {
	return check(object, true, o.Signed(), MaxOriginCount, MaxOriginSize, o.Data, o.Root, o.Size, o.Count)
}

// Commit sets the state's root, count, data and size from leaves and
// returns the leaves object it then commits to.
func (s *RecordSet) Commit(leaves []*Leaf) ([]byte, error) {
	object, err := EncodeLeaves(leaves, MaxSetCount, MaxSetSize)
	if err != nil {
		return nil, err
	}
	if s.Root, err = Root(leaves); err != nil {
		return nil, err
	}
	s.Count, s.Data, s.Size = uint64(len(leaves)), sha256.Sum256(object), uint64(len(object))
	return object, nil
}

// Commit is RecordSet.Commit for an origin state and its own leaves, none
// of which has a scope.
func (o *Origin) Commit(leaves []*Leaf) ([]byte, error) {
	for i, l := range leaves {
		if len(l.Scope) != 0 {
			return nil, fmt.Errorf("%w: own leaf %d", ErrScope, i)
		}
	}
	object, err := EncodeLeaves(leaves, MaxOriginCount, MaxOriginSize)
	if err != nil {
		return nil, err
	}
	if o.Root, err = Root(leaves); err != nil {
		return nil, err
	}
	o.Count, o.Data, o.Size = uint64(len(leaves)), sha256.Sum256(object), uint64(len(object))
	return object, nil
}
