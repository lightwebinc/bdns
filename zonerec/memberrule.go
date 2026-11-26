package zonerec

import (
	"bytes"
	"fmt"
)

// TypeMemberRule is the leaf type of a member rule (docs/spec.md section
// 4.1): the last of RFC 6895's private-use types, 65,280 to 65,534. A
// renderer never writes a leaf of this type as a record; it decides which
// members a name answers.
const TypeMemberRule = 65534

// MaxGrantKeys bounds the keys one grant lists.
const MaxGrantKeys = 64

// MemberRule is the rule a name's members are held to: grant, with the
// keys whose members it admits, or advert, with none.
type MemberRule struct {
	Rule uint64
	Keys [][]byte
}

// Leaf is the member rule as a leaf at name with scope: TTL 0, one record
// whose data is one byte part, the rule's byte then, for a grant, the keys.
func (r *MemberRule) Leaf(name Name, scope []byte) (*Leaf, error) {
	if r.Rule > 0xff {
		return nil, fmt.Errorf("%w: no rule %d", ErrMemberRule, r.Rule)
	}
	b := []byte{byte(r.Rule)}
	for _, k := range r.Keys {
		b = append(b, k...)
	}
	l := &Leaf{Name: name, Type: TypeMemberRule, Data: []Data{{Raw(b)}}, Scope: scope}
	if _, err := DecodeMemberRule(l); err != nil {
		return nil, err
	}
	return l, nil
}

// DecodeMemberRule reads a member rule leaf, refusing (ErrMemberRule) one
// that is not of the type, is at a wildcard name, has a TTL other than 0,
// is not one record of one byte part, names no rule, or whose keys are not
// 1 to 64 canonical keys, distinct and ascending, for a grant, or are any
// for an advert.
func DecodeMemberRule(l *Leaf) (*MemberRule, error) {
	switch {
	case l.Type != TypeMemberRule:
		return nil, fmt.Errorf("%w: type %d", ErrMemberRule, l.Type)
	case len(l.Name) > 0 && l.Name[0] == wildcard:
		return nil, fmt.Errorf("%w: %s is a wildcard", ErrMemberRule, l.Name)
	case l.TTL != 0:
		return nil, fmt.Errorf("%w: TTL %d", ErrMemberRule, l.TTL)
	case len(l.Data) != 1 || len(l.Data[0]) != 1 || l.Data[0][0].IsName || len(l.Data[0][0].Bytes) == 0:
		return nil, fmt.Errorf("%w: not one record of one byte part", ErrMemberRule)
	}
	b := l.Data[0][0].Bytes
	r := &MemberRule{Rule: uint64(b[0])}
	keys := b[1:]
	switch r.Rule {
	case RuleAdvert:
		if len(keys) != 0 {
			return nil, fmt.Errorf("%w: an advert lists keys", ErrMemberRule)
		}
		return r, nil
	case RuleGrant:
	default:
		return nil, fmt.Errorf("%w: no rule %d", ErrMemberRule, r.Rule)
	}
	if len(keys) == 0 || len(keys)%33 != 0 || len(keys)/33 > MaxGrantKeys {
		return nil, fmt.Errorf("%w: a grant of %d key bytes", ErrMemberRule, len(keys))
	}
	for i := 0; i < len(keys); i += 33 {
		k := keys[i : i+33]
		if CheckKey(k) != nil {
			return nil, fmt.Errorf("%w: key %d", ErrMemberRule, i/33)
		}
		if i > 0 && bytes.Compare(keys[i-33:i], k) >= 0 {
			return nil, fmt.Errorf("%w: keys are not distinct and ascending", ErrMemberRule)
		}
		r.Keys = append(r.Keys, append([]byte(nil), k...))
	}
	return r, nil
}

// Grants reports whether the rule admits a member written by key.
func (r *MemberRule) Grants(key []byte) bool {
	if r.Rule != RuleGrant {
		return false
	}
	for _, k := range r.Keys {
		if bytes.Equal(k, key) {
			return true
		}
	}
	return false
}

// checkMemberRules is check C7: every member rule leaf is well formed, and
// none stands at a name with an A, AAAA or CNAME leaf of the same scope
// (any scope when merged): a name's addresses are its members' or fixed,
// never both.
func checkMemberRules(leaves []*Leaf, scope func(*Leaf) []byte) error {
	fixed := map[string]bool{}
	for _, l := range leaves {
		if l.Type == TypeA || l.Type == TypeAAAA || l.Type == TypeCNAME {
			fixed[string(LeafKey(l.Name, 0, scope(l)))] = true
		}
	}
	for i, l := range leaves {
		if l.Type != TypeMemberRule {
			continue
		}
		if _, err := DecodeMemberRule(l); err != nil {
			return fmt.Errorf("%w: leaf %d", err, i)
		}
		if fixed[string(LeafKey(l.Name, 0, scope(l)))] {
			return fmt.Errorf("%w: leaf %d, %s, beside fixed addresses", ErrMemberRule, i, l.Name)
		}
	}
	return nil
}
