package zonerec

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/lightwebinc/borg/borgrec"
)

// TypeMemberRule is the leaf type of a member rule (docs/spec.md section
// 4.1): the last of RFC 6895's private-use types, 65,280 to 65,534. A
// renderer never writes a leaf of this type as a record; it decides which
// members a name answers.
const TypeMemberRule = 65534

// MaxGrantKeys bounds the keys one grant lists.
const MaxGrantKeys = 64

// grantOrg is the byte of a grant that names a borg organization by
// [hall, origin] (borg version 2): the rule is RuleGrant, and the byte tells
// the two forms apart. Byte 3, the version 1 form that named an
// organization by its identity key, is retired and refused.
const grantOrg = 4

// OriginLen is the length of a borg organization's origin: the outpoint its
// chain began on, a txid in hash byte order then the index as four bytes
// little endian (borg docs/spec.md).
const OriginLen = borgrec.OriginLen

// MemberRule is the rule a name's members are held to: grant, with the
// keys whose members it admits and, when Org is set, the borg
// organization whose members holding the name's permission it admits
// (Permission); or advert, with none.
type MemberRule struct {
	Rule uint64
	Keys [][]byte
	// Hall and Origin name a borg organization ([hall, origin], borg
	// docs/spec.md): the hall its chain lives in and the outpoint the chain
	// began on. A grant may name one; Origin is nil when it does not.
	Hall   string
	Origin []byte
}

// Leaf is the member rule as a leaf at name with scope: TTL 0, one record
// whose data is one byte part. A grant of keys alone is byte 1 then the
// keys; a grant naming an organization is byte 4, the hall's length in
// one byte, the hall, the organization's origin (36 bytes), then the keys;
// an advert is byte 2.
func (r *MemberRule) Leaf(name Name, scope []byte) (*Leaf, error) {
	if r.Rule > 0xff {
		return nil, fmt.Errorf("%w: no rule %d", ErrMemberRule, r.Rule)
	}
	b := []byte{byte(r.Rule)}
	if r.Origin != nil || r.Hall != "" {
		if r.Rule != RuleGrant || len(r.Hall) > 0xff {
			return nil, fmt.Errorf("%w: only a grant names an organization", ErrMemberRule)
		}
		if len(r.Origin) != OriginLen {
			return nil, fmt.Errorf("%w: an organization's origin is %d bytes, not %d", ErrMemberRule, OriginLen, len(r.Origin))
		}
		b = []byte{grantOrg, byte(len(r.Hall))}
		b = append(b, r.Hall...)
		b = append(b, r.Origin...)
	}
	for _, k := range r.Keys {
		b = append(b, k...)
	}
	l := &Leaf{Name: name, Type: TypeMemberRule, Data: []Data{{Raw(b)}}, Scope: scope}
	got, err := DecodeMemberRule(l)
	if err != nil {
		return nil, err
	}
	// The bytes read back as the rule written: nothing is dropped or
	// reordered by the encoding.
	if !got.equal(r) {
		return nil, fmt.Errorf("%w: the rule does not read back as written", ErrMemberRule)
	}
	return l, nil
}

// equal reports whether two rules are the same rule.
func (r *MemberRule) equal(o *MemberRule) bool {
	if r.Rule != o.Rule || r.Hall != o.Hall || !bytes.Equal(r.Origin, o.Origin) || len(r.Keys) != len(o.Keys) {
		return false
	}
	for i := range r.Keys {
		if !bytes.Equal(r.Keys[i], o.Keys[i]) {
			return false
		}
	}
	return true
}

// DecodeMemberRule reads a member rule leaf, refusing (ErrMemberRule) one
// that is not of the type, is at a wildcard name, has a TTL other than 0,
// is not one record of one byte part, names no rule, or whose keys are not
// 1 to 64 canonical keys, distinct and ascending, for a grant of keys, 0
// to 64 for a grant naming an organization, or are any for an advert. A
// grant naming an organization names a hall identifier of borg's grammar
// and a 36-byte origin.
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
	least := 1
	switch r.Rule {
	case RuleAdvert:
		if len(keys) != 0 {
			return nil, fmt.Errorf("%w: an advert lists keys", ErrMemberRule)
		}
		return r, nil
	case RuleGrant:
	case grantOrg:
		r.Rule, least = RuleGrant, 0
		if len(keys) < 1 {
			return nil, fmt.Errorf("%w: a grant's hall", ErrMemberRule)
		}
		n := int(keys[0])
		if len(keys) < 1+n || borgrec.CheckHall(string(keys[1:1+n])) != nil {
			return nil, fmt.Errorf("%w: a grant's hall", ErrMemberRule)
		}
		if len(keys) < 1+n+OriginLen {
			return nil, fmt.Errorf("%w: a grant's organization origin", ErrMemberRule)
		}
		r.Hall = string(keys[1 : 1+n])
		r.Origin = append([]byte(nil), keys[1+n:1+n+OriginLen]...)
		keys = keys[1+n+OriginLen:]
	default:
		return nil, fmt.Errorf("%w: no rule %d", ErrMemberRule, r.Rule)
	}
	if len(keys) < least*33 || len(keys)%33 != 0 || len(keys)/33 > MaxGrantKeys {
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

// Grants reports whether the rule is a grant that lists key. An
// organization's members are the renderer's to read (Permission).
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

// MaxPermission is the longest permission a grant asks: borg's bound on a
// resource (borg docs/spec.md section 5A.2) and its service and action.
const MaxPermission = len("bdns/write/") + borgrec.MaxResource

// Permission is what a grant naming an organization asks of a member's
// writer at name in the zone of domain: the borg permission
// bdns/write/<domain>/<name>, both written in full, lower case, with no
// final dot; for the apex, name is the domain. An error when the two are
// longer than a permission's resource (192 bytes), or the domain breaks the
// grammar: no writer is admitted by the organization at such a name.
func Permission(domain string, name Name) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	full := d
	if len(name) > 0 {
		full = strings.Join(name, ".") + "." + d
	}
	p := "bdns/write/" + d + "/" + full
	if _, err := borgrec.Asked(p); err != nil {
		return "", fmt.Errorf("%w: %s at %s asks no permission a borg organization can grant (%d bytes; at most %d)", ErrMemberRule, full, d, len(p), MaxPermission)
	}
	return p, nil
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
