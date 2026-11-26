package zonerec

import (
	"fmt"
	"regexp"

	"github.com/lightwebinc/bcommon/cbor"
)

// The bodies of the attached kinds that have a form (docs/spec.md section
// 9). Each is a canonical CBOR map of exactly its keys: a different body is
// a different kind.
const (
	MKHost = 1 // a member's host key, 33 bytes
	FKHost = 1 // a finding's host key, 33 bytes: the host the finding is against
	CKText = 1 // a challenge's texts

	MaxChallengeTexts = 4
	MaxChallengeText  = 255
)

// The rules a member rule leaf names (section 4.1).
const (
	RuleGrant  = 1
	RuleAdvert = 2
)

// Member is the body of an attached record of kind member: {1: host key}.
// The rule a member is held to is the zone's member rule leaf, not the
// member's.
type Member struct {
	Host []byte
}

// Finding is the body of an attached record of kind finding: {1: host key},
// the host behind the record's name that the writer says fails. It makes a
// renderer challenge that host at once and removes nothing by itself.
type Finding struct {
	Host []byte
}

// Challenge is the body of an attached record of kind challenge: {1:
// texts}, the values its writer, an admitted member of the record's name,
// asks for at _acme-challenge.<name>. One to four texts, each 1 to 255
// bytes of the base64url alphabet, distinct and ascending.
type Challenge struct {
	Texts []string
}

var challengeText = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// oneKey reads a body that is exactly {1: key}.
func oneKey(raw []byte, base error) ([]byte, error) {
	m, err := bodyMap(raw, base)
	if err != nil {
		return nil, err
	}
	k, ok1 := m[0].Key.(uint64)
	key, ok2 := m[0].Val.([]byte)
	if !ok1 || !ok2 || k != 1 {
		return nil, fmt.Errorf("%w: not {1: host key}", base)
	}
	if CheckKey(key) != nil {
		return nil, fieldErr(ErrKey, 1)
	}
	return key, nil
}

// bodyMap reads a body that is a canonical map of one key.
func bodyMap(raw []byte, base error) (cbor.Map, error) {
	if len(raw) > MaxBody {
		return nil, fmt.Errorf("%w: %d bytes", base, len(raw))
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", base, err)
	}
	m, ok := v.(cbor.Map)
	if !ok || len(m) != 1 {
		return nil, fmt.Errorf("%w: not a map of one key", base)
	}
	return m, nil
}

func encodeBody(m cbor.Map, base error) ([]byte, error) {
	out, err := cbor.Encode(m)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", base, err)
	}
	return out, nil
}

// Encode writes the body canonically, refusing what DecodeMember refuses.
func (m *Member) Encode() ([]byte, error) {
	out, err := encodeBody(cbor.Map{{Key: uint64(MKHost), Val: append([]byte{}, m.Host...)}}, ErrMember)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeMember(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeMember reads a member body.
func DecodeMember(raw []byte) (*Member, error) {
	k, err := oneKey(raw, ErrMember)
	if err != nil {
		return nil, err
	}
	return &Member{Host: k}, nil
}

// Encode writes the body canonically, refusing what DecodeFinding refuses.
func (f *Finding) Encode() ([]byte, error) {
	out, err := encodeBody(cbor.Map{{Key: uint64(FKHost), Val: append([]byte{}, f.Host...)}}, ErrFinding)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeFinding(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeFinding reads a finding body.
func DecodeFinding(raw []byte) (*Finding, error) {
	k, err := oneKey(raw, ErrFinding)
	if err != nil {
		return nil, err
	}
	return &Finding{Host: k}, nil
}

// Encode writes the body canonically, refusing what DecodeChallenge
// refuses.
func (c *Challenge) Encode() ([]byte, error) {
	texts := make([]cbor.Value, len(c.Texts))
	for i, t := range c.Texts {
		texts[i] = t
	}
	out, err := encodeBody(cbor.Map{{Key: uint64(CKText), Val: texts}}, ErrChallenge)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeChallenge(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeChallenge reads a challenge body.
func DecodeChallenge(raw []byte) (*Challenge, error) {
	m, err := bodyMap(raw, ErrChallenge)
	if err != nil {
		return nil, err
	}
	k, ok1 := m[0].Key.(uint64)
	a, ok2 := m[0].Val.([]cbor.Value)
	if !ok1 || !ok2 || k != CKText || len(a) == 0 || len(a) > MaxChallengeTexts {
		return nil, fmt.Errorf("%w: not {1: one to %d texts}", ErrChallenge, MaxChallengeTexts)
	}
	c := &Challenge{Texts: make([]string, len(a))}
	for i, v := range a {
		t, ok := v.(string)
		if !ok || !challengeText.MatchString(t) || i > 0 && c.Texts[i-1] >= t {
			return nil, fmt.Errorf("%w: text %d", ErrChallenge, i)
		}
		c.Texts[i] = t
	}
	return c, nil
}
