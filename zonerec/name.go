package zonerec

import (
	"fmt"
	"strings"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// Name is a name of spec section 2: labels, leftmost first, each a CBOR
// text string. A relative name stands under an origin a record does not
// know; no labels is the origin itself. An absolute name is the same form
// read as a full domain name; no labels is the root.
type Name []string

// ValidLabel reports a label: 1 to 63 bytes of lower-case letters, digits,
// hyphen and underscore, or the single byte "*".
func ValidLabel(l string) bool {
	if l == wildcard {
		return true
	}
	if len(l) == 0 || len(l) > MaxLabel {
		return false
	}
	for i := 0; i < len(l); i++ {
		if c := l[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// WireLen is the name's length on the wire without a root byte: each label
// and its length byte.
func (n Name) WireLen() int {
	t := 0
	for _, l := range n {
		t += 1 + len(l)
	}
	return t
}

// Check holds a relative name to section 2: every label a label, "*" only
// first, and at most 200 bytes with the labels' length bytes.
func (n Name) Check() error { return n.check(MaxNameWire) }

// CheckAbsolute holds an absolute name to section 2: as Check, and at most
// 255 bytes with the labels' length bytes and the root byte.
func (n Name) CheckAbsolute() error { return n.check(MaxDNSName - 1) }

func (n Name) check(limit int) error {
	// A label is two bytes at least: no name within limit has more labels.
	if len(n) > limit/2 {
		return fmt.Errorf("%w: %d labels", ErrName, len(n))
	}
	for i, l := range n {
		if !ValidLabel(l) {
			return fmt.Errorf("%w: %q", ErrLabel, l)
		}
		if l == wildcard && i > 0 {
			return fmt.Errorf("%w: label %d", ErrName, i)
		}
	}
	if w := n.WireLen(); w > limit {
		return fmt.Errorf("%w: %d bytes", ErrName, w)
	}
	return nil
}

// String is the name in dotted form, "@" for no labels.
func (n Name) String() string {
	if len(n) == 0 {
		return "@"
	}
	return strings.Join(n, ".")
}

// Equal reports the same labels in the same order.
func (n Name) Equal(o Name) bool {
	if len(n) != len(o) {
		return false
	}
	for i := range n {
		if n[i] != o[i] {
			return false
		}
	}
	return true
}

func (n Name) value() []cbor.Value {
	out := make([]cbor.Value, len(n))
	for i, l := range n {
		out[i] = l
	}
	return out
}

// EncodeName writes a relative name as its canonical CBOR array of text
// labels, refusing what DecodeName refuses.
func EncodeName(n Name) ([]byte, error) {
	if err := n.Check(); err != nil {
		return nil, err
	}
	return cbor.Encode(n.value())
}

// DecodeName reads a relative name from its canonical CBOR array.
func DecodeName(raw []byte) (Name, error) {
	if len(raw) > 2+2*MaxNameWire {
		return nil, record.ErrTooLarge
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	return nameOf(v, MaxNameWire)
}

// nameOf reads a decoded item as a name of at most limit bytes on the wire.
// No labels is nil.
func nameOf(v cbor.Value, limit int) (Name, error) {
	a, ok := v.([]cbor.Value)
	if !ok {
		return nil, fmt.Errorf("%w: a name is an array", record.ErrType)
	}
	if len(a) > limit/2 {
		return nil, fmt.Errorf("%w: %d labels", ErrName, len(a))
	}
	var n Name
	for _, e := range a {
		l, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%w: a label is text", record.ErrType)
		}
		n = append(n, l)
	}
	if err := n.check(limit); err != nil {
		return nil, err
	}
	return n, nil
}

// appendWire appends the labels with their length bytes, no root byte.
func (n Name) appendWire(b []byte) []byte {
	for _, l := range n {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return b
}

// appendKey appends the labels last to first, each followed by one zero
// byte: the start of a leaf key. No label holds a zero byte, so names order
// by these bytes as RFC 4034 section 6.1 orders them.
func (n Name) appendKey(b []byte) []byte {
	for i := len(n) - 1; i >= 0; i-- {
		b = append(b, n[i]...)
		b = append(b, 0)
	}
	return b
}

// KeyPrefix is what every leaf key of exactly this name starts with: the
// labels last to first, each followed by one zero byte, then one more zero
// byte.
func (n Name) KeyPrefix() []byte { return append(n.appendKey(nil), 0) }
