package zonerec

import (
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// Part is one part of a record's data (spec section 3): wire-format bytes
// copied as they are, or a name the renderer writes out.
type Part struct {
	// Bytes is a byte part: 1 to 4,096 bytes. Unused by a name part.
	Bytes []byte
	// IsName marks a name part. Absolute is its form: false for a name
	// relative to the origin, true for an absolute name.
	IsName   bool
	Absolute bool
	Name     Name
}

// Data is one resource record's data: 1 to 16 parts, no two byte parts
// adjacent. The codec does not know record types.
type Data []Part

// Raw is a byte part.
func Raw(b []byte) Part { return Part{Bytes: b} }

// Rel is a name part relative to the origin.
func Rel(labels ...string) Part { return Part{IsName: true, Name: labels} }

// Abs is an absolute name part.
func Abs(labels ...string) Part { return Part{IsName: true, Absolute: true, Name: labels} }

// maxWire is the bound on a name part's labels with their length bytes.
func (p Part) maxWire() int {
	if p.Absolute {
		return MaxDNSName - 1
	}
	return MaxNameWire
}

func (p Part) value() cbor.Value {
	if !p.IsName {
		return append([]byte{}, p.Bytes...)
	}
	form := uint64(nameFormOrigin)
	if p.Absolute {
		form = nameFormAbs
	}
	return []cbor.Value{form, p.Name.value()}
}

func (d Data) value() []cbor.Value {
	out := make([]cbor.Value, len(d))
	for i, p := range d {
		out[i] = p.value()
	}
	return out
}

// Check holds data to section 3.
func (d Data) Check() error {
	if len(d) == 0 || len(d) > MaxParts {
		return fmt.Errorf("%w: %d parts", ErrData, len(d))
	}
	for i, p := range d {
		if p.IsName {
			if len(p.Bytes) != 0 {
				return fmt.Errorf("%w: part %d is both bytes and a name", ErrPart, i)
			}
			if err := p.Name.check(p.maxWire()); err != nil {
				return err
			}
			continue
		}
		if len(p.Name) != 0 || p.Absolute || len(p.Bytes) == 0 || len(p.Bytes) > MaxPartBytes {
			return fmt.Errorf("%w: part %d", ErrPart, i)
		}
		if i > 0 && !d[i-1].IsName {
			return fmt.Errorf("%w: parts %d and %d are both bytes", ErrPart, i-1, i)
		}
	}
	return nil
}

// Encode writes the data as its canonical CBOR array, refusing what
// DecodeData refuses.
func (d Data) Encode() ([]byte, error) {
	if err := d.Check(); err != nil {
		return nil, err
	}
	return cbor.Encode(d.value())
}

// DecodeData reads one record's data from its canonical CBOR array.
func DecodeData(raw []byte) (Data, error) {
	if len(raw) > MaxLeaf {
		return nil, record.ErrTooLarge
	}
	v, err := cbor.DecodeValue(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", record.ErrCBOR, err)
	}
	return dataOf(v)
}

func dataOf(v cbor.Value) (Data, error) {
	a, ok := v.([]cbor.Value)
	if !ok {
		return nil, fmt.Errorf("%w: record data is an array", record.ErrType)
	}
	if len(a) == 0 || len(a) > MaxParts {
		return nil, fmt.Errorf("%w: %d parts", ErrData, len(a))
	}
	d := make(Data, len(a))
	for i, e := range a {
		switch x := e.(type) {
		case []byte:
			if len(x) == 0 || len(x) > MaxPartBytes {
				return nil, fmt.Errorf("%w: part %d has %d bytes", ErrPart, i, len(x))
			}
			if i > 0 && !d[i-1].IsName {
				return nil, fmt.Errorf("%w: parts %d and %d are both bytes", ErrPart, i-1, i)
			}
			d[i] = Part{Bytes: x}
		case []cbor.Value:
			if len(x) != 2 {
				return nil, fmt.Errorf("%w: part %d", ErrPart, i)
			}
			form, ok := x[0].(uint64)
			if !ok || form > nameFormAbs {
				return nil, fmt.Errorf("%w: part %d has no such form", ErrPart, i)
			}
			d[i] = Part{IsName: true, Absolute: form == nameFormAbs}
			var err error
			if d[i].Name, err = nameOf(x[1], d[i].maxWire()); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: part %d", ErrPart, i)
		}
	}
	return d, nil
}

// Join returns the data with adjacent byte parts joined, as an encoder
// writes it. A joined part over 4,096 bytes is still refused by Check.
func (d Data) Join() Data {
	out := make(Data, 0, len(d))
	for _, p := range d {
		if n := len(out); !p.IsName && n > 0 && !out[n-1].IsName {
			out[n-1].Bytes = append(append([]byte{}, out[n-1].Bytes...), p.Bytes...)
			continue
		}
		out = append(out, p)
	}
	return out
}

// HasName reports whether the data holds a name part.
func (d Data) HasName() bool {
	for _, p := range d {
		if p.IsName {
			return true
		}
	}
	return false
}

// Wire is the data in DNS wire form under origin, the origin's labels
// leftmost first: the parts in order, each name written uncompressed with
// its root byte, and the origin's labels appended to a relative one. It is
// nil when the data does not hold to section 3, when origin has a label that
// is not 1 to 63 bytes, or when a name would pass 255 bytes on the wire.
func (d Data) Wire(origin []string) []byte {
	if d.Check() != nil {
		return nil
	}
	for _, l := range origin {
		if len(l) == 0 || len(l) > MaxLabel {
			return nil
		}
	}
	var out []byte
	for _, p := range d {
		if !p.IsName {
			out = append(out, p.Bytes...)
			continue
		}
		start := len(out)
		out = p.Name.appendWire(out)
		if !p.Absolute {
			out = Name(origin).appendWire(out)
		}
		out = append(out, 0)
		if len(out)-start > MaxDNSName {
			return nil
		}
	}
	return out
}
