package zonerec

import (
	"bytes"
	"reflect"
	"testing"
)

func seedBody(f *testing.F, a ...*Attached) {
	for _, x := range a {
		f.Add(x.Body)
	}
}

// The version 2 bodies: one encoding each, and a refusal always has a label.
func FuzzDecodeFinding(f *testing.F) {
	seedBody(f, finding(), challenge(), attached())
	f.Fuzz(func(t *testing.T, b []byte) {
		x, err := DecodeFinding(b)
		if err != nil {
			if Reason(err) == "other" {
				t.Fatalf("a refusal with no label: %v", err)
			}
			return
		}
		if again, err := x.Encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
		}
	})
}

func FuzzDecodeChallenge(f *testing.F) {
	seedBody(f, challenge(), finding())
	f.Fuzz(func(t *testing.T, b []byte) {
		x, err := DecodeChallenge(b)
		if err != nil {
			if Reason(err) == "other" {
				t.Fatalf("a refusal with no label: %v", err)
			}
			return
		}
		if again, err := x.Encode(); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode to themselves: %v", err)
		}
	})
}

// A leaf the member rule reader accepts is the leaf its rule writes, and
// the check of a state of that leaf alone is C7's verdict.
func FuzzMemberRule(f *testing.F) {
	seed(f, grantLeaf(f), grantTwo(f), advertLeaf(f))
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := DecodeLeaf(b)
		if err != nil {
			return
		}
		r, err := DecodeMemberRule(l)
		if err != nil {
			if l.Type == TypeMemberRule && Reason(CheckLeaves([]*Leaf{l})) != "member-rule" {
				t.Fatalf("C7 passes a leaf the reader refuses: %v", err)
			}
			return
		}
		again, err := r.Leaf(l.Name, l.Scope)
		if err != nil || !reflect.DeepEqual(again, l) {
			t.Fatalf("the rule does not write its own leaf: %v", err)
		}
		_ = CheckLeaves([]*Leaf{l})
	})
}
