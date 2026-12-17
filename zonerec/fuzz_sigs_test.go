package zonerec

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// The signatures object (spec section 6.1): no input panics the decoder,
// what it accepts encodes back to the same bytes, and a refusal always has
// a label.
func FuzzDecodeSigs(f *testing.F) {
	_, _, s, raw := sigsOrigin(f)
	f.Add(raw)
	seed(f, &Sigs{Serial: 1, SOA: s.SOA}, &Sigs{Serial: 7, SOA: s.SOA, Denial: s.Denial[1:]})
	f.Fuzz(func(t *testing.T, b []byte) {
		x, err := DecodeSigs(b)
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

// An object held to a signed state that commits to its bytes: it passes
// exactly when it decodes and every RRSIG's key tag is one of key 19's.
func FuzzCheckSigs(f *testing.F) {
	o, _, _, raw := sigsOrigin(f)
	f.Add(raw)
	tags := map[uint16]bool{}
	for _, k := range o.DNSSEC.DNSKEYs {
		tags[KeyTag(k)] = true
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 {
			return
		}
		so, d := *o, *o.DNSSEC
		d.Sigs, d.SigSize = sha256.Sum256(b), uint64(len(b))
		so.DNSSEC = &d
		x, err := so.CheckSigs(b)
		_, derr := DecodeSigs(b)
		if err != nil {
			if Reason(err) == "other" || Reason(err) == "mismatch" {
				t.Fatalf("a refusal with no label, or of its own bytes: %v", err)
			}
			if derr == nil && Reason(err) != "key-tag" {
				t.Fatalf("an object the decoder reads, refused: %v", err)
			}
			return
		}
		if derr != nil {
			t.Fatalf("an object the decoder refuses, passed: %v", derr)
		}
		for _, s := range x.Sets {
			for _, r := range s.RRSIGs {
				if !tags[RRSIGKeyTag(r)] {
					t.Fatal("an RRSIG of another key passed")
				}
			}
		}
		for _, s := range x.Denial {
			for _, r := range s.RRSIGs {
				if !tags[RRSIGKeyTag(r)] {
					t.Fatal("an RRSIG of another key passed")
				}
			}
		}
	})
}
