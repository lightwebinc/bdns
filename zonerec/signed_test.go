package zonerec

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
)

// TestSignedProposalReadToday: spec section 6.1 proposes keys 19 to 22 and a
// critical extension of kind 1 for a signed origin state. Until it is
// settled, such a state is what this version reads it as: the keys are
// preserved verbatim (section 1, rule 6), the extension is an unknown
// critical one that stops rendering (section 12.4), and a non-empty key 14
// is still refused, which is why the proposal leaves key 14 empty.
func TestSignedProposalReadToday(t *testing.T) {
	dnskey := append([]byte{0x01, 0x01, 0x03, 0x0e}, bytes.Repeat([]byte{0x42}, 96)...)
	o, _ := origin(t)
	o.Extensions = []Extension{{Kind: 1, Critical: true, Body: []byte{}}}
	o.Extra = cbor.Map{
		{Key: uint64(19), Val: []cbor.Value{dnskey}},
		{Key: uint64(20), Val: make([]byte, 32)},
		{Key: uint64(21), Val: uint64(512)},
		{Key: uint64(22), Val: make([]byte, 36)},
	}
	raw, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeOrigin(raw)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := got.Encode(); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("not re-encoded to its own bytes: %v", err)
	}
	var keys []uint64
	for _, kv := range got.Extra {
		keys = append(keys, kv.Key.(uint64))
	}
	if !reflect.DeepEqual(keys, []uint64{19, 20, 21, 22}) {
		t.Fatalf("keys kept: %v", keys)
	}
	if kind, stop := got.UnknownCritical(func(uint64) bool { return false }); !stop || kind != 1 {
		t.Fatalf("kind 1 does not stop a reader that does not know it: %d %v", kind, stop)
	}
	o.Signing = [][]byte{dnskey}
	if _, err := o.Encode(); err == nil || Reason(err) != "list" {
		t.Fatalf("a non-empty key 14 is admitted: %v", err)
	}
}
