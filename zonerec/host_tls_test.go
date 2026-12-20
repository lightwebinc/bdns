package zonerec

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/lightwebinc/bcommon/cbor"
)

// hostTLS is host() listing two TLS key hashes, ascending.
func hostTLS() *Host {
	h := host()
	a, b := sha256.Sum256([]byte("key a")), sha256.Sum256([]byte("key b"))
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	h.TLS = [][32]byte{a, b}
	return h
}

// Key 10 is optional and added above the last key: a host record that lists
// no TLS key is the bytes it was before, and one that lists keys reads back
// as itself; an earlier reader keeps key 10 verbatim as an unknown key.
func TestHostTLS(t *testing.T) {
	plain, err := host().Encode()
	if err != nil {
		t.Fatal(err)
	}
	h, err := DecodeHost(plain)
	if err != nil || h.TLS != nil {
		t.Fatalf("no key 10: %v %v", h.TLS, err)
	}
	raw, err := hostTLS().Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHost(raw)
	if err != nil || len(got.TLS) != 2 || !got.HasTLS(hostTLS().TLS[1]) || got.HasTLS([32]byte{}) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if again, _ := got.Encode(); !bytes.Equal(again, raw) {
		t.Fatal("re-encodes differently")
	}
	k := func(n int) []byte { h := sha256.Sum256([]byte{byte(n)}); return h[:] }
	for name, list := range map[string][]cbor.Value{
		"empty":       {},
		"five":        {k(1), k(2), k(3), k(4), k(5)},
		"short":       {make([]byte, 31)},
		"descending":  {hostTLS().TLS[1][:], hostTLS().TLS[0][:]},
		"repeated":    {hostTLS().TLS[0][:], hostTLS().TLS[0][:]},
		"not a bytes": {"x"},
	} {
		h := host()
		m := append(h.fields(), cbor.Pair{Key: HKTLS, Val: list})
		b, err := cbor.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeHost(b); !errors.Is(err, ErrTLS) {
			t.Errorf("%s: %v", name, err)
		} else if r := Reason(err); r != "tls" {
			t.Errorf("%s: label %q", name, r)
		}
	}
}
