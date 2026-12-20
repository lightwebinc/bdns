package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTLSHashes(t *testing.T) {
	a, b := strings.Repeat("ab", 32), strings.Repeat("0c", 32)
	got, err := tlsHashes([]string{a, strings.ToUpper(b), a})
	if err != nil || len(got) != 2 || got[0] != b || got[1] != a {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := tlsHashes([]string{"0a", "0b", "0c", "0d", "0e"}); err == nil {
		t.Fatal("not hashes nor files")
	}
	five := []string{}
	for _, c := range "12345" {
		five = append(five, strings.Repeat(string(c), 64))
	}
	if _, err := tlsHashes(five); err == nil || !strings.Contains(err.Error(), "at most 4") {
		t.Fatalf("five: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "x.pem")
	if err := os.WriteFile(bad, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsHashes([]string{bad}); err == nil {
		t.Fatal("a file with no key")
	}
}
