package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRefusals(t *testing.T) {
	none, err := OpenRefusals("")
	if err != nil || none.Has("origin", strings.Repeat("ab", 32)) || none.HasDomain("example.com") {
		t.Fatalf("an empty list refuses: %v", err)
	}
	if _, err := OpenRefusals(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a list that cannot be read was opened")
	}
	path := filepath.Join(t.TempDir(), "refuse")
	origin, key := strings.Repeat("ab", 32), "02"+strings.Repeat("cd", 32)
	write := func(body string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Unix(1_800_000_000, 0)
	write("# refused here\n\norigin:"+strings.ToUpper(origin)+"\n  domain:Example.COM.  \nkey:"+key+"\n", t0)
	d, err := OpenRefusals(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]bool{
		"the origin":             d.Has("origin", origin),
		"the key":                d.Has("key", strings.ToUpper(key)),
		"the domain":             d.HasDomain("example.com"),
		"the domain, dotted":     d.HasDomain("Example.com."),
		"a name under it":        d.HasDomain("shop.example.com"),
		"not a name beside it":   !d.HasDomain("example.org"),
		"not a name that ends":   !d.HasDomain("notexample.com"),
		"not the domain above":   !d.HasDomain("com"),
		"not another origin":     !d.Has("origin", strings.Repeat("ac", 32)),
		"not an origin as a key": !d.Has("key", origin),
		"not an empty value":     !d.Has("origin", ""),
	} {
		if !got {
			t.Errorf("%s", name)
		}
	}
	// Read again when it changes.
	write("domain:example.org\n", t0.Add(time.Second))
	d.Refresh()
	if d.HasDomain("example.com") || !d.HasDomain("example.org") || d.Has("origin", origin) {
		t.Fatal("the list was not read again")
	}
	// A list that cannot be read leaves the last one in force.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.Refresh()
	if !d.HasDomain("example.org") {
		t.Fatal("a missing list refused nothing")
	}
}
