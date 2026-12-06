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
	origin, key := strings.Repeat("ab", 32), "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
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

// A line that is not an entry is a problem of the list, named by its
// line; every other line applies. A line over the bound is one too.
func TestRefusalProblems(t *testing.T) {
	path := filepath.Join(t.TempDir(), "refuse")
	key := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	body := strings.Join([]string{
		"# the list",                          // 1
		"domain:example.com # the shop",       // 2
		"domain:example.org\t# tabbed",        // 3
		"example.net",                         // 4: no kind
		"zone:example.net",                    // 5: no such kind
		"origin:abcd",                         // 6: short
		"key:02" + strings.Repeat("11", 32),   // 7: no point
		"domain:not a domain",                 // 8
		"domain:" + strings.Repeat("a", 2000), // 9: over the bound
		"origin:" + strings.Repeat("ab", 32),  // 10
		"key:" + key,                          // 11
		"domain:",                             // 12
		"   ",                                 // 13
		"domain:example.edu",                  // 14, no newline after it
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenRefusals(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"example.com", "example.org", "example.edu"} {
		if !d.HasDomain(domain) {
			t.Errorf("%s is not refused", domain)
		}
	}
	if !d.Has("origin", strings.Repeat("ab", 32)) || !d.Has("key", key) || d.HasDomain("example.net") {
		t.Fatal("the entries after a bad line do not apply, or a bad line does")
	}
	got := d.Report()
	var lines []string
	for _, p := range got {
		n, _, _ := strings.Cut(p, ":")
		lines = append(lines, n)
	}
	if strings.Join(lines, ",") != "line 4,line 5,line 6,line 7,line 8,line 9,line 12" || d.Problems() != 7 {
		t.Fatalf("problems %v", got)
	}
	if !strings.Contains(got[5], "longer than 1024 bytes") {
		t.Fatalf("the long line: %s", got[5])
	}
	// Reported once for each load.
	if d.Report() != nil {
		t.Fatal("the problems were reported twice")
	}
	// A list that cannot be read is a problem, and the last list stays.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	d.Refresh()
	d.Refresh()
	if got := d.Report(); len(got) != 1 || !strings.Contains(got[0], "cannot be read") || d.Problems() != 1 || !d.HasDomain("example.com") || d.Report() != nil {
		t.Fatalf("a list that went away: %v", got)
	}
	// It is read again when it is back, and a clean list has no problem.
	if err := os.WriteFile(path, []byte("domain:example.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.Refresh()
	if d.Problems() != 0 || !d.HasDomain("example.net") || d.HasDomain("example.com") {
		t.Fatalf("after the list came back: %d problems", d.Problems())
	}
}

// TestRefusalsWebNodeList: the web node's deny list, read as is. Its own
// kinds are entries, not problems; owner: is key:, site: and host: are
// kept for front-door names, root: and sha256: are passed over, and an h:
// entry refuses what it hashes.
func TestRefusalsWebNodeList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deny.txt")
	key := "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	key2 := "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	site, site2 := strings.Repeat("cd", 32), strings.Repeat("ce", 32)
	body := "# Refused on this node, 2026-11-23, report 41.\n" +
		"site:spam_qzkxwlrmbn\n" +
		"site:" + site + "  # a web node's comment, no space needed: x#y\n" +
		"host:WWW.Bad.Example.\n" +
		"owner:" + key + "\n" +
		"root:" + strings.Repeat("11", 32) + "\n" +
		"sha256:" + strings.Repeat("22", 32) + "#tail\n" +
		Hashed("owner", key2) + "\n" +
		Hashed("site", site2) + "\n" +
		Hashed("domain", "hidden.example") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := OpenRefusals(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := d.Problems(); n != 0 {
		t.Fatalf("the web node's list has %d problems: %v", n, d.Report())
	}
	for name, got := range map[string]bool{
		"owner: is a key":            d.HasKey(key),
		"a hashed owner":             d.HasKey(strings.ToUpper(key2)),
		"a site by its identifier":   d.Has("site", site),
		"a hashed site":              d.Has("site", site2),
		"a site by its bucket name":  d.Has("site", "spam_qzkxwlrmbn"),
		"a host, dotted, any case":   d.Has("host", "www.bad.example"),
		"a hashed domain":            d.HasDomain("hidden.example"),
		"under a hashed domain":      d.HasDomain("a.hidden.example"),
		"not another host":           !d.Has("host", "bad.example"),
		"not another key":            !d.HasKey("02" + strings.Repeat("aa", 32)),
		"content is not a zone rule": !d.HasDomain("example.com"),
	} {
		if !got {
			t.Errorf("%s", name)
		}
	}
	// An entry the web node would refuse is a problem here too.
	if err := os.WriteFile(path, []byte("owner:nothex\nh:abc\nbogus:x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d2, err := OpenRefusals(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := d2.Problems(); n != 3 {
		t.Fatalf("problems = %d, want 3: %v", n, d2.Report())
	}
}
