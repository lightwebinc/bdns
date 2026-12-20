package profile

import (
	"fmt"
	"sort"
	"strings"
)

// Change is one difference between two profiles, or between a profile and
// what was observed.
type Change struct {
	// Part is dns, tls, http or manifest.
	Part string `json:"part"`
	// Where names the record set, server or path.
	Where string `json:"where"`
	// Was and Now are the two sides in words; either may be empty.
	Was string `json:"was"`
	Now string `json:"now"`
}

func (c Change) String() string {
	switch {
	case c.Was == "":
		return fmt.Sprintf("+ %s %s: %s", c.Part, c.Where, c.Now)
	case c.Now == "":
		return fmt.Sprintf("- %s %s: %s", c.Part, c.Where, c.Was)
	}
	return fmt.Sprintf("~ %s %s: %s -> %s", c.Part, c.Where, c.Was, c.Now)
}

func setKey(s RRSet) string { return s.Name + " " + s.Type }

func setText(s RRSet) string {
	return fmt.Sprintf("ttl %d: %s", s.TTL, strings.Join(s.Data, " | "))
}

// DiffSets is the difference between two lists of record sets.
func DiffSets(a, b []RRSet) []Change {
	am, bm := map[string]RRSet{}, map[string]RRSet{}
	keys := map[string]bool{}
	for _, s := range a {
		am[setKey(s)], keys[setKey(s)] = s, true
	}
	for _, s := range b {
		bm[setKey(s)], keys[setKey(s)] = s, true
	}
	var out []Change
	for _, k := range sorted(keys) {
		x, inA := am[k]
		y, inB := bm[k]
		switch {
		case !inA:
			out = append(out, Change{Part: "dns", Where: k, Now: setText(y)})
		case !inB:
			out = append(out, Change{Part: "dns", Where: k, Was: setText(x)})
		case setText(x) != setText(y):
			out = append(out, Change{Part: "dns", Where: k, Was: setText(x), Now: setText(y)})
		}
	}
	return out
}

// Diff is the difference from profile a to profile b, part by part.
func Diff(a, b *Profile) []Change {
	out := DiffSets(a.DNS, b.DNS)
	if x, y := tlsText(a.TLS), tlsText(b.TLS); x != y {
		out = append(out, Change{Part: "tls", Where: b.Name, Was: x, Now: y})
	}
	if x, y := httpText(a.HTTP), httpText(b.HTTP); x != y {
		out = append(out, Change{Part: "http", Where: b.Name, Was: x, Now: y})
	}
	if x, y := manifestText(a.Manifest), manifestText(b.Manifest); x != y {
		out = append(out, Change{Part: "manifest", Where: b.Name, Was: x, Now: y})
	}
	return out
}

func tlsText(t *TLS) string {
	if t == nil {
		return ""
	}
	var s []string
	for _, v := range t.Servers {
		s = append(s, fmt.Sprintf("%s:%d %s", v.Address, v.Port, strings.Join(v.SHA256, ",")))
	}
	return fmt.Sprintf("signed=%v servers=[%s] issuers=[%s] protocols=[%s]", t.Signed, strings.Join(s, "; "), strings.Join(t.Issuers, "; "), strings.Join(t.Protocols, ","))
}

func httpText(h *HTTP) string {
	if h == nil {
		return ""
	}
	var s []string
	for _, u := range h.URLs {
		s = append(s, fmt.Sprintf("%s %d %s %s %s", u.Path, u.Status, u.ETag, headersText(u.Headers), u.Location))
	}
	return fmt.Sprintf("site %s [%s] manifest %s", h.Site, strings.Join(s, "; "), h.ManifestSHA256)
}

func headersText(h map[string]string) string {
	keys := map[string]bool{}
	for k := range h {
		keys[k] = true
	}
	var s []string
	for _, k := range sorted(keys) {
		s = append(s, k+"="+h[k])
	}
	return "{" + strings.Join(s, ",") + "}"
}

func manifestText(m *Manifest) string {
	if m == nil {
		return ""
	}
	raw, _ := (&Profile{Manifest: m}).Encode()
	return string(raw)
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
