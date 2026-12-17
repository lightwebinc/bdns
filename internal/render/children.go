package render

import (
	"strings"

	"github.com/lightwebinc/bdns/zonerec"
)

// A child zone (docs/render.md section 10) is the zone at a cut of a
// signed origin whose name carries a member rule. Its members' records,
// which the signed parent cannot hold (spec section 8, C5), are written
// there, and its server signs it with keys of its own (Knot's bdns-child
// template). The parent zone keeps the delegation: the cut's NS, its DS
// and its glue.

// childDomain is the domain of the child zone at the cut name under domain.
func childDomain(name zonerec.Name, domain string) string {
	return strings.ToLower(strings.Join(name, ".")) + "." + domain
}

// under is n less the labels of cut, when n is cut or a name below it.
func under(n, cut zonerec.Name) (zonerec.Name, bool) {
	k := len(n) - len(cut)
	if k < 0 || !n[k:].Equal(cut) {
		return nil, false
	}
	return n[:k:k], true
}

// rebase is l as the child zone at cut writes it: its name made relative
// to the child, and each relative name in its data either the child's
// (when it is at or below the cut) or made absolute under the parent's
// domain. l is at or below cut.
func rebase(l *zonerec.Leaf, cut zonerec.Name, parent []string) *zonerec.Leaf {
	out := *l
	out.Name, _ = under(l.Name, cut)
	out.Data = make([]zonerec.Data, len(l.Data))
	for i, d := range l.Data {
		nd := make(zonerec.Data, len(d))
		for j, p := range d {
			if p.IsName && !p.Absolute {
				if rel, ok := under(p.Name, cut); ok {
					p = zonerec.Rel(rel...)
				} else {
					p = zonerec.Abs(append(append([]string{}, p.Name...), parent...)...)
				}
			}
			nd[j] = p
		}
		out.Data[i] = nd
	}
	return &out
}

// isCut reports whether answer has NS leaves at name, off the apex.
func isCut(answer []*zonerec.Leaf, name zonerec.Name) bool {
	for _, l := range answer {
		if len(name) > 0 && l.Type == zonerec.TypeNS && l.Name.Equal(name) {
			return true
		}
	}
	return false
}

// childOf is the child zone at the cut name under domain, before its
// members (members.go) are added: the cut's NS as the child's apex NS, the
// cut's keys (C5 rule 8) as DNSKEY records at the child's apex, which the
// child's server keeps beside its own keys and signs with its own KSK
// (RFC 8901 model 2, render.md section 10.1), the glue below the cut, and
// the binding _bweb.<cut> TXT (C5 rule 7), each rebased. Glue at the cut's own name stays the parent's: the child's apex
// addresses are its members'. answer is what the origin answers, its member
// rules taken out; the leaves the child cannot hold under its domain are
// left out (Fit).
func childOf(answer []*zonerec.Leaf, name zonerec.Name, domain string) (*Zone, []Skipped) {
	parent := labelsOf(domain)
	var leaves []*zonerec.Leaf
	for _, l := range answer {
		rel, ok := under(l.Name, name)
		if !ok {
			continue
		}
		switch {
		case len(rel) == 0 && (l.Type == zonerec.TypeNS || l.Type == zonerec.TypeDNSKEY),
			len(rel) > 0 && (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA),
			len(rel) == 1 && l.IsCutBinding(1):
			leaves = append(leaves, rebase(l, name, parent))
		}
	}
	c := &Zone{Domain: childDomain(name, domain), Child: true}
	kept, skipped := Fit(leaves, c.Domain)
	zonerec.SortLeaves(kept)
	c.Leaves = kept
	return c, skipped
}

// addToChild adds a member name's leaves to its child zone c, rebased from
// the cut name; those the child cannot hold are left out (Fit).
func addToChild(c *Zone, name zonerec.Name, domain string, add []*zonerec.Leaf) (fitted []*zonerec.Leaf, skipped []Skipped) {
	parent := labelsOf(domain)
	rebased := make([]*zonerec.Leaf, 0, len(add))
	for _, l := range add {
		if _, ok := under(l.Name, name); ok {
			rebased = append(rebased, rebase(l, name, parent))
		}
	}
	fitted, skipped = Fit(rebased, c.Domain)
	c.Leaves = append(c.Leaves, fitted...)
	zonerec.SortLeaves(c.Leaves)
	return fitted, skipped
}
