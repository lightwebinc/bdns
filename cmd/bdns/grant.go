package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/lightwebinc/bcommon/binding"
	"github.com/lightwebinc/borg/borgrec"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// The publisher's commands of version 2: a name's member rule (spec
// section 4.1) and its binding to a bweb site (section 11). Each is one
// write of the place the flags name, as bdns set, and each changes a
// protected name: on a chain with a guard it needs the guard too.

// parseKeys reads public keys, 66 hexadecimal digits each, distinct and
// ascending.
func parseKeys(args []string) ([][]byte, error) {
	var out [][]byte
	for _, a := range args {
		k, err := hex.DecodeString(strings.ToLower(a))
		if err != nil || zonerec.CheckKey(k) != nil {
			return nil, usagef("not a public key (66 hexadecimal digits): %q", a)
		}
		out = append(out, k)
	}
	return sortKeys(out), nil
}

// sortKeys sorts keys and drops repeats.
func sortKeys(keys [][]byte) [][]byte {
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	var out [][]byte
	for _, k := range keys {
		if len(out) == 0 || !bytes.Equal(out[len(out)-1], k) {
			out = append(out, k)
		}
	}
	return out
}

// ruleAt is the index and rule of the member rule leaf at name in scope,
// or -1.
func ruleAt(leaves []*zonerec.Leaf, name zonerec.Name, scope []byte) (int, *zonerec.MemberRule) {
	key := zonerec.LeafKey(name, zonerec.TypeMemberRule, scope)
	for i, l := range leaves {
		if bytes.Equal(l.Key(), key) {
			r, err := zonerec.DecodeMemberRule(l)
			if err != nil {
				return i, nil
			}
			return i, r
		}
	}
	return -1, nil
}

// putLeaf puts l at index i (-1: a new leaf), or with l nil removes leaf i.
// It reports whether the leaves changed.
func putLeaf(leaves []*zonerec.Leaf, i int, l *zonerec.Leaf) ([]*zonerec.Leaf, bool) {
	switch {
	case l == nil && i < 0:
		return leaves, false
	case l == nil:
		return append(leaves[:i:i], leaves[i+1:]...), true
	case i < 0:
		return append(leaves, l), true
	case sameLeaf(leaves[i], l):
		return leaves, false
	}
	out := append([]*zonerec.Leaf(nil), leaves...)
	out[i] = l
	return out, true
}

func ruleName(r *zonerec.MemberRule) string {
	if r != nil && r.Rule == zonerec.RuleAdvert {
		return "advert"
	}
	return "grant"
}

const grantSynopsis = `grant [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME KEY...
       grant [flags] -org ORIGIN -hall HALL NAME [KEY...]
       grant -drop [flags] [-org ORIGIN] NAME [KEY...]

Grant NAME to writers: a member rule (spec section 4.1) whose members the
renderer answers when a listed key wrote them. The keys are added to the
grant NAME has. With -org and -hall the grant also admits every writer
the borg organization [HALL, ORIGIN] grants the permission
bdns/write/<zone>/<name> (both in full), replacing any organization the
grant named. -drop takes keys off the grant, with -org the organization
it names, or with neither removes NAME's member rule, grant or advert. A writer's
key is the publisher key its home prints (bdns fund, bdns member). NAME
has no A, AAAA or CNAME record of its own beside a member rule: delete
those first.`

func (c *cli) cmdGrant(ctx context.Context, args []string) error {
	fs := c.flagSet("grant", grantSynopsis)
	t := targetFlags(fs, true)
	drop := fs.Bool("drop", false, "take the keys (or with -org the organization) off the grant, or with neither remove the member rule")
	orgHex := fs.String("org", "", "a borg organization's origin, 72 hexadecimal digits: admit the writers it grants the name's permission (with -drop: take it off)")
	hall := fs.String("hall", "", "the hall the organization's chain lives in (with -org)")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	var org []byte
	if *orgHex != "" {
		o, err := hex.DecodeString(*orgHex)
		if err != nil || len(o) != zonerec.OriginLen {
			return usagef("-org is a borg organization's origin, 72 hexadecimal digits (the outpoint its chain began on)")
		}
		org = o
	}
	switch {
	case *drop && *hall != "":
		return usagef("grant -drop -org ORIGIN takes no -hall")
	case !*drop && (org == nil) != (*hall == ""):
		return usagef("-org and -hall go together")
	case !*drop && org != nil && borgrec.CheckHall(*hall) != nil:
		return usagef("-hall %q is not a borg hall identifier (<name>_<suffix>, borg docs/spec.md section 10.1)", *hall)
	}
	if len(rest) < 1 || !*drop && org == nil && len(rest) < 2 {
		return usagef("grant NAME KEY..., grant -org ORIGIN -hall HALL NAME [KEY...], or grant -drop [-org ORIGIN] NAME [KEY...]")
	}
	keys, err := parseKeys(rest[1:])
	if err != nil {
		return err
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		at := nameText(name, p.domain)
		if !*drop {
			if err := fixedBeside(leaves, name, p.scope, p.domain); err != nil {
				return nil, false, err
			}
		}
		i, cur := ruleAt(leaves, name, p.scope)
		var next *zonerec.MemberRule
		switch {
		case *drop && len(keys) == 0 && org == nil:
			if i < 0 {
				return nil, false, fmt.Errorf("nothing to drop: %s has no member rule here", at)
			}
			c.printf("%s: its member rule (%s) is removed: it answers no member", at, ruleName(cur))
		case *drop:
			if cur == nil || cur.Rule != zonerec.RuleGrant {
				return nil, false, fmt.Errorf("nothing to drop: %s has no grant here", at)
			}
			if org != nil && !bytes.Equal(cur.Origin, org) {
				return nil, false, fmt.Errorf("%s does not grant through the organization %s", at, hex.EncodeToString(org))
			}
			var left [][]byte
			for _, k := range cur.Keys {
				if !containsKey(keys, k) {
					left = append(left, k)
				}
			}
			for _, k := range keys {
				if !containsKey(cur.Keys, k) {
					return nil, false, fmt.Errorf("%s does not grant %s", at, hex.EncodeToString(k))
				}
			}
			next = &zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: left}
			if org == nil {
				next.Origin, next.Hall = cur.Origin, cur.Hall
			}
			if len(left) == 0 && next.Origin == nil {
				next = nil
				c.printf("%s: no key or organization is left, so its member rule is removed: it answers no member", at)
			} else {
				c.printf("%s: %s", at, grantText(next))
			}
		default:
			all := append([][]byte(nil), keys...)
			next = &zonerec.MemberRule{Rule: zonerec.RuleGrant, Origin: org, Hall: *hall}
			if cur != nil && cur.Rule == zonerec.RuleGrant {
				all = append(all, cur.Keys...)
				if org == nil {
					next.Origin, next.Hall = cur.Origin, cur.Hall
				} else if cur.Origin != nil && (!bytes.Equal(cur.Origin, org) || cur.Hall != *hall) {
					c.printf("%s: the organization [%s, %s] is replaced", at, cur.Hall, hex.EncodeToString(cur.Origin))
				}
			} else if cur != nil {
				c.printf("%s: its advert rule becomes a grant", at)
			}
			next.Keys = sortKeys(all)
			if len(next.Keys) > zonerec.MaxGrantKeys {
				return nil, false, usagef("%s: a grant lists at most %d keys, and this is %d", at, zonerec.MaxGrantKeys, len(next.Keys))
			}
			if next.Origin != nil {
				if _, err := zonerec.Permission(p.domain, name); err != nil {
					return nil, false, usagef("%v", err)
				}
			}
			c.printf("%s: %s", at, grantText(next))
		}
		return putRule(leaves, i, next, name, p.scope)
	})
}

// grantText says what a grant admits.
func grantText(r *zonerec.MemberRule) string {
	if r.Origin == nil {
		return fmt.Sprintf("grant to %d key(s)", len(r.Keys))
	}
	return fmt.Sprintf("grant to %d key(s) and to the writers the organization [%s, %s] grants", len(r.Keys), r.Hall, hex.EncodeToString(r.Origin))
}

// fixedBeside refuses a member rule at a name that has fixed addresses (A,
// AAAA or CNAME) of the same scope, naming them: a name's addresses are its
// members' or fixed, never both (check C7).
func fixedBeside(leaves []*zonerec.Leaf, name zonerec.Name, scope []byte, domain string) error {
	var fixed []string
	for _, l := range leaves {
		if l.Name.Equal(name) && bytes.Equal(l.Scope, scope) && (l.Type == zonerec.TypeA || l.Type == zonerec.TypeAAAA || l.Type == zonerec.TypeCNAME) {
			fixed = append(fixed, present.TypeName(l.Type))
		}
	}
	if len(fixed) == 0 {
		return nil
	}
	at := nameText(name, domain)
	return usagef("%s has %s records of its own, and a member rule's name answers its members' addresses only: delete them first (bdns delete %s %s); nothing was signed",
		at, strings.Join(fixed, " and "), nameText(name, ""), fixed[0])
}

func containsKey(keys [][]byte, k []byte) bool {
	for _, x := range keys {
		if bytes.Equal(x, k) {
			return true
		}
	}
	return false
}

// putRule writes the member rule r at name, or with r nil removes it.
func putRule(leaves []*zonerec.Leaf, i int, r *zonerec.MemberRule, name zonerec.Name, scope []byte) ([]*zonerec.Leaf, bool, error) {
	var l *zonerec.Leaf
	if r != nil {
		var err error
		if l, err = r.Leaf(name, scope); err != nil {
			return nil, false, usagef("%v", err)
		}
	}
	out, changed := putLeaf(leaves, i, l)
	return out, changed, nil
}

// advertWarning is what the unprotected mode costs, in the words the
// publisher's tool shows every time.
const advertWarning = `warning: %s is an advert name, the unprotected mode. It answers any
bweb server that advertises the site bound at %s and passes the
renderer's challenge: servers you did not choose, whose operators you do
not know. A reader that cannot verify what it is served may reach them.
Its CAA is yours alone to set, and no CAA allows any authority. A grant
name (bdns grant) answers only the writers you list.`

const advertSynopsis = `advert [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] NAME

Open NAME to adverts: a member rule (spec section 4.1) that answers the
live bweb servers advertising the site NAME is bound to (bdns bind). This
is the unprotected mode, and the command says so. bdns grant -drop NAME
removes the rule.`

func (c *cli) cmdAdvert(ctx context.Context, args []string) error {
	fs := c.flagSet("advert", advertSynopsis)
	t := targetFlags(fs, true)
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usagef("advert NAME")
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		at := nameText(name, p.domain)
		if err := fixedBeside(leaves, name, p.scope, p.domain); err != nil {
			return nil, false, err
		}
		c.printf(advertWarning, at, nameText(append(zonerec.Name{zonerec.LabelBinding}, name...), p.domain))
		i, cur := ruleAt(leaves, name, p.scope)
		if cur != nil && cur.Rule == zonerec.RuleGrant {
			c.printf("%s: its %s becomes an advert rule", at, grantText(cur))
		}
		return putRule(leaves, i, &zonerec.MemberRule{Rule: zonerec.RuleAdvert}, name, p.scope)
	})
}

const bindSynopsis = `bind [-zone ID | -origin ID] [-scope ORIGIN] [-wait D] [-guard KEY] [-ttl N] NAME SITE
       bind -drop [flags] NAME

Bind NAME to a bweb site: the TXT record _bweb.<NAME> "v=bweb1 site=<SITE>"
(spec section 11), SITE the site's identifier, 64 hexadecimal digits. It
replaces the binding NAME has. -drop removes it: a member name with no
binding answers no member.`

func (c *cli) cmdBind(ctx context.Context, args []string) error {
	fs := c.flagSet("bind", bindSynopsis)
	t := targetFlags(fs, true)
	drop := fs.Bool("drop", false, "remove the binding")
	ttl := fs.Uint("ttl", 300, "the binding's TTL in seconds")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if *drop && len(rest) != 1 || !*drop && len(rest) != 2 {
		return usagef("bind NAME SITE, or bind -drop NAME")
	}
	var site string
	if !*drop {
		id, ok := parseID(rest[1])
		if !ok {
			return usagef("SITE is a bweb site's identifier, 64 hexadecimal digits")
		}
		site = hex.EncodeToString(id[:])
	}
	return c.write(ctx, t, nil, func(_ *home, p *place, leaves []*zonerec.Leaf) ([]*zonerec.Leaf, bool, error) {
		name, err := present.Owner(rest[0], p.domain)
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		bound := append(zonerec.Name{zonerec.LabelBinding}, name...)
		key := zonerec.LeafKey(bound, zonerec.TypeTXT, p.scope)
		i := -1
		for j, l := range leaves {
			if bytes.Equal(l.Key(), key) {
				i = j
			}
		}
		at := nameText(bound, p.domain)
		if *drop {
			if i < 0 {
				return nil, false, fmt.Errorf("nothing to drop: %s has no binding here", nameText(name, p.domain))
			}
			c.printf("%s: removed", at)
			out, changed := putLeaf(leaves, i, nil)
			return out, changed, nil
		}
		text, err := binding.Format("bweb", 1, map[string]string{"site": site})
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		l, err := present.Leaf(strings.Join(bound, "."), fmt.Sprint(*ttl), "TXT", []string{`"` + text + `"`}, "")
		if err != nil {
			return nil, false, usagef("%v", err)
		}
		l.Scope = p.scope
		c.printf("%s TXT \"%s\"", at, text)
		out, changed := putLeaf(leaves, i, l)
		return out, changed, nil
	})
}
