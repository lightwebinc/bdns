package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/zonerec"
)

// The guard (spec section 5.1) is a second key, apart from the home: a
// state that changes a protected name of a chain that names a guard
// carries the guard's signature as well as the owner's. The home never
// holds the guard key. A command that makes such a change reads it from
// where -guard (or config.json guard) says, for that one signature:
//
//   - a key file: the private key as 64 hexadecimal digits, mode 0600 or
//     tighter, made by bdns guard new. Kept off the machine (a removable
//     disk, another machine), it is there only while a protected change is
//     signed;
//   - a BRC-100 wallet's URL (http://127.0.0.1:PORT), such as a desktop
//     wallet: the guard key is that wallet's identity key, and the wallet
//     is asked for the signature.
//
// The guard key a state names is that key's public half. Its signature is
// under derive(guard, "guard") of the chain's own protocol.

// openGuard opens a guard key: a key file or a wallet URL. It returns the
// signer and the public key.
func openGuard(ctx context.Context, src string) (wallet.Interface, []byte, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		if err := wirewallet.CheckURL(src); err != nil {
			return nil, nil, usagef("the guard wallet %s: %v", src, err)
		}
		w, err := wirewallet.Dial(Originator, src, 30*time.Second)
		if err != nil {
			return nil, nil, fmt.Errorf("the guard wallet %s: %w", src, err)
		}
		id, err := wirewallet.IdentityKeyOf(ctx, w, Originator)
		if err != nil {
			return nil, nil, fmt.Errorf("the guard wallet %s: %w", src, err)
		}
		return w, id.Compressed(), nil
	}
	fi, err := os.Stat(src)
	if err != nil {
		return nil, nil, usagef("the guard key: %v", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, usagef("the guard key %s can be read by others (mode %o): chmod 600 it", src, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return nil, nil, usagef("the guard key: %v", err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 {
		return nil, nil, usagef("the guard key %s is not a private key of 64 hexadecimal digits", src)
	}
	key, pub := ec.PrivateKeyFromBytes(b)
	if key == nil || key.D.Sign() == 0 || key.D.Cmp(ec.S256().Params().N) >= 0 {
		return nil, nil, usagef("the guard key %s is not a private key", src)
	}
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		return nil, nil, err
	}
	return &bwallet.Embedded{ProtoWallet: pw, Originator: Originator}, pub.Compressed(), nil
}

// nameText is a relative name as a person writes it, under domain when
// the home keeps one.
func nameText(n zonerec.Name, domain string) string {
	s := strings.Join(n, ".")
	switch {
	case domain == "" && s == "":
		return "@"
	case domain == "":
		return s
	case s == "":
		return domain
	}
	return s + "." + domain
}

// leafText names a leaf for a person: its name and its type.
func leafText(l *zonerec.Leaf, domain string) string {
	t := present.TypeName(l.Type)
	if l.Type == zonerec.TypeMemberRule {
		t = "member rule"
	}
	s := nameText(l.Name, domain) + " " + t
	if len(l.Scope) != 0 {
		s += " (scoped to " + short(hex.EncodeToString(l.Scope)) + ")"
	}
	return s
}

// protectedChanges are what a change of a chain's guard and leaves changes
// that the guard protects, for a person.
func protectedChanges(domain string, oldGuard []byte, before []*zonerec.Leaf, guard []byte, after []*zonerec.Leaf) []string {
	enc := func(ls []*zonerec.Leaf) map[string][]byte {
		m := map[string][]byte{}
		for _, l := range ls {
			if zonerec.Protected(l) {
				b, _ := l.Encode()
				m[string(l.Key())] = b
			}
		}
		return m
	}
	a, b := enc(before), enc(after)
	var out []string
	seen := map[string]bool{}
	for _, ls := range [][]*zonerec.Leaf{before, after} {
		for _, l := range ls {
			k := string(l.Key())
			if !zonerec.Protected(l) || seen[k] || bytes.Equal(a[k], b[k]) {
				continue
			}
			seen[k] = true
			out = append(out, leafText(l, domain))
		}
	}
	sort.Strings(out)
	if !bytes.Equal(oldGuard, guard) {
		out = append(out, "the guard itself")
	}
	return out
}

// guardFor is the guard signer a write needs: nil when the chain names no
// guard or the write changes nothing protected. A protected change with no
// guard key given, or with another key than the chain's guard, is refused
// here, before anything is signed, naming what it changes.
func (h *home) guardFor(ctx context.Context, p *place, src string, old []byte, before []*zonerec.Leaf, guard []byte, after []*zonerec.Leaf) (wallet.Interface, error) {
	sorted := append([]*zonerec.Leaf(nil), after...)
	zonerec.SortLeaves(sorted)
	if old == nil || !zonerec.ChangesProtected(old, before, guard, sorted) {
		return nil, nil
	}
	what := strings.Join(protectedChanges(p.domain, old, before, guard, sorted), ", ")
	chain := fmt.Sprintf("%s %s", chainWord(p.c.kind()), short(p.id))
	if src == "" {
		src = h.cfg.Guard
	}
	if src == "" {
		return nil, failf(exitCheck, "refused: %s has a guard, and this changes a protected name: %s. The guard key must sign it too: "+
			"-guard FILE or -guard URL; nothing was signed", chain, what)
	}
	w, key, err := openGuard(ctx, src)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key, old) {
		return nil, failf(exitCheck, "refused: the guard key at %s is %s, and the guard of %s is %s; nothing was signed",
			src, hex.EncodeToString(key), chain, hex.EncodeToString(old))
	}
	h.c.notef("signed by the guard too: %s", what)
	return w, nil
}

// guardSign adds the guard's signature to a prepared draft, then holds the
// state to the guard check as a host would: tip is the state it follows,
// before that state's leaves.
func (h *home) guardSign(ctx context.Context, d *draft, w wallet.Interface, tip *zonerec.State, before []*zonerec.Leaf) error {
	spent := transaction.Outpoint{Txid: *d.prevTx.TxID(), Index: 0}
	sig, err := zonerec.GuardSign(ctx, w, Originator, d.state, spent)
	if err != nil {
		return fmt.Errorf("the guard's signature: %w", err)
	}
	if d.set != nil {
		d.set.GuardSig = sig
	} else {
		d.origin.GuardSig = sig
	}
	if d.state, err = zonerec.NewState(d.set, d.origin); err != nil {
		return err
	}
	if err := zonerec.CheckGuard(tip, d.state, before, d.leaves, spent); err != nil {
		return failf(exitCheck, "refused by the guard check (%s): %v; nothing was published", zonerec.Reason(err), err)
	}
	return nil
}

const guardSynopsis = `guard new FILE
       guard set  [-zone ID | -origin ID] [-guard KEY] [-wait D] NEWKEY
       guard drop [-zone ID | -origin ID] [-guard KEY] [-wait D]

new makes a guard key file (mode 0600) and prints its public key. Keep the
file apart from the home. set names a guard on a chain: from then on a
change of a protected name (_bweb bindings, CAA, member rules, the apex NS,
a wildcard TXT) and of the guard itself needs the guard's signature too.
NEWKEY is a public key (66 hexadecimal digits), a key file or a wallet URL.
Changing or dropping a guard is signed by the guard there is (-guard).
An origin's own leaves win over the record set's: guard both.`

func (c *cli) cmdGuard(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("guard takes one command: new, set or drop\n%s", guardSynopsis)
	}
	switch args[0] {
	case "new":
		return c.cmdGuardNew(args[1:])
	case "set", "drop":
	default:
		return usagef("guard takes one command: new, set or drop\n%s", guardSynopsis)
	}
	fs := c.flagSet("guard "+args[0], guardSynopsis)
	t := targetFlags(fs, false)
	rest, err := fs.parse(args[1:])
	if err != nil {
		return err
	}
	g := &guardChange{}
	switch {
	case args[0] == "drop" && len(rest) != 0:
		return usagef("guard drop takes flags only")
	case args[0] == "set" && len(rest) != 1:
		return usagef("guard set NEWKEY")
	case args[0] == "set":
		if g.key, err = hex.DecodeString(rest[0]); err != nil || zonerec.CheckKey(g.key) != nil {
			if _, statErr := os.Stat(rest[0]); statErr != nil && !strings.Contains(rest[0], "://") {
				return usagef("NEWKEY is a public key of 66 hexadecimal digits, a guard key file, or a wallet URL")
			}
			if _, g.key, err = openGuard(ctx, rest[0]); err != nil {
				return err
			}
		}
	}
	if err := c.write(ctx, t, g, nil); err != nil {
		return err
	}
	if g.key != nil && *t.origin == "" {
		c.notef("an origin's own leaves win over the record set's: guard each origin too (bdns guard set -origin DOMAIN)")
	}
	return nil
}

func (c *cli) cmdGuardNew(args []string) error {
	fs := c.flagSet("guard new", guardSynopsis)
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usagef("guard new FILE")
	}
	key, err := ec.NewPrivateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(rest[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return usagef("%s exists: a guard key is never overwritten", rest[0])
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%x\n", key.Serialize())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	c.printf("guard %s", hex.EncodeToString(key.PubKey().Compressed()))
	c.notef("%s holds the guard's private key: keep it apart from the home, and back it up; a lost guard key cannot change a protected name again", rest[0])
	return nil
}
