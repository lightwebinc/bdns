package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/pushdrop"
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
//   - a BRC-100 wallet's URL (http://127.0.0.1:PORT on the wallet wire,
//     json+http://127.0.0.1:PORT for a desktop wallet's JSON interface):
//     the guard key is that wallet's identity key, and the wallet is asked
//     for the signature. A new guard is never the home's own wallet
//     (ownWallet); a chain that already names it goes on being signed, so
//     that it can be changed for another.
//
// The guard key a state names is that key's public half. Its signature is
// under derive(guard, "guard") of the chain's own protocol.

// ownWallet refuses, as a chain's new guard, the identity key of the home's
// own wallet. It is asked where a guard is set and nowhere else: a chain
// that names that key already is signed with it as before, which is also
// how its guard is changed. A state names its guard, so that guard would put the identity on
// the chain beside a publisher key made so that it does not name the
// identity, and tie every home of the wallet together; and a key the
// home's wallet already holds guards against nothing.
func (h *home) ownWallet(key []byte) error {
	if testOwnGuard || !bytes.Equal(key, h.signer.Identity.Compressed()) || h.pubKey.IsEqual(h.signer.Identity) {
		return nil
	}
	return usagef("the guard is the identity key of this home's own wallet: a state names its guard, so it would name the identity this home's publisher key keeps off the chain, and it guards nothing the wallet cannot sign alone. Use a guard key file (bdns guard new) or another wallet")
}

// testOwnGuard, in a test, lets a chain name the home's own wallet as its
// guard, as a release before the refusal did.
var testOwnGuard bool

// openGuard opens a guard key: a key file or a wallet URL. It returns the
// signer and the public key. A key file is never a symbolic link, and one
// inside the home is noted: there it guards nothing a thief of the home
// cannot sign.
func (c *cli) openGuard(ctx context.Context, src, homeDir string) (wallet.Interface, []byte, error) {
	return c.openKey(ctx, "guard", src, homeDir)
}

// openKey opens a key held apart from the home, a guard's or a KSK
// source's (key.go), named what in messages: a key file or a wallet URL.
func (c *cli) openKey(ctx context.Context, what, src, homeDir string) (wallet.Interface, []byte, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") || strings.HasPrefix(src, jsonwallet.Scheme) {
		if err := wirewallet.CheckURL(strings.TrimPrefix(src, jsonwallet.Scheme)); err != nil {
			return nil, nil, usagef("the %s wallet %s: %v", what, src, err)
		}
		w, err := jsonwallet.Open(Originator, src, 30*time.Second)
		if err != nil {
			return nil, nil, fmt.Errorf("the %s wallet %s: %w", what, src, err)
		}
		id, err := wirewallet.IdentityKeyOf(ctx, w, Originator)
		if err != nil {
			return nil, nil, fmt.Errorf("the %s wallet %s: %w", what, src, err)
		}
		return w, id.Compressed(), nil
	}
	fi, err := os.Lstat(src)
	if err != nil {
		return nil, nil, usagef("the %s key: %v", what, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, usagef("the %s key %s is not a regular file (a symbolic link is refused)", what, src)
	}
	if homeDir != "" {
		ka, err1 := filepath.Abs(src)
		ha, err2 := filepath.Abs(homeDir)
		if rel, err := filepath.Rel(ha, ka); err1 == nil && err2 == nil && err == nil && !strings.HasPrefix(rel, "..") {
			c.notef("warning: the %s key %s is inside the home: a thief of the home has it too. Keep it apart", what, src)
		}
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, nil, usagef("the %s key %s can be read by others (mode %o): chmod 600 it", what, src, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return nil, nil, usagef("the %s key: %v", what, err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 {
		return nil, nil, usagef("the %s key %s is not a private key of 64 hexadecimal digits", what, src)
	}
	key, pub := ec.PrivateKeyFromBytes(b)
	if key == nil || key.D.Sign() == 0 || key.D.Cmp(ec.S256().Params().N) >= 0 {
		return nil, nil, usagef("the %s key %s is not a private key", what, src)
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
// that the guard protects, for a person. wasSigned and signed say whether
// the state before and the new state are signed origin states.
func protectedChanges(domain string, oldGuard []byte, before []*zonerec.Leaf, wasSigned bool, guard []byte, after []*zonerec.Leaf, signed bool) []string {
	either := wasSigned || signed
	enc := func(ls []*zonerec.Leaf) map[string][]byte {
		m := map[string][]byte{}
		for _, l := range ls {
			if zonerec.ProtectedIn(l, either) {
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
			if !zonerec.ProtectedIn(l, either) || seen[k] || bytes.Equal(a[k], b[k]) {
				continue
			}
			seen[k] = true
			out = append(out, leafText(l, domain))
		}
	}
	sort.Strings(out)
	if wasSigned && !signed {
		out = append(out, "the origin's signing")
	}
	if !bytes.Equal(oldGuard, guard) {
		out = append(out, "the guard itself")
	}
	return out
}

// guardFor is the guard signer a write needs: nil when the chain names no
// guard or the write changes nothing protected. tip is the latest state,
// before its leaves; d is the new state's draft, signed already when the
// origin is signed, so that the cuts of a signed origin are read as
// protected (spec section 5.1). A protected change with no guard key
// given, or with another key than the chain's guard, is refused here,
// before anything is signed, naming what it changes.
func (h *home) guardFor(ctx context.Context, p *place, src string, tip *zonerec.State, before []*zonerec.Leaf, d *draft, guard []byte, after []*zonerec.Leaf) (wallet.Interface, error) {
	old := tip.Guard()
	sorted := append([]*zonerec.Leaf(nil), after...)
	zonerec.SortLeaves(sorted)
	wasSigned := tip.Origin != nil && tip.Origin.Signed()
	signed := d.origin != nil && d.origin.Signed()
	if old == nil || !zonerec.ChangesProtected(old, before, wasSigned, guard, sorted, signed) {
		return nil, nil
	}
	what := strings.Join(protectedChanges(p.domain, old, before, wasSigned, guard, sorted, signed), ", ")
	chain := fmt.Sprintf("%s %s", chainWord(p.c.kind()), short(p.id))
	if src == "" {
		src = h.cfg.Guard
	}
	if src == "" {
		return nil, failf(exitCheck, "refused: %s has a guard, and this changes a protected name: %s. The guard key must sign it too: "+
			"-guard FILE or -guard URL; nothing was signed", chain, what)
	}
	w, key, err := h.c.openGuard(ctx, src, h.dir)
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

// proveGuard has the guard sign a fresh message under its "guard" key of
// the chain's protocol, as a state's guard signature is made, and checks
// the signature against key: a guard is named only once it has signed.
func proveGuard(ctx context.Context, w wallet.Interface, key []byte, kind zonerec.Chain) error {
	msg := make([]byte, 32)
	if _, err := rand.Read(msg); err != nil {
		return err
	}
	msg = append([]byte("bdns guard possession v1 "), msg...)
	d := kind.Derivation(zonerec.KeyIDGuard)
	sig, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: pushdrop.Anyone()},
		Data:           msg,
	}, Originator)
	if err != nil {
		return fmt.Errorf("the new guard did not sign: %w; nothing was signed", err)
	}
	pub, err := zonerec.LockingKey(d, key)
	if err != nil || !chaintoken.VerifyField(pub, msg, sig.Signature.Serialize()) {
		return failf(exitCheck, "refused: the new guard's signature does not verify under its key %s; nothing was signed", hex.EncodeToString(key))
	}
	return nil
}

const guardSynopsis = `guard new FILE
       guard set  [-zone ID | -origin ID] [-guard KEY] [-wait D] NEWKEY
       guard drop [-zone ID | -origin ID] [-guard KEY] [-wait D]

new makes a guard key file (mode 0600) and prints its public key. Keep the
file apart from the home. set names a guard on a chain: from then on a
change of a protected name (_bweb bindings, CAA, member rules, the apex NS,
a wildcard TXT; in a signed origin also the NS and DS of every cut) and of
the guard itself needs the guard's signature too.
NEWKEY is a key file or a wallet URL, never a bare public key: the new
guard signs a test message before it is named.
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
		// A guard nobody can sign for would freeze every protected name for
		// good: the new guard is taken only from a key this command signs
		// with, and it signs first.
		if k, err := hex.DecodeString(rest[0]); err == nil && zonerec.CheckKey(k) == nil {
			return usagef("NEWKEY is a guard key file or a wallet URL, not a bare public key: the guard proves it can sign before it is named, " +
				"since a guard nobody can sign for freezes every protected name for good")
		}
		w, key, err := c.openGuard(ctx, rest[0], *t.home)
		if err != nil {
			return err
		}
		kind := zonerec.ChainRecordSet
		if *t.origin != "" {
			kind = zonerec.ChainOrigin
		}
		if err := proveGuard(ctx, w, key, kind); err != nil {
			return err
		}
		g.key = key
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
