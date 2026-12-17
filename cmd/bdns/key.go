package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/miekg/dns"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// KSKRecord is a KSK the home has seen made: its public half only. The
// private half is made again from the KSK source whenever it signs, and
// everything else (key show, a DS for the parent) reads this record, so
// the KSK source can stay offline.
type KSKRecord struct {
	Generation uint64 `json:"generation"`
	// Public is the DNSKEY public key field, base64 of X then Y.
	Public string `json:"public"`
	// Source is the identity key of the KSK source it was made from.
	Source string `json:"source"`
	// Hot is set when that source is the home's own wallet (-hot-ksk).
	Hot bool `json:"hot,omitempty"`
}

const keySynopsis = `key show [-zone DOMAIN] [-zsk N] [-ttl N]
  the home's DNSSEC keys (ECDSA P-384, algorithm 14): the ZSK's DNSKEY,
  made from the home's wallet, and each recorded KSK's DNSKEY and DS
  (digest types 2 and 4). Reads only; needs no KSK source.
key ksk [-zone DOMAIN] [-generation N] [-ksk-wallet SRC] [-hot-ksk] [-ttl N]
  make a KSK from the KSK source (ksk_wallet, or -ksk-wallet: a key file
  or another wallet's URL), record its public half in the home and print
  its DNSKEY and DS. -hot-ksk takes the home's own wallet (labs only).
` + bundleSynopsis

func (c *cli) cmdKey(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("key takes a command: bdns key show, bdns key ksk, bdns key bundle")
	}
	switch args[0] {
	case "show":
		return c.cmdKeyShow(ctx, args[1:])
	case "ksk":
		return c.cmdKeyKSK(ctx, args[1:])
	case "bundle":
		return c.cmdKeyBundle(ctx, args[1:])
	}
	return usagef("key takes a command: bdns key show, bdns key ksk, bdns key bundle")
}

// ttlFlag checks -ttl, and apexFlag gives -zone or the home's context.
func ttlFlag(ttl uint) error {
	if ttl > 1<<31-1 {
		return usagef("-ttl: at most %d", 1<<31-1)
	}
	return nil
}

func apexFlag(zone, context string) (string, error) {
	dom, err := domainFlag(zone)
	if err != nil || dom != "" {
		return dom, err
	}
	if dom, err = domainFlag(context); err != nil || dom == "" {
		return "", usagef("-zone: this home's context names no domain")
	}
	return dom, nil
}

func genFlag(g uint64) error {
	if g < 1 || g > dnskey.MaxGeneration {
		return usagef("a generation is 1 to %d", uint64(dnskey.MaxGeneration))
	}
	return nil
}

// printKSK prints a recorded KSK's DNSKEY and DS records.
func (c *cli) printKSK(r *KSKRecord, dom string, ttl uint32) error {
	pub, err := base64.StdEncoding.DecodeString(r.Public)
	if err != nil {
		return fmt.Errorf("the KSK of generation %d on record: %w", r.Generation, err)
	}
	rr, err := dnskey.NewDNSKEY(dom, ttl, dnskey.KSK, pub)
	if err != nil {
		return fmt.Errorf("the KSK of generation %d on record: %w", r.Generation, err)
	}
	hot := ""
	if r.Hot {
		hot = ", from the hot wallet"
	}
	c.printf("%s ; ksk generation %d, key tag %d%s", rr, r.Generation, rr.KeyTag(), hot)
	for _, t := range []uint8{dns.SHA256, dns.SHA384} {
		c.printf("%s", rr.ToDS(t))
	}
	return nil
}

func (c *cli) cmdKeyShow(ctx context.Context, args []string) error {
	fs := c.flagSet("key show", keySynopsis)
	zone := fs.String("zone", "", "the zone's apex (default the home's context)")
	zsk := fs.Uint64("zsk", 1, "the ZSK's generation, from 1")
	ttl := fs.Uint("ttl", 3600, "the TTL the records are printed with")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("key show takes flags only")
	}
	if err := ttlFlag(*ttl); err != nil {
		return err
	}
	if err := genFlag(*zsk); err != nil {
		return err
	}
	if c.takeLease {
		return usagef("key show takes no lease: it only reads the home")
	}
	w, name, st, err := keyHome(ctx, *fs.home)
	if err != nil {
		return err
	}
	dom, err := apexFlag(*zone, name)
	if err != nil {
		return err
	}
	key, err := dnskey.Derive(ctx, w, Originator, name, dnskey.ZSK, *zsk)
	if err != nil {
		return err
	}
	rr, err := key.DNSKEY(dom, uint32(*ttl))
	if err != nil {
		return err
	}
	c.printf("%s ; zsk generation %d, key tag %d", rr, *zsk, rr.KeyTag())
	if st == nil || len(st.KSKs) == 0 {
		c.notef("no KSK on record: bdns key ksk makes one from the KSK source and records it")
		return nil
	}
	for _, r := range st.KSKs {
		if err := c.printKSK(r, dom, uint32(*ttl)); err != nil {
			return err
		}
	}
	return nil
}

// errHotKSK refuses a KSK from the home's own wallet.
var errHotKSK = "the KSK source is this home's own wallet: a KSK made there falls with the wallet, so whoever steals it could sign a DNSKEY set that validating resolvers accept. " +
	"Name a key file (bdns guard new makes one) or another wallet, kept apart, in ksk_wallet or -ksk-wallet; -hot-ksk takes the home's wallet anyway, for a lab"

func (c *cli) cmdKeyKSK(ctx context.Context, args []string) error {
	fs := c.flagSet("key ksk", keySynopsis)
	zone := fs.String("zone", "", "the zone's apex (default the home's context)")
	gen := fs.Uint64("generation", 1, "the KSK's generation, from 1; a roll takes the next")
	src := fs.String("ksk-wallet", "", "the KSK source: a key file or a wallet URL (default ksk_wallet)")
	hot := fs.Bool("hot-ksk", false, "take the KSK from the home's own wallet (a lab or a test: it then falls with that wallet)")
	ttl := fs.Uint("ttl", 3600, "the TTL the records are printed with")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("key ksk takes flags only")
	}
	if err := ttlFlag(*ttl); err != nil {
		return err
	}
	if err := genFlag(*gen); err != nil {
		return err
	}
	if c.takeLease {
		return usagef("key ksk takes no lease: it never moves another host's lease")
	}
	h, err := c.open(ctx, *fs.home)
	if err != nil {
		return err
	}
	defer h.close()
	if err := checkKSKs(h.st.KSKs); err != nil {
		return fmt.Errorf("%s: %w", statePath(h.dir), err)
	}
	dom, err := apexFlag(*zone, h.st.Context)
	if err != nil {
		return err
	}
	source := *src
	if source == "" {
		source = h.cfg.KSKWallet
	}
	if *hot && source != "" {
		return usagef("-hot-ksk takes the home's own wallet, and a KSK source is named (%s): name one or the other", source)
	}
	own := h.signer.Identity.Compressed()
	w, id := wallet.Interface(h.w), own
	if source != "" {
		if w, id, err = c.openKey(ctx, "KSK source", source, h.dir); err != nil {
			return err
		}
	}
	isHot := bytes.Equal(id, own)
	if isHot && !*hot {
		return usagef("%s", errHotKSK)
	}
	key, err := dnskey.Derive(ctx, w, Originator, h.st.Context, dnskey.KSK, *gen)
	if err != nil {
		return err
	}
	rr, err := key.DNSKEY(dom, uint32(*ttl))
	if err != nil {
		return err
	}
	rec := &KSKRecord{Generation: *gen, Public: rr.PublicKey, Source: hex.EncodeToString(id), Hot: isHot}
	i := sort.Search(len(h.st.KSKs), func(i int) bool { return h.st.KSKs[i].Generation >= *gen })
	switch {
	case i < len(h.st.KSKs) && h.st.KSKs[i].Generation == *gen:
		if h.st.KSKs[i].Public != rec.Public {
			return fmt.Errorf("generation %d is on record as another KSK, from source %s: that source makes it again; this one (%s) does not", *gen, h.st.KSKs[i].Source, rec.Source)
		}
	default:
		h.st.KSKs = append(h.st.KSKs[:i], append([]*KSKRecord{rec}, h.st.KSKs[i:]...)...)
		if err := h.save(); err != nil {
			return err
		}
	}
	return c.printKSK(rec, dom, uint32(*ttl))
}

// keyHome opens what key show needs, reading only: the wallet and the
// home's context. It takes no lock or lease and writes nothing, so it
// pins no key: a home with a key on record must still give that key from
// this wallet and context, or it is refused as open refuses it.
func keyHome(ctx context.Context, dir string) (wallet.Interface, string, *State, error) {
	cfg, err := loadConfig(dir)
	if err != nil {
		return nil, "", nil, err
	}
	var w wallet.Interface
	var id string
	if cfg.WalletURL == "" {
		// The identity only: bwallet.Open would also load the pool, which
		// can rename a pool file left under a legacy name.
		e, err := readIdentity(walletDir(dir))
		if err != nil {
			return nil, "", nil, fmt.Errorf("wallet (run bdns init first): %w", err)
		}
		w, id = e, hex.EncodeToString(e.PubKey().Compressed())
	} else {
		jw, err := jsonwallet.Open(Originator, cfg.WalletURL, 30*time.Second)
		if err != nil {
			return nil, "", nil, fmt.Errorf("wallet_url: %w", err)
		}
		k, err := wirewallet.IdentityKeyOf(ctx, jw, Originator)
		if err != nil {
			return nil, "", nil, fmt.Errorf("the wallet at %s: %w", cfg.WalletURL, err)
		}
		w, id = jw, hex.EncodeToString(k.Compressed())
	}
	var st State
	raw, err := os.ReadFile(statePath(dir))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return w, cfg.Context, nil, nil
	case err != nil:
		return nil, "", nil, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, "", nil, fmt.Errorf("%s: %w", statePath(dir), err)
	}
	if err := checkKSKs(st.KSKs); err != nil {
		return nil, "", nil, fmt.Errorf("%s: %w", statePath(dir), err)
	}
	if st.Identity != id {
		return nil, "", nil, fmt.Errorf("%s belongs to identity %s, not this wallet's %s", statePath(dir), st.Identity, id)
	}
	if st.Publisher == "" {
		if (len(st.Chains) > 0 || len(st.Splits) > 0) && cfg.Context != "" {
			return nil, "", nil, usagef("%s: context is set, and this home already writes its chains under its identity key; a context takes a new home", configPath(dir))
		}
		return w, cfg.Context, &st, nil
	}
	_, pub, err := publisherKey(ctx, w, cfg.Context)
	if err != nil {
		return nil, "", nil, err
	}
	if pk := hex.EncodeToString(pub.Compressed()); pk != st.Publisher {
		return nil, "", nil, fmt.Errorf("%s names publisher key %s, and this wallet gives %s for %s: the wallet or the home's context changed. "+
			"A home keeps the context it was made with: set context in %s back to it", statePath(dir), st.Publisher, pk, contextName(cfg.Context), configPath(dir))
	}
	return w, cfg.Context, &st, nil
}

// identityWallet is the embedded identity, opened without its pool.
type identityWallet struct {
	*bwallet.Embedded
	pub *ec.PublicKey
}

func (i *identityWallet) PubKey() *ec.PublicKey { return i.pub }

// readIdentity reads the key file under wallet/ (identity.json, as
// bwallet writes it) and nothing else.
func readIdentity(dir string) (*identityWallet, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "identity.json"))
	if err != nil {
		return nil, err
	}
	var id struct {
		WIF string `json:"wif"`
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("identity.json: %w", err)
	}
	key, err := ec.PrivateKeyFromWif(id.WIF)
	if err != nil {
		return nil, fmt.Errorf("identity.json: %w", err)
	}
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		return nil, err
	}
	return &identityWallet{Embedded: &bwallet.Embedded{ProtoWallet: pw, Originator: Originator}, pub: key.PubKey()}, nil
}

// checkKSKs refuses a malformed ksk list: generations ascending and
// distinct, each a P-384 key with a source.
func checkKSKs(list []*KSKRecord) error {
	for i, r := range list {
		if r == nil {
			return fmt.Errorf("ksk %d: empty", i)
		}
		if r.Generation < 1 || r.Generation > dnskey.MaxGeneration {
			return fmt.Errorf("ksk %d: generation %d, not 1 to %d", i, r.Generation, uint64(dnskey.MaxGeneration))
		}
		if i > 0 && r.Generation <= list[i-1].Generation {
			return fmt.Errorf("ksk %d: generation %d after %d: not ascending and distinct", i, r.Generation, list[i-1].Generation)
		}
		pub, err := base64.StdEncoding.DecodeString(r.Public)
		if err == nil {
			_, err = dnskey.NewDNSKEY(".", 0, dnskey.KSK, pub)
		}
		if err != nil {
			return fmt.Errorf("ksk %d: public: %w", i, err)
		}
		if b, err := hex.DecodeString(r.Source); err != nil || len(b) != 33 {
			return fmt.Errorf("ksk %d: source is not a compressed public key", i)
		}
	}
	return nil
}
