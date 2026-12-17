package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/chaincfg"
	"github.com/lightwebinc/bcommon/contextkey"
	"github.com/lightwebinc/bcommon/feepolicy"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/homelock"
	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/zonerec"
)

// A home is one publisher's directory (mode 0700):
//
//	config.json  the chain view, the settlement leg, the header source, the
//	             overlay hosts and the pool's target depths
//	wallet/      the identity and its coin (bcommon's embedded wallet); with
//	             wallet_url the identity is a wallet's on this machine and
//	             only the coin is here
//	state.json   the pool of ready outputs and the chains this home writes
//	objects/     each state's leaves object, by its SHA-256
//	pieces/      the carriers of the latest states' leaves pieces
//	lock         held by the one process that has the home open

// Profile is the wallet's profile: the fund key, counterparty self, and the
// basket its coin is listed under. Changing it strands the coin a wallet
// holds.
var Profile = bwallet.Profile{
	FundProtocol:   wallet.Protocol{SecurityLevel: zonerec.SecurityLevel, Protocol: "bdns fund"},
	FundKeyID:      "fund",
	FundBasket:     "bdns fund",
	Version:        "bdns-1",
	LegacyPoolFile: "bdns-pool.json", // no earlier name: never exists
}

// Originator is the name the wallet is asked under.
const Originator = "bdns"

// defaultLapse is how long an unmined state is believed when the
// configuration names no time.
const defaultLapse = 6 * time.Hour

// Config is a home's config.json; an unknown key is refused.
type Config struct {
	// ArcadeKey is the bearer token of an arcade or ARC leg.
	ArcadeKey string `json:"arcade_key,omitempty"`
	// Chain is the chain view (woc:main, woc:test, asset:URL); empty is
	// woc:<network>.
	Chain string `json:"chain,omitempty"`
	// Context names this home's context: its publisher key is then the
	// wallet's context key bdns/zone/<context> (bcommon contextkey), so
	// two homes on one wallet write under unrelated keys. Empty is the
	// publisher key a home had before contexts. It cannot change once the
	// home has written.
	Context string `json:"context,omitempty"`
	// Fee is the miner fee policy; absent is 100 satoshis per 1,000 bytes.
	Fee *feepolicy.Config `json:"fee,omitempty"`
	// Guard is where the guard key is when -guard names none: a key file
	// or a BRC-100 wallet's URL (guard.go). Empty: -guard names it.
	Guard string `json:"guard,omitempty"`
	// Headers is the header source proofs are checked against; empty is
	// woc:<network>.
	Headers string `json:"headers,omitempty"`
	// Hosts are the overlay hosts every state is submitted to; reads ask
	// the first that answers.
	Hosts []string `json:"hosts"`
	// KSKWallet is where the KSK is made from: a key file or a BRC-100
	// wallet's URL, kept apart from the home (key.go). Empty: bdns key ksk
	// names it with -ksk-wallet.
	KSKWallet string `json:"ksk_wallet,omitempty"`
	// LapseSeconds is how long an unmined state is believed (default 21600).
	LapseSeconds uint64 `json:"lapse_seconds,omitempty"`
	// LockWaitSeconds is how long a command waits for the home while
	// another bdns process holds it (default 60).
	LockWaitSeconds uint64 `json:"lock_wait_seconds,omitempty"`
	// Network is main, test or regtest.
	Network string `json:"network"`
	// Pool is how deep bdns fund builds the pool.
	Pool Depths `json:"pool"`
	// RPCUser and RPCPassFile authenticate an rpc: leg.
	RPCPassFile string `json:"rpc_pass_file,omitempty"`
	RPCUser     string `json:"rpc_user,omitempty"`
	// Settle is the settlement leg (arcade:URL, arc:URL, rpc:URL); empty is
	// the network's public arcade.
	Settle string `json:"settle,omitempty"`
	// Signing is how long the signatures bdns sign makes last (sign.go);
	// absent, the defaults.
	Signing *SigningConfig `json:"signing,omitempty"`
	// WalletURL is a BRC-100 wallet on this machine that holds the
	// identity; empty, the identity is the key file under wallet/.
	WalletURL string `json:"wallet_url,omitempty"`
}

func configPath(dir string) string { return filepath.Join(dir, "config.json") }
func statePath(dir string) string  { return filepath.Join(dir, "state.json") }
func walletDir(dir string) string  { return filepath.Join(dir, "wallet") }

func loadConfig(dir string) (*Config, error) {
	raw, err := os.ReadFile(configPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, usagef("no home at %s: bdns init creates it", dir)
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, usagef("%s: %v", configPath(dir), err)
	}
	if err := c.check(); err != nil {
		return nil, usagef("%s: %v", configPath(dir), err)
	}
	return &c, nil
}

func (c *Config) spec() (chaincfg.Spec, error) {
	s := chaincfg.Spec{Network: c.Network, Chain: c.Chain, Settle: c.Settle, ArcadeKey: c.ArcadeKey, RPCUser: c.RPCUser,
		RPCID: "bdns", Headers: c.Headers, Fee: c.Fee}
	if c.RPCPassFile != "" {
		raw, err := os.ReadFile(c.RPCPassFile)
		if err != nil {
			return s, fmt.Errorf("rpc_pass_file: %w", err)
		}
		s.RPCPass = strings.TrimSpace(string(raw))
	}
	return s, nil
}

func (c *Config) check() error {
	s, err := c.spec()
	if err != nil {
		return err
	}
	if err := s.Check(); err != nil {
		return err
	}
	for _, h := range c.Hosts {
		if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
			return fmt.Errorf("host %q is not an http or https URL", h)
		}
	}
	if c.WalletURL != "" {
		if err := wirewallet.CheckURL(strings.TrimPrefix(c.WalletURL, jsonwallet.Scheme)); err != nil {
			return fmt.Errorf("wallet_url: %w", err)
		}
	}
	if strings.HasPrefix(c.KSKWallet, "http://") || strings.HasPrefix(c.KSKWallet, "https://") || strings.HasPrefix(c.KSKWallet, jsonwallet.Scheme) {
		if err := wirewallet.CheckURL(strings.TrimPrefix(c.KSKWallet, jsonwallet.Scheme)); err != nil {
			return fmt.Errorf("ksk_wallet: %w", err)
		}
	}
	if err := c.Signing.check(); err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	if c.Context != "" {
		if _, err := contextLabel(c.Context); err != nil {
			return fmt.Errorf("context %q: a name of lowercase letters, digits, and . _ - between them, 255 at most (a domain without its last dot): %w", c.Context, err)
		}
	}
	return c.Pool.check()
}

func (c *Config) lapse() time.Duration {
	if c.LapseSeconds == 0 {
		return defaultLapse
	}
	return time.Duration(c.LapseSeconds) * time.Second //nolint:gosec // seconds
}

func writeFile(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a directory's entries durable: a file renamed into it is
// there after a power loss only once the directory itself is synced.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

func saveConfig(dir string, c *Config) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(configPath(dir), append(raw, '\n'))
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, strings.TrimRight(x, "/"))
		}
	}
	return out
}

// errInUse is a home another bdns process holds open.
var errInUse = errors.New("the home is in use by another bdns process; one at a time opens it")

// defaultLockWait is how long a command waits for a home another bdns
// process holds, when config.json names no time.
const defaultLockWait = 60 * time.Second

func (c *Config) lockWait() time.Duration {
	if c.LockWaitSeconds == 0 {
		return defaultLockWait
	}
	return time.Duration(c.LockWaitSeconds) * time.Second //nolint:gosec // seconds
}

// lock takes the home for this process, waiting up to wait for another
// that holds it (bdns keep, between its passes, holds it only to mint and
// save). The pool and the wallet's coin are files written whole, so two
// processes that each hold them in memory would hand out one output twice.
// The lock is bcommon homelock: a flock, which excludes other processes on
// this host, and a lease naming the host that uses the home, which refuses
// another host on a shared or synchronized tree until -take-lease. The
// wait ends with ctx, so a shutdown is not held up by another process.
func (c *cli) lock(ctx context.Context, dir string, wait time.Duration) (func(), error) {
	unlock, err := homelock.Lock(ctx, dir, homelock.Options{Wait: wait, TakeLease: c.takeLease, Override: "-take-lease", HostID: c.hostID})
	switch {
	case errors.Is(err, homelock.ErrInUse):
		return nil, fmt.Errorf("%w (waited %s)", errInUse, wait)
	case errors.Is(err, homelock.ErrLeased):
		return nil, &exitError{code: exitUsage, err: err}
	}
	return unlock, err
}

// Tx is a transaction the home keeps: its bytes, and its proof once mined.
type Tx struct {
	Txid    string `json:"txid"`
	RawHex  string `json:"rawHex"`
	BumpHex string `json:"bumpHex,omitempty"`
	Height  uint32 `json:"height,omitempty"`
}

// tx rebuilds the transaction, with its proof when it has one.
func (t *Tx) tx() (*transaction.Transaction, error) {
	tx, err := funding.Rebuild(t.RawHex, t.BumpHex, "")
	if err != nil {
		return nil, fmt.Errorf("transaction %s in the state: %w", t.Txid, err)
	}
	return tx, nil
}

// State is state.json: the pool's splits and the chains this home writes.
type State struct {
	Identity string `json:"identity"`
	// Publisher is the key every chain of this home is written under
	// (publisherKey). Empty in a home written before it existed: such a
	// home goes on writing under the identity.
	Publisher string `json:"publisher,omitempty"`
	// Context is the context Publisher was made for, kept from the first
	// command that opens the home so that a later change of config.json is
	// refused by name. Empty for a home with no context.
	Context string            `json:"context,omitempty"`
	Splits  []*Split          `json:"splits,omitempty"`
	Chains  map[string]*Chain `json:"chains,omitempty"`
	// Taken are wallet coins a command took and has not yet recorded a
	// signed transaction for (pool.go, reserve).
	Taken []*Intent `json:"taken,omitempty"`
	// Spent are outputs a dropped transaction took that the network shows
	// spent by another: they are handed out to nothing again.
	Spent []SpentElsewhere `json:"spent,omitempty"`
	// Web is this home's host record, a web host's (webhost.go); Records
	// are the attached and host records it writes and renews.
	Web     *HostSpec `json:"web_host,omitempty"`
	Records []*Rec    `json:"records,omitempty"`
	// KSKs are the KSKs made for this home, by generation: their public
	// halves, so that the KSK source can stay offline (key.go).
	KSKs []*KSKRecord `json:"ksk,omitempty"`
	// DNSSEC is the key set the home signs its origins with: which
	// generations the DNSKEY set holds and which of them sign (sign.go).
	// Nil until the first bdns sign.
	DNSSEC *KeySet `json:"dnssec,omitempty"`
	// Bundles are the DNSKEY set signatures the KSK made ahead, one bundle
	// for each domain (bundle.go). Public data.
	Bundles []*Bundle `json:"bundles,omitempty"`
}

// home is an opened home. It holds the directory until close.
type home struct {
	c      *cli
	dir    string
	cfg    *Config
	w      wallet.Interface // signs: the embedded wallet, or one over the wire
	signer *bwallet.Signer
	// fund holds the coin: the identity's fund key, or in a home with a
	// context the context key's, so that two homes on one wallet are paid
	// at, and spend from, unrelated addresses.
	fund *bwallet.Signer
	coin *bwallet.Pool
	// pub signs for the chains: the publisher key, never the identity
	// but in a home written before it existed. pubKey is its public half.
	pub    wallet.Interface
	pubKey *ec.PublicKey
	view   *chaincfg.View
	st     *State
	unlock func()

	fees    *mint.Fees
	tip     uint32
	tipRead bool
	resent  map[string]bool // tokens sent to the settlement leg again in this run
	// past are earlier tokens read in this run, by chain and seq (level.go).
	past map[string]map[uint64]*transaction.Transaction
	// repiece lets a host be sent pieces minted again (confirm -repiece).
	repiece bool
	// aside are wallet coins paid to another key, held out of the wallet
	// for this run so that the next coin is tried (pool.go, setAside).
	aside []bwallet.Output
}

func (h *home) close() { h.unlock() }

// identity opens the home's identity and coin.
func identity(ctx context.Context, dir string, cfg *Config) (wallet.Interface, *bwallet.Signer, *bwallet.Pool, error) {
	mainnet := cfg.Network == "main"
	if cfg.WalletURL == "" {
		e, err := bwallet.Open(walletDir(dir), Profile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("wallet (run bdns init first): %w", err)
		}
		e.Mainnet, e.Originator = mainnet, Originator
		return e, e.Signer(), e.Pool, nil
	}
	w, err := jsonwallet.Open(Originator, cfg.WalletURL, 30*time.Second)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("wallet_url: %w", err)
	}
	id, err := wirewallet.IdentityKeyOf(ctx, w, Originator)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the wallet at %s: %w", cfg.WalletURL, err)
	}
	pool, err := bwallet.OpenPool(walletDir(dir), Profile)
	if err != nil {
		return nil, nil, nil, err
	}
	return w, &bwallet.Signer{Interface: w, Identity: id, Originator: Originator, Mainnet: mainnet, Profile: Profile}, pool, nil
}

// open opens the home for a command. It reaches nothing but a wallet named
// by wallet_url.
func (c *cli) open(ctx context.Context, dir string) (*home, error) {
	cfg, err := loadConfig(dir)
	if err != nil {
		return nil, err
	}
	unlock, err := c.lock(ctx, dir, cfg.lockWait())
	if err != nil {
		return nil, err
	}
	h := &home{c: c, dir: dir, cfg: cfg, unlock: unlock}
	fail := func(err error) (*home, error) {
		unlock()
		return nil, err
	}
	if h.w, h.signer, h.coin, err = identity(ctx, dir, cfg); err != nil {
		return fail(err)
	}
	spec, err := cfg.spec()
	if err != nil {
		return fail(err)
	}
	if h.view, err = chaincfg.Open(spec); err != nil {
		return fail(err)
	}
	h.st = &State{Identity: h.signer.IdentityHex(), Chains: map[string]*Chain{}}
	raw, err := os.ReadFile(statePath(dir))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fail(err)
	default:
		if err := json.Unmarshal(raw, h.st); err != nil {
			return fail(fmt.Errorf("%s: %w", statePath(dir), err))
		}
		if h.st.Identity != h.signer.IdentityHex() {
			return fail(fmt.Errorf("%s belongs to identity %s, not this wallet's %s", statePath(dir), h.st.Identity, h.signer.IdentityHex()))
		}
		if h.st.Chains == nil {
			h.st.Chains = map[string]*Chain{}
		}
	}
	pin := false
	if h.st.Publisher == "" && (len(h.st.Chains) > 0 || len(h.st.Splits) > 0) {
		if cfg.Context != "" {
			return fail(usagef("%s: context is set, and this home already writes its chains under its identity key; a context takes a new home", configPath(dir)))
		}
		// Written before the publisher key: its chains and pool outputs
		// are under the identity, and stay there. Splits are the only
		// record of pool outputs, so a home with neither has nothing under
		// the identity to keep.
		h.pub, h.pubKey, h.fund = h.w, h.signer.Identity, h.signer
		c.notef("this home writes its chains under its identity key %s; a new home writes them under a publisher key that does not name the identity", h.st.Identity)
	} else {
		if h.pub, h.pubKey, err = publisherKey(ctx, h.w, cfg.Context); err != nil {
			return fail(err)
		}
		pk := hex.EncodeToString(h.pubKey.Compressed())
		if h.st.Publisher != "" && h.st.Publisher != pk {
			// A home pinned before the context was recorded names its key
			// alone: it is "no context" only if that key is the one a
			// wallet gives a home with none.
			was := contextName(h.st.Context)
			if h.st.Context == "" {
				if _, k, err := publisherKey(ctx, h.w, ""); err != nil || hex.EncodeToString(k.Compressed()) != h.st.Publisher {
					was = "a context this home did not record"
				}
			}
			return fail(fmt.Errorf("%s names publisher key %s (%s), and this wallet gives %s for %s: the wallet or the home's context changed. "+
				"A home keeps the context it was made with: set context in %s back to it. A home with no chain and no coin takes another context with bdns init -context NAME -repin",
				statePath(dir), h.st.Publisher, was, pk, contextName(cfg.Context), configPath(dir)))
		}
		pin = h.st.Publisher == ""
		if strings.Contains(cfg.Context, "/") {
			// One name is the rule for a new home. A home made with a "/"
			// before the rule, with a key on record or coin under it,
			// keeps opening: its coin and chains are under that key.
			if pin && len(h.coin.Outputs()) == 0 {
				return fail(usagef("%s: context %q: %v", configPath(dir), cfg.Context, errOneName))
			}
			c.notef("context %s has a /, which a new home does not take; this home keeps the key it was made with", cfg.Context)
		}
		h.st.Publisher, h.st.Context = pk, cfg.Context
		h.fund = h.signer
		if cfg.Context != "" {
			h.fund = &bwallet.Signer{Interface: h.pub, Identity: h.pubKey, Originator: Originator, Mainnet: h.signer.Mainnet, Profile: Profile}
		}
	}
	if err := h.reconcile(); err != nil {
		return fail(err)
	}
	// The key is kept from the first command that opens the home, not the
	// first that writes: the home is paid at this key's address before it
	// writes anything, and a context changed in between would leave that
	// coin under a key the home no longer signs with.
	if pin {
		if err := h.save(); err != nil {
			return fail(err)
		}
	}
	return h, nil
}

// save writes state.json. Everything a command signs is saved before it
// is sent.
func (h *home) save() error {
	raw, err := json.MarshalIndent(h.st, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(statePath(h.dir), append(raw, '\n')); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	return nil
}

// genesis is the publisher key as a record names it.
func (h *home) genesis() []byte { return h.pubKey.Compressed() }

// publisherProtocol, publisherKeyID and publisherMessage name the HMAC the
// publisher key of a home with no context is made from. They are older
// than bcommon's context keys and stay as they are: a home made under them
// keeps its key.
var publisherProtocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "bdns publisher"}

const (
	publisherKeyID   = "1"
	publisherMessage = "bdns publisher key v1"
)

// contextLabel is the context key label of a home's context.
// A context is exactly one segment of the label: a name with a "/" would
// be a label of more segments, and the label of a home is frozen as
// bdns/zone/<context>.
//
// The label itself takes a "/": a home made with one before that rule
// keeps its key (open), and no new home is given one (open, init).
func contextLabel(name string) (string, error) {
	return contextkey.Label("bdns", "zone", name)
}

var errOneName = errors.New("a context is one name, with no /")

// pinnedContext is the context state.json records for a home with no
// config.json, when it records a key or holds anything. Coin in wallet/
// with no state to name its key is refused: a context drawn at random
// would not spend it.
func pinnedContext(dir string) (string, bool, error) {
	raw, err := os.ReadFile(statePath(dir))
	if err == nil {
		var st State
		if err := json.Unmarshal(raw, &st); err != nil {
			return "", false, fmt.Errorf("%s: %w", statePath(dir), err)
		}
		if st.Publisher != "" || len(st.Chains) > 0 || len(st.Splits) > 0 {
			return st.Context, true, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	if _, err := os.Stat(walletDir(dir)); err != nil {
		return "", false, nil
	}
	pool, err := bwallet.OpenPool(walletDir(dir), Profile)
	if err != nil {
		return "", false, err
	}
	if len(pool.Outputs()) > 0 {
		return "", false, usagef("%s holds coin and no state.json names this home's context: pass -context NAME as the home was made, or -linked for a home with no context", walletDir(dir))
	}
	return "", false, nil
}

// randomContext is the context of a new home on a shared wallet that names
// none: ten random bytes, so that its key is unrelated to any other home's.
func randomContext(rnd io.Reader) (string, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	var b [10]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return "", err
	}
	return "home-" + hex.EncodeToString(b[:]), nil
}

// repin gives a home that holds nothing another context: no chain, no
// pool output, no record and no coin, so nothing is under the key it
// drops. Its state forgets the key, and the next command keeps the new
// one. Coin paid to the old key's address and never taken in with bdns
// fund is not known to the home: the old context spends it.
func repin(dir string, cfg *Config, name string) error {
	if strings.Contains(name, "/") {
		return usagef("context %q: %v", name, errOneName)
	}
	st := &State{}
	raw, err := os.ReadFile(statePath(dir))
	if err == nil {
		err = json.Unmarshal(raw, st)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", statePath(dir), err)
	}
	pool, err := bwallet.OpenPool(walletDir(dir), Profile)
	if err != nil {
		return err
	}
	if len(st.Chains) > 0 || len(st.Splits) > 0 || len(st.Taken) > 0 || len(st.Records) > 0 || st.Web != nil || len(pool.Outputs()) > 0 {
		return usagef("-repin: this home holds chains, pool outputs, records or coin under its key, and keeps its context (%s)", contextName(cfg.Context))
	}
	next := *cfg
	next.Context = name
	if err := next.check(); err != nil {
		return usagef("%v", err)
	}
	if raw != nil {
		st.Publisher, st.Context = "", ""
		out, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(statePath(dir), append(out, '\n')); err != nil {
			return fmt.Errorf("state: %w", err)
		}
	}
	cfg.Context = name
	return saveConfig(dir, cfg)
}

// contextName says which key a home's publisher key is, for a message.
func contextName(name string) string {
	if name == "" {
		return "a home with no context"
	}
	return "context " + name
}

// publisherKey is the key a home's chains are written under: a private key
// made from an HMAC the wallet computes under its own root, so the wallet
// alone makes it again and nobody without the root can tie it to the
// identity. With a context it is the wallet's context key
// bdns/zone/<context>; with none it is the one key a wallet gives every
// such home. Every lock and signature of a chain is derived from it with
// BRC-42 as the specification says; the identity appears in no chain.
func publisherKey(ctx context.Context, w wallet.Interface, name string) (wallet.Interface, *ec.PublicKey, error) {
	var k *contextkey.Key
	var err error
	if name == "" {
		k, err = contextkey.From(ctx, w, Originator, publisherProtocol, publisherKeyID, []byte(publisherMessage))
	} else {
		var label string
		if label, err = contextLabel(name); err == nil {
			k, err = contextkey.Derive(ctx, w, Originator, label)
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("the publisher key: %w", err)
	}
	return k.Wallet, k.Public, nil
}

// feePolicy is the fee policy in force, read once.
func (h *home) feePolicy(ctx context.Context) mint.Fees {
	if h.fees == nil {
		f := h.view.Fees(ctx)
		h.fees = &f
	}
	return *h.fees
}

// payFloor is the floor and the dust threshold of a plain payment: a
// withdrawal, or the split that builds the pool. The network's rate asks
// about 20 satoshis of a one-input payment, and a P2PKH change output
// costs about 15 to spend, so change of 20 is worth keeping.
const payFloor = 20

// paymentFees is the fee policy for a transaction that only moves coin:
// the policy in force, with its floor and its dust threshold lowered to
// payFloor where the home's fee block does not set them.
//
// Why: the default policy's floor and dust are 100 satoshis, padding for
// a token's transaction, whose fee coin is sized ahead of signing. A
// payment's fee is measured on the signed transaction, so the padding is
// only cost: a one-coin withdrawal paid 100 satoshis where the rate asks
// about 20, and change under 100 went to the miner. A floor or dust the
// operator wrote in the fee block is the operator's, and stands.
func (h *home) paymentFees(ctx context.Context) mint.Fees {
	f := h.feePolicy(ctx)
	set := h.cfg.Fee
	if (set == nil || set.Floor == nil) && f.Floor > payFloor {
		f.Floor = payFloor
	}
	if set == nil || set.Dust == nil {
		if d := f.Dust; d == 0 || d > payFloor {
			f.Dust = payFloor
		}
	}
	return f
}

// height is the chain's height, which says when coinbase coin (a regtest
// chain's only) may be spent. A chain that does not answer reads as height
// 0: coinbase is then not spendable.
func (h *home) height(ctx context.Context) uint32 {
	if !h.tipRead {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if tip, err := h.view.Tip.CurrentHeight(ctx); err == nil {
			h.tip = tip
		}
		h.tipRead = true
	}
	return h.tip
}

// chainIDs are the identifiers of the chains held of one kind, sorted.
func (h *home) chainIDs(kind zonerec.Chain) []string {
	var out []string
	for id, c := range h.st.Chains {
		if c.Kind == string(kind) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// parseID reads an identifier: 64 hexadecimal digits.
func parseID(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(strings.ToLower(s))
	if err != nil || len(b) != 32 {
		return [32]byte{}, false
	}
	return [32]byte(b), true
}

// resolve reads a chain named on the command line: its identifier, or the
// domain this home keeps for it. Empty is the one chain of kind held.
func (h *home) resolve(name string, kind zonerec.Chain) (string, *Chain, error) {
	what := "record set"
	if kind == zonerec.ChainOrigin {
		what = "origin"
	}
	if name == "" {
		ids := h.chainIDs(kind)
		if len(ids) != 1 {
			return "", nil, usagef("this home holds %d %ss: name one", len(ids), what)
		}
		return ids[0], h.st.Chains[ids[0]], nil
	}
	if id, ok := parseID(name); ok {
		k := hex.EncodeToString(id[:])
		if c := h.st.Chains[k]; c != nil && c.Kind == string(kind) {
			return k, c, nil
		}
		return "", nil, usagef("this home holds no %s %s", what, k)
	}
	want := strings.TrimSuffix(strings.ToLower(name), ".")
	var found []string
	for _, id := range h.chainIDs(kind) {
		if h.st.Chains[id].Domain == want {
			found = append(found, id)
		}
	}
	if len(found) != 1 {
		return "", nil, usagef("%d %ss of this home are kept under %q: use the identifier", len(found), what, name)
	}
	return found[0], h.st.Chains[found[0]], nil
}

const initSynopsis = `init -hosts URLS [-network main|test|regtest] [flags]

Create the home: the identity's wallet and config.json. An existing wallet
is kept; an existing config.json is not overwritten. Back up the home: the
wallet is the identity, and the key every chain is signed under is derived
from it.`

func (c *cli) cmdInit(ctx context.Context, args []string) error {
	fs := c.flagSet("init", initSynopsis)
	network := fs.String("network", "main", "main, test, or regtest (a chain you run)")
	chain := fs.String("chain", "", "the chain view: woc:main, woc:test or asset:URL (default woc:<network>)")
	settle := fs.String("settle", "", "the settlement leg: arcade:main, arcade:test, arcade:URL, arc:URL, rpc:URL or tcp:host:port (default the network's public arcade)")
	hdr := fs.String("headers", "", "the header source proofs are checked against (default woc:<network>)")
	hosts := fs.String("hosts", "", "overlay hosts, comma separated")
	walletURL := fs.String("wallet", "", "a BRC-100 wallet on this machine that holds the identity: a wallet wire URL, or json+http://127.0.0.1:3321 for a desktop wallet application (default: a key file in the home)")
	repinFlag := fs.Bool("repin", false, "with -context, in a home that exists: take that context (or none, with -context \"\") instead of the one it was made with; only a home with no chain, pool output, record or coin")
	contextFlag := fs.String("context", "", "this home's context, such as the zone's domain: the publisher key is then the wallet's key for it and no other home's (default with -wallet: a context made at random)")
	linked := fs.Bool("linked", false, "with -wallet and no -context: write under the one key the wallet gives every home with no context, so that this home's domains can be grouped with those of every other such home")
	rest, err := fs.parse(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usagef("init takes flags only")
	}
	dir := *fs.home
	// A new home names its overlay hosts; one that has a config.json keeps it.
	if _, err := os.Stat(configPath(dir)); err != nil && len(splitList(*hosts)) == 0 {
		return usagef("init needs -hosts: the overlay hosts every state is submitted to")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// A directory that was there keeps its mode through MkdirAll.
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	unlock, err := c.lock(ctx, dir, defaultLockWait)
	if err != nil {
		return err
	}
	defer unlock()
	cfg := &Config{Network: *network, Chain: *chain, Settle: *settle, Headers: *hdr, Hosts: splitList(*hosts), WalletURL: *walletURL, Context: strings.ToLower(*contextFlag), Pool: defaultDepths}
	_, statErr := os.Stat(configPath(dir))
	if statErr == nil {
		asked := cfg.Context
		if cfg, err = loadConfig(dir); err != nil {
			return err
		}
		given := false
		fs.Visit(func(f *flag.Flag) { given = given || f.Name == "context" })
		switch {
		case *repinFlag && !given:
			return usagef("-repin takes -context NAME, or -context \"\" -linked for no context")
		case *repinFlag && asked == "" && cfg.Context != "" && cfg.WalletURL != "" && !*linked:
			return usagef("-repin -context \"\" takes -linked: with no context this home writes under the key the wallet gives every home with none, and its domains can be grouped with theirs")
		case *repinFlag && asked != cfg.Context:
			was := contextName(cfg.Context)
			if err := repin(dir, cfg, asked); err != nil {
				return err
			}
			c.printf("context: was %s, now %s", was, contextName(cfg.Context))
		case asked != "" && asked != cfg.Context:
			return usagef("%s exists and is kept: this home is %s, and -context %s was not applied. A home keeps the context it was made with; a context takes a new home, or -repin in a home that holds nothing",
				configPath(dir), contextName(cfg.Context), asked)
		}
	} else if *repinFlag {
		return usagef("-repin is for a home that exists")
	} else if strings.Contains(cfg.Context, "/") {
		return usagef("context %q: %v", cfg.Context, errOneName)
	} else if err := cfg.check(); err != nil {
		return usagef("%v", err)
	} else if cfg.WalletURL != "" && cfg.Context == "" && !*linked {
		// A wallet gives every home with no context one publisher key: two
		// such homes on it could be grouped by anyone. A new home is
		// unlinkable unless asked otherwise. A home whose config.json was
		// lost keeps the context its state.json records.
		pinned, ok, err := pinnedContext(dir)
		switch {
		case err != nil:
			return err
		case ok:
			cfg.Context = pinned
			c.notef("context: %s, as state.json records it", contextName(pinned))
		default:
			if cfg.Context, err = randomContext(c.random); err != nil {
				return err
			}
			c.notef("context %s (made at random: this home's publisher key is unrelated to any other home's; config.json names it, so back it up with the home)", cfg.Context)
		}
	} else if cfg.WalletURL != "" && cfg.Context == "" {
		c.notef("-linked: this home writes under the key the wallet gives every home with no context; its domains can be grouped with those of every such home")
	}
	switch {
	case cfg.WalletURL != "":
		_, signer, _, err := identity(ctx, dir, cfg)
		if err != nil {
			return err
		}
		c.printf("identity %s (the wallet at %s)", signer.IdentityHex(), cfg.WalletURL)
	default:
		if w, err := bwallet.Open(walletDir(dir), Profile); err == nil {
			c.printf("identity %s (exists)", w.Signer().IdentityHex())
		} else {
			w, err := bwallet.Create(walletDir(dir), Profile)
			if err != nil {
				return fmt.Errorf("init: %w", err)
			}
			c.printf("identity %s", w.Signer().IdentityHex())
		}
	}
	if statErr == nil {
		c.printf("config %s (exists, kept)", configPath(dir))
		return nil
	}
	if err := saveConfig(dir, cfg); err != nil {
		return err
	}
	c.printf("config %s", configPath(dir))
	return nil
}
