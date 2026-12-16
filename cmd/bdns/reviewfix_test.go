package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"
)

// wireHome is a rig whose home is on a wire wallet, with the init
// arguments that made it.
func wireHome(t *testing.T, context string) (*rig, string, []string) {
	t.Helper()
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	base := []string{"init", "-network", "regtest", "-chain", "asset:" + r.url, "-settle", "arcade:" + r.url + "/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL}
	args := base[:len(base):len(base)]
	if context != "" {
		args = append(args, "-context", context)
	}
	if out, errw, code := r.run(args...); code != 0 {
		t.Fatalf("init: %d %s%s", code, out, errw)
	}
	return r, srv.URL, base
}

// A chain that names the home's own wallet as its guard, as a release
// before the refusal let it, is still written, and its guard is changed
// for another; the own wallet is refused only as a new guard.
func TestAnOwnWalletGuardStillSignsAndIsChanged(t *testing.T) {
	r, wallet, _ := wireHome(t, "example.com")
	r.fund()
	r.ok("create")
	testOwnGuard = true
	t.Cleanup(func() { testOwnGuard = false })
	r.ok("guard", "set", wallet)
	testOwnGuard = false

	// A protected change, signed by the guard there is.
	if out := r.ok("set", "-guard", wallet, "@", "300", "CAA", `0 issue "ca.example.org"`); !strings.Contains(out, "token") {
		t.Fatalf("a protected change under the own wallet as guard: %s", out)
	}
	// Named anew it is refused, whoever signs for the change.
	file := filepath.Join(t.TempDir(), "guard.key")
	gm := regexp.MustCompile(`guard (0[23][0-9a-f]{64})`).FindStringSubmatch(r.ok("guard", "new", file))
	if gm == nil {
		t.Fatal("guard new printed no key")
	}
	if got := r.exits(exitUsage, "guard", "set", "-guard", wallet, wallet); !strings.Contains(got, "own wallet") {
		t.Fatalf("the own wallet as a new guard: %s", got)
	}
	// The way out: a guard of its own, signed for by the old one.
	r.ok("guard", "set", "-guard", wallet, file)
	var shown struct{ Guard string }
	if err := json.Unmarshal([]byte(r.ok("show", "-json")), &shown); err != nil || shown.Guard != gm[1] {
		t.Fatalf("show names guard %q, want %s (%v)", shown.Guard, gm[1], err)
	}
}

// A home that holds nothing takes another context with init -repin; one
// that holds coin keeps the context it was made with.
func TestRepinOnlyAHomeThatHoldsNothing(t *testing.T) {
	r, _, base := wireHome(t, "wrong.example")
	first := r.ok("fund", "-no-split")
	// Kept by the first command: another context is refused, and says how.
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	moved := strings.Replace(string(raw), `"context": "wrong.example"`, `"context": "right.example"`, 1)
	if err := os.WriteFile(configPath(r.home), []byte(moved), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "init -context NAME -repin") {
		t.Fatalf("a changed context: %d %s", code, errw)
	}
	if err := os.WriteFile(configPath(r.home), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	args := func(more ...string) []string { return append(base[:len(base):len(base)], more...) }
	if _, errw, code := r.run(args("-repin")...); code != exitUsage || !strings.Contains(errw, "-repin takes -context") {
		t.Fatalf("-repin with no -context: %d %s", code, errw)
	}
	if _, errw, code := r.run(args("-context", "a/b", "-repin")...); code != exitUsage || !strings.Contains(errw, "no /") {
		t.Fatalf("-repin to a context with a slash: %d %s", code, errw)
	}
	if out, errw, code := r.run(args("-context", "right.example", "-repin")...); code != 0 || !strings.Contains(out, "now context right.example") {
		t.Fatalf("-repin: %d %s%s", code, out, errw)
	}
	second := r.ok("fund", "-no-split")
	var st State
	if raw, err := os.ReadFile(statePath(r.home)); err != nil || json.Unmarshal(raw, &st) != nil || st.Context != "right.example" {
		t.Fatalf("state.json after -repin: %+v, %v", st, err)
	}
	addr := regexp.MustCompile(`fund address (\S+)`)
	if a, b := addr.FindStringSubmatch(first), addr.FindStringSubmatch(second); a == nil || b == nil || a[1] == b[1] {
		t.Fatalf("the fund address did not follow the context:\n%s\n%s", first, second)
	}
	// With coin under its key the home keeps its context.
	r.fund()
	if _, errw, code := r.run(args("-context", "wrong.example", "-repin")...); code != exitUsage || !strings.Contains(errw, "keeps its context") {
		t.Fatalf("-repin with coin: %d %s", code, errw)
	}
	r.ok("create")
}

// A home made with a "/" in its context before a context was one name
// keeps opening, on the key it was made with; a new home is given none.
func TestAHomeMadeWithASlashKeepsItsKey(t *testing.T) {
	r, _, _ := wireHome(t, "example.com")
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	slash := strings.Replace(string(raw), `"context": "example.com"`, `"context": "example.com/www"`, 1)
	if err := os.WriteFile(configPath(r.home), []byte(slash), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nothing on record and no coin: a new home, refused.
	if _, errw, code := r.run("pool"); code != exitUsage || !strings.Contains(errw, "no /") {
		t.Fatalf("a new home with a slash: %d %s", code, errw)
	}
	// As the release that took a "/" left it: the key on record.
	ctx := t.Context()
	cfg, err := loadConfig(r.home)
	if err != nil {
		t.Fatal(err)
	}
	w, signer, _, err := identity(ctx, r.home, cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := publisherKey(ctx, w, "example.com/www")
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(State{Identity: signer.IdentityHex(), Publisher: hex.EncodeToString(key.Compressed())})
	if err := os.WriteFile(statePath(r.home), old, 0o600); err != nil {
		t.Fatal(err)
	}
	// Its state names the key and no context: a mismatch says the context
	// was not recorded, not that the home had none.
	if err := os.WriteFile(configPath(r.home), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "a context this home did not record") || strings.Contains(errw, "(a home with no context)") {
		t.Fatalf("a mismatch in a home that recorded no context: %d %s", code, errw)
	}
	if err := os.WriteFile(configPath(r.home), []byte(slash), 0o600); err != nil {
		t.Fatal(err)
	}
	r.fund()
	if out := r.ok("create"); !strings.Contains(out, "key="+hex.EncodeToString(key.Compressed())) {
		t.Fatalf("create in a home made with a slash:\n%s", out)
	}
}

// A coin paid to another key is left where it is and the next is tried:
// it does not stop every write of a home that also holds coin of its own.
func TestACoinOfAnotherKeyIsPassedOver(t *testing.T) {
	r, _, _ := wireHome(t, "one.example")
	pay := func() {
		t.Helper()
		m := regexp.MustCompile(`fund address ([mn][1-9A-HJ-NP-Za-km-z]{25,34})`).FindStringSubmatch(r.ok("fund", "-no-split"))
		if m == nil {
			t.Fatal("fund printed no address")
		}
		from := r.chain.Height() + 1
		if _, err := r.chain.Generate(2, m[1]); err != nil {
			t.Fatal(err)
		}
		if _, err := r.chain.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
			t.Fatal(err)
		}
		if out := r.ok("fund", "-from", strconv.Itoa(int(from)), "-no-split"); !strings.Contains(out, "2 coinbase output(s) taken") {
			t.Fatalf("fund: %s", out)
		}
	}
	pay()
	// The home as a release that kept no context left it: funded under
	// one context, then given another before its first write.
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath(r.home), []byte(strings.Replace(string(raw), `"context": "one.example"`, `"context": "two.example"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(statePath(r.home)); err != nil {
		t.Fatal(err)
	}
	pay()
	// The older coins, of the first key, are chosen first and passed over.
	out, errw, code := r.run("fund", "-wait", "10s")
	if code != 0 || !strings.Contains(out, "split ") || strings.Count(errw, "another coin is tried") != 2 {
		t.Fatalf("fund with coin of another key in front: %d %s%s", code, out, errw)
	}
	out, errw, code = r.run("create")
	if code != 0 || strings.Count(out, "admitted") != 2 {
		t.Fatalf("create: %d %s%s", code, out, errw)
	}
	// They are in the wallet still, and no intent is left for them.
	pool, err := bwallet.OpenPool(walletDir(r.home), Profile)
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if raw, err := os.ReadFile(statePath(r.home)); err != nil || json.Unmarshal(raw, &st) != nil || len(st.Taken) != 0 {
		t.Fatalf("state.json: %d intents, %v", len(st.Taken), err)
	}
	if n := len(pool.Outputs()); n < 2 {
		t.Fatalf("the wallet holds %d coins: the two of the other key are gone", n)
	}
}

// Domains are unlinkable by default: a new home on a shared wallet takes a
// context of its own, and a second zone in one home takes -linked.
func TestUnlinkableByDefault(t *testing.T) {
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	base := []string{"init", "-network", "regtest", "-chain", "asset:" + r.url, "-settle", "arcade:" + r.url + "/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL}
	other := filepath.Join(t.TempDir(), "other")
	contextOf := func(home string) string {
		t.Helper()
		cfg, err := loadConfig(home)
		if err != nil || !strings.HasPrefix(cfg.Context, "home-") {
			t.Fatalf("a new home on a shared wallet has no random context: %+v %v", cfg, err)
		}
		return cfg.Context
	}
	for _, home := range []string{r.home, other} {
		if out, errw, code := r.runIn(home, base...); code != 0 || !strings.Contains(errw, "made at random") {
			t.Fatalf("init -wallet: %d %s%s", code, out, errw)
		}
	}
	if contextOf(r.home) == contextOf(other) {
		t.Fatal("two new homes on one wallet share a context")
	}
	// Each is paid at an address of its own, not at the address of a home
	// with no context, and fund says how to pay it.
	plain, err := e.Signer().FundAddress(false)
	if err != nil {
		t.Fatal(err)
	}
	addr := regexp.MustCompile(`fund address (\S+)`)
	out, errw, code := r.run("fund", "-no-split")
	out2, _, code2 := r.runIn(other, "fund", "-no-split")
	a, b := addr.FindStringSubmatch(out), addr.FindStringSubmatch(out2)
	if code != 0 || code2 != 0 || a == nil || b == nil || a[1] == b[1] || a[1] == plain || b[1] == plain || !strings.Contains(errw, "pays no other home") {
		t.Fatalf("fund addresses: %s / %s / %s\n%s", out, out2, plain, errw)
	}
	// No context again only with -linked.
	if _, errw, code := r.runIn(other, append(base[:len(base):len(base)], "-context", "", "-repin")...); code != exitUsage || !strings.Contains(errw, "-linked") {
		t.Fatalf("-repin to no context without -linked: %d %s", code, errw)
	}
	if out, errw, code := r.runIn(other, append(base[:len(base):len(base)], "-context", "", "-repin", "-linked")...); code != 0 || !strings.Contains(out, "now a home with no context") {
		t.Fatalf("-repin to no context with -linked: %d %s%s", code, out, errw)
	}

	r.fund()
	r.ok("create", "-domain", "example.com")
	// A second zone in the home is refused before anything is spent.
	for _, args := range [][]string{{"create", "-domain", "example.org"}, {"origin", "add", "-domain", "example.org"}} {
		if _, errw, code := r.run(args...); code != exitUsage || !strings.Contains(errw, "example.com") || !strings.Contains(errw, "-linked") {
			t.Fatalf("%v without -linked: %d %s", args, code, errw)
		}
	}
	if _, errw, _ := r.run("create", "-domain", "example.com"); !strings.Contains(errw, "bdns confirm") {
		t.Fatalf("create again of the home's zone does not point at confirm: %s", errw)
	}
	out, errw, code = r.run("origin", "add", "-linked", "-domain", "example.org")
	if code != 0 || strings.Count(out, "admitted") != 2 || !strings.Contains(errw, "example.org and example.com share publisher key") {
		t.Fatalf("origin add -linked: %d %s%s", code, out, errw)
	}
}

// A home whose config.json was lost keeps the context state.json records:
// init draws no random one, and the home opens on its key.
func TestLostConfigKeepsContext(t *testing.T) {
	r, _, base := wireHome(t, "")
	cfg, err := loadConfig(r.home)
	if err != nil {
		t.Fatal(err)
	}
	r.fund()
	r.ok("create", "-domain", "example.com")
	if err := os.Remove(configPath(r.home)); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run(base...); code != 0 || strings.Contains(errw, "made at random") || !strings.Contains(errw, "as state.json records it") {
		t.Fatalf("init after config.json was lost: %d %s%s", code, out, errw)
	}
	if again, err := loadConfig(r.home); err != nil || again.Context != cfg.Context {
		t.Fatalf("context after init: %+v, want %q (%v)", again, cfg.Context, err)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")

	// Coin with no state.json to name its key is refused, not stranded.
	if err := os.Remove(configPath(r.home)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(statePath(r.home)); err != nil {
		t.Fatal(err)
	}
	if _, errw, code := r.run(base...); code != exitUsage || !strings.Contains(errw, "-context NAME") {
		t.Fatalf("init over coin with no state: %d %s", code, errw)
	}
}

// A home with no context, as made before the default changed, opens on its
// old key without -linked, and init on it again keeps it and repins nothing.
func TestNoContextHomeKeepsOpening(t *testing.T) {
	r, _, base := wireHome(t, "")
	// As init made it before: no context, nothing opened yet.
	cfg, err := loadConfig(r.home)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Context = ""
	if err := saveConfig(r.home, cfg); err != nil {
		t.Fatal(err)
	}
	r.fund()
	r.ok("create", "-domain", "example.com")
	if out, errw, code := r.run(base...); code != 0 || !strings.Contains(out, "kept") || strings.Contains(errw, "random") {
		t.Fatalf("init on a no-context home: %d %s%s", code, out, errw)
	}
	if out, errw, code := r.run(append(base[:len(base):len(base)], "-context", "", "-repin")...); code != 0 || strings.Contains(out, "now") {
		t.Fatalf("-repin to no context on a no-context home: %d %s%s", code, out, errw)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")
}
