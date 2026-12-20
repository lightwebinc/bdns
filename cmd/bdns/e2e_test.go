package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/contextkey"
	"github.com/lightwebinc/bcommon/testchain"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/zonerec"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// rig is a chain that checks scripts, an overlay host that runs bdns's
// module, and a home the command is run against in this process.
type rig struct {
	t      *testing.T
	chain  *testchain.Chain
	url    string
	eng    *engine
	engURL string
	home   string
	now    time.Time
	// handSerial, when set, is the serial of an origin state built by hand
	// (render_test.go).
	handSerial uint32
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, chain: testchain.New(700), now: time.Unix(1_800_000_000, 0), home: filepath.Join(t.TempDir(), "home")}
	srv := httptest.NewServer(r.chain)
	t.Cleanup(srv.Close)
	r.url = srv.URL
	r.eng = newEngine(t, r.chain, func() time.Time { return r.now })
	esrv := httptest.NewServer(r.eng)
	t.Cleanup(esrv.Close)
	r.engURL = esrv.URL
	return r
}

// run runs one command line against the rig's home: what it printed, what
// it noted, and its exit code.
func (r *rig) run(args ...string) (string, string, int) {
	r.t.Helper()
	return r.runIn(r.home, args...)
}

func (r *rig) runIn(home string, args ...string) (string, string, int) {
	r.t.Helper()
	var out, errw bytes.Buffer
	c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
	line := append([]string{args[0], "-home", home}, args[1:]...)
	if args[0] == "origin" || args[0] == "guard" || args[0] == "key" || args[0] == "roll" {
		line = append([]string{args[0], args[1], "-home", home}, args[2:]...)
	}
	code := c.run(context.Background(), line)
	return out.String(), errw.String(), code
}

// ok runs a command that must succeed and returns what it printed.
func (r *rig) ok(args ...string) string {
	r.t.Helper()
	out, errw, code := r.run(args...)
	if code != 0 {
		r.t.Fatalf("bdns %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errw)
	}
	return out
}

// exits runs a command that must end with code and returns everything it
// wrote.
func (r *rig) exits(code int, args ...string) string {
	r.t.Helper()
	out, errw, got := r.run(args...)
	if got != code {
		r.t.Fatalf("bdns %s: exit %d, want %d\n%s%s", strings.Join(args, " "), got, code, out, errw)
	}
	return out + errw
}

func (r *rig) init(home string) {
	r.t.Helper()
	if out, errw, code := r.runIn(home, "init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL); code != 0 {
		r.t.Fatalf("init: %d %s%s", code, out, errw)
	}
}

// fund pays the home's fund address with matured coinbase and builds the
// pool.
func (r *rig) fund() {
	r.t.Helper()
	m := regexp.MustCompile(`fund address ([mn][1-9A-HJ-NP-Za-km-z]{25,34})`).FindStringSubmatch(r.ok("fund", "-no-split"))
	if m == nil {
		r.t.Fatal("fund printed no address")
	}
	if _, err := r.chain.Generate(2, m[1]); err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.chain.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
		r.t.Fatal(err)
	}
	out := r.ok("fund", "-from", "700", "-wait", "10s")
	if !strings.Contains(out, "2 coinbase output(s) taken") || !strings.Contains(out, "split ") {
		r.t.Fatalf("fund: %s", out)
	}
}

type poolView struct {
	RecordSets      depth `json:"record_sets"`
	Origins         depth `json:"origins"`
	LeavesRecordSet depth `json:"leaves_record_set"`
	LeavesOrigin    depth `json:"leaves_origin"`
	Fees            depth `json:"fees"`
}

func (r *rig) pool() poolView {
	r.t.Helper()
	var v poolView
	if err := json.Unmarshal([]byte(r.ok("pool", "-json")), &v); err != nil {
		r.t.Fatal(err)
	}
	return v
}

var hex64 = regexp.MustCompile(`[0-9a-f]{64}`)

// normal replaces each identifier and txid by a name in the order they
// first appear, so a golden file does not depend on the test's keys.
func normal(s string) string {
	names := map[string]string{}
	return hex64.ReplaceAllStringFunc(s, func(x string) string {
		if names[x] == "" {
			names[x] = fmt.Sprintf("<id%d>", len(names)+1)
		}
		return names[x]
	})
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("%s differs (run go test ./cmd/bdns -update after a deliberate change)\ngot:\n%s\nwant:\n%s", name, got, want)
	}
}

// The commands end to end against a chain that checks scripts and a host
// that applies the admission rules: a home made and funded, a zone
// created, records set, read back, proven, deleted and imported, a state
// refused before it is signed, a state that waits for a block, and two
// origins over one record set.
func TestCommands(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	if out := r.ok("init"); !strings.Contains(out, "(exists)") || !strings.Contains(out, "kept") {
		t.Fatalf("a second init: %s", out)
	}
	if st, err := os.Stat(r.home); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("home: %v %v", st, err)
	}

	// An empty pool fails fast: no funding is made inline, and the depths
	// are printed.
	out := r.exits(exitPool, "create", "-domain", "example.com")
	if !strings.Contains(out, "too shallow") || !strings.Contains(out, "record set chain outputs   0 ready") || r.chain.Sent != 0 {
		t.Fatalf("create on an empty pool: %s (sent %d)", out, r.chain.Sent)
	}

	r.fund()
	p := r.pool()
	if p.RecordSets.Ready != 1 || p.Origins.Ready != 2 || p.LeavesRecordSet.Ready != 16 || p.LeavesOrigin.Ready != 16 || p.Fees.Ready < 8 || p.Fees.Pending != 0 {
		t.Fatalf("pool after fund: %+v", p)
	}
	// A pool that is deep enough is left alone.
	sent := r.chain.Sent
	if out := r.ok("fund"); strings.Contains(out, "split ") || r.chain.Sent != sent {
		t.Fatalf("a second fund built something: %s", out)
	}

	out = r.ok("create", "-domain", "example.com")
	m := regexp.MustCompile(`record set ([0-9a-f]{64})\ntopic      (tm_bdns_[a-z]{28})\norigin     ([0-9a-f]{64})\ntopic      (tm_bdns_[a-z]{28})\n` +
		`txt        _bdns\.example\.com\. TXT "v=bdns1 zone=([a-z]{28}) key=(0[23][0-9a-f]{64})"\n`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("create printed:\n%s", out)
	}
	set, origin := m[1], m[3]
	if m[4] != "tm_bdns_"+m[5] || strings.Count(out, "admitted") != 2 {
		t.Fatalf("create printed:\n%s", out)
	}
	if p := r.pool(); p.RecordSets.Ready != 0 || p.Origins.Ready != 1 || p.LeavesRecordSet.Ready != 15 || p.LeavesOrigin.Ready != 15 {
		t.Fatalf("pool after create: %+v", p)
	}

	// Records, in zone file form. Each state is built on a mined one: the
	// chain mines what it is sent, and the next command takes the proof.
	r.ok("set", "www", "300", "A", "192.0.2.1", "192.0.2.2")
	r.ok("set", "@", "3600", "MX", "10 mail", "20 backup.example.net.")
	r.ok("set", "@", "300", "TXT", `"v=spf1 -all"`)
	r.ok("set", "mail", "300", "AAAA", "2001:db8::25")
	r.ok("set", "-origin", "example.com", "api", "60", "A", "192.0.2.9")
	if out := r.ok("set", "www", "300", "A", "192.0.2.2", "192.0.2.1"); !strings.Contains(out, "no change") {
		t.Fatalf("the same record set again: %s", out)
	}

	out = r.ok("show")
	for _, want := range []string{"zone     " + set, "chain    record-set", "seq      4", "mined    yes", "@ 3600 MX 10 mail\n", "@ 3600 MX 20 backup.example.net.\n",
		`@ 300 TXT "v=spf1 -all"`, "mail 300 AAAA 2001:db8::25\n", "www 300 A 192.0.2.1\n", "www 300 A 192.0.2.2\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show lacks %q:\n%s", want, out)
		}
	}
	var shown struct {
		Seq    uint64
		Mined  bool
		Base   string
		Serial uint32
		Leaves []leafView
	}
	if err := json.Unmarshal([]byte(r.ok("show", "-origin", "example.com", "-json")), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.Seq != 1 || shown.Base != set || shown.Serial != 2 || len(shown.Leaves) != 1 || shown.Leaves[0].Name != "api" || shown.Leaves[0].Records[0] != "192.0.2.9" {
		t.Fatalf("show -origin: %+v", shown)
	}

	out = r.ok("log")
	if strings.Count(out, "\nseq ") != 4 || !strings.HasPrefix(out, "seq 0 ") || !strings.Contains(out, "  + www 300 A 192.0.2.1\n") || !strings.Contains(out, "+1 -0 ~0") {
		t.Fatalf("log:\n%s", out)
	}

	// A change and a removal, for the stream.
	r.ok("set", "www", "600", "A", "192.0.2.1")
	r.ok("delete", "mail", "AAAA")
	if out := r.exits(exitFailed, "delete", "mail"); !strings.Contains(out, "nothing to delete") {
		t.Fatalf("deleting what is not there: %s", out)
	}
	follow := r.ok("follow", "-once")
	golden(t, "follow.golden", normal(follow))
	lines := strings.Split(strings.TrimSpace(follow), "\n")
	if len(lines) != 7 {
		t.Fatalf("follow printed %d lines", len(lines))
	}
	if tail := r.ok("follow", "-once", "-from", "5"); tail != strings.Join(lines[5:], "\n")+"\n" {
		t.Fatalf("follow -from 5:\n%s", tail)
	}

	// Proofs, verified here; a kept proof verifies against a kept state.
	if out := r.ok("prove", "www", "A"); !strings.Contains(out, "present  www A\n  www 600 A 192.0.2.1\n") || !strings.Contains(out, "verified against root") || !strings.Contains(out, "leaves   read here: every check passes") {
		t.Fatalf("prove www A:\n%s", out)
	}
	if out := r.ok("prove", "www"); !strings.Contains(out, "present  www\n") {
		t.Fatalf("prove www:\n%s", out)
	}
	dir := t.TempDir()
	proof, state := filepath.Join(dir, "proof"), filepath.Join(dir, "state")
	if out := r.ok("prove", "-out", proof, "-state-out", state, "nowhere", "A"); !strings.Contains(out, "absent   nowhere A") {
		t.Fatalf("prove nowhere A:\n%s", out)
	}
	if out := r.ok("prove", "-verify", proof, "-state", state); !strings.Contains(out, "absent   nowhere A") {
		t.Fatalf("prove -verify:\n%s", out)
	}
	// The same proof against another state does not hold.
	other := filepath.Join(dir, "other")
	r.ok("prove", "-origin", origin, "-state-out", other, "api", "A")
	if out := r.exits(exitVerify, "prove", "-verify", proof, "-state", other); !strings.Contains(out, "does not hold") {
		t.Fatalf("a proof against another state: %s", out)
	}

	// A state a static check refuses is never signed: nothing is taken
	// from the pool, nothing is recorded and nothing is sent.
	before, _ := os.ReadFile(statePath(r.home))
	sent, admitted := r.chain.Sent, r.eng.admitted
	if out := r.exits(exitCheck, "set", "@", "300", "CNAME", "www"); !strings.Contains(out, "check C4 (cname)") || !strings.Contains(out, "nothing was signed") {
		t.Fatalf("a CNAME at the apex: %s", out)
	}
	if out := r.exits(exitCheck, "set", "www", "300", "SOA", "ns hostmaster 1 7200 900 1209600 300"); !strings.Contains(out, "check C3 (renderer-type)") {
		t.Fatalf("an SOA: %s", out)
	}
	if after, _ := os.ReadFile(statePath(r.home)); !bytes.Equal(before, after) || r.chain.Sent != sent || r.eng.admitted != admitted {
		t.Fatal("a refused state left a trace")
	}

	// A master file for the domain, into one state.
	zone := filepath.Join(dir, "example.com.zone")
	if err := os.WriteFile(zone, []byte(`$TTL 300
@   IN SOA ns1 hostmaster 1 7200 900 1209600 300
@   IN NS  ns1
@   IN NS  ns2.example.net.
ns1 IN A   192.0.2.53
www IN A   192.0.2.1
www.example.com. 300 IN AAAA 2001:db8::1
ftp IN CNAME www.example.com.
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := r.exits(0, "import", zone); !strings.Contains(out, "left out 1 SOA record(s)") || !strings.Contains(out, "5 record set(s) read") {
		t.Fatalf("import: %s", out)
	}
	out = r.ok("show")
	for _, want := range []string{"@ 300 NS ns1\n", "@ 300 NS ns2.example.net.\n", "ftp 300 CNAME www\n", "www 300 AAAA 2001:db8::1\n", "ns1 300 A 192.0.2.53\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("show after import lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "MX") || strings.Contains(out, "SOA") {
		t.Fatalf("import kept what it replaces:\n%s", out)
	}

	// A state that has no block yet is answered at once, and the next
	// state waits for it: the command says so and does not wait.
	r.chain.SetHold(true)
	r.ok("set", "a", "60", "A", "192.0.2.10")
	if out := r.ok("show"); !strings.Contains(out, "mined    no: believed until") || !strings.Contains(out, "a 60 A 192.0.2.10\n") {
		t.Fatalf("an unmined state:\n%s", out)
	}
	if out := r.exits(exitUnmined, "set", "b", "60", "A", "192.0.2.11"); !strings.Contains(out, "not mined yet") {
		t.Fatalf("a state on an unmined one: %s", out)
	}
	if out := r.exits(exitUnmined, "confirm"); !strings.Contains(out, "not mined yet") {
		t.Fatalf("confirm before the block: %s", out)
	}
	r.chain.Mine()
	r.chain.SetHold(false)
	if out := r.ok("confirm"); !strings.Contains(out, "mined at height") || !strings.Contains(out, "(mined)") {
		t.Fatalf("confirm after the block: %s", out)
	}
	r.ok("set", "b", "60", "A", "192.0.2.11")

	// A second origin over the record set, and a leaf scoped to each.
	out = r.ok("origin", "add", "-linked", "-domain", "example.org")
	m = regexp.MustCompile(`origin     ([0-9a-f]{64})\n`).FindStringSubmatch(out)
	if m == nil || !strings.Contains(out, `txt        _bdns.example.org. TXT "v=bdns1 zone=`) {
		t.Fatalf("origin add printed:\n%s", out)
	}
	second := m[1]
	r.ok("set", "-scope", "example.com", "shop", "60", "A", "192.0.2.80")
	r.ok("set", "-scope", second, "shop", "60", "A", "192.0.2.81")
	r.ok("set", "-origin", "example.org", "own", "60", "TXT", `"second"`)
	out = r.ok("show", "-zone", set)
	if !strings.Contains(out, "shop 60 A 192.0.2.80 ; scope "+origin+"\n") || !strings.Contains(out, "shop 60 A 192.0.2.81 ; scope "+second+"\n") {
		t.Fatalf("scoped leaves:\n%s", out)
	}
	if strings.Count(out, "accepts  ") != 1 || len(regexp.MustCompile(`accepts  [0-9a-f]{64} [0-9a-f]{64}\n`).FindString(out)) == 0 {
		t.Fatalf("the record set lists two commitments:\n%s", out)
	}
	if out := r.ok("prove", "-scope", second, "shop", "A"); !strings.Contains(out, "192.0.2.81") {
		t.Fatalf("prove a scoped leaf:\n%s", out)
	}
	// -scope takes the domain the home keeps, as set does.
	if out := r.ok("prove", "-scope", "example.com", "shop", "A"); !strings.Contains(out, "192.0.2.80") || strings.Contains(out, "192.0.2.81") {
		t.Fatalf("prove a leaf scoped by domain:\n%s", out)
	}
	if out := r.exits(exitUsage, "prove", "-scope", "example.net", "shop", "A"); !strings.Contains(out, `kept under "example.net"`) {
		t.Fatalf("prove -scope of a domain the home does not keep:\n%s", out)
	}
	if out := r.ok("prove", "shop", "A"); !strings.Contains(out, "absent   shop A") {
		t.Fatalf("the unscoped leaf is absent:\n%s", out)
	}
	if out := r.ok("show", "-origin", second); !strings.Contains(out, `own 60 TXT "second"`) || !strings.Contains(out, "base     "+set) {
		t.Fatalf("the second origin:\n%s", out)
	}

	// The origin chain outputs are spent: a third origin fails fast.
	if out := r.exits(exitPool, "origin", "add", "-linked", "-domain", "example.net"); !strings.Contains(out, "origin chain outputs       0 ready") {
		t.Fatalf("a third origin: %s", out)
	}

	// A host that is down is reported, and the state is kept and sent again.
	r.eng.mu.Lock()
	r.eng.down = true
	r.eng.mu.Unlock()
	if out := r.exits(exitHosts, "set", "c", "60", "A", "192.0.2.12"); !strings.Contains(out, "host "+r.engURL) || !strings.Contains(out, "bdns confirm sends it again") {
		t.Fatalf("a host that is down: %s", out)
	}
	r.eng.mu.Lock()
	r.eng.down = false
	r.eng.mu.Unlock()
	if out := r.ok("confirm", "-zone", set); !strings.Contains(out, "admitted (mined)") {
		t.Fatalf("confirm to a host that is back: %s", out)
	}
	if out := r.ok("show"); !strings.Contains(out, "c 60 A 192.0.2.12\n") {
		t.Fatalf("after the host is back:\n%s", out)
	}
}

// A wallet on this machine holds the identity: init names it, and the
// coin stays in the home.
func TestWireWallet(t *testing.T) {
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	// -linked: the one key a wallet gives every home with no context.
	out, errw, code := r.runIn(r.home, "init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL, "-linked")
	if code != 0 || !strings.Contains(out, "identity "+e.Signer().IdentityHex()) || strings.Contains(out, "context ") || !strings.Contains(errw, "can be grouped") {
		t.Fatalf("init -wallet -linked: %d %s%s", code, out, errw)
	}
	if _, err := os.Stat(filepath.Join(walletDir(r.home), "identity.json")); err == nil {
		t.Fatal("a key file was made beside a wallet that holds the identity")
	}
	r.fund()
	_, pub, err := publisherKey(context.Background(), e, "")
	if err != nil {
		t.Fatal(err)
	}
	// The key of a home with no context is the one bdns has made since
	// 0.3.0: this HMAC, taken as a private key.
	res, err := e.CreateHMAC(context.Background(), wallet.CreateHMACArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID:   wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: "bdns publisher"},
			KeyID:        "1",
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeSelf},
		},
		Data: []byte("bdns publisher key v1"),
	}, Originator)
	if err != nil {
		t.Fatal(err)
	}
	if _, was := ec.PrivateKeyFromBytes(res.HMAC[:]); !was.IsEqual(pub) {
		t.Fatal("the publisher key of a home with no context changed: its chains are stranded")
	}
	out = r.ok("create")
	// The chains are under the publisher key the wallet makes, and the
	// identity is named nowhere in them.
	if strings.Count(out, "admitted") != 2 || !strings.Contains(out, "key="+hex.EncodeToString(pub.Compressed())) ||
		strings.Contains(out, e.Signer().IdentityHex()) {
		t.Fatalf("create with a wire wallet:\n%s", out)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")
	if out := r.ok("show"); !strings.Contains(out, "www 300 A 192.0.2.1\n") {
		t.Fatalf("show:\n%s", out)
	}
}

// A home with a context writes under the wallet's key for that context:
// not the identity, not the key of a home with none, and not another
// context's. The context cannot change once the home has written.
func TestContextHome(t *testing.T) {
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	base := []string{"init", "-network", "regtest", "-chain", "asset:" + r.url, "-settle", "arcade:" + r.url + "/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL}
	if _, errw, code := r.runIn(filepath.Join(t.TempDir(), "bad"), append(base[:len(base):len(base)], "-context", "not a label")...); code != exitUsage || !strings.Contains(errw, "context") {
		t.Fatalf("a bad context: %d %s", code, errw)
	}
	// A context is one name: a "/" would make a label of more segments.
	if _, errw, code := r.runIn(filepath.Join(t.TempDir(), "slash"), append(base[:len(base):len(base)], "-context", "a/b")...); code != exitUsage || !strings.Contains(errw, "no /") {
		t.Fatalf("a context with a slash: %d %s", code, errw)
	}
	if out, errw, code := r.runIn(r.home, append(base[:len(base):len(base)], "-context", "Example.COM")...); code != 0 {
		t.Fatalf("init -context: %d %s%s", code, out, errw)
	}
	ctx := context.Background()
	want, err := contextkey.Derive(ctx, e, Originator, "bdns/zone/example.com")
	if err != nil {
		t.Fatal(err)
	}
	_, none, err := publisherKey(ctx, e, "")
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := publisherKey(ctx, e, "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if want.Public.IsEqual(none) || want.Public.IsEqual(other) || want.Hex() == e.Signer().IdentityHex() {
		t.Fatal("two contexts share a key")
	}
	// The home is paid at an address of the context's own: not the
	// address a home with no context on this wallet is paid at.
	plain, err := e.Signer().FundAddress(false)
	if err != nil {
		t.Fatal(err)
	}
	own := &bwallet.Signer{Interface: want.Wallet, Identity: want.Public, Originator: Originator, Profile: Profile}
	addr, err := own.FundAddress(false)
	if err != nil {
		t.Fatal(err)
	}
	if out := r.ok("fund", "-no-split"); strings.Contains(out, plain) || !strings.Contains(out, "fund address "+addr) {
		t.Fatalf("a context home is paid at its context key's address %s:\n%s", addr, out)
	}
	// The first command that opened the home kept its key and context.
	var kept State
	if raw, err := os.ReadFile(statePath(r.home)); err != nil || json.Unmarshal(raw, &kept) != nil || kept.Publisher != want.Hex() || kept.Context != "example.com" {
		t.Fatalf("state.json after the first command: %+v, %v", kept, err)
	}
	// init again with another context changes nothing and says so.
	if _, errw, code := r.runIn(r.home, append(base[:len(base):len(base)], "-context", "example.org")...); code != exitUsage || !strings.Contains(errw, "was not applied") {
		t.Fatalf("init -context on a home that exists: %d %s", code, errw)
	}
	if out, errw, code := r.runIn(r.home, append(base[:len(base):len(base)], "-context", "example.com")...); code != 0 {
		t.Fatalf("init with the home's own context: %d %s%s", code, out, errw)
	}
	r.fund()
	// The guard is never the home's own wallet: a state names its guard.
	if _, errw, code := r.run("guard", "set", srv.URL); code != exitUsage || !strings.Contains(errw, "own wallet") {
		t.Fatalf("the home's wallet as its guard: %d %s", code, errw)
	}
	out := r.ok("create")
	if strings.Count(out, "admitted") != 2 || !strings.Contains(out, "key="+want.Hex()) ||
		strings.Contains(out, e.Signer().IdentityHex()) || strings.Contains(out, hex.EncodeToString(none.Compressed())) {
		t.Fatalf("create in a context:\n%s", out)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")
	if out := r.ok("show"); !strings.Contains(out, "www 300 A 192.0.2.1\n") {
		t.Fatalf("show:\n%s", out)
	}

	// The context is part of what the home is.
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"context": "example.com"`) {
		t.Fatalf("config.json: %s", raw)
	}
	if err := os.WriteFile(configPath(r.home), []byte(strings.Replace(string(raw), `"context": "example.com"`, `"context": "example.org"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "context changed") || !strings.Contains(errw, "context example.com") {
		t.Fatalf("a changed context: %d %s%s", code, out, errw)
	}
	// Taken away, the same.
	if err := os.WriteFile(configPath(r.home), []byte(strings.Replace(string(raw), `"context": "example.com",`, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "context changed") {
		t.Fatalf("a context taken away: %d %s%s", code, out, errw)
	}
	// A context named by hand with a slash is another key: refused.
	if err := os.WriteFile(configPath(r.home), []byte(strings.Replace(string(raw), `"context": "example.com"`, `"context": "example.com/www"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "context changed") {
		t.Fatalf("a context with a slash in config.json: %d %s%s", code, out, errw)
	}
	if err := os.WriteFile(configPath(r.home), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Every coin the home holds after its writes, change and fee coin
	// alike, is locked to the context key.
	lock, err := own.FundScript()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := bwallet.OpenPool(walletDir(r.home), Profile)
	if err != nil {
		t.Fatal(err)
	}
	outs := pool.Outputs()
	if len(outs) == 0 {
		t.Fatal("the home holds no coin")
	}
	for _, o := range outs {
		if o.Derivation != nil || o.LockingScript != hex.EncodeToString(*lock) {
			t.Fatalf("coin %s is not locked to the context key", o.Outpoint())
		}
	}

	// A home that writes under its identity key takes no context.
	st, err := os.ReadFile(statePath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]any
	if err := json.Unmarshal(st, &legacy); err != nil {
		t.Fatal(err)
	}
	delete(legacy, "publisher")
	delete(legacy, "context")
	old, _ := json.Marshal(legacy)
	if err := os.WriteFile(statePath(r.home), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("pool"); code != exitUsage || !strings.Contains(errw, "a context takes a new home") {
		t.Fatalf("a context on a home that writes under its identity: %d %s%s", code, out, errw)
	}
}

// A home is paid before it writes. Its context is kept from the first
// command, so a context changed between the payment and the first write is
// refused; and a coin paid to another key is refused where it would be
// spent, for a home whose state does not say (one funded by a release that
// did not keep the context until the first write).
func TestContextKeptFromTheFirstCommand(t *testing.T) {
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	if out, errw, code := r.run("init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL, "-context", "one.example"); code != 0 {
		t.Fatalf("init: %d %s%s", code, out, errw)
	}
	m := regexp.MustCompile(`fund address ([mn][1-9A-HJ-NP-Za-km-z]{25,34})`).FindStringSubmatch(r.ok("fund", "-no-split"))
	if m == nil {
		t.Fatal("fund printed no address")
	}
	if _, err := r.chain.Generate(2, m[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.chain.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
		t.Fatal(err)
	}
	if out := r.ok("fund", "-from", "700", "-no-split"); !strings.Contains(out, "2 coinbase output(s) taken") {
		t.Fatalf("fund: %s", out)
	}
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	moved := []byte(strings.Replace(string(raw), `"context": "one.example"`, `"context": "two.example"`, 1))
	if err := os.WriteFile(configPath(r.home), moved, 0o600); err != nil {
		t.Fatal(err)
	}
	// Funded, nothing written: the change is refused all the same.
	if out, errw, code := r.run("fund", "-no-split"); code == 0 || !strings.Contains(errw, "context changed") {
		t.Fatalf("a context changed before the first write: %d %s%s", code, out, errw)
	}
	// Without the kept key the coin itself is the check: it is paid to
	// the first context's key, and the home would now sign with another.
	if err := os.Remove(statePath(r.home)); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("fund", "-wait", "10s"); code == 0 || !strings.Contains(errw, "not locked to the key this home signs with") {
		t.Fatalf("a coin paid to another context's key: %d %s%s", code, out, errw)
	}
}

// json+http:// names a wallet's JSON interface wherever a wallet URL is
// taken, and is held to this machine like any other.
func TestJSONWalletURLs(t *testing.T) {
	r := newRig(t)
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(key.PubKey().Compressed())
	// A desktop wallet as far as naming its identity goes.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !strings.HasSuffix(req.URL.Path, "/getPublicKey") {
			http.Error(w, `{"status":"error","description":"not served"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"publicKey":%q}`, id)
	}))
	t.Cleanup(srv.Close)
	base := []string{"init", "-network", "regtest", "-chain", "asset:" + r.url, "-settle", "arcade:" + r.url + "/arcade", "-headers", r.url, "-hosts", r.engURL}

	out, errw, code := r.run(append(base[:len(base):len(base)], "-wallet", "json+"+srv.URL)...)
	if code != 0 || !strings.Contains(out, "identity "+id) {
		t.Fatalf("init -wallet json+http: %d %s%s", code, out, errw)
	}
	raw, err := os.ReadFile(configPath(r.home))
	if err != nil || !strings.Contains(string(raw), `"wallet_url": "json+`+srv.URL+`"`) {
		t.Fatalf("config.json: %s, %v", raw, err)
	}
	c := &cli{stdin: strings.NewReader(""), out: &bytes.Buffer{}, errw: &bytes.Buffer{}}
	if _, got, err := c.openGuard(context.Background(), "json+"+srv.URL, ""); err != nil || hex.EncodeToString(got) != id {
		t.Fatalf("a guard at json+http: %x, %v", got, err)
	}

	// Not this machine: refused before anything is asked, in each place.
	const far = "json+http://192.0.2.1:3321"
	if _, errw, code := r.runIn(filepath.Join(t.TempDir(), "far"), append(base[:len(base):len(base)], "-wallet", far)...); code != exitUsage || !strings.Contains(errw, "wallet_url") {
		t.Fatalf("init -wallet at another machine: %d %s", code, errw)
	}
	if _, _, err := c.openGuard(context.Background(), far, ""); err == nil || !strings.Contains(err.Error(), "the guard wallet") {
		t.Fatalf("a guard at another machine: %v", err)
	}
	if err := os.WriteFile(configPath(r.home), []byte(strings.Replace(string(raw), "json+"+srv.URL, far, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errw, code := r.run("pool"); code == 0 || !strings.Contains(errw, "wallet_url") {
		t.Fatalf("wallet_url at another machine in config.json: %d %s%s", code, out, errw)
	}
}

// The command line: what is refused before a home is opened.
func TestUsage(t *testing.T) {
	r := newRig(t)
	for name, args := range map[string][]string{
		"no home":         {"pool"},
		"unknown command": {"mint"},
		"unknown flag":    {"pool", "-nope"},
	} {
		if _, _, code := r.run(args...); code != exitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	r.init(r.home)
	for name, args := range map[string][]string{
		"set too short":      {"set", "www", "300", "A"},
		"a bad type":         {"prove", "www", "NOPE"},
		"origin with scope":  {"set", "-origin", strings.Repeat("ab", 32), "-scope", strings.Repeat("cd", 32), "www", "300", "A", "192.0.2.1"},
		"fund two ways":      {"fund", "-txid", strings.Repeat("ab", 32), "-blocks", "1"},
		"a bad domain":       {"create", "-domain", "nodots"},
		"a bad recovery key": {"create", "-recovery", "02"},
		"no chain":           {"confirm"},
		"verify, no state":   {"prove", "-verify", "x"},
	} {
		if out, errw, code := r.run(args...); code != exitUsage {
			t.Errorf("%s: exit %d %s%s", name, code, out, errw)
		}
	}
	if out, _, code := r.run("version"); code != 0 || !strings.HasPrefix(out, "bdns ") {
		t.Errorf("version: %d %s", code, out)
	}
	if out, _, code := r.run("pool", "-h"); code != 0 || out != "" {
		t.Errorf("pool -h: %d %s", code, out)
	}
}

// lockedBuffer is a writer a test reads while a command writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.TrimSpace(l.b.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// follow streams: a state is printed when the host first answers it, and
// again when it has mined.
func TestFollowStream(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	r.ok("create", "-domain", "example.com")

	ctx, cancel := context.WithCancel(context.Background())
	var out, errw lockedBuffer
	done := make(chan int, 1)
	go func() {
		c := &cli{stdin: strings.NewReader(""), out: &out, errw: &errw, now: func() time.Time { return r.now }, poll: 20 * time.Millisecond}
		done <- c.run(ctx, []string{"follow", "-home", r.home, "-interval", "20ms", "-from", "1"})
	}()
	wait := func(n int) []event {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for len(out.lines()) < n {
			if time.Now().After(deadline) {
				t.Fatalf("follow printed %d line(s), want %d: %v %v", len(out.lines()), n, out.lines(), errw.lines())
			}
			time.Sleep(10 * time.Millisecond)
		}
		var evs []event
		for _, l := range out.lines() {
			var e event
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Fatalf("%q: %v", l, err)
			}
			evs = append(evs, e)
		}
		return evs
	}
	r.chain.SetHold(true)
	r.ok("set", "www", "300", "A", "192.0.2.1")
	evs := wait(1)
	if evs[0].Seq != 1 || evs[0].Mined || len(evs[0].Added) != 1 || evs[0].Added[0].Name != "www" {
		t.Fatalf("the unmined state: %+v", evs[0])
	}
	r.chain.Mine()
	r.chain.SetHold(false)
	evs = wait(2)
	if evs[1].Seq != 1 || !evs[1].Mined || evs[1].Txid != evs[0].Txid || len(evs[1].Added) != 1 {
		t.Fatalf("the state once mined: %+v", evs[1])
	}
	r.ok("set", "www", "300", "A", "192.0.2.2")
	evs = wait(3)
	if evs[2].Seq != 2 || len(evs[2].Changed) != 1 || evs[2].Changed[0].Records[0] != "192.0.2.2" {
		t.Fatalf("the next state: %+v", evs[2])
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("follow ended with %d: %v", code, errw.lines())
	}
}

// A token the network refuses is dropped: the chain is back at the state
// before it, its fee coin is back in the wallet, and the next state is
// built as if it had not been.
func TestRefusedToken(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	r.ok("confirm")
	before := r.pool()
	r.chain.Refuse = func(*transaction.Transaction) string { return "bad-txns" }
	if out := r.exits(exitFailed, "set", "www", "300", "A", "192.0.2.2"); !strings.Contains(out, "was refused and is dropped") {
		t.Fatalf("a refused token: %s", out)
	}
	r.chain.Refuse = nil
	if after := r.pool(); after.Fees != before.Fees {
		t.Fatalf("fee coins %+v, were %+v", after.Fees, before.Fees)
	}
	if out := r.ok("show"); !strings.Contains(out, "seq      1") || !strings.Contains(out, "www 300 A 192.0.2.1\n") {
		t.Fatalf("after the refusal:\n%s", out)
	}
	r.ok("set", "www", "300", "A", "192.0.2.3")
	if out := r.ok("show"); !strings.Contains(out, "seq      2") || !strings.Contains(out, "www 300 A 192.0.2.3\n") {
		t.Fatalf("the next state:\n%s", out)
	}
}

func (r *rig) state() *State {
	r.t.Helper()
	raw, err := os.ReadFile(statePath(r.home))
	if err != nil {
		r.t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		r.t.Fatal(err)
	}
	return &st
}

// A split is ready only once its fee coins and change are in the wallet:
// when they cannot be added it stays pending, and the next run adds them.
// While it waits for its block its change is not counted as a fee coin.
func TestSplitCollectedOnce(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	add := walletAdd
	t.Cleanup(func() { walletAdd = add })
	failing := false
	walletAdd = func(p *bwallet.Pool, outs ...bwallet.Output) (int, error) {
		if failing {
			return 0, errors.New("disk full")
		}
		return add(p, outs...)
	}
	m := regexp.MustCompile(`fund address (\S+)`).FindStringSubmatch(r.ok("fund", "-no-split"))
	if _, err := r.chain.Generate(1, m[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := r.chain.Generate(testchain.Maturity, "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8"); err != nil {
		t.Fatal(err)
	}
	r.chain.SetHold(true)
	r.ok("fund", "-from", "700")
	st := r.state()
	if len(st.Splits) != 1 || st.Splits[0].Fees != 8 || len(st.Splits[0].Wallet) != 9 {
		t.Fatalf("the split: %+v", st.Splits)
	}
	if p := r.pool(); p.Fees.Pending != 8 || p.Fees.Ready != 0 || p.RecordSets.Pending != 1 {
		t.Fatalf("pool before the block: %+v", p)
	}
	// Nothing more is built while the split waits.
	sent := r.chain.Sent
	if out := r.ok("fund"); strings.Contains(out, "split ") || r.chain.Sent != sent {
		t.Fatalf("a second split was built: %s", out)
	}
	r.chain.Mine()
	r.chain.SetHold(false)
	failing = true
	out := r.exits(0, "pool")
	if !strings.Contains(out, "did not enter the wallet") || !strings.Contains(out, "record set chain outputs   0 ready, 1 waiting") {
		t.Fatalf("a split whose outputs could not be added: %s", out)
	}
	if st := r.state(); st.Splits[0].BumpHex != "" {
		t.Fatal("the split was marked mined without its outputs in the wallet")
	}
	failing = false
	if p := r.pool(); p.Fees.Ready != 9 || p.Fees.Pending != 0 || p.RecordSets.Ready != 1 {
		t.Fatalf("pool after the retry: %+v", p)
	}
}

type killed struct{}

// A command killed after a coin left the wallet and before the token it
// pays for is recorded leaves a record of the coin, and the next command
// returns it.
func TestKilledBetweenTakeAndSave(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("confirm")
	before := r.pool()
	walletCoins := func() int {
		p, err := bwallet.OpenPool(walletDir(r.home), Profile)
		if err != nil {
			t.Fatal(err)
		}
		return p.Count()
	}
	coins := walletCoins()
	testKill = func(h *home, why string) {
		if why != "token" {
			return
		}
		h.close()
		panic(killed{})
	}
	t.Cleanup(func() { testKill = nil })
	func() {
		defer func() {
			if _, ok := recover().(killed); !ok {
				t.Fatal("the command was not killed")
			}
		}()
		r.run("set", "www", "300", "A", "192.0.2.1")
	}()
	testKill = nil
	st := r.state()
	if len(st.Taken) != 1 || st.Taken[0].For != "token" || walletCoins() != coins-1 {
		t.Fatalf("after the kill: taken %+v, wallet %d (was %d)", st.Taken, walletCoins(), coins)
	}
	if st.Chains[r.onlyChain(st, "record-set")].Tip.Seq != 0 {
		t.Fatal("a token was recorded")
	}
	// The next open returns the coin, and nothing of the pool is lost.
	_, errw, code := r.run("pool")
	if code != 0 || !strings.Contains(errw, "is returned to the wallet") {
		t.Fatalf("reopen: %d %s", code, errw)
	}
	if after := r.pool(); after != before || walletCoins() != coins || len(r.state().Taken) != 0 {
		t.Fatalf("after the reopen: %+v, was %+v; wallet %d, was %d", after, before, walletCoins(), coins)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")
}

func (r *rig) onlyChain(st *State, kind string) string {
	r.t.Helper()
	for id, c := range st.Chains {
		if c.Kind == kind {
			return id
		}
	}
	r.t.Fatalf("no %s", kind)
	return ""
}

// A dropped token gives back everything it took: a first token its chain
// output and leaves output, a later one its fee coin and leaves output.
// An output the network shows spent by another transaction is not given
// back: it is recorded and reported.
func TestDroppedTokenGivesBack(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	before := r.pool()
	r.chain.Refuse = func(*transaction.Transaction) string { return "bad-txns" }
	if out := r.exits(exitFailed, "create", "-domain", "example.com"); strings.Count(out, "was refused and is dropped") != 2 {
		t.Fatalf("a refused create: %s", out)
	}
	r.chain.Refuse = nil
	if after := r.pool(); after != before {
		t.Fatalf("pool after a refused create: %+v, was %+v", after, before)
	}
	if st := r.state(); len(st.Chains) != 0 || len(st.Spent) != 0 {
		t.Fatalf("state after a refused create: %+v", st)
	}
	r.ok("create", "-domain", "example.com")
	r.ok("confirm")

	before = r.pool()
	r.chain.Refuse = func(*transaction.Transaction) string { return "bad-txns" }
	r.exits(exitFailed, "set", "www", "300", "A", "192.0.2.1")
	if after := r.pool(); after != before {
		t.Fatalf("pool after a refused set: %+v, was %+v", after, before)
	}

	// The same, with the fee coin spent by another transaction meanwhile.
	other := strings.Repeat("ee", 32)
	r.chain.Refuse = func(tx *transaction.Transaction) string {
		in := tx.Inputs[len(tx.Inputs)-1]
		r.chain.SpendElsewhere(in.SourceTXID.String(), in.SourceTxOutIndex, other)
		return "bad-txns-inputs-spent"
	}
	out := r.exits(exitFailed, "set", "www", "300", "A", "192.0.2.1")
	r.chain.Refuse = nil
	if !strings.Contains(out, "is spent by "+other) || !strings.Contains(out, "not handed out again") {
		t.Fatalf("a token whose coin is spent elsewhere: %s", out)
	}
	after := r.pool()
	if after.Fees.Ready != before.Fees.Ready-1 || after.LeavesRecordSet != before.LeavesRecordSet {
		t.Fatalf("pool after a double spend: %+v, was %+v", after, before)
	}
	if st := r.state(); len(st.Spent) != 1 || st.Spent[0].By != other {
		t.Fatalf("spent elsewhere: %+v", st.Spent)
	}
	r.ok("set", "www", "300", "A", "192.0.2.1")
}

// A host that took a chain's first token mined may keep the proven token
// alone, without the transaction of its anchor: a real engine does. The
// read takes that transaction from its own chain view, held to the
// anchor's txid; a chain view that answers another transaction fails the
// read.
func TestAnchorParentRequired(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("show")
	r.eng.mu.Lock()
	r.eng.strip = func(beef []byte) []byte {
		tx, err := transaction.NewTransactionFromBEEF(beef)
		if err != nil {
			t.Error(err)
			return beef
		}
		mp, _, ok := r.chain.Proof(tx.TxID().String())
		if !ok {
			return beef
		}
		// The token alone, with its own proof.
		tx.MerklePath = mp
		for _, in := range tx.Inputs {
			in.SourceTransaction = nil
		}
		alone, err := tx.BEEF()
		if err != nil {
			t.Error(err)
			return beef
		}
		return alone
	}
	r.eng.mu.Unlock()
	r.ok("show")
	// A chain view that answers another transaction for the anchor.
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if id, ok := strings.CutPrefix(q.URL.Path, "/api/v1/tx/"); ok {
			for _, other := range r.chain.Txids() {
				if other != id {
					_, _ = w.Write(r.chain.Tx(other).Bytes())
					return
				}
			}
		}
		r.chain.ServeHTTP(w, q)
	}))
	defer fake.Close()
	cfgPath := filepath.Join(r.home, "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["chain"] = "asset:" + fake.URL
	if raw, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// bcommon's chain view holds the answer to the txid asked first.
	if out := r.exits(exitFailed, "show"); !strings.Contains(out, "the transaction of its anchor, from the chain view") {
		t.Fatalf("a wrong anchor transaction: %s", out)
	}
}

func TestEdges(t *testing.T) {
	r := newRig(t)
	// A new home names its hosts.
	if _, errw, code := r.runIn(r.home, "init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade", "-headers", r.url); code != exitUsage || !strings.Contains(errw, "-hosts") {
		t.Fatalf("init with no hosts: %d %s", code, errw)
	}
	if _, err := os.Stat(r.home); err == nil {
		t.Fatal("a refused init made the home")
	}
	r.init(r.home)
	r.fund()
	r.ok("create", "-domain", "example.com")
	// A from past the chain's end prints nothing.
	for _, from := range []string{"1", "18446744073709551615"} {
		if out := r.ok("log", "-from", from); out != "" {
			t.Fatalf("log -from %s: %s", from, out)
		}
		if out := r.ok("follow", "-once", "-from", from); out != "" {
			t.Fatalf("follow -from %s: %s", from, out)
		}
	}
}

// A record set state that fails check C4 (a CNAME beside an A), written
// around the command's checks, is admitted by the host and kept: the
// chain goes on through it. Every read marks it and the renderer keeps
// the zone as last rendered; the owner's next good state is admitted and
// rendered (spec section 12.2).
func TestUnrenderableState(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "api", "60", "A", "192.0.2.9")
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, nil)
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v", not)
	}
	good := n.zone("example.com")

	admitted := r.eng.admitted
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		return append(leaves, mustLeaf(t, "api", "60", "CNAME", "www"))
	}, nil)
	if r.eng.admitted == admitted {
		t.Fatal("the host did not admit the state that fails a check")
	}
	out := r.exits(exitCheck, "show")
	if !strings.Contains(out, "seq      2") || !strings.Contains(out, "api 60 CNAME www\n") || !strings.Contains(out, "fails check C4 (cname)") {
		t.Fatalf("show:\n%s", out)
	}
	var shown struct {
		Seq   uint64
		Check string
	}
	jsonOut, _, code := r.run("show", "-json")
	if err := json.Unmarshal([]byte(jsonOut), &shown); err != nil || code != exitCheck || shown.Seq != 2 || shown.Check != "cname" {
		t.Fatalf("show -json: %d %v %+v", code, err, shown)
	}
	if out := r.exits(exitCheck, "prove", "api", "A"); !strings.Contains(out, "fails check C4 (cname)") || !strings.Contains(out, "gives no proof") {
		t.Fatalf("prove:\n%s", out)
	}
	if not := n.pass(); not["example.com"] != render.ReasonCheck || n.zone("example.com") != good {
		t.Fatalf("the renderer: %v\n%s", not, n.zone("example.com"))
	}

	// The owner's next state follows it: admitted, read and rendered.
	r.ok("delete", "api", "CNAME")
	out = r.ok("log")
	if strings.Count(out, "\nseq ") != 3 || !strings.Contains(out, "+1 -0 ~0  fails check C4 (cname): not rendered\n  + api 60 CNAME www\n") ||
		!strings.Contains(out, "seq 3 ") || !strings.Contains(out, "  - api 60 CNAME www\n") {
		t.Fatalf("log:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(r.ok("follow", "-once")), "\n")
	if len(lines) != 4 || !strings.HasSuffix(lines[2], `,"check":"cname"}`) || strings.Contains(lines[3], "check") {
		t.Fatalf("follow:\n%s", strings.Join(lines, "\n"))
	}
	if out := r.ok("show"); !strings.Contains(out, "seq      3") || strings.Contains(out, "CNAME") || !strings.Contains(out, "api 60 A 192.0.2.9\n") {
		t.Fatalf("show after the good state:\n%s", out)
	}
	r.ok("prove", "api", "A")
	if not := n.pass(); len(not) != 0 || n.zone("example.com") == good || !strings.Contains(n.zone("example.com"), "api 60 IN A 192.0.2.9\n") {
		t.Fatalf("after the good state: %v\n%s", not, n.zone("example.com"))
	}
}

func (e *engine) setFail(fail func(tx *transaction.Transaction) bool) {
	e.mu.Lock()
	e.fail = fail
	e.mu.Unlock()
}

func (e *engine) setDown(down bool) {
	e.mu.Lock()
	e.down = down
	e.mu.Unlock()
}

// A host that missed states is brought level by one confirm: each state it
// lacks is sent mined, oldest first, with its pieces from the home, from
// another host, or minted again with -repiece.
func TestConfirmBringsHostLevel(t *testing.T) {
	r := newRig(t)
	b := newEngine(t, r.chain, func() time.Time { return r.now })
	bsrv := httptest.NewServer(b)
	t.Cleanup(bsrv.Close)
	if out, errw, code := r.run("init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL+","+bsrv.URL); code != 0 {
		t.Fatalf("init: %d %s%s", code, out, errw)
	}
	r.fund()
	r.ok("create", "-domain", "example.com")
	r.ok("set", "www", "300", "A", "192.0.2.1")
	set := r.onlyChain(r.state(), string(zonerec.ChainRecordSet))
	// Every state on host b is read as mined: one it holds unmined is
	// proven by the chain view, also when the state after it was sent
	// mined, alone.
	onB := func(want uint64) {
		t.Helper()
		out := r.ok("log", "-zone", set, "-host", bsrv.URL)
		if n := strings.Count("\n"+out, "\nseq "); n != int(want)+1 || strings.Contains(out, "unmined") {
			t.Fatalf("host b holds %d states, want %d:\n%s", n, want+1, out)
		}
	}
	miss := func(names ...string) {
		t.Helper()
		b.setDown(true)
		for _, n := range names {
			r.exits(exitHosts, "set", n, "60", "A", "192.0.2.7")
		}
		b.setDown(false)
	}

	// Two states missed: the home keeps both, and their pieces.
	miss("a", "b")
	out := r.ok("confirm", "-zone", set)
	if !strings.Contains(out, "host "+bsrv.URL+": record set "+short(set)+" seq 2 to 2: brought level: 1 earlier state(s) sent mined, 1 leaves piece(s)") ||
		!strings.Contains(out, "seq 3: 1 leaves piece(s), token") {
		t.Fatalf("confirm after two missed states:\n%s", out)
	}
	onB(3)
	// Level now: nothing more is sent.
	if out := r.ok("confirm", "-zone", set); strings.Contains(out, "brought level") {
		t.Fatalf("a second confirm:\n%s", out)
	}

	// Three missed: the earliest is read back through the chain view, and
	// its pieces come from the other host.
	miss("c", "d", "e")
	if out := r.ok("confirm", "-zone", set); !strings.Contains(out, "seq 4 to 5: brought level: 2 earlier state(s) sent mined, 2 leaves piece(s)") {
		t.Fatalf("confirm after three missed states:\n%s", out)
	}
	onB(6)

	// A state whose object the host holds from an earlier state needs no
	// pieces: with no other host up, it goes alone and nothing is minted.
	b.setDown(true)
	r.exits(exitHosts, "delete", "e")
	r.exits(exitHosts, "set", "g", "60", "A", "192.0.2.7")
	r.exits(exitHosts, "set", "h", "60", "A", "192.0.2.7")
	b.setDown(false)
	r.eng.setDown(true)
	before := r.pool().LeavesRecordSet.Ready
	if out := r.exits(exitHosts, "confirm", "-repiece", "-zone", set); !strings.Contains(out, "seq 7 to 8: brought level: 2 earlier state(s) sent mined, 1 leaves piece(s)") {
		t.Fatalf("confirm -repiece, an object the host holds:\n%s", out)
	}
	if after := r.pool().LeavesRecordSet.Ready; after != before {
		t.Fatalf("leaves outputs %d, were %d: nothing was to be minted", after, before)
	}
	r.eng.setDown(false)
	r.ok("confirm", "-zone", set)
	onB(9)

	// No other host to give the earliest state's pieces: confirm says so,
	// and -repiece mints them again from objects/, one leaves output each,
	// kept, so a run whose send fails is followed by one that spends
	// nothing more.
	miss("i", "j", "k")
	r.eng.setDown(true)
	if out := r.exits(exitHosts, "confirm", "-zone", set); !strings.Contains(out, "bringing it level: seq 10") || !strings.Contains(out, "confirm -repiece") {
		t.Fatalf("confirm with no source of pieces:\n%s", out)
	}
	before = r.pool().LeavesRecordSet.Ready
	b.setFail(func(tx *transaction.Transaction) bool {
		st, _, err := zonerec.ReadState(tx)
		return err == nil && st.Seq() == 10
	})
	if out := r.exits(exitHosts, "confirm", "-repiece", "-zone", set); !strings.Contains(out, "bringing it level: seq 10") {
		t.Fatalf("confirm -repiece, the token not taken:\n%s", out)
	}
	minted := r.pool().LeavesRecordSet.Ready
	if minted != before-1 || len(r.state().Chains[set].Repieced) != 1 {
		t.Fatalf("leaves outputs %d, were %d; kept %v", minted, before, r.state().Chains[set].Repieced)
	}
	b.setFail(nil)
	if out := r.exits(exitHosts, "confirm", "-repiece", "-zone", set); !strings.Contains(out, "seq 10 to 11: brought level: 2 earlier state(s) sent mined, 2 leaves piece(s)") {
		t.Fatalf("confirm -repiece:\n%s", out)
	}
	if after := r.pool().LeavesRecordSet.Ready; after != minted {
		t.Fatalf("leaves outputs %d, were %d: the kept carriers were minted again", after, minted)
	}
	r.eng.setDown(false)
	r.ok("confirm", "-zone", set)
	onB(12)
	if out := r.ok("show", "-zone", set, "-host", bsrv.URL); !strings.Contains(out, "seq      12") || !strings.Contains(out, "k 60 A 192.0.2.7\n") {
		t.Fatalf("show on host b:\n%s", out)
	}
}
