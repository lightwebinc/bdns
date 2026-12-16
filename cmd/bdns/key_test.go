package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/miekg/dns"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/wirewallet"

	"github.com/lightwebinc/bdns/internal/dnskey"
)

// keyRig is a home on a wallet over the wire with context example.com, and
// that wallet.
func keyRig(t *testing.T) (*rig, *bwallet.Embedded, string) {
	t.Helper()
	r := newRig(t)
	e, err := bwallet.Create(filepath.Join(t.TempDir(), "wallet"), Profile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(wirewallet.Serve(e))
	t.Cleanup(srv.Close)
	if out, errw, code := r.run("init", "-network", "regtest", "-chain", "asset:"+r.url, "-settle", "arcade:"+r.url+"/arcade",
		"-headers", r.url, "-hosts", r.engURL, "-wallet", srv.URL, "-context", "example.com"); code != 0 {
		t.Fatalf("init: %d %s%s", code, out, errw)
	}
	return r, e, srv.URL
}

func derived(t *testing.T, w dnskey.Wallet, role dnskey.Role, gen uint64) *dns.DNSKEY {
	t.Helper()
	k, err := dnskey.Derive(context.Background(), w, Originator, "example.com", role, gen)
	if err != nil {
		t.Fatal(err)
	}
	rr, err := k.DNSKEY("example.com", 3600)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// records parses what key show or key ksk printed.
func records(t *testing.T, out string) []dns.RR {
	t.Helper()
	var rrs []dns.RR
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		rrs = append(rrs, rr)
	}
	return rrs
}

// coldKey writes a key file (bdns guard new) and returns its wallet.
func coldKey(t *testing.T, r *rig) (string, dnskey.Wallet) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "ksk.key")
	r.ok("guard", "new", file)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(strings.TrimSpace(string(raw)))
	key, _ := ec.PrivateKeyFromBytes(b)
	pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return file, pw
}

// The KSK comes from a source apart from the home's wallet, and once
// recorded, key show prints it with that source gone.
func TestKeyKSKColdSource(t *testing.T) {
	r, hot, hotURL := keyRig(t)

	// No KSK yet: key show prints the ZSK, from the hot wallet, and says so.
	out, errw, code := r.run("key", "show")
	if code != 0 || !strings.Contains(errw, "no KSK on record") {
		t.Fatalf("%d %s%s", code, out, errw)
	}
	zsk := records(t, out)
	if len(zsk) != 1 || zsk[0].String() != derived(t, hot, dnskey.ZSK, 1).String() {
		t.Fatalf("ZSK: %s", out)
	}

	// The hot wallet is refused as the KSK source, named or by default.
	for _, args := range [][]string{{"key", "ksk"}, {"key", "ksk", "-ksk-wallet", hotURL}} {
		if msg := r.exits(exitUsage, args...); !strings.Contains(msg, "own wallet") || !strings.Contains(msg, "-hot-ksk") {
			t.Fatalf("%v: %s", args, msg)
		}
	}

	file, cold := coldKey(t, r)
	got := records(t, r.ok("key", "ksk", "-ksk-wallet", file))
	ksk := got[0].(*dns.DNSKEY)
	if ksk.String() != derived(t, cold, dnskey.KSK, 1).String() || ksk.Flags != 257 {
		t.Fatalf("KSK %s, the source makes %s", ksk, derived(t, cold, dnskey.KSK, 1))
	}
	if ksk.PublicKey == derived(t, hot, dnskey.KSK, 1).PublicKey {
		t.Fatal("the KSK is the hot wallet's")
	}
	if len(got) != 3 || got[1].String() != ksk.ToDS(dns.SHA256).String() || got[2].String() != ksk.ToDS(dns.SHA384).String() {
		t.Fatalf("DS: %v", got)
	}
	// Made again from the same source: nothing changes.
	r.ok("key", "ksk", "-ksk-wallet", file)

	// The source gone, key show still prints the KSK and its DS.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	shown := records(t, r.ok("key", "show"))
	if len(shown) != 4 || shown[0].String() != zsk[0].String() || shown[1].String() != ksk.String() || shown[2].String() != got[1].String() {
		t.Fatalf("key show: %v", shown)
	}

	// Another source cannot replace a generation on record.
	other, _ := coldKey(t, r)
	if msg := r.exits(exitFailed, "key", "ksk", "-ksk-wallet", other); !strings.Contains(msg, "on record as another KSK") {
		t.Fatalf("%s", msg)
	}
	// A lab's opt-out: generation 2 from the hot wallet, marked so.
	if out := r.ok("key", "ksk", "-hot-ksk", "-generation", "2"); !strings.Contains(out, "from the hot wallet") {
		t.Fatalf("%s", out)
	}
	st := r.state()
	if len(st.KSKs) != 2 || st.KSKs[0].Generation != 1 || st.KSKs[0].Hot || !st.KSKs[1].Hot ||
		!sort.SliceIsSorted(st.KSKs, func(i, j int) bool { return st.KSKs[i].Generation < st.KSKs[j].Generation }) {
		t.Fatalf("%+v", st.KSKs)
	}
	if n := len(records(t, r.ok("key", "show"))); n != 7 {
		t.Fatalf("key show: %d records, want 7", n)
	}

	r.exits(exitUsage, "key", "show", "-zsk", "0")
	r.exits(exitUsage, "key", "show", "extra")
	r.exits(exitUsage, "key", "list")
	r.exits(exitUsage, "key", "ksk", "-generation", "0", "-hot-ksk")
	// Never moves a lease; -hot-ksk with a source named is a contradiction.
	r.exits(exitUsage, "key", "ksk", "-hot-ksk", "-generation", "3", "-take-lease")
	if msg := r.exits(exitUsage, "key", "ksk", "-hot-ksk", "-generation", "3", "-ksk-wallet", other); !strings.Contains(msg, "one or the other") {
		t.Fatalf("%s", msg)
	}

	// A malformed ksk list in state.json is refused by both commands.
	good, err := os.ReadFile(statePath(r.home))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(good, &m); err != nil {
		t.Fatal(err)
	}
	ks := m["ksk"].([]any)
	for name, bad := range map[string][]any{
		"repeated":   {ks[0], ks[0]},
		"descending": {ks[1], ks[0]},
		"not a key":  {map[string]any{"generation": 1, "public": "AAAA", "source": ks[0].(map[string]any)["source"]}},
	} {
		m["ksk"] = bad
		raw, _ := json.Marshal(m)
		if err := os.WriteFile(statePath(r.home), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"key", "show"}, {"key", "ksk", "-hot-ksk", "-generation", "3"}} {
			if msg := r.exits(exitFailed, args...); !strings.Contains(msg, "ksk ") {
				t.Fatalf("%s %v: %s", name, args, msg)
			}
		}
	}
	if err := os.WriteFile(statePath(r.home), good, 0o600); err != nil {
		t.Fatal(err)
	}

	// A context changed after the key was pinned is refused, as open
	// refuses it.
	path := configPath(r.home)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"example.com"`, `"example.net"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if msg := r.exits(exitFailed, "key", "show"); !strings.Contains(msg, "context changed") {
		t.Fatalf("%s", msg)
	}
}

// key show only reads: it writes no lease and no state.json, and refuses
// -take-lease.
func TestKeyShowReadsOnly(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	// init leaves a lease; a home with none shows that key show takes none.
	for _, f := range []string{"lease", "state.json"} {
		if err := os.Remove(filepath.Join(r.home, f)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	// A pool file under the legacy name stays where it is (bwallet.Open
	// would rename it): key show opens the identity alone.
	pool := filepath.Join(r.home, "wallet", "wallet.json")
	if err := os.Rename(pool, filepath.Join(r.home, "wallet", Profile.LegacyPoolFile)); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		var names []string
		err := filepath.Walk(r.home, func(p string, fi os.FileInfo, err error) error {
			if err == nil {
				names = append(names, p+" "+fi.ModTime().Format(time.RFC3339Nano))
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, "\n")
	}
	before := list()
	r.exits(exitUsage, "key", "show")
	if out := r.ok("key", "show", "-zone", "example.org"); !regexp.MustCompile(`^example\.org\.\t3600\tIN\tDNSKEY\t256 3 14 `).MatchString(out) {
		t.Fatalf("%s", out)
	}
	if after := list(); after != before {
		t.Fatalf("key show changed the home:\n%s\n---\n%s", before, after)
	}
	for _, f := range []string{"lease", "state.json", "wallet/wallet.json"} {
		if _, err := os.Stat(filepath.Join(r.home, f)); !os.IsNotExist(err) {
			t.Fatalf("%s: %v", f, err)
		}
	}
	r.exits(exitUsage, "key", "show", "-zone", "example.org", "-take-lease")
}
