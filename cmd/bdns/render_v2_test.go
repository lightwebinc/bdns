package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"

	"github.com/lightwebinc/bcommon/carrier"

	"github.com/lightwebinc/bdns/internal/render"
	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// faucet pays carrier funding trees on the rig's chain: one matured
// coinbase of its own key, split into small outputs.
type faucet struct {
	t    *testing.T
	r    *rig
	key  *ec.PrivateKey
	lock *script.Script
	src  *transaction.Transaction
	next uint32
}

// newFaucet mines a coinbase to a key of the test's own. Call before
// r.fund, whose blocks mature it.
func newFaucet(t *testing.T, r *rig) *faucet {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{0x5a}, 32))
	addr, err := script.NewAddressFromPublicKey(k.PubKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := p2pkh.Lock(addr)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]bool{}
	for _, id := range r.chain.Txids() {
		before[id] = true
	}
	if _, err := r.chain.Generate(1, addr.AddressString); err != nil {
		t.Fatal(err)
	}
	f := &faucet{t: t, r: r, key: k, lock: lock}
	for _, id := range r.chain.Txids() {
		if !before[id] {
			f.src = r.chain.Tx(id)
		}
	}
	if f.src == nil {
		t.Fatal("no coinbase")
	}
	return f
}

// split turns the matured coinbase into 200 outputs of the faucet's key.
func (f *faucet) split() {
	f.t.Helper()
	tx := transaction.NewTransaction()
	unlock, err := p2pkh.Unlock(f.key, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	tx.AddInput(&transaction.TransactionInput{SourceTXID: f.src.TxID(), SourceTxOutIndex: 0, SourceTransaction: f.src,
		SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScriptTemplate: unlock})
	for range 200 {
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: 10_000, LockingScript: f.lock})
	}
	if err := tx.Sign(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.r.chain.Send(tx); err != nil {
		f.t.Fatal(err)
	}
	f.src = tx
}

// record mints one carrier of an attached or host record, written by
// writer, from a mined tree the faucet pays, and has the rig's host admit
// it on the topic of zone.
func (f *faucet) record(zone [32]byte, rec any, writer zonetest.Party) transaction.Outpoint {
	f.t.Helper()
	ctx := context.Background()
	var raw []byte
	var err error
	keyID := zonerec.KeyIDAttach
	switch x := rec.(type) {
	case *zonerec.Attached:
		raw, err = x.Encode()
	case *zonerec.Host:
		raw, err = x.Encode()
		keyID = zonerec.KeyIDHost
	}
	if err != nil {
		f.t.Fatal(err)
	}
	params := zonetest.RecordParams(keyID)
	fl, err := carrier.FundingLock(ctx, writer.W, "bdns.test", params)
	if err != nil {
		f.t.Fatal(err)
	}
	unlock, _ := p2pkh.Unlock(f.key, nil)
	tree := transaction.NewTransaction()
	tree.AddInput(&transaction.TransactionInput{SourceTXID: f.src.TxID(), SourceTxOutIndex: f.next, SourceTransaction: f.src,
		SequenceNumber: transaction.MaxTxInSequenceNum, UnlockingScriptTemplate: unlock})
	f.next++
	tree.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: fl})
	if err := tree.Sign(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.r.chain.Send(tree); err != nil {
		f.t.Fatal(err)
	}
	mp, _, ok := f.r.chain.Proof(tree.TxID().String())
	if !ok {
		f.t.Fatal("the funding tree did not mine")
	}
	tree.MerklePath = mp
	tx, err := carrier.Mint(ctx, writer.W, "bdns.test", params, raw, tree, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	f.r.eng.mu.Lock()
	admit, _, status, msg := f.r.eng.submit(zonerec.Topic(zone), zonetest.BEEF(f.t, tx))
	f.r.eng.mu.Unlock()
	if status != http.StatusOK || len(admit) != 1 {
		f.t.Fatalf("the host did not admit the record: %d %s %v", status, msg, admit)
	}
	return transaction.Outpoint{Txid: *tx.TxID(), Index: 0}
}

// fakeAd is one advertisement the fake checker knows, and the addresses
// its URL's host name resolves to.
type fakeAd struct {
	url   string
	addrs []string
}

// fakeChecker is the local checker of docs/render.md section 5.4, as far
// as the renderer asks it: it knows one site, fails the addresses fail
// names, answers 503 while down, and keeps every question it was asked.
type fakeChecker struct {
	t    *testing.T
	site string
	port int
	mu   sync.Mutex
	fail map[string]bool
	down bool
	ads  []fakeAd
	asks []string
	// observe answers /v1/observe, its name taken from the question; nil
	// answers 404.
	observe *render.Observed
}

func newFakeChecker(t *testing.T, site [32]byte, port int) (*fakeChecker, string) {
	t.Helper()
	c := &fakeChecker{t: t, site: hex.EncodeToString(site[:]), port: port, fail: map[string]bool{}}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return c, srv.URL
}

func (c *fakeChecker) setFail(addr string, fail bool) {
	c.mu.Lock()
	c.fail[addr] = fail
	c.mu.Unlock()
}

func (c *fakeChecker) setDown(down bool) {
	c.mu.Lock()
	c.down = down
	c.mu.Unlock()
}

// asked are the questions asked so far.
func (c *fakeChecker) asked() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.asks...)
}

func (c *fakeChecker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.asks = append(c.asks, r.URL.Path+"?"+r.URL.RawQuery)
	q := r.URL.Query()
	if c.down {
		http.Error(w, "the reference store does not answer", http.StatusServiceUnavailable)
		return
	}
	if q.Get("site") != c.site {
		http.Error(w, "no such site", http.StatusNotFound)
		return
	}
	verdict := func(addr, u string, port int) render.Verdict {
		v := render.Verdict{Address: addr, Port: port, URL: u, Pass: !c.fail[addr], Checked: time.Now().UTC().Format(time.RFC3339), Samples: 3, Passed: 3}
		if !v.Pass {
			v.Passed, v.Reason = 1, "/a.txt: the bytes are not the object's"
		}
		return v
	}
	if r.URL.Path == render.ObservePath {
		if c.observe == nil {
			http.NotFound(w, r)
			return
		}
		o := *c.observe
		o.Site, o.Name = c.site, q.Get("name")
		_ = json.NewEncoder(w).Encode(o)
		return
	}
	a := render.CheckAnswer{Site: c.site, Servers: []render.Verdict{}}
	switch r.URL.Path {
	case render.CheckPath:
		port, err := strconv.Atoi(q.Get("port"))
		if err != nil || port != c.port || len(q["addr"]) == 0 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		for _, addr := range q["addr"] {
			a.Servers = append(a.Servers, verdict(addr, "http://"+net.JoinHostPort(addr, strconv.Itoa(port)), port))
		}
	case render.AdvertisedPath:
		for _, ad := range c.ads {
			for _, addr := range ad.addrs {
				a.Servers = append(a.Servers, verdict(addr, ad.url, 80))
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(a)
}

// setID is the record set of an origin, as bdns show reads it.
func (r *rig) setID(origin string) [32]byte {
	r.t.Helper()
	var o struct{ Base string }
	if err := json.Unmarshal([]byte(r.ok("show", "-origin", origin, "-json")), &o); err != nil {
		r.t.Fatal(err)
	}
	b, err := hex.DecodeString(o.Base)
	if err != nil || len(b) != 32 {
		r.t.Fatalf("base %q", o.Base)
	}
	return [32]byte(b)
}

func addrs(ips ...string) [][]byte {
	var out [][]byte
	for _, s := range ips {
		ip := net.ParseIP(s)
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		out = append(out, []byte(ip))
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

func memberRec(zone [32]byte, writer, host zonetest.Party, name zonerec.Name, expiry uint64) *zonerec.Attached {
	body, _ := (&zonerec.Member{Host: host.ID}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindMember, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

func findingRec(zone [32]byte, writer, host zonetest.Party, name zonerec.Name, expiry uint64) *zonerec.Attached {
	body, _ := (&zonerec.Finding{Host: host.ID}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindFinding, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

func challengeRec(zone [32]byte, writer zonetest.Party, name zonerec.Name, expiry uint64, texts ...string) *zonerec.Attached {
	body, _ := (&zonerec.Challenge{Texts: texts}).Encode()
	return &zonerec.Attached{Zone: zone, Kind: zonerec.KindChallenge, Writer: writer.ID, Name: name, Expiry: expiry, Body: body}
}

// metric is the value of one series in a metrics page, or -1.
func metric(page, series string) float64 {
	for _, line := range strings.Split(page, "\n") {
		if rest, ok := strings.CutPrefix(line, series+" "); ok {
			v, err := strconv.ParseFloat(rest, 64)
			if err == nil {
				return v
			}
		}
	}
	return -1
}

var aLine = regexp.MustCompile(`(?m)^www 60 IN A (\S+)$`)

// answered are the addresses the zone file answers for www.
func answered(file string) []string {
	var out []string
	for _, m := range aLine.FindAllStringSubmatch(file, -1) {
		out = append(out, m[1])
	}
	sort.Strings(out)
	return out
}

// Version 2's members on the rig: a grant name answers only its granted
// members' servers that pass the renderer's own challenge, at public or
// allowed addresses, with CAA, HTTPS and _acme-challenge records that
// follow them, and its last good set when every server fails.
//
//	a member of a key the grant does not list is never answered
//	a failing server is gone within a lifetime; a finding challenges at once and removes nothing
//	addresses in refused ranges are not answered, in either family; an allowed range is
//	every server failing answers the last good set, then nothing
//	CAA names exactly the answered members' authorities; _acme-challenge only their texts
//	HTTPS follows the host records; _bweb.<name> names the site
func TestRenderMembers(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	f := newFaucet(t, r)
	r.fund()
	f.split()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	siteID := [32]byte{0xb3, 0x0b}
	r.ok("set", "_bweb.www", "300", "TXT", `"v=bweb1 site=`+hex.EncodeToString(siteID[:])+`"`)
	set := r.setID(com.origin)

	// Writers A and B are granted, C is not. Their hosts serve at
	// 127.0.0.2 to .4; D's host names only refused addresses.
	wA, wB, wC, wD := zonetest.NewParty(t, 0x21), zonetest.NewParty(t, 0x22), zonetest.NewParty(t, 0x23), zonetest.NewParty(t, 0x24)
	hA, hB, hC, hD := zonetest.NewParty(t, 0x31), zonetest.NewParty(t, 0x32), zonetest.NewParty(t, 0x33), zonetest.NewParty(t, 0x34)
	keys := [][]byte{wA.ID, wB.ID, wD.ID}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	www := zonerec.Name{"www"}
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		l, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: keys}).Leaf(www, nil)
		if err != nil {
			t.Fatal(err)
		}
		return append(leaves, l)
	}, nil)

	now := uint64(r.now.Unix()) //nolint:gosec // a test clock
	for _, m := range []struct{ w, h zonetest.Party }{{wA, hA}, {wB, hB}, {wC, hC}, {wD, hD}} {
		f.record(set, memberRec(set, m.w, m.h, www, now+3000), m.w)
	}
	const port = 8080
	hostRec := func(h zonetest.Party, ips []string, ca, account string, methods ...string) *zonerec.Host {
		return &zonerec.Host{Host: h.ID, Addresses: addrs(ips...), Port: 8443, Protocols: []string{"h2", "http/1.1"}, CA: ca, Account: account, Methods: methods, Expiry: now + 80000}
	}
	f.record(set, hostRec(hA, []string{"127.0.0.2"}, "ca.example.org", "https://ca.example.org/acct/1", "dns-01"), hA)
	f.record(set, &zonerec.Host{Host: hB.ID, Addresses: addrs("127.0.0.3"), Port: 443, Protocols: []string{"h2"}, CA: "ca.example.net", Methods: []string{"http-01"}, Expiry: now + 80000}, hB)
	f.record(set, hostRec(hC, []string{"127.0.0.4"}, "rogue.example.com", ""), hC)
	f.record(set, hostRec(hD, []string{"10.0.0.1", "169.254.0.1", "192.0.2.1", "192.168.1.1", "224.0.0.1", "::1", "2001:db8::1", "fe80::1", "fc00::1"}, "ca.example.org", ""), hD)
	f.record(set, challengeRec(set, wA, www, now+590, "tok-a1", "tok-a2"), wA)
	f.record(set, challengeRec(set, wC, www, now+590, "tok-c"), wC)

	fc, checkerURL := newFakeChecker(t, siteID, port)
	members := func(cfg map[string]any) {
		cfg["members"] = map[string]any{"allow_ranges": []string{"127.0.0.0/8"}, "last_good_seconds": 120,
			"checker": checkerURL, "challenge_port": port}
	}
	base := t.TempDir()
	a, b := r.node(filepath.Join(base, "a"), []zoneArg{com}, members), r.node(filepath.Join(base, "b"), []zoneArg{com}, members)
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%v", not, a.logs.lines())
	}
	file := a.zone("example.com")
	// A and B only. C's server is never asked about, and would
	// pass; D's addresses are all refused, in both families, and never
	// reach the checker.
	for _, q := range fc.asked() {
		if strings.Contains(q, "127.0.0.4") || strings.Contains(q, "10.0.0.1") || !strings.Contains(q, "port=8080") {
			t.Fatalf("the checker was asked %s", q)
		}
	}
	if got := answered(file); strings.Join(got, " ") != "127.0.0.2 127.0.0.3" || strings.Contains(file, "127.0.0.4") || strings.Contains(file, "AAAA") {
		t.Fatalf("www answers %v:\n%s\n%v", got, file, a.logs.lines())
	}
	m := a.metrics()
	for series, want := range map[string]float64{
		`bdns_render_members_refused{name="www",reason="not-granted",zone="example.com"}`: 1,
		`bdns_render_members_refused{name="www",reason="address",zone="example.com"}`:     9,
		`bdns_render_members{name="www",state="admitted",zone="example.com"}`:             3,
		`bdns_render_members{name="www",state="answered",zone="example.com"}`:             2,
		`bdns_render_challenges_total{result="passed",zone="example.com"}`:                2,
		`bdns_render_name_topics{name="www",zone="example.com"}`:                          2,
	} {
		if got := metric(m, series); got != want {
			t.Fatalf("%s is %v, want %v", series, got, want)
		}
	}
	// CAA of A's and B's authorities, deduplicated, never C's; the
	// challenge texts of A, never C's.
	for _, want := range []string{
		`www 60 IN CAA 0 issue "ca.example.net; validationmethods=http-01"` + "\n",
		`www 60 IN CAA 0 issue "ca.example.org; accounturi=https://ca.example.org/acct/1; validationmethods=dns-01"` + "\n",
		`_acme-challenge.www 60 IN TXT "tok-a1"` + "\n", `_acme-challenge.www 60 IN TXT "tok-a2"` + "\n",
	} {
		if !strings.Contains(file, want) {
			t.Fatalf("the zone file lacks %q:\n%s", want, file)
		}
	}
	if strings.Count(file, " IN CAA ") != 2 || strings.Contains(file, "rogue") || strings.Contains(file, "tok-c") {
		t.Fatalf("CAA or _acme-challenge beyond the answered members:\n%s", file)
	}
	// HTTPS from each host record's port and protocols; the binding.
	for _, want := range []string{
		`www 60 IN HTTPS 1 . alpn="h2" ipv4hint="127.0.0.3"` + "\n",
		`www 60 IN HTTPS 1 . alpn="h2,http/1.1" port="8443" ipv4hint="127.0.0.2"` + "\n",
		`_bweb.www 300 IN TXT "v=bweb1 site=` + hex.EncodeToString(siteID[:]) + `"` + "\n",
	} {
		if !strings.Contains(file, want) {
			t.Fatalf("the zone file lacks %q:\n%s", want, file)
		}
	}
	// The member rule is never a record; dnsmasq takes the addresses.
	// Only records count: the header comment carries a hash, whose hex
	// digits can spell the type number by chance.
	records := ""
	for _, line := range strings.Split(file, "\n") {
		if !strings.HasPrefix(line, ";") {
			records += line + "\n"
		}
	}
	if strings.Contains(records, "65534") || !strings.Contains(a.hostsFile("example.com"), "127.0.0.2 www.example.com\n") {
		t.Fatalf("the member rule, or the hosts file:\n%s\n%s", file, a.hostsFile("example.com"))
	}

	// fresh_recheck: a first question takes the checker's verdict as it
	// holds it; a recent verdict is not asked for again, and one half a
	// lifetime old is asked for with fresh=1, so the checker's cache adds
	// nothing to how long a removed server is answered.
	asked := len(fc.asked())
	for _, q := range fc.asked() {
		if strings.Contains(q, "fresh=1") {
			t.Fatalf("a first question asked fresh: %s", q)
		}
	}
	r.now = r.now.Add(10 * time.Second)
	both(t, a, b, "example.com")
	if q := fc.asked()[asked:]; len(q) != 0 {
		t.Fatalf("a recent verdict asked for again: %v", q)
	}
	r.now = r.now.Add(21 * time.Second)
	both(t, a, b, "example.com")
	q := fc.asked()[asked:]
	if len(q) != 2 {
		t.Fatalf("a verdict half a lifetime old: asked %v", q)
	}
	for _, s := range q {
		if !strings.Contains(s, "fresh=1") || !strings.Contains(s, "addr=127.0.0.2") || !strings.Contains(s, "addr=127.0.0.3") {
			t.Fatalf("a verdict half a lifetime old, asked without fresh=1: %v", q)
		}
	}

	// A server stopped stays answered until its lifetime ends, and is
	// gone at the first pass after it.
	fc.setFail("127.0.0.3", true)
	both(t, a, b, "example.com")
	if got := answered(a.zone("example.com")); len(got) != 2 {
		t.Fatalf("within the lifetime: %v", got)
	}
	r.now = r.now.Add(61 * time.Second)
	both(t, a, b, "example.com")
	file = a.zone("example.com")
	if got := answered(file); strings.Join(got, " ") != "127.0.0.2" || strings.Contains(file, "ca.example.net") || strings.Contains(file, "127.0.0.3") {
		t.Fatalf("after a lifetime: %v\n%s", got, file)
	}
	// Failing again a lifetime later, it stays out; passing, it is back.
	r.now = r.now.Add(61 * time.Second)
	both(t, a, b, "example.com")
	if got := answered(a.zone("example.com")); strings.Join(got, " ") != "127.0.0.2" {
		t.Fatalf("a failing server is answered: %v", got)
	}
	fc.setFail("127.0.0.3", false)
	r.now = r.now.Add(61 * time.Second)
	both(t, a, b, "example.com")
	if got := answered(a.zone("example.com")); len(got) != 2 {
		t.Fatalf("the server serving again: %v", got)
	}
	// A finding against A, a good server: challenged at once, within the
	// lifetime, and still answered.
	passed := metric(a.metrics(), `bdns_render_challenges_total{result="passed",zone="example.com"}`)
	before := len(fc.asked())
	f.record(set, findingRec(set, wC, hA, www, uint64(r.now.Unix())+600), wC) //nolint:gosec // a test clock
	both(t, a, b, "example.com")
	if got := metric(a.metrics(), `bdns_render_challenges_total{result="passed",zone="example.com"}`); got != passed+1 {
		t.Fatalf("a finding ran %v challenges, want 1", got-passed)
	}
	// Each renderer asked for a fresh challenge of A's address alone.
	if q := fc.asked()[before:]; len(q) != 2 || q[0] != q[1] || q[0] != "/v1/check?addr=127.0.0.2&fresh=1&name=www.example.com&port=8080&site="+hex.EncodeToString(siteID[:]) {
		t.Fatalf("a finding asked %v", q)
	}
	if got := answered(a.zone("example.com")); len(got) != 2 {
		t.Fatalf("a finding removed a member: %v", got)
	}

	// Every server stopped: the last good set, within its bound, then
	// nothing, and a CAA that forbids issuance.
	fc.setFail("127.0.0.2", true)
	fc.setFail("127.0.0.3", true)
	r.now = r.now.Add(61 * time.Second)
	both(t, a, b, "example.com")
	file = a.zone("example.com")
	if got := answered(file); strings.Join(got, " ") != "127.0.0.2 127.0.0.3" || strings.Contains(file, "127.0.0.4") ||
		metric(a.metrics(), `bdns_render_name_last_good{name="www",zone="example.com"}`) != 1 {
		t.Fatalf("the last good set: %v\n%s", answered(file), file)
	}
	r.now = r.now.Add(130 * time.Second)
	both(t, a, b, "example.com")
	file = a.zone("example.com")
	if got := answered(file); len(got) != 0 || !strings.Contains(file, `www 60 IN CAA 0 issue ";"`+"\n") || strings.Contains(file, "_acme-challenge") || strings.Contains(file, "HTTPS") {
		t.Fatalf("past the bound: %v\n%s", got, file)
	}
	if metric(a.metrics(), `bdns_render_last_good_total{zone="example.com"}`) < 1 {
		t.Fatal("no fallback counted")
	}
}

// A state that changes a protected name without the guard's signature
// is admitted by the host and rendered by no node: each stays on the state
// before it, and the next state that passes renders.
func TestRenderGuard(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	r.ok("set", "@", "300", "CAA", `0 issue "ca.example.org"`)
	guard := zonetest.NewParty(t, 0x44)
	r.hand("", "", nil, func(s *zonerec.RecordSet) { s.Guard = guard.ID })
	base := t.TempDir()
	a, b := r.node(filepath.Join(base, "a"), []zoneArg{com}, nil), r.node(filepath.Join(base, "b"), []zoneArg{com}, nil)
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%v", not, a.logs.lines())
	}
	good := a.zone("example.com")
	admitted := r.eng.admitted
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		for i, l := range leaves {
			if l.Type == zonerec.TypeCAA {
				leaves[i] = mustLeaf(t, "@", "300", "CAA", `0 issue "rogue.example.com"`)
			}
		}
		return leaves
	}, nil)
	if r.eng.admitted == admitted {
		t.Fatal("the host did not admit the guard-marked state")
	}
	not, _ := both(t, a, b, "example.com")
	if not["example.com"] != render.ReasonCheck || a.zone("example.com") != good || strings.Contains(a.zone("example.com"), "rogue") {
		t.Fatalf("not rendered: %v\n%s", not, a.zone("example.com"))
	}
	if !strings.Contains(strings.Join(a.logs.lines(), "\n"), "guard check") {
		t.Fatalf("the log does not name the guard check:\n%v", a.logs.lines())
	}
	// The reads apply the guard check as the renderer does: show marks the
	// state, prints the state that renders, and exits 5; log marks its
	// line; prove gives no proof and exits 5.
	var shown struct {
		Seq     uint64
		Check   string
		Renders *struct {
			Seq    *uint64
			Token  string
			Leaves []leafView
		}
	}
	if out, errw, code := r.run("show", "-json"); code != exitCheck {
		t.Fatalf("show -json: exit %d\n%s%s", code, out, errw)
	} else if err := json.Unmarshal([]byte(out), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.Check != "guard" || shown.Renders == nil || shown.Renders.Seq == nil || *shown.Renders.Seq != shown.Seq-1 {
		t.Fatalf("show -json of a guard-marked state: %+v", shown)
	}
	out := r.exits(exitCheck, "show")
	if !strings.Contains(out, "status   not rendered: fails the guard check\n") ||
		!strings.Contains(out, "renders  seq "+strconv.FormatUint(shown.Seq-1, 10)+", token ") ||
		!strings.Contains(out, `  @ 300 CAA 0 issue "ca.example.org"`) || !strings.Contains(out, "bdns: the state at seq "+strconv.FormatUint(shown.Seq, 10)+" fails the guard check") || !strings.Contains(out, "it is the chain's latest state and is not rendered") {
		t.Fatalf("show of a guard-marked state:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(r.ok("log")), "\n")
	var last string
	for _, l := range lines {
		if strings.HasPrefix(l, "seq ") {
			last = l
		}
	}
	if !strings.HasPrefix(last, "seq "+strconv.FormatUint(shown.Seq, 10)+" ") || !strings.HasSuffix(last, "  not rendered: fails the guard check") {
		t.Fatalf("log of a guard-marked state: %q\n%s", last, strings.Join(lines, "\n"))
	}
	if got := r.exits(exitCheck, "prove", "@", "CAA"); !strings.Contains(got, "fails the guard check") {
		t.Fatalf("prove against a guard-marked state: %s", got)
	}
	// A state that changes nothing protected renders again.
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		for i, l := range leaves {
			if l.Type == zonerec.TypeCAA {
				leaves[i] = mustLeaf(t, "@", "300", "CAA", `0 issue "ca.example.org"`)
			}
		}
		return append(leaves, mustLeaf(t, "www", "300", "A", "192.0.2.80"))
	}, nil)
	if not, _ := both(t, a, b, "example.com"); len(not) != 0 || !strings.Contains(a.zone("example.com"), "www 300 IN A 192.0.2.80\n") {
		t.Fatalf("after a good state: %v\n%s", not, a.zone("example.com"))
	}
	if out := r.ok("show"); strings.Contains(out, "not rendered") || strings.Contains(out, "renders") {
		t.Fatalf("show of a state that renders:\n%s", out)
	}
}

// A host that answers no lookup, as an overlay-bridge facade (it takes
// submissions alone): a read names the host and says to ask an engine.
func TestReadFacadeHost(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /submit", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	facade := httptest.NewServer(mux)
	defer facade.Close()
	zone := strings.Repeat("ab", 32)
	for _, cmd := range []string{"show", "log"} {
		got := r.exits(exitFailed, cmd, "-host", facade.URL, "-zone", zone)
		if !strings.Contains(got, facade.URL+" answered status 404 at /lookup: this host answers no ls_bdns lookup (an overlay-bridge facade, or an engine without the bdns module)") || !strings.Contains(got, "ask an overlay engine instead: -host URL") {
			t.Fatalf("%s from a facade: %s", cmd, got)
		}
	}
}

// An advert name whose advertisement names a host: the checker answers a
// verdict for each address the host name resolves to, the renderer holds
// each address to the public-address rule, and only the one that passes both is answered. A
// checker that cannot judge leaves the last verdicts. Then the zone's
// record host stops
// answering records questions: the zone stays as it was for
// last_good_seconds, and past that its member names answer no member.
func TestRenderAdvertPinned(t *testing.T) {
	r := newRig(t)
	r.init(r.home)
	r.fund()
	com := created(t, "example.com", r.ok("create", "-domain", "example.com"))
	r.ok("set", "@", "3600", "NS", "ns1")
	r.ok("set", "ns1", "300", "A", "192.0.2.53")
	siteID := [32]byte{0xb3, 0x0c}
	binding := `"v=bweb1 site=` + hex.EncodeToString(siteID[:]) + `"`
	r.ok("set", "_bweb.shop", "300", "TXT", binding)
	r.ok("set", "_bweb.www", "300", "TXT", binding)
	r.hand("", "", func(leaves []*zonerec.Leaf) []*zonerec.Leaf {
		adv, err := (&zonerec.MemberRule{Rule: zonerec.RuleAdvert}).Leaf(zonerec.Name{"shop"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := (&zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{zonetest.NewParty(t, 0x21).ID}}).Leaf(zonerec.Name{"www"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return append(leaves, adv, grant)
	}, nil)
	fc, checkerURL := newFakeChecker(t, siteID, 80)
	fc.ads = []fakeAd{{url: "http://shop.test", addrs: []string{"127.0.0.2", "127.0.0.5", "10.0.0.1"}}}
	fc.setFail("127.0.0.5", true)
	n := r.node(filepath.Join(t.TempDir(), "a"), []zoneArg{com}, func(cfg map[string]any) {
		cfg["members"] = map[string]any{"allow_ranges": []string{"127.0.0.0/8"}, "last_good_seconds": 120, "checker": checkerURL}
	})
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("not rendered: %v\n%v", not, n.logs.lines())
	}
	file := n.zone("example.com")
	if !strings.Contains(file, "shop 60 IN A 127.0.0.2\n") || strings.Contains(file, "127.0.0.5") || strings.Contains(file, "10.0.0.1") {
		t.Fatalf("the advert name answers an address whose own challenge failed:\n%s\n%v", file, n.logs.lines())
	}
	if m := n.metrics(); metric(m, `bdns_render_challenges_total{result="passed",zone="example.com"}`) != 1 ||
		metric(m, `bdns_render_challenges_total{result="failed",zone="example.com"}`) != 1 ||
		metric(m, `bdns_render_members_refused{name="shop",reason="address",zone="example.com"}`) != 1 {
		t.Fatalf("one verdict for each address, the public-address rule applied here:\n%s\n%v", m, n.logs.lines())
	}

	// A checker that cannot judge (503): the last verdicts stand, for three
	// lifetimes at most.
	fc.setDown(true)
	r.now = r.now.Add(61 * time.Second)
	if not := n.pass(); len(not) != 0 || n.zone("example.com") != file ||
		metric(n.metrics(), `bdns_render_challenges_total{result="error",zone="example.com"}`) < 1 {
		t.Fatalf("a checker that cannot judge: %v\n%s", not, n.zone("example.com"))
	}
	fc.setDown(false)
	r.now = r.now.Add(61 * time.Second)
	if not := n.pass(); len(not) != 0 || n.zone("example.com") != file {
		t.Fatalf("the checker back: %v\n%s", not, n.zone("example.com"))
	}

	// The record host stops answering records questions.
	r.eng.mu.Lock()
	r.eng.lookupFail = func(q []byte) bool { return bytes.Contains(q, []byte(`"kind":"members"`)) }
	r.eng.mu.Unlock()
	r.now = r.now.Add(61 * time.Second)
	if not := n.pass(); not["example.com"] != render.ReasonUnreachable || n.zone("example.com") != file {
		t.Fatalf("within the bound: %v\n%s", not, n.zone("example.com"))
	}
	r.now = r.now.Add(70 * time.Second)
	if not := n.pass(); len(not) != 0 {
		t.Fatalf("past the bound: %v", not)
	}
	file = n.zone("example.com")
	if strings.Contains(file, "shop 60 IN A") || !strings.Contains(file, `www 60 IN CAA 0 issue ";"`+"\n") {
		t.Fatalf("past the bound, a member name answers a member, or a grant name lacks its CAA:\n%s", file)
	}
}
