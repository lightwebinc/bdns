package watch

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, org string) *testCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{org}, CommonName: org + " root"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: k}
}

var serial int64 = 100

// issue is a certificate for names under a new P-384 key; poison makes it a
// precertificate (RFC 6962 section 3.1).
func (ca *testCA) issue(t *testing.T, poison bool, names ...string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
	if poison {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der, k
}

func op24(b []byte) []byte {
	return append([]byte{byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
}

// leaf is a MerkleTreeLeaf and its extra_data for a certificate or a
// precertificate (the TBS in the leaf is not read, so it is a stand-in).
func leaf(der []byte, pre bool) (string, string) {
	l := make([]byte, 12)
	binary.BigEndian.PutUint64(l[2:10], 1)
	if !pre {
		return base64.StdEncoding.EncodeToString(append(l, op24(der)...)), ""
	}
	binary.BigEndian.PutUint16(l[10:12], 1)
	l = append(l, make([]byte, 32)...)
	l = append(l, op24([]byte{0x30, 0})...)
	return base64.StdEncoding.EncodeToString(l), base64.StdEncoding.EncodeToString(append(op24(der), 0, 0, 0))
}

// fakeLog serves get-sth and get-entries over a list it is appended to,
// answering at most two entries a request.
type fakeLog struct {
	mu      sync.Mutex
	entries [][2]string
	// sizeOverride, when set, is the tree size get-sth shows.
	sizeOverride *int
	// key signs the tree head; badSig spoils the signature.
	key    *ecdsa.PrivateKey
	badSig bool
	// redirect answers every request with a redirect.
	redirect bool
}

func (f *fakeLog) add(der []byte, pre bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, b := leaf(der, pre)
	f.entries = append(f.entries, [2]string{a, b})
}

func (f *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.redirect {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		return
	}
	switch r.URL.Path {
	case "/log/ct/v1/get-sth":
		size := len(f.entries)
		if f.sizeOverride != nil {
			size = *f.sizeOverride
		}
		root := make([]byte, 32)
		sth := map[string]any{"tree_size": size, "timestamp": 1000, "sha256_root_hash": base64.StdEncoding.EncodeToString(root)}
		if f.key != nil {
			d := sha256.Sum256(TreeHeadInput(1000, uint64(size), root)) //nolint:gosec // a test size
			sig, _ := ecdsa.SignASN1(rand.Reader, f.key, d[:])
			if f.badSig {
				sig[len(sig)-1] ^= 1
			}
			ds := append([]byte{4, 3, byte(len(sig) >> 8), byte(len(sig))}, sig...)
			sth["tree_head_signature"] = base64.StdEncoding.EncodeToString(ds)
		}
		_ = json.NewEncoder(w).Encode(sth)
	case "/log/ct/v1/get-entries":
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		end, _ := strconv.Atoi(r.URL.Query().Get("end"))
		end = min(end, start+1, len(f.entries)-1)
		var out []map[string]string
		for i := start; i <= end; i++ {
			out = append(out, map[string]string{"leaf_input": f.entries[i][0], "extra_data": f.entries[i][1]})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": out})
	default:
		http.NotFound(w, r)
	}
}

func spki(t *testing.T, k *ecdsa.PrivateKey) [32]byte {
	b, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{RawSubjectPublicKeyInfo: b}
	return SPKIHash(c)
}

// A listed key from an allowed issuer is silent; an unlisted key, a wrong
// issuer and a precertificate with an unlisted key are reported; a name no
// policy holds is not; a wildcard covers one label; the position survives
// a restart and a new log starts at its size.
func TestWatcher(t *testing.T) {
	lab, other := newCA(t, "Lab CA"), newCA(t, "Other CA")
	logKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // a CT log's key, as logs use: not ours to choose
	fl := &fakeLog{key: logKey}
	srv := httptest.NewTLSServer(fl)
	defer srv.Close()
	pub, _ := x509.MarshalPKIXPublicKey(&logKey.PublicKey)

	// One entry before the watcher first sees the log: not read.
	early, _ := other.issue(t, false, "shop.example.com")
	fl.add(early, false)

	listed, lk := lab.issue(t, false, "shop.example.com")
	unlisted, _ := lab.issue(t, false, "shop.example.com")
	wrongCA, wk := other.issue(t, false, "*.example.com")
	pre, _ := lab.issue(t, true, "shop.example.com")
	elsewhere, _ := other.issue(t, false, "www.example.org")
	deep, _ := other.issue(t, false, "*.a.shop.example.com")

	cfg := Config{Logs: []LogConfig{{URL: srv.URL + "/log", PublicKey: base64.StdEncoding.EncodeToString(pub)}}, StateFile: filepath.Join(t.TempDir(), "watch.json"),
		Issuers: map[string][]string{"ca.lab.example": {"Lab CA"}}}
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	cl, err := NewRFC6962(cfg.Logs[0].URL, cfg.Logs[0].PublicKey, 5*time.Second, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	w, err := New(cfg, []Log{cl})
	if err != nil {
		t.Fatal(err)
	}
	var got []Finding
	w.Report = func(f Finding) { got = append(got, f) }
	w.Error = func(l string, err error) { t.Fatalf("%s: %v", l, err) }
	w.SetPolicy("example.com", Policy{"shop.example.com": {Keys: map[[32]byte]bool{spki(t, lk): true, spki(t, wk): true}, CAs: map[string]bool{"ca.lab.example": true}}})
	w.Round(context.Background())
	if len(got) != 0 {
		t.Fatalf("first round read old entries: %v", got)
	}
	for _, c := range []struct {
		der []byte
		pre bool
	}{{listed, false}, {unlisted, false}, {wrongCA, false}, {pre, true}, {elsewhere, false}, {deep, false}, {unlisted, false}} {
		fl.add(c.der, c.pre)
	}
	w.Round(context.Background())
	want := []struct {
		reason string
		pre    bool
		index  uint64
	}{{ReasonKey, false, 2}, {ReasonIssuer, false, 3}, {ReasonKey, true, 4}}
	if len(got) != len(want) {
		t.Fatalf("findings %d: %v", len(got), got)
	}
	for i, wnt := range want {
		if got[i].Reason != wnt.reason || got[i].Precert != wnt.pre || got[i].Index != wnt.index || got[i].Name != "shop.example.com" || got[i].Zone != "example.com" {
			t.Fatalf("finding %d: %+v", i, got[i])
		}
	}
	if got[0].String() == "" {
		t.Fatal("no line")
	}
	// A restart reads on from the position kept: nothing again.
	w2, err := New(cfg, []Log{cl})
	if err != nil {
		t.Fatal(err)
	}
	w2.Report = func(f Finding) { t.Fatalf("again: %v", f) }
	w2.SetPolicy("example.com", w.zones["example.com"])
	w2.Round(context.Background())
	if w2.pos[cl.Name()] != 8 {
		t.Fatalf("position %d", w2.pos[cl.Name()])
	}
}

// A name whose members list no key is held to its issuer alone; an
// authority with no issuer names configured passes nothing; a name with no
// authority at all (CAA forbids issuance) reports every certificate.
func TestCheckIssuerOnly(t *testing.T) {
	lab := newCA(t, "Lab CA")
	der, _ := lab.issue(t, false, "www.example.com")
	c, _ := x509.ParseCertificate(der)
	issuers := map[string][]string{"ca.lab.example": {"lab ca"}}
	if f := Check(map[string]Policy{"example.com": {"www.example.com": {CAs: map[string]bool{"ca.lab.example": true}}}}, issuers, c); len(f) != 0 {
		t.Fatalf("no keys, allowed issuer: %v", f)
	}
	if f := Check(map[string]Policy{"example.com": {"www.example.com": {CAs: map[string]bool{"ca.unmapped.example": true}}}}, issuers, c); len(f) != 1 || f[0].Reason != ReasonIssuer {
		t.Fatalf("unmapped authority: %v", f)
	}
	if f := Check(map[string]Policy{"example.com": {"www.example.com": {}}}, issuers, c); len(f) != 1 || f[0].Reason != ReasonIssuer {
		t.Fatalf("no authority: %v", f)
	}
}

func TestParseEntryRefuses(t *testing.T) {
	if c, _, err := ParseEntry([]byte{1, 0}, nil); c != nil || err != nil {
		t.Fatal("short leaf")
	}
	l := make([]byte, 12)
	if _, _, err := ParseEntry(append(l, 0, 0, 9, 1), nil); err == nil {
		t.Fatal("cut short")
	}
	for _, u := range []string{"ftp://x", "http://ct.example.net/log", "https://ct.example.net/log?x=1"} {
		if _, err := NewRFC6962(u, "", time.Second, nil); err == nil {
			t.Fatalf("%s taken", u)
		}
	}
	if err := (&Config{Logs: []LogConfig{{URL: "https://x"}}}).Check(); err == nil {
		t.Fatal("no state file")
	}
	if err := (&Config{Logs: []LogConfig{{URL: "http://x"}}, StateFile: "/s"}).Check(); err == nil {
		t.Fatal("http log")
	}
	if err := (&Config{Logs: []LogConfig{{URL: "https://x", PublicKey: "not a key"}}, StateFile: "/s"}).Check(); err == nil {
		t.Fatal("bad key")
	}
}

// newTestWatcher is a watcher over one fake log, with every report kept.
type kept struct {
	findings []Finding
	parse    []uint64
	shrunk   [][2]uint64
	bad      []error
	errs     []error
}

func newTestWatcher(t *testing.T, fl *fakeLog, key string) (*Watcher, *kept, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(fl)
	t.Cleanup(srv.Close)
	cfg := Config{Logs: []LogConfig{{URL: srv.URL + "/log", PublicKey: key}}, StateFile: filepath.Join(t.TempDir(), "w.json"), FromStart: true}
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	cl, err := NewRFC6962(cfg.Logs[0].URL, key, 5*time.Second, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	w, err := New(cfg, []Log{cl})
	if err != nil {
		t.Fatal(err)
	}
	k := &kept{}
	w.Report = func(f Finding) { k.findings = append(k.findings, f) }
	w.ParseError = func(_ string, i uint64, _ error) { k.parse = append(k.parse, i) }
	w.Shrunk = func(_ string, size, before uint64) { k.shrunk = append(k.shrunk, [2]uint64{size, before}) }
	w.BadSTH = func(_ string, err error) { k.bad = append(k.bad, err) }
	w.Error = func(_ string, err error) { k.errs = append(k.errs, err) }
	return w, k, srv
}

// A certificate entry that does not parse is counted and passed over; a
// leaf that is no certificate entry is passed over silently.
func TestParseErrorsCounted(t *testing.T) {
	lab := newCA(t, "Lab CA")
	good, _ := lab.issue(t, false, "shop.example.com")
	fl := &fakeLog{}
	fl.add(good, false)
	l := make([]byte, 12)
	broken := base64.StdEncoding.EncodeToString(append(l, 0, 0, 9, 1))
	other := base64.StdEncoding.EncodeToString([]byte{0, 1, 2})
	fl.entries = append(fl.entries, [2]string{broken, ""}, [2]string{other, ""}, [2]string{"!!", ""})
	w, k, _ := newTestWatcher(t, fl, "")
	w.Round(context.Background())
	if len(k.parse) != 2 || k.parse[0] != 1 || k.parse[1] != 3 || len(k.errs) != 0 || w.pos[w.logs[0].Name()] != 4 {
		t.Fatalf("parse %v errs %v pos %d", k.parse, k.errs, w.pos[w.logs[0].Name()])
	}
}

// A tree head smaller than one seen before is reported and the position
// stays; growth again reads on.
func TestShrinkReported(t *testing.T) {
	lab := newCA(t, "Lab CA")
	fl := &fakeLog{}
	for range 3 {
		d, _ := lab.issue(t, false, "a.example.com")
		fl.add(d, false)
	}
	w, k, _ := newTestWatcher(t, fl, "")
	w.Round(context.Background())
	one := 1
	fl.sizeOverride = &one
	w.Round(context.Background())
	if len(k.shrunk) != 1 || k.shrunk[0] != [2]uint64{1, 3} || w.pos[w.logs[0].Name()] != 3 {
		t.Fatalf("shrunk %v pos %d", k.shrunk, w.pos[w.logs[0].Name()])
	}
	fl.sizeOverride = nil
	w.Round(context.Background())
	if len(k.shrunk) != 1 || len(k.errs) != 0 {
		t.Fatalf("after: %v %v", k.shrunk, k.errs)
	}
}

// A redirect is not followed: the round fails.
func TestRedirectRefused(t *testing.T) {
	fl := &fakeLog{redirect: true}
	w, k, _ := newTestWatcher(t, fl, "")
	w.Round(context.Background())
	if len(k.errs) != 1 || w.pos[w.logs[0].Name()] != 0 {
		t.Fatalf("errs %v", k.errs)
	}
}

// With a key, a tree head whose signature does not verify is not used and
// is reported; under another key too; with the right one it is read.
func TestSTHSignature(t *testing.T) {
	lab := newCA(t, "Lab CA")
	logKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemOf := func(k *ecdsa.PrivateKey) string {
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	d, _ := lab.issue(t, false, "a.example.com")
	fl := &fakeLog{key: logKey, badSig: true}
	fl.add(d, false)
	w, k, _ := newTestWatcher(t, fl, pemOf(logKey))
	w.Round(context.Background())
	if len(k.bad) != 1 || !errors.Is(k.bad[0], ErrBadSTH) || w.pos[w.logs[0].Name()] != 0 {
		t.Fatalf("bad signature: %v pos %d", k.bad, w.pos[w.logs[0].Name()])
	}
	fl.badSig = false
	w.Round(context.Background())
	if len(k.bad) != 1 || w.pos[w.logs[0].Name()] != 1 {
		t.Fatalf("good signature: %v pos %d", k.bad, w.pos[w.logs[0].Name()])
	}
	w2, k2, _ := newTestWatcher(t, fl, pemOf(otherKey))
	w2.Round(context.Background())
	if len(k2.bad) != 1 {
		t.Fatalf("another key: %v", k2.bad)
	}
	// An RSA signature verifies under an RSA key; a SHA-1 one never does.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	root := make([]byte, 32)
	dg := sha256.Sum256(TreeHeadInput(5, 7, root))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, dg[:])
	ds := append([]byte{4, 1, byte(len(sig) >> 8), byte(len(sig))}, sig...)
	if err := VerifySTH(&rk.PublicKey, 5, 7, root, ds); err != nil {
		t.Fatal(err)
	}
	if err := VerifySTH(&rk.PublicKey, 5, 8, root, ds); !errors.Is(err, ErrBadSTH) {
		t.Fatal("another size verified")
	}
	ds[0] = 2
	if err := VerifySTH(&rk.PublicKey, 5, 7, root, ds); !errors.Is(err, ErrBadSTH) {
		t.Fatal("SHA-1")
	}
}
