package watch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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
	switch r.URL.Path {
	case "/log/ct/v1/get-sth":
		_ = json.NewEncoder(w).Encode(map[string]any{"tree_size": len(f.entries)})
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
	fl := &fakeLog{}
	srv := httptest.NewServer(fl)
	defer srv.Close()

	// One entry before the watcher first sees the log: not read.
	early, _ := other.issue(t, false, "shop.example.com")
	fl.add(early, false)

	listed, lk := lab.issue(t, false, "shop.example.com")
	unlisted, _ := lab.issue(t, false, "shop.example.com")
	wrongCA, wk := other.issue(t, false, "*.example.com")
	pre, _ := lab.issue(t, true, "shop.example.com")
	elsewhere, _ := other.issue(t, false, "www.example.org")
	deep, _ := other.issue(t, false, "*.a.shop.example.com")

	cfg := Config{Logs: []string{srv.URL + "/log"}, StateFile: filepath.Join(t.TempDir(), "watch.json"),
		Issuers: map[string][]string{"ca.lab.example": {"Lab CA"}}}
	if err := cfg.Check(); err != nil {
		t.Fatal(err)
	}
	cl, err := NewRFC6962(cfg.Logs[0], 5*time.Second)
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
	if _, err := NewRFC6962("ftp://x", time.Second); err == nil {
		t.Fatal("ftp")
	}
	if err := (&Config{Logs: []string{"https://x"}}).Check(); err == nil {
		t.Fatal("no state file")
	}
}
