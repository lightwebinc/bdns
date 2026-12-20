package render

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lightwebinc/bdns/zonerec"
)

// At a signed front door (a cut of a signed origin) a member whose host
// record lists no TLS key is not answered; each other host is asked its own
// pins and port with the name; a passing verdict that shows no listed key
// fails, as one from a checker that does not know pins; and the answered
// members' keys are written as TLSA 3 1 1 at _<port>._tcp.<name>.
func TestSignedFrontDoorTLS(t *testing.T) {
	site := [32]byte{0xef}
	hexSite := fmt.Sprintf("%x", site)
	keyA, keyB, keyC := sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b")), sha256.Sum256([]byte("c"))
	var asked []url.Values
	oldChecker := map[string]bool{"198.51.100.3": true}
	noHandshake := map[string]bool{"198.51.100.2": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		asked = append(asked, q)
		a := CheckAnswer{Site: q.Get("site")}
		for _, s := range q["addr"] {
			v := Verdict{Address: s, Port: 80, Pass: true}
			if !oldChecker[s] && len(q["pin"]) > 0 {
				presented := q["pin"][0]
				if noHandshake[s] {
					presented = ""
				}
				v.TLS = &presented
			}
			a.Servers = append(a.Servers, v)
		}
		_ = json.NewEncoder(w).Encode(a)
	}))
	defer srv.Close()
	clock := time.Unix(10000, 0)
	cfg := &Config{Members: MembersConfig{Checker: srv.URL, AllowRanges: []string{"198.51.100.0/24"}}}
	if err := cfg.Members.check(); err != nil {
		t.Fatal(err)
	}
	r := &Renderer{cfg: cfg, health: map[string]health{}, logged: map[string]string{}, Now: func() time.Time { return clock }}
	r.checker = newChecker(&cfg.Members, func() time.Time { return r.Now() })
	shop := zonerec.Name{"shop"}
	answer := []*zonerec.Leaf{txtLeaf(t, "_bweb.shop", `"v=bweb1 site=`+hexSite+`"`)}
	recs := &records{hosts: map[string]*zonerec.Host{}}
	mr := &zonerec.MemberRule{Rule: zonerec.RuleGrant}
	tlsOf := [][][32]byte{{keyA}, nil, {keyB, keyC}, {keyA}}
	for i, tl := range tlsOf {
		writer, host := []byte{0x02, byte(i)}, []byte{0x03, byte(i)}
		mr.Keys = append(mr.Keys, writer)
		recs.members = append(recs.members, &zonerec.Kept{Names: host,
			Attached: &zonerec.Attached{Kind: zonerec.KindMember, Writer: writer, Name: shop, Expiry: 1 << 40}})
		port := uint16(443)
		if i == 2 {
			port = 8443
		}
		recs.hosts[string(host)] = &zonerec.Host{Host: host, Addresses: [][]byte{{198, 51, 100, byte(i)}}, Port: port, TLS: tl}
	}
	st := &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}}
	o := r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: shop, mr: mr}, true, map[string]bool{}, map[string]bool{}, clock)
	if o.refused[RefusedNoTLS] != 1 || o.admitted != 3 {
		t.Fatalf("refused %v, admitted %d", o.refused, o.admitted)
	}
	// Hosts 0 and 3 share their pin and port: one question. Host 2 its own.
	if len(asked) != 2 {
		t.Fatalf("asked %d questions", len(asked))
	}
	for _, q := range asked {
		if q.Get("name") != "shop.example.com" || len(q["pin"]) == 0 {
			t.Fatalf("question %v", q)
		}
		if q.Get("addr") == "198.51.100.2" && (q.Get("tls_port") != "8443" || len(q["pin"]) != 2) {
			t.Fatalf("host 2's question %v", q)
		}
	}
	// Host 2 made no handshake (no certificate yet): it passes. Host 3's
	// checker left the field out: it fails.
	if len(o.answered) != 2 || o.refused[RefusedChallenge] != 1 {
		t.Fatalf("answered %d, refused %v", len(o.answered), o.refused)
	}
	leaves := r.memberLeaves(o, recs, 60, clock)
	var tlsa []string
	for _, l := range leaves {
		if l.Type == 52 {
			for _, d := range l.Data {
				tlsa = append(tlsa, strings.Join(l.Name, ".")+" "+hex.EncodeToString(d.Wire(nil)))
			}
		}
	}
	want := map[string]bool{}
	for _, w := range []struct {
		port string
		k    [32]byte
	}{{"443", keyA}, {"8443", keyB}, {"8443", keyC}} {
		want["_"+w.port+"._tcp.shop 030101"+hex.EncodeToString(w.k[:])] = true
	}
	if len(tlsa) != 3 {
		t.Fatalf("TLSA %v", tlsa)
	}
	for _, x := range tlsa {
		if !want[x] {
			t.Fatalf("TLSA %q not wanted: %v", x, tlsa)
		}
	}
	// A lifetime on, host 2 was answered: no handshake now fails it.
	clock = clock.Add(61 * time.Second)
	o = r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: shop, mr: mr}, true, map[string]bool{}, map[string]bool{}, clock)
	if len(o.answered) != 1 || o.refused[RefusedChallenge] != 2 {
		t.Fatalf("established: answered %d, refused %v", len(o.answered), o.refused)
	}
	// A name answered unsigned that becomes signed: its servers must show a key.
	st2 := &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}}
	clock = clock.Add(2 * time.Hour)
	if o = r.memberName(context.Background(), "example.com", st2, recs, answer, rule{name: shop, mr: mr}, false, map[string]bool{}, map[string]bool{}, clock); len(o.answered) != 4 {
		t.Fatalf("unsigned first: answered %d", len(o.answered))
	}
	clock = clock.Add(time.Second)
	o = r.memberName(context.Background(), "example.com", st2, recs, answer, rule{name: shop, mr: mr}, true, map[string]bool{}, map[string]bool{}, clock)
	for _, sv := range o.answered {
		if sv.addr.String() == "198.51.100.2" {
			t.Fatal("a server answered unsigned passed the signed name with no handshake")
		}
	}
	// An unsigned name: no pins asked, no TLSA, no key required.
	asked = nil
	o = r.memberName(context.Background(), "example.com", &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}},
		recs, answer, rule{name: shop, mr: mr}, false, map[string]bool{}, map[string]bool{}, clock.Add(time.Hour))
	if o.refused[RefusedNoTLS] != 0 || o.admitted != 4 || len(asked) != 1 || asked[0].Get("pin") != "" {
		t.Fatalf("unsigned: refused %v, admitted %d, asked %v", o.refused, o.admitted, asked)
	}
	for _, l := range r.memberLeaves(o, recs, 60, clock) {
		if l.Type == 52 {
			t.Fatal("TLSA at an unsigned name")
		}
	}
}

// A handshake with an unlisted key fails a passing verdict.
func TestTLSHoldUnlisted(t *testing.T) {
	k := sha256.Sum256([]byte("a"))
	other := hex.EncodeToString(make([]byte, 32))
	listed := hex.EncodeToString(k[:])
	a := &CheckAnswer{Servers: []Verdict{{Pass: true, TLS: &other}, {Pass: true, TLS: &listed}}}
	(&tlsCheck{pins: [][32]byte{k}}).hold(a)
	if a.Servers[0].Pass || !strings.HasPrefix(a.Servers[0].Reason, "tls key") || !a.Servers[1].Pass {
		t.Fatalf("%+v", a.Servers)
	}
}

// No handshake passes a server not yet answered, and fails one in the
// last good set: a member answered at the unsigned name, or answered
// before, must show a listed key.
func TestTLSHoldEstablished(t *testing.T) {
	k := sha256.Sum256([]byte("a"))
	none := ""
	a := &CheckAnswer{Servers: []Verdict{{Address: "198.51.100.1", Pass: true, TLS: &none}, {Address: "198.51.100.2", Pass: true, TLS: &none}}}
	(&tlsCheck{pins: [][32]byte{k}, established: map[netip.Addr]bool{netip.MustParseAddr("198.51.100.2"): true}}).hold(a)
	if !a.Servers[0].Pass || a.Servers[1].Pass || !strings.HasPrefix(a.Servers[1].Reason, "tls key") {
		t.Fatalf("%+v", a.Servers)
	}
}
