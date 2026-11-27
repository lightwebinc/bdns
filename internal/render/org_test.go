package render

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/bdns/zonerec"
)

// fakeOrg grants by writer, and fails while err is set; stale makes a
// failure an allow kept through it.
type fakeOrg struct {
	grants map[string]bool
	err    error
	stale  bool
	asked  []string
}

func (f *fakeOrg) Allows(_ context.Context, hall string, org, subject []byte, permission string) (bool, error) {
	f.asked = append(f.asked, fmt.Sprintf("%s %x %x %s", hall, org, subject, permission))
	if f.err != nil {
		if f.stale && f.grants[string(subject)] {
			return true, fmt.Errorf("%w: %v", ErrOrgStale, f.err)
		}
		return false, f.err
	}
	return f.grants[string(subject)], nil
}

// A grant naming an organization admits its listed keys and the writers
// the organization grants bdns/write/<zone>/<name>; a writer it does not
// grant is not granted; when it cannot be read, only the listed keys are
// answered, unless an allow stands through the outage; with no reader
// configured, the same.
func TestMemberNameOrg(t *testing.T) {
	site := [32]byte{0xe0}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := CheckAnswer{Site: r.URL.Query().Get("site")}
		for _, s := range r.URL.Query()["addr"] {
			a.Servers = append(a.Servers, Verdict{Address: s, Port: 80, Pass: true})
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
	www := zonerec.Name{"www"}
	answer := []*zonerec.Leaf{txtLeaf(t, "_bweb.www", fmt.Sprintf(`"v=bweb1 site=%x"`, site))}
	recs := &records{hosts: map[string]*zonerec.Host{}}
	org := append([]byte{0x02}, make([]byte, 32)...)
	listed := []byte{0x02, 1}
	mr := &zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{listed}, Org: org, Hall: "example_hall_vkqzmtrwxp"}
	for i := byte(1); i <= 3; i++ {
		writer, host := []byte{0x02, i}, []byte{0x03, i}
		recs.members = append(recs.members, &zonerec.Kept{Names: host,
			Attached: &zonerec.Attached{Kind: zonerec.KindMember, Writer: writer, Name: www, Expiry: 1 << 40}})
		recs.hosts[string(host)] = &zonerec.Host{Host: host, Addresses: [][]byte{{198, 51, 100, i}}, Port: 443}
	}
	st := &memberState{good: map[string]*lastGood{}, adverts: map[string]*advertSet{}}
	pass := func() *nameOutcome {
		return r.memberName(context.Background(), "example.com", st, recs, answer, rule{name: www, mr: mr}, map[string]bool{}, map[string]bool{}, clock)
	}
	fo := &fakeOrg{grants: map[string]bool{string([]byte{0x02, 2}): true}}
	r.Org = fo
	o := pass()
	if o.admitted != 2 || len(o.answered) != 2 || o.refused[RefusedNotGranted] != 1 {
		t.Fatalf("org: admitted %d, answered %d, refused %v", o.admitted, len(o.answered), o.refused)
	}
	want := "example_hall_vkqzmtrwxp " + fmt.Sprintf("%x", org) + " 0202 bdns/write/example.com/www.example.com"
	if len(fo.asked) != 2 || fo.asked[0] != want {
		t.Fatalf("asked %q", fo.asked)
	}
	// The organization cannot be read: its writers are not admitted, the
	// listed key is.
	fo.err = errors.New("no host answers")
	if o = pass(); o.admitted != 1 || o.refused[RefusedOrgUnread] != 2 {
		t.Fatalf("unread: admitted %d, refused %v", o.admitted, o.refused)
	}
	// An allow kept through the outage stands.
	fo.stale = true
	if o = pass(); o.admitted != 2 || o.refused[RefusedOrgUnread] != 1 {
		t.Fatalf("stale: admitted %d, refused %v", o.admitted, o.refused)
	}
	// No reader configured: the listed keys only.
	r.Org = nil
	if o = pass(); o.admitted != 1 || o.refused[RefusedOrgUnread] != 2 {
		t.Fatalf("no reader: admitted %d, refused %v", o.admitted, o.refused)
	}
}

// noHeaders validates nothing; the reader under test never gets as far.
type noHeaders struct{}

func (noHeaders) IsValidRootForHeight(context.Context, *chainhash.Hash, uint32) (bool, error) {
	return false, nil
}
func (noHeaders) CurrentHeight(context.Context) (uint32, error) { return 1, nil }

// nilSpends answers nothing; the reader under test never gets as far.
type nilSpends struct{}

func (nilSpends) Spender(context.Context, string, uint32) (string, error) { return "", nil }

// The organization reader fails closed and asks a failed host once a
// deny_seconds; an allow read before an outage stands within staleFor and
// not past it.
func TestOrgReaderOutage(t *testing.T) {
	asks := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asks++
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clock := time.Unix(5000, 0)
	o := &orgReader{client: &reader.Client{Hosts: []string{srv.URL}, Headers: noHeaders{}, Timeout: time.Second}, spends: nilSpends{},
		allowFor: 30 * time.Second, denyFor: 10 * time.Second, staleFor: 600 * time.Second, now: func() time.Time { return clock },
		views: map[string]*orgView{}, answers: map[string]orgAnswer{}, failed: map[string]orgFailure{}}
	org := append([]byte{0x02}, make([]byte, 32)...)
	const hall, perm = "example_hall_vkqzmtrwxp", "bdns/write/example.com/www.example.com"
	// A read cut short by the caller's own context is not kept.
	cut, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := o.Allows(cut, hall, org, []byte{0x02, 9}, perm); ok || err == nil || len(o.failed) != 0 {
		t.Fatalf("cancelled: %v %v, %d kept", ok, err, len(o.failed))
	}
	ok, err := o.Allows(context.Background(), hall, org, []byte{0x02, 9}, perm)
	if ok || err == nil || errors.Is(err, ErrOrgStale) || asks == 0 {
		t.Fatalf("down, never read: %v %v", ok, err)
	}
	n := asks
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 8}, perm); ok || err == nil || asks != n {
		t.Fatalf("within deny_seconds a failure is not read again: %v %v, %d asks", ok, err, asks-n)
	}
	// A writer allowed before the outage.
	o.answers[hall+"|"+fmt.Sprintf("%x", org)+"|0207|"+perm] = orgAnswer{allow: true, at: clock}
	clock = clock.Add(11 * time.Second)
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 7}, perm); !ok || !errors.Is(err, ErrOrgStale) || asks == n {
		t.Fatalf("stale allow: %v %v", ok, err)
	}
	clock = clock.Add(600 * time.Second)
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 7}, perm); ok || err == nil {
		t.Fatalf("past staleFor: %v %v", ok, err)
	}
	// A view read 11 s ago: kept for a writer with an allow, read again
	// for a writer denied, so a writer just granted waits deny_seconds.
	o.views[hall+"|"+fmt.Sprintf("%x", org)] = &orgView{view: &reader.OrgView{ChainView: &reader.ChainView{Hall: hall, Org: org}, Token: &borgrec.Org{Seq: 4}}, at: clock.Add(-11 * time.Second)}
	o.failed = map[string]orgFailure{}
	o.answers[hall+"|"+fmt.Sprintf("%x", org)+"|0206|"+perm] = orgAnswer{allow: true, seq: 4, at: clock.Add(-11 * time.Second)}
	o.answers[hall+"|"+fmt.Sprintf("%x", org)+"|0205|"+perm] = orgAnswer{allow: false, seq: 4, at: clock.Add(-11 * time.Second)}
	n = asks
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 6}, perm); !ok || err != nil || asks != n {
		t.Fatalf("allow within allow_seconds: %v %v, %d asks", ok, err, asks-n)
	}
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 5}, perm); ok || err == nil || asks == n {
		t.Fatalf("a deny past deny_seconds reads the token again: %v %v, %d asks", ok, err, asks-n)
	}
	// No host answers the grants: a failed read. An allow of the same seq
	// stands; one of an earlier seq, a later token verified, never does;
	// with staleFor zero none does.
	o.views[hall+"|"+fmt.Sprintf("%x", org)] = &orgView{view: &reader.OrgView{ChainView: &reader.ChainView{Hall: hall, Org: org}, Token: &borgrec.Org{Seq: 4}}, at: clock}
	o.answers[hall+"|"+fmt.Sprintf("%x", org)+"|0204|"+perm] = orgAnswer{allow: true, seq: 4, at: clock.Add(-31 * time.Second)}
	o.answers[hall+"|"+fmt.Sprintf("%x", org)+"|0203|"+perm] = orgAnswer{allow: true, seq: 3, at: clock.Add(-31 * time.Second)}
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 4}, perm); !ok || !errors.Is(err, ErrOrgStale) {
		t.Fatalf("grants unanswered, same seq: %v %v", ok, err)
	}
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 3}, perm); ok || err == nil || errors.Is(err, ErrOrgStale) {
		t.Fatalf("an allow of an earlier seq: %v %v", ok, err)
	}
	o.staleFor = 0
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 4}, perm); ok || err == nil {
		t.Fatalf("staleFor zero: %v %v", ok, err)
	}
	// No spend source: nothing is current.
	o.spends = nil
	if ok, err = o.Allows(context.Background(), hall, org, []byte{0x02, 7}, perm); ok || err == nil {
		t.Fatalf("no spends: %v %v", ok, err)
	}
}

func TestOrgConfig(t *testing.T) {
	for _, c := range []struct {
		org OrgConfig
		ok  bool
	}{
		{OrgConfig{}, true},
		{OrgConfig{Hosts: []string{"http://127.0.0.1:8080/"}}, true},
		{OrgConfig{AllowSeconds: 5}, false},
		{OrgConfig{Hosts: []string{"ftp://x"}}, false},
		{OrgConfig{Hosts: []string{"http://x"}, AllowSeconds: 61}, false},
		{OrgConfig{Hosts: []string{"http://x"}, AllowSeconds: 5, DenySeconds: 6}, false},
	} {
		m := MembersConfig{Org: c.org}
		if err := m.check(); (err == nil) != c.ok {
			t.Fatalf("%+v: %v", c.org, err)
		}
		if c.ok && len(c.org.Hosts) > 0 && (m.Org.AllowSeconds != 30 || m.Org.DenySeconds != 10 || m.Org.Hosts[0] != "http://127.0.0.1:8080") {
			t.Fatalf("defaults %+v", m.Org)
		}
	}
}
