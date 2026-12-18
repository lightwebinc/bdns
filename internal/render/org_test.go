package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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
	org := bytes.Repeat([]byte{0x5a}, zonerec.OriginLen)
	listed := []byte{0x02, 1}
	mr := &zonerec.MemberRule{Rule: zonerec.RuleGrant, Keys: [][]byte{listed}, Origin: org, Hall: "example_hall_vkqzmtrwxp"}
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

// newOrgReader maps the configuration onto borg's Decider, one for each
// hall: the bounds, the hosts, and no spend source without a chain view,
// which denies. A short origin, a bad hall and a hall past MaxOrgHalls are
// refused.
func TestNewOrgReader(t *testing.T) {
	c := &OrgConfig{Hosts: []string{"http://127.0.0.1:1", "http://127.0.0.2:1"}, AllowSeconds: 30, DenySeconds: 10, TimeoutSeconds: 5}
	o := newOrgReader(c, 120*time.Second, nil, nil, time.Now)
	const hall = "example_hall_vkqzmtrwxp"
	org := bytes.Repeat([]byte{0x5a}, zonerec.OriginLen)
	perm := "bdns/write/example.com/www.example.com"
	if ok, err := o.Allows(context.Background(), hall, org, []byte{0x02, 1}, perm); ok || err == nil {
		t.Fatalf("no spend source: %v %v", ok, err)
	}
	d := o.halls[hall]
	if d == nil || d.AllowFor != 30*time.Second || d.DenyFor != 10*time.Second || d.StaleFor != 120*time.Second || len(d.Reader.Hosts) != 2 || d.Reader.Spends != nil || d.Reader.Headers != nil {
		t.Fatalf("%+v", d)
	}
	if ok, err := o.Allows(context.Background(), hall, org[:35], []byte{0x02, 1}, perm); ok || err == nil {
		t.Fatalf("short origin: %v %v", ok, err)
	}
	if ok, err := o.Allows(context.Background(), "Not a hall", org, []byte{0x02, 1}, perm); ok || err == nil {
		t.Fatalf("bad hall: %v %v", ok, err)
	}
	for i := len(o.halls); i < MaxOrgHalls; i++ {
		o.halls[fmt.Sprintf("h%d", i)] = d
	}
	if _, err := o.Allows(context.Background(), "other_hall_vkqzmtrwxp", org, []byte{0x02, 1}, perm); !errors.Is(err, ErrOrgHalls) {
		t.Fatalf("halls: %v", err)
	}
}

func TestOrgConfig(t *testing.T) {
	for _, c := range []struct {
		org OrgConfig
		ok  bool
	}{
		{OrgConfig{}, true},
		{OrgConfig{Hosts: []string{"http://127.0.0.1:8080/", "http://127.0.0.2:8080"}}, true},
		{OrgConfig{Hosts: []string{"http://127.0.0.1:8080/"}}, false},
		{OrgConfig{Hosts: []string{"http://127.0.0.1:8080/", "http://127.0.0.1:8080"}}, false},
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
