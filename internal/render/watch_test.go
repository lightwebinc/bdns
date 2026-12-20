package render

import (
	"testing"

	"github.com/lightwebinc/bdns/internal/watch"
	"github.com/lightwebinc/bdns/zonerec"
)

// The watcher's policy is each grant name's admitted host records: their
// TLS keys and authorities; an advert name is not watched, and a grant name
// with no admitted member allows nothing.
func TestWatchPolicy(t *testing.T) {
	k1, k2 := [32]byte{1}, [32]byte{2}
	names := []*nameOutcome{
		{name: zonerec.Name{"Shop"}, grant: true, hosts: []*zonerec.Host{{TLS: [][32]byte{k1}, CA: "ca.example.org"}, {TLS: [][32]byte{k2}}}},
		{name: nil, grant: true},
		{name: zonerec.Name{"www"}},
	}
	p := watchPolicy("Example.com.", names)
	shop := p["shop.example.com"]
	if len(p) != 2 || !shop.Keys[k1] || !shop.Keys[k2] || !shop.CAs["ca.example.org"] || len(shop.CAs) != 1 {
		t.Fatalf("policy %+v", p)
	}
	if apex, ok := p["example.com"]; !ok || len(apex.Keys) != 0 || len(apex.CAs) != 0 {
		t.Fatalf("apex %+v", apex)
	}
}

func TestWatchConfig(t *testing.T) {
	if err := (&watch.Config{Logs: []watch.LogConfig{{URL: "https://ct.example.net/log"}}, StateFile: "/x", Issuers: map[string][]string{"ca.example.org": nil}}).Check(); err == nil {
		t.Fatal("an authority with no issuer names")
	}
}
