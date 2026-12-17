// Package module is bdns's overlay module, against bcommon's engine-neutral
// contract: tm_bdns_<z> for each chain BDNS_ZONES names, and ls_bdns for
// all of them. A Go overlay host mounts it as it mounts bweb's.
//
// | Variable                  | Meaning                                                         |
// | BDNS_ZONES                | identifiers of record sets and origins, lower-case hex, comma   |
// |                           | separated: the topics mounted                                    |
// | BDNS_HEADERS_URL          | a native header source proofs are checked against; else         |
// |                           | OVERLAY_CHAIN_TRACKER_URL when it is an http or https URL        |
// | BDNS_MAX_BEEF             | the BEEF bound, at least 262144 (the default)                    |
// | BDNS_CHAIN                | a chain view (woc:main, woc:test, asset:URL) an ordered replay   |
// |                           | reads a chain's first parent from; none by default               |
// | BDNS_NETWORK              | the network the host follows (main, test, regtest, teratestnet): |
// |                           | the activation heights an unmined token's scripts run under;     |
// |                           | main by default                                                  |
//
// Metrics, each label value preset at zero:
//
// | Metric                    | Labels | Counts                                                      |
// | bdns_admitted_total       | kind   | admissions: record-set, origin, leaves, member, finding,    |
// |                           |        | challenge, host                                             |
// | bdns_refused_total        | reason | refusals, by zonerec.Reason label                           |
// | bdns_unrenderable_total   | check  | states admitted and marked: C2 to C7's labels, or guard     |
// | bdns_expired_total        | kind   | records dropped at their expiry                             |
// | bdns_carriers_deleted_total | result | carriers of replaced or expired records deleted from the  |
// |                           |        | host's storage: ok, error                                   |
// | bdns_lookups_total        | kind   | questions, by kind                                          |
// | bdns_zones, bdns_states,  |        | gauges: chains carried, states kept, pieces held            |
// | bdns_pieces               |        |                                                             |
// | bdns_members,             |        | gauges: live records of each kind                           |
// | bdns_findings,            |        |                                                             |
// | bdns_challenges,          |        |                                                             |
// | bdns_hosts                |        |                                                             |
package module

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/lightwebinc/bdns/zonerec"
)

// Name is the module's name, as a host's module list names it.
const Name = "bdns"

// MaxZones bounds BDNS_ZONES: each chain is a topic.
const MaxZones = 4096

// Build is the version the host logs; a binary sets it.
var Build = "unversioned"

// ErrNoSubmission is a host that hands the manager a parsed BEEF without
// the submission's bytes (bcommon module.WithSubmission).
var ErrNoSubmission = errors.New("bdns: the host did not hand the manager the submission's bytes (bcommon module.WithSubmission)")

// Config is the module's configuration.
type Config struct {
	Zones      [][32]byte
	HeadersURL string
	MaxBEEF    int
	// Chain is the chain view an ordered replay reads a chain tree from
	// (bcommon nodeapi.ParseChain), "" for none.
	Chain string
	// Network names the network the host follows (Networks), "" for
	// DefaultNetwork: its activation heights are those an unmined token's
	// scripts run under.
	Network string
}

// ParseZone reads an identifier: 64 lower-case hex digits.
func ParseZone(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || strings.ToLower(s) != s {
		return [32]byte{}, false
	}
	return [32]byte(b), true
}

// ParseConfig reads the configuration from getenv.
func ParseConfig(getenv func(string) string) (*Config, error) {
	c := &Config{MaxBEEF: zonerec.DefaultMaxBEEF}
	seen := map[[32]byte]bool{}
	topics := map[string]bool{}
	for _, f := range strings.Split(getenv("BDNS_ZONES"), ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		zone, ok := ParseZone(f)
		if !ok {
			return nil, fmt.Errorf("BDNS_ZONES: %q is not an identifier, 64 lower-case hex digits", f)
		}
		if seen[zone] {
			continue
		}
		// A topic is named by an identifier's first 16 bytes.
		t := zonerec.Topic(zone)
		if topics[t] {
			return nil, fmt.Errorf("BDNS_ZONES: %q shares the topic %s with another identifier", f, t)
		}
		topics[t] = true
		seen[zone] = true
		c.Zones = append(c.Zones, zone)
	}
	if len(c.Zones) > MaxZones {
		return nil, fmt.Errorf("BDNS_ZONES: %d identifiers, at most %d", len(c.Zones), MaxZones)
	}
	sort.Slice(c.Zones, func(i, j int) bool { return string(c.Zones[i][:]) < string(c.Zones[j][:]) })
	src, err := headers.ModuleSource(getenv, "BDNS_HEADERS_URL")
	if err != nil {
		return nil, err
	}
	c.HeadersURL = src
	if v := strings.TrimSpace(getenv("BDNS_MAX_BEEF")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < zonerec.DefaultMaxBEEF {
			return nil, fmt.Errorf("BDNS_MAX_BEEF: %q is not a whole number of at least %d", v, zonerec.DefaultMaxBEEF)
		}
		c.MaxBEEF = n
	}
	c.Chain = strings.TrimSpace(getenv("BDNS_CHAIN"))
	c.Network = strings.TrimSpace(getenv("BDNS_NETWORK"))
	if c.Network == "" {
		c.Network = DefaultNetwork
	}
	if _, err := Heights(c.Network); err != nil {
		return nil, err
	}
	return c, nil
}

// CheckNoSync refuses OVERLAY_SYNC_PEERS naming a bdns topic: a state is
// admitted only after the state before it and its leaves, which
// synchronizing unspent outputs carries in no order, so a node takes a
// chain as it is published or by replay from seq 0, never by sync.
func CheckNoSync(raw string) error {
	for _, entry := range strings.Split(raw, ";") {
		t := strings.TrimSpace(strings.SplitN(entry, "=", 2)[0])
		if strings.HasPrefix(t, zonerec.TopicPrefix) {
			return fmt.Errorf("OVERLAY_SYNC_PEERS names %s: a bdns topic is never synchronized as unspent outputs", t)
		}
	}
	return nil
}

// Mounted is the module for one configuration.
type Mounted struct {
	Module bmodule.Module
	LS     *Service
	config *Config
}

// Mount builds the module for c. hdrs replaces the configured header
// source and now the clock, for tests.
func Mount(host bmodule.Host, c *Config, hdrs chaintracker.ChainTracker, now func() time.Time) (*Mounted, error) {
	m := host.Metrics()
	for _, k := range zonerec.Kinds {
		m.Preset("bdns_admitted_total", map[string]string{"kind": string(k)})
	}
	for _, r := range zonerec.Reasons() {
		m.Preset("bdns_refused_total", map[string]string{"reason": r})
	}
	for _, k := range Kinds {
		m.Preset("bdns_lookups_total", map[string]string{"kind": k})
	}
	for _, k := range []string{"scope", "renderer-type", "cname", "cut", "no-name", "member-rule", "guard"} {
		m.Preset("bdns_unrenderable_total", map[string]string{"check": k})
	}
	for _, k := range zonerec.RecordKinds {
		m.Preset("bdns_expired_total", map[string]string{"kind": string(k)})
	}
	for _, r := range []string{"ok", "error"} {
		m.Preset("bdns_carriers_deleted_total", map[string]string{"result": r})
	}
	headersLine := c.HeadersURL
	if hdrs == nil {
		hdrs = headers.New(c.HeadersURL)
	} else {
		headersLine = "supplied"
	}
	if now == nil {
		now = time.Now
	}
	heights, err := Heights(c.Network)
	if err != nil {
		return nil, err
	}
	ls := NewService(host, hdrs, now)
	ls.maxBEEF = c.MaxBEEF
	ls.UseHeights(heights)
	if c.Chain != "" {
		view, err := nodeapi.ParseChain(c.Chain, nodeapi.ChainOptions{Headers: hdrs})
		if err != nil {
			return nil, fmt.Errorf("BDNS_CHAIN: %w", err)
		}
		ls.trees = view
	}
	m.Gauge("bdns_zones", func() float64 { return float64(len(c.Zones)) })
	m.Gauge("bdns_states", func() float64 { return float64(ls.States()) })
	m.Gauge("bdns_pieces", func() float64 { return float64(ls.Pieces()) })
	// The live records by kind: bdns_members, bdns_findings, bdns_challenges
	// and bdns_hosts.
	for _, k := range zonerec.RecordKinds {
		m.Gauge("bdns_"+string(k)+"s", func() float64 { return float64(ls.Records(k)) })
	}
	topics := map[string]bmodule.TopicManager{}
	for _, zone := range c.Zones {
		tm, err := NewTopicManager(host, zonerec.Admitter{Zone: zone, Headers: hdrs, MaxBEEF: c.MaxBEEF, Now: now, View: ls.Carry(zone),
			Heights: heights})
		if err != nil {
			return nil, err
		}
		topics[tm.Topic] = tm
	}
	host.Log("bdns module mounted", map[string]any{"zones": len(c.Zones), "lookup": zonerec.LookupService, "headers": headersLine,
		"max_beef": c.MaxBEEF, "network": c.Network, "build": Build})
	return &Mounted{Module: bmodule.Module{Topics: topics, Lookups: map[string]bmodule.LookupService{zonerec.LookupService: ls}}, LS: ls, config: c}, nil
}

// pruneEvery is how often records past their expiry are dropped. A record
// is never answered past its expiry whenever it is dropped.
const pruneEvery = 10 * time.Second

// Start runs the module's background work until ctx ends: dropping records
// past their expiry, and deleting the carriers of dropped and replaced
// records from the host's storage.
func (m *Mounted) Start(ctx context.Context) error {
	t := time.NewTicker(pruneEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			m.LS.Prune()
		}
	}
}

// New is the factory a host calls: the configuration from getenv, checked
// against OVERLAY_SYNC_PEERS.
func New(host bmodule.Host, getenv func(string) string) (*Mounted, error) {
	if getenv == nil {
		return nil, errors.New("bdns: no environment")
	}
	if err := CheckNoSync(getenv("OVERLAY_SYNC_PEERS")); err != nil {
		return nil, err
	}
	c, err := ParseConfig(getenv)
	if err != nil {
		return nil, err
	}
	return Mount(host, c, nil, nil)
}
