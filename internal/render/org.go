package render

import (
	"context"
	"net/http"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/reader"
)

// OrgAsker answers whether subject holds permission in the borg
// organization org of hall now. A read it cannot complete is an error: the
// renderer then admits no member through the organization, unless the
// answer is true and the error is an ErrOrgStale, an allow read before the
// outage and still within its bound. The renderer's own is a borg reader
// (newOrgReader); a test gives its own.
type OrgAsker interface {
	Allows(ctx context.Context, hall string, org, subject []byte, permission string) (bool, error)
}

// ErrOrgStale marks an allow kept through a failed read: the organization
// could not be read, and the writer was granted when it last was, within
// last_good_seconds and at the same organization token. As with the zone's
// own records, an outage keeps what was rendered for that long, and no
// longer. It is borg's enforce.ErrStale.
var ErrOrgStale = enforce.ErrStale

// newOrgReader is borg's own Decider (borg enforce): the organization's
// latest token read from c.Hosts and checked against the renderer's
// headers, every grant held current by the chain view's spends, and a
// floor kept in memory so hosts that answer an older token than one
// verified are refused. An allow is reused allow_seconds and a deny
// deny_seconds, each at the seq it was read at; an allow stands through
// failed reads for staleFor (last_good_seconds). borg docs/packages.md has
// the rest.
func newOrgReader(c *OrgConfig, staleFor time.Duration, hc chaintracker.ChainTracker, chain *nodeapi.Sources, now func() time.Time) *enforce.Decider {
	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	d := &enforce.Decider{
		Reader:   &reader.Client{Hosts: c.Hosts, Headers: hc, Timeout: timeout, HTTP: &http.Client{Timeout: timeout}, Floor: &reader.MemFloor{}},
		AllowFor: time.Duration(c.AllowSeconds) * time.Second,
		DenyFor:  time.Duration(c.DenySeconds) * time.Second,
		StaleFor: staleFor,
		Now:      now,
	}
	if chain != nil {
		d.Reader.Source = reader.ProofFunc(func(ctx context.Context, txid string) (*transaction.MerklePath, error) {
			mp, _, err := chain.Proof(ctx, txid)
			return mp, err
		})
		d.Spends = reader.QuietSpends(chain)
	}
	return d
}
