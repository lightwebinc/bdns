package render

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"

	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/hostclient"
	"github.com/lightwebinc/borg/nodespend"
	"github.com/lightwebinc/borg/reader"
)

// OrgAsker answers whether subject holds permission in the borg
// organization [hall, origin] now. A read it cannot complete is an error:
// the renderer then admits no member through the organization, unless the
// answer is true and the error is an ErrOrgStale, an allow read before the
// outage and still within its bound. The renderer's own is a borg reader
// (newOrgReader); a test gives its own.
type OrgAsker interface {
	Allows(ctx context.Context, hall string, origin, subject []byte, permission string) (bool, error)
}

// ErrOrgStale marks an allow kept through a failed read: the organization
// could not be read, and the writer was granted when it last was, within
// last_good_seconds and at the latest tip of the organization verified. As
// with the zone's own records, an outage keeps what was rendered for that
// long, and no longer. It is borg's enforce.ErrStale.
var ErrOrgStale = enforce.ErrStale

// MaxOrgHalls bounds the halls one renderer reads organizations in: each
// has its own reader and memory.
const MaxOrgHalls = 64

// ErrOrgHalls is a hall past MaxOrgHalls.
var ErrOrgHalls = errors.New("render: too many borg halls")

// orgReader is borg's own Decider (borg enforce), one for each hall: the
// organization's chain read from the configured hosts (two or more
// independent ones), checked against the renderer's headers, every
// grant held current by the chain view's spends (each spender with its
// bytes and proof), and what was verified kept in memory so hosts that
// answer an older chain than one verified are refused. An allow is reused
// allow_seconds and a deny deny_seconds; an allow stands through failed
// reads for staleFor (last_good_seconds). borg docs/packages.md has the
// rest.
type orgReader struct {
	cfg      *OrgConfig
	staleFor time.Duration
	headers  reader.Headers
	spends   reader.Spends
	now      func() time.Time

	mu    sync.Mutex
	halls map[string]*enforce.Decider
}

// newOrgReader is the renderer's OrgAsker over hc and chain.
func newOrgReader(c *OrgConfig, staleFor time.Duration, hc *headers.Client, chain *nodeapi.Sources, now func() time.Time) *orgReader {
	o := &orgReader{cfg: c, staleFor: staleFor, now: now, halls: map[string]*enforce.Decider{}}
	if hc != nil {
		o.headers = orgHeaders{hc}
	}
	if chain != nil && hc != nil {
		o.spends = &nodespend.Source{Spends: chain, Tip: headerTip(hc), Tx: chain, Proofs: chain}
	}
	return o
}

// Allows implements OrgAsker.
func (o *orgReader) Allows(ctx context.Context, hall string, origin, subject []byte, permission string) (bool, error) {
	if len(origin) != borgrec.OriginLen {
		return false, fmt.Errorf("render: an origin of %d bytes", len(origin))
	}
	d, err := o.decider(hall)
	if err != nil {
		return false, err
	}
	var or [borgrec.OriginLen]byte
	copy(or[:], origin)
	return d.Allows(ctx, hall, or, subject, permission)
}

func (o *orgReader) decider(hall string) (*enforce.Decider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d, ok := o.halls[hall]; ok {
		return d, nil
	}
	if len(o.halls) >= MaxOrgHalls {
		return nil, ErrOrgHalls
	}
	if err := borgrec.CheckHall(hall); err != nil {
		return nil, err
	}
	timeout := time.Duration(o.cfg.TimeoutSeconds) * time.Second
	hs, err := hostclient.Hosts(hall, o.cfg.Hosts, hostclient.Options{HTTP: &hostset.Client{HTTP: &http.Client{Timeout: timeout}}})
	if err != nil {
		return nil, err
	}
	r := &reader.Reader{Hosts: hs, Now: o.now}
	// A reader with no headers or spend source refuses every read
	// (reader.ErrNoReader): the interfaces are left nil, never typed nil.
	if o.headers != nil {
		r.Headers = o.headers
	}
	if o.spends != nil {
		r.Spends = o.spends
	}
	d := &enforce.Decider{
		Reader:   r,
		AllowFor: time.Duration(o.cfg.AllowSeconds) * time.Second,
		DenyFor:  time.Duration(o.cfg.DenySeconds) * time.Second,
		StaleFor: o.staleFor,
		Now:      o.now,
	}
	o.halls[hall] = d
	return d, nil
}

// orgHeaders is the renderer's header source as the reader's own header
// chain: a block's hash by height is read with HeaderAt, which checks the
// header's work.
type orgHeaders struct {
	*headers.Client
}

// HashAt is the hash of the block at height.
func (h orgHeaders) HashAt(ctx context.Context, height uint32) (chainhash.Hash, error) {
	hd, err := h.HeaderAt(ctx, height)
	if err != nil {
		return chainhash.Hash{}, err
	}
	return hd.Hash, nil
}

// headerTip is the header source's best block: an "unspent" answer is as
// of it.
func headerTip(c *headers.Client) nodespend.TipFunc {
	return func(ctx context.Context) (chainhash.Hash, uint32, error) {
		n, err := c.CurrentHeight(ctx)
		if err != nil {
			return chainhash.Hash{}, 0, err
		}
		hd, err := c.HeaderAt(ctx, n)
		if err != nil {
			return chainhash.Hash{}, 0, err
		}
		return hd.Hash, n, nil
	}
}
