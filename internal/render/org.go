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

// MaxOrgHalls bounds the halls one renderer keeps a reader for: each has
// its own reader and memory. A hall takes a slot only once a read in it
// has completed; past the bound, the hall used least recently gives its
// slot up, and with it what its reader remembered.
const MaxOrgHalls = 64

// ErrNativeHeaders is a header source with no header fields (a bare URL, an
// overlay bridge's /v1): the reader reads a block's hash by height, which
// such a source does not serve, so every organization read would fail.
var ErrNativeHeaders = errors.New("the header source serves no header fields (a bare URL); borg organizations need one that does, such as chaintracks:URL, arcade:URL (bheaderd's chaintracks), bhs:URL or woc:<network>")

// ErrSpendTip is a spend backend that cannot report its own best block: a
// reader needs every "unspent" answer to name the block it is as of, read
// from the backend that answered it.
var ErrSpendTip = errors.New("the chain view's spend backend cannot report its best block; borg organizations need a node's spend view (asset:URL, or spend=asset:URL in the chain list)")

// checkOrgSources refuses a header source and chain view a borg reader
// cannot use.
func checkOrgSources(headersSpec, chainSpec string) error {
	kind, _, _, err := headers.Parse(headersSpec)
	if err != nil {
		return err
	}
	if kind == headers.Native {
		return ErrNativeHeaders
	}
	chain, err := nodeapi.ParseChain(chainSpec, nodeapi.ChainOptions{Headers: &headers.Client{}})
	if err != nil {
		return err
	}
	_, err = spendTip(chain)
	return err
}

// spendTip is the best block of the backend that answers spends.
func spendTip(chain *nodeapi.Sources) (nodespend.Tip, error) {
	if a, ok := chain.Spends.(*nodeapi.Asset); ok {
		return nodespend.AssetTip(a), nil
	}
	return nil, ErrSpendTip
}

// orgReader is borg's own Decider (borg enforce), one for each hall: the
// organization's chain read from the configured hosts (two or more
// independent ones), checked against the renderer's headers, every grant
// held current by the chain view's spends (each spender with its bytes and
// proof, each "unspent" as of the spend node's best block), and what was
// verified kept in memory so hosts that answer an older chain than one
// verified are refused. An allow is reused allow_seconds and a deny
// deny_seconds; an allow stands through failed reads for staleFor
// (last_good_seconds). borg docs/packages.md has the rest.
type orgReader struct {
	cfg      *OrgConfig
	staleFor time.Duration
	headers  reader.Headers
	spends   reader.Spends
	now      func() time.Time

	mu    sync.Mutex
	halls map[string]*hallReader
	clock uint64
}

// hallReader is one hall's Decider and when it was last used.
type hallReader struct {
	d    *enforce.Decider
	used uint64
}

// newOrgReader is the renderer's OrgAsker over hc and chain. A native
// header source or a spend backend that cannot report its tip leaves the
// reader without headers or spends, and every read is refused; the
// configuration check refuses both first (checkOrgSources).
func newOrgReader(c *OrgConfig, staleFor time.Duration, hc *headers.Client, chain *nodeapi.Sources, now func() time.Time) *orgReader {
	o := &orgReader{cfg: c, staleFor: staleFor, now: now, halls: map[string]*hallReader{}}
	if hc != nil && hc.Kind != headers.Native {
		o.headers = orgHeaders{hc}
	}
	if chain != nil {
		if tip, err := spendTip(chain); err == nil {
			o.spends = &nodespend.Source{Spends: chain, Tip: tip, Tx: chain, Proofs: chain}
		}
	}
	return o
}

// Allows implements OrgAsker.
func (o *orgReader) Allows(ctx context.Context, hall string, origin, subject []byte, permission string) (bool, error) {
	if len(origin) != borgrec.OriginLen {
		return false, fmt.Errorf("render: an origin of %d bytes", len(origin))
	}
	h, kept, err := o.decider(hall)
	if err != nil {
		return false, err
	}
	var or [borgrec.OriginLen]byte
	copy(or[:], origin)
	ok, err := h.d.Allows(ctx, hall, or, subject, permission)
	if !kept && err == nil {
		o.keep(hall, h)
	}
	return ok, err
}

// decider is hall's reader: the one kept, or a new one, which is kept only
// once a read in it completes (keep).
func (o *orgReader) decider(hall string) (*hallReader, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.clock++
	if h, ok := o.halls[hall]; ok {
		h.used = o.clock
		return h, true, nil
	}
	if err := borgrec.CheckHall(hall); err != nil {
		return nil, false, err
	}
	timeout := time.Duration(o.cfg.TimeoutSeconds) * time.Second
	hs, err := hostclient.Hosts(hall, o.cfg.Hosts, hostclient.Options{HTTP: &hostset.Client{HTTP: &http.Client{Timeout: timeout}}})
	if err != nil {
		return nil, false, err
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
	return &hallReader{d: d, used: o.clock}, false, nil
}

// keep gives hall a slot, the hall used least recently giving its slot up
// when all MaxOrgHalls are taken.
func (o *orgReader) keep(hall string, h *hallReader) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.halls[hall]; ok {
		return
	}
	if len(o.halls) >= MaxOrgHalls {
		oldest, at := "", uint64(0)
		for k, v := range o.halls {
			if oldest == "" || v.used < at {
				oldest, at = k, v.used
			}
		}
		delete(o.halls, oldest)
	}
	o.halls[hall] = h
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
