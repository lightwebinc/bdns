package render

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/nodeapi"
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
// last_good_seconds. As with the zone's own records, an outage keeps what
// was rendered for that long, and no longer.
var ErrOrgStale = errors.New("the organization could not be read: its last allow stands")

// orgReader asks borg's lookup services through borg's reader, each answer
// verified against the renderer's own headers, and every grant held to the
// renderer's spend source (borg docs/spec.md section 13). An allow is kept
// allowFor and a deny denyFor, each only while the organization's chain
// stands at the seq it rested on; the organization's latest token is read
// again once it is allowFor old.
type orgReader struct {
	client   *reader.Client
	spends   reader.Spends
	allowFor time.Duration
	denyFor  time.Duration
	// staleFor is how long an allow stands through failed reads
	// (last_good_seconds).
	staleFor time.Duration
	now      func() time.Time

	mu      sync.Mutex
	views   map[string]*orgView
	answers map[string]orgAnswer
	// failed is when each organization's last read failed, and how: within
	// denyFor the failure is answered again without a read, so a host that
	// is down costs one timeout, not one a member.
	failed map[string]orgFailure
}

type orgFailure struct {
	err error
	at  time.Time
}

type orgView struct {
	view *reader.OrgView
	at   time.Time
}

type orgAnswer struct {
	allow bool
	seq   uint64
	at    time.Time
}

// maxOrgAnswers bounds the answers kept; past it they are dropped, which
// costs a read and never an answer.
const maxOrgAnswers = 10000

func newOrgReader(c *OrgConfig, staleFor time.Duration, hc chaintracker.ChainTracker, chain *nodeapi.Sources, now func() time.Time) *orgReader {
	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	cl := &reader.Client{Hosts: c.Hosts, Headers: hc, Timeout: timeout, HTTP: &http.Client{Timeout: timeout}, Floor: &memFloor{seen: map[string]floorMark{}}}
	o := &orgReader{client: cl, allowFor: time.Duration(c.AllowSeconds) * time.Second, denyFor: time.Duration(c.DenySeconds) * time.Second, staleFor: staleFor, now: now,
		views: map[string]*orgView{}, answers: map[string]orgAnswer{}, failed: map[string]orgFailure{}}
	if chain != nil {
		cl.Source = proofSource{chain}
		o.spends = spendSource{chain}
	}
	return o
}

// Allows is borg's verdict for subject and permission, reused within its
// bounds. No lock is held over a read: zones are judged several at once,
// and two that ask the same at once both read.
func (o *orgReader) Allows(ctx context.Context, hall string, org, subject []byte, permission string) (bool, error) {
	if o.spends == nil {
		return false, errors.New("no spend source (config key chain): no grant can be held current")
	}
	now := o.now()
	vk := hall + "|" + hex.EncodeToString(org)
	ak := vk + "|" + hex.EncodeToString(subject) + "|" + permission
	o.mu.Lock()
	v, f := o.views[vk], o.failed[vk]
	a, seen := o.answers[ak]
	o.mu.Unlock()
	// fail is a read that failed: an allow read within staleFor stands.
	// An allow stands only at the seq it was read at: once a later token
	// is verified, an allow of an earlier one is never answered, so a host
	// set that withholds a revoking policy set cannot keep it.
	fail := func(err error) (bool, error) {
		if o.staleFor > 0 && seen && a.allow && now.Sub(a.at) <= o.staleFor && (v == nil || a.seq == v.view.Token.Seq) {
			return true, fmt.Errorf("%w: %v", ErrOrgStale, err)
		}
		return false, err
	}
	// The latest token is read again once it is allowFor old, and denyFor
	// old for a writer with no allow kept: a writer just granted waits
	// deny_seconds, not allow_seconds.
	stale := o.allowFor
	if !seen || !a.allow {
		stale = o.denyFor
	}
	if v == nil || now.Sub(v.at) >= stale {
		if f.err != nil && now.Sub(f.at) < o.denyFor {
			return fail(f.err)
		}
		ov, err := o.client.Org(ctx, hall, org)
		if err != nil {
			err = fmt.Errorf("the organization's chain: %w", err)
			// A read cut short by the caller's own deadline says nothing
			// of the hosts: it is not kept for the other zones.
			if ctx.Err() == nil {
				o.mu.Lock()
				if len(o.failed) >= maxOrgAnswers {
					clear(o.failed)
				}
				o.failed[vk] = orgFailure{err: err, at: now}
				o.mu.Unlock()
			}
			return fail(err)
		}
		o.mu.Lock()
		// A read that lands after a later one keeps the later view.
		if cur := o.views[vk]; cur != nil && cur.view.Token.Seq > ov.Token.Seq {
			v = cur
		} else {
			v = &orgView{view: ov, at: now}
			if len(o.views) >= maxOrgAnswers {
				clear(o.views)
			}
			o.views[vk] = v
		}
		delete(o.failed, vk)
		o.mu.Unlock()
	}
	if seen && a.seq == v.view.Token.Seq && (a.allow && now.Sub(a.at) < o.allowFor || !a.allow && now.Sub(a.at) < o.denyFor) {
		return a.allow, nil
	}
	d, err := o.client.Allows(ctx, v.view, subject, permission, o.spends, now)
	if err != nil {
		return fail(err)
	}
	if d.Reason == "incomplete" {
		// The policy set the token commits to could not be read whole: a
		// failed read, not a deny, and not kept as an answer.
		return fail(errors.New("the organization's policy set could not be read whole"))
	}
	if !d.Allow && (ctx.Err() != nil || len(d.HostErr) >= len(o.client.Hosts) && len(d.Grants) == 0) {
		// No host answered the writer's grants (or the caller's context
		// ended the read): borg's reader folds that into "not-member" with
		// no error. A failed read, not a deny, and not kept.
		return fail(fmt.Errorf("no host answered the writer's grants (%d host errors)", len(d.HostErr)))
	}
	o.mu.Lock()
	if len(o.answers) >= maxOrgAnswers {
		clear(o.answers)
	}
	o.answers[ak] = orgAnswer{allow: d.Allow, seq: d.Seq, at: now}
	o.mu.Unlock()
	return d.Allow, nil
}

// spendSource is the chain view as borg's spend source, with what a node
// named left out of its errors and the spender's txid in lower case.
type spendSource struct{ *nodeapi.Sources }

func (s spendSource) Spender(ctx context.Context, txid string, vout uint32) (string, error) {
	by, err := s.Sources.Spender(ctx, txid, vout)
	if err != nil {
		return "", reader.QuietSpend(err)
	}
	return strings.ToLower(by), nil
}

// proofSource is the chain view as borg's source of a mined transaction's
// current proof.
type proofSource struct{ *nodeapi.Sources }

func (p proofSource) MerkleProof(ctx context.Context, txid string) (*transaction.MerklePath, error) {
	mp, _, err := p.Proof(ctx, txid)
	return mp, err
}

// memFloor is the renderer's memory of the organization chains it
// verified, for as long as it runs: a host set that answers an older state
// than one already seen is refused (borg reader.Floor).
type memFloor struct {
	mu   sync.Mutex
	seen map[string]floorMark
}

type floorMark struct {
	seq  uint64
	txid string
}

func (f *memFloor) Seen(hall, org, chain string) (uint64, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.seen[hall+"|"+org+"|"+chain]
	return m.seq, m.txid, ok
}

func (f *memFloor) See(hall, org, chain string, seq uint64, txid string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := hall + "|" + org + "|" + chain
	if m, ok := f.seen[k]; !ok || seq >= m.seq {
		f.seen[k] = floorMark{seq: seq, txid: txid}
	}
}
