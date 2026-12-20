package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/engineask"
	"github.com/lightwebinc/bcommon/headers"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/internal/present"
	"github.com/lightwebinc/bdns/internal/watch"
	"github.com/lightwebinc/bdns/zonerec"
)

// HealthPath answers 200: the renderer runs. It does not say a zone is
// rendered; the metrics do.
const HealthPath = "/health"

// Renderer follows the configured zones and writes them to the back ends.
//
// Each pass reads every zone's origin chain and the record set chain it
// names from the lookup service, verifies both from seq 0 (chainread, as
// bdns show does), and judges the latest state it believes itself: a host's
// word that a state is mined, believed or renderable is never taken. A
// zone whose state does not pass is not written: its files stay as the
// last pass that did left them. A refused zone's files are removed.
type Renderer struct {
	cfg      *Config
	headers  chaintracker.ChainTracker
	backends []Backend
	refuse   *Refusals
	zones    []*zone
	// readers are the chains read, by host and identifier: a chain is
	// verified from seq 0 once, then from its first unmined state.
	readers map[string]*chainread.Reader
	// proof asks the configured chain view whether a token mined, or is
	// nil. asked is when each token was last asked about.
	proof func(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error)
	// txRaw reads a transaction from the configured chain view, or is
	// nil: a chain's anchor, when a host keeps its first token proven
	// and alone.
	txRaw func(ctx context.Context, txid string) ([]byte, error)
	asked map[string]time.Time
	// mu guards readers and asked: zones are read several at once. A
	// reader itself is used by one read at a time, the one of its chain.
	mu sync.Mutex
	// flushed is each back end's last flush error logged.
	flushed map[string]string

	// Metrics is optional.
	Metrics *Metrics
	// Now is the clock a state's lapse is judged by.
	Now func() time.Time
	// Logf reports a change; nil logs nothing.
	Logf func(format string, args ...any)

	// keep starts what keeps an ask alive until its context ends, once the
	// ask it replaces (after, nil for none) has stopped; it closes what it
	// returns when it has stopped itself. Nil sends each ask once.
	keep func(ctx context.Context, a *engineask.Asker, after <-chan struct{}) <-chan struct{}

	// checker is the local checker (members.go), nil when none is
	// configured.
	checker *checker
	// watch is the certificate watcher, nil without a watch block.
	watch *watch.Watcher
	// Org reads borg organizations for a grant that names one; nil when
	// none is configured (members.org). Set before Run to ask another.
	Org OrgAsker
	// hmu guards health, freshAt and logged: zones are judged several at
	// once.
	hmu    sync.Mutex
	health map[string]health
	// freshAt is when each server was last asked about with fresh=1.
	freshAt map[string]time.Time
	logged  map[string]string
	// childOwner is the configured zone each child zone written is of, by
	// the child's domain: one zone's child is never another's.
	childOwner map[string]string
	// admitOnly is a profiler's renderer (NewProfiler): a member name
	// answers every server its records admit, unchallenged, and member
	// facts are kept for the profile.
	admitOnly bool
	// facts are a profiler's member facts by full name (profile.go).
	facts map[string]*MemberFacts
}

// zone is one configured zone and what the last pass made of it.
type zone struct {
	cfg ZoneConfig
	// reason is the last outcome: "" for rendered. known is false before
	// the first pass.
	reason string
	known  bool
	// state names the states last rendered.
	state string
	// base is the origin's record set: the configured record_set at
	// first, and once an origin state named it, that one. It outlives a pass that could not read the origin, so the record set's
	// topic is not dropped and asked for again.
	base    string
	asked   string
	stop    context.CancelFunc
	stopped <-chan struct{}
	// mstate is what the members phase keeps between passes.
	mstate *memberState
	// sigs is the signatures object last read for the zone's signed origin
	// state, and signed what verifying it gave (or err), for the origin and
	// record set tokens in signedFor: the same inputs verify alike.
	sigs      *zonerec.Sigs
	sigsOf    [32]byte
	signedFor string
	signed    *Signed
	signedErr error
	// children are the child zones written for the zone, by domain;
	// childrenSeeded is whether the back ends' files of them were read in.
	children       map[string]bool
	childrenSeeded bool
	// tokens names the origin and record set tokens last rendered, for a
	// profiler.
	tokens string
}

// New is a renderer over c, with a back end for each c names and the
// refusal list read.
func New(c *Config) (*Renderer, error) {
	hc, err := headers.NewSource(c.Headers)
	if err != nil {
		return nil, err
	}
	if c.Network != "" {
		hc.Network = c.Network
	}
	r := &Renderer{cfg: c, headers: hc, readers: map[string]*chainread.Reader{}, asked: map[string]time.Time{}, flushed: map[string]string{}, Now: time.Now,
		health: map[string]health{}, freshAt: map[string]time.Time{}, logged: map[string]string{},
		childOwner: map[string]string{}}
	if c.Members.Checker != "" {
		r.checker = newChecker(&c.Members, func() time.Time { return r.Now() })
	}
	if c.Chain != "" {
		view, err := nodeapi.ParseChain(c.Chain, nodeapi.ChainOptions{Headers: hc})
		if err != nil {
			return nil, err
		}
		r.proof = view.Proof
		r.txRaw = view.TxRaw
		if len(c.Members.Org.Hosts) > 0 {
			r.Org = newOrgReader(&c.Members.Org, time.Duration(*c.Members.LastGoodSeconds)*time.Second, hc, view, func() time.Time { return r.Now() })
		}
	}
	if c.Watch != nil {
		var logs []watch.Log
		for _, lc := range c.Watch.Logs {
			l, err := watch.NewRFC6962(lc.URL, lc.PublicKey, time.Minute, nil)
			if err != nil {
				return nil, err
			}
			logs = append(logs, l)
		}
		if r.watch, err = watch.New(*c.Watch, logs); err != nil {
			return nil, err
		}
		r.watch.Report = func(f watch.Finding) {
			r.logf("watch: %s", f)
			r.Metrics.watchFinding(f.Zone, f.Name, f.Reason)
		}
		r.watch.Position = func(log string, next uint64) { r.Metrics.watchPosition(log, next) }
		r.watch.ParseError = func(log string, index uint64, err error) {
			r.Metrics.watchParseError(log)
			r.logf("watch: log %s entry %d: a certificate entry that does not parse: %v", log, index, err)
		}
		r.watch.Shrunk = func(log string, size, before uint64) {
			r.Metrics.watchShrunk(log)
			r.logf("watch: log %s: its tree head shows %d entries, fewer than %d seen before; the position stays", log, size, before)
		}
		r.watch.BadSTH = func(log string, err error) {
			r.Metrics.watchBadSTH(log)
			r.logf("watch: log %s: %v; the tree head is not used", log, err)
		}
		r.watch.Error = func(log string, err error) {
			r.Metrics.watchError(log)
			r.logOnce("watch "+log, fmt.Sprintf("watch: log %s: %v", log, err))
		}
	}
	if r.refuse, err = OpenRefusals(c.RefuseFile); err != nil {
		return nil, fmt.Errorf("refuse_file: %w", err)
	}
	for _, z := range c.Zones {
		// A configured record set is asked for from the start.
		r.zones = append(r.zones, &zone{cfg: z, base: z.RecordSet})
	}
	for _, b := range c.Backends {
		switch b.Kind {
		case "knot":
			k := NewKnot(b, r.logf)
			k.reloaded = func(ok bool) { r.Metrics.reload(k.Name(), ok) }
			r.backends = append(r.backends, k)
		case "dnsmasq":
			r.backends = append(r.backends, NewDnsmasq(b, func(domain string, n int) { r.Metrics.notRepresentable(domain, n) }))
		}
	}
	return r, nil
}

// proofEvery is how often the chain view is asked about one unmined token.
const proofEvery = 30 * time.Second

// minedProof asks the chain view for a token's proof, at most every
// proofEvery for one token.
func (r *Renderer) minedProof(ctx context.Context, txid string) (*transaction.MerklePath, uint32, error) {
	now := time.Now()
	r.mu.Lock()
	if at, ok := r.asked[txid]; ok && now.Sub(at) < proofEvery {
		r.mu.Unlock()
		return nil, 0, nil
	}
	if len(r.asked) > 4*len(r.zones)+16 {
		clear(r.asked) // tokens long since mined or replaced
	}
	r.asked[txid] = now
	r.mu.Unlock()
	return r.proof(ctx, txid)
}

// Backends are the renderer's back ends, in the configuration's order.
func (r *Renderer) Backends() []Backend { return r.backends }

func (r *Renderer) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// Start reconciles every back end's directory with the configured zones.
// It runs once, before the first pass.
func (r *Renderer) Start() error {
	for _, z := range r.zones {
		r.Metrics.preset(z.cfg.Domain, r.cfg.Engine.URL != "")
	}
	for _, b := range r.backends {
		if err := b.Reconcile(r.cfg.Zones); err != nil {
			return fmt.Errorf("%s back end: %w", b.Name(), err)
		}
	}
	return nil
}

// ListProblems is how many lines of the refusal list in force are not
// entries (1 when the list cannot be read).
func (r *Renderer) ListProblems() int { return r.refuse.Problems() }

// Once renders every zone once and returns the zones not rendered, each
// with its reason.
func (r *Renderer) Once(ctx context.Context) (map[string]string, error) {
	if err := r.Start(); err != nil {
		return nil, err
	}
	// A zone's record set is known only once its origin is read, and its
	// ask then names both: two passes when an ask changed in the first.
	asked := r.Pass(ctx)
	if asked && ctx.Err() == nil {
		r.Pass(ctx)
	}
	out := map[string]string{}
	for _, z := range r.zones {
		if z.reason != "" {
			out[z.cfg.Domain] = z.reason
		}
	}
	return out, ctx.Err()
}

// Run reconciles, serves the metrics and the health path when the
// configuration names an address, and renders until ctx is done.
func (r *Renderer) Run(ctx context.Context) error {
	if err := r.Start(); err != nil {
		return err
	}
	r.keep = engineask.Keep // one ask at a time an origin, a replaced one settled first
	if r.cfg.Listen != "" {
		ln, err := net.Listen("tcp", r.cfg.Listen)
		if err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		srv := &http.Server{Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx)
		}()
		r.logf("metrics and health on %s", ln.Addr())
	}
	if r.watch != nil {
		go r.followLogs(ctx)
	}
	every := time.Duration(r.cfg.PollMS) * time.Millisecond
	for {
		r.Pass(ctx)
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// Handler serves /metrics (when the renderer has metrics) and the health
// path.
func (r *Renderer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "ok\n")
	})
	if r.Metrics != nil {
		mux.Handle("/metrics", r.Metrics.Handler())
	}
	return mux
}

// Reasons are the zones not rendered at the last pass, by domain.
func (r *Renderer) Reasons() map[string]string {
	out := map[string]string{}
	for _, z := range r.zones {
		if z.reason != "" || !z.known {
			out[z.cfg.Domain] = z.reason
		}
	}
	return out
}

// askFor keeps the engine carrying z's topics: the origin's from the
// start, so its states can arrive, and its record set's from the start
// when the configuration names it, else once an origin state names it. One ask an origin, id bdns-<origin>; a change replaces
// it at once under the same id. An ask is never withdrawn: a restart asks
// again within its lifetime, and a zone taken out of the file lapses. It
// reports whether the ask changed.
func (r *Renderer) askFor(ctx context.Context, z *zone) bool {
	if r.cfg.Engine.URL == "" {
		return false
	}
	settings := map[string][]string{"OVERLAY_TOPICS": {zonerec.Topic(z.cfg.id)}, "BDNS_ZONES": {z.cfg.Origin}}
	if z.base != "" {
		id, _ := hex.DecodeString(z.base)
		settings["OVERLAY_TOPICS"] = append(settings["OVERLAY_TOPICS"], zonerec.Topic([32]byte(id)))
		settings["BDNS_ZONES"] = append(settings["BDNS_ZONES"], z.base)
	}
	key := fmt.Sprint(settings)
	if key == z.asked {
		return false
	}
	domain := z.cfg.Domain
	a := &engineask.Asker{URL: r.cfg.Engine.URL, ID: "bdns-" + z.cfg.Origin, TTL: time.Duration(r.cfg.Engine.AskTTLSeconds) * time.Second,
		Settings: settings, Logf: func(format string, args ...any) { r.logf("zone "+domain+": "+format, args...) },
		OnResult: func(ok bool) { r.Metrics.ask(domain, ok) }}
	z.asked = key
	if r.keep == nil {
		_ = a.Ask(ctx)
		return true
	}
	if z.stop != nil {
		z.stop()
	}
	actx, stop := context.WithCancel(ctx)
	z.stop = stop
	z.stopped = r.keep(actx, a, z.stopped)
	return true
}

// view is one chain as a pass read it: the latest state this renderer
// believes, and its leaves.
type view struct {
	tip    *chainread.Seen
	leaves []*zonerec.Leaf
	// rd is the chain's reader and at the index of tip in it. mu guards
	// rd's use after the read (the zones over one record set share the
	// view), and keep, the leaves objects read in this pass.
	rd   *chainread.Reader
	at   int
	mu   sync.Mutex
	keep [][32]byte
	// passed is whether a later state was passed over, unmined and past
	// its lapse.
	passed bool
	reason string
	err    error
}

// read reads the chain id from the first host that answers it, verified
// from seq 0, and picks the latest state believed: one known mined, or an
// unmined one while the clock is at or before its lapse (spec section
// 12.3). A host that answers what does not verify ends the read.
func (r *Renderer) read(ctx context.Context, id [32]byte) *view {
	var errs []error
	empty := false
	for _, host := range r.cfg.Hosts {
		key := host + " " + hex.EncodeToString(id[:])
		r.mu.Lock()
		rd := r.readers[key]
		r.mu.Unlock()
		keep := func(rd *chainread.Reader) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if rd == nil {
				delete(r.readers, key)
			} else {
				r.readers[key] = rd
			}
		}
		var err error
		if rd != nil {
			// From the first state not yet known mined.
			at := uint64(len(rd.Chain))
			if at > 0 && !rd.Chain[at-1].Mined {
				at--
			}
			_, err = rd.Extend(ctx, at)
			var v *chainread.VerifyError
			if errors.As(err, &v) {
				rd = nil // the host's chain may have been replaced: from seq 0
			}
		}
		if rd == nil {
			rd = &chainread.Reader{Host: host, Zone: id, Headers: r.headers}
			if r.proof != nil {
				rd.Proof = r.minedProof
			}
			rd.TxRaw = r.txRaw
			_, err = rd.Extend(ctx, 0)
		}
		if err != nil {
			var v *chainread.VerifyError
			if errors.As(err, &v) {
				keep(nil)
				return &view{reason: ReasonVerify, err: fmt.Errorf("%s: %w", host, err)}
			}
			// What was verified so far stands: the next pass reads on.
			keep(rd)
			errs = append(errs, fmt.Errorf("%s: %w", host, err))
			continue
		}
		keep(rd)
		if len(rd.Chain) == 0 {
			empty = true
			continue
		}
		return r.believe(ctx, rd)
	}
	if empty {
		return &view{reason: ReasonNoChain, err: fmt.Errorf("no host holds a state it believes of chain %s (do they carry the topic %s?)", hex.EncodeToString(id[:]), zonerec.Topic(id))}
	}
	return &view{reason: ReasonUnreachable, err: errors.Join(errs...)}
}

// believe picks the state of a verified chain to render from.
func (r *Renderer) believe(ctx context.Context, rd *chainread.Reader) *view {
	v := &view{}
	now := r.Now().Unix()
	i := len(rd.Chain) - 1
	for i >= 0 && !rd.Chain[i].Mined && now > int64(rd.Chain[i].St.Lapse()) { //nolint:gosec // at most 2^53 - 1
		i--
		v.passed = true
	}
	if i < 0 {
		v.reason, v.err = ReasonLapsed, errors.New("every state read is unmined and past its lapse")
		return v
	}
	// An unknown critical extension stops the chain, not the state: no
	// state at or after it is rendered by this version. This version knows
	// kind 1, signed, in an origin state (spec section 6.1), as a host does.
	for _, s := range rd.Chain[:i+1] {
		if kind, critical := s.St.HostStops(); critical {
			v.reason, v.err = ReasonCritical, fmt.Errorf("the state at seq %d has a critical extension of kind %d that this version does not know", s.St.Seq(), kind)
			return v
		}
	}
	v.tip, v.rd, v.at = rd.Chain[i], rd, i
	v.keep = [][32]byte{v.tip.St.Data()}
	leaves, err := rd.Leaves(ctx, v.tip)
	if err != nil {
		var ve *chainread.VerifyError
		var ce *chainread.CheckError
		v.reason = ReasonUnreachable
		switch {
		case errors.As(err, &ce):
			// The state is the chain's and is not rendered: the zone stays
			// as last rendered until a state that passes (spec section 12.2).
			v.reason = ReasonCheck
		case errors.As(err, &ve):
			v.reason = ReasonVerify
		}
		v.err = fmt.Errorf("%s: %w", rd.Host, err)
		return v
	}
	// The guard check (spec section 5.1), from the leaves themselves: a
	// state it marks is the chain's and is not rendered, as one that fails
	// a check of C2 to C7.
	if err := rd.Guard(ctx, i); err != nil {
		var ge *chainread.GuardError
		var ve *chainread.VerifyError
		switch {
		case errors.As(err, &ge):
			v.reason = ReasonCheck
		case errors.As(err, &ve):
			v.reason = ReasonVerify
		default:
			v.reason = ReasonUnreachable
		}
		v.err = fmt.Errorf("%s: %w", rd.Host, err)
		return v
	}
	v.leaves = leaves
	return v
}

// verdict is what a pass made of one zone.
type verdict struct {
	reason string
	err    error
	zone   *Zone
	// skipped are the leaves left out, each with why.
	skipped []Skipped
	origin  *view
	set     *view
	// paired is the record set state rendered: the set view's tip, or for
	// a signed origin the state it covers (spec section 6.1).
	paired *chainread.Seen
	// base is the record set the origin's state names, in hex, or "".
	base string
	// answer is what the origin answers, member rules taken out, and rules
	// the member rules (members.go). members is the members phase's.
	answer  []*zonerec.Leaf
	rules   []rule
	members *memberPass
	// children are a signed zone's child zones, one for each name with a
	// member rule (children.go); its members are written there.
	children []*Zone
}

func (r *Renderer) refused(z *zone, keys ...[]byte) (string, bool) {
	switch {
	case r.refuse.Has("origin", z.cfg.Origin):
		return "origin:" + z.cfg.Origin, true
	case r.refuse.HasDomain(z.cfg.Domain):
		return "domain:" + z.cfg.Domain, true
	}
	for _, k := range keys {
		if h := hex.EncodeToString(k); r.refuse.HasKey(h) {
			return "key:" + h, true
		}
	}
	return "", false
}

func refusal(entry string) *verdict {
	return &verdict{reason: ReasonRefused, err: fmt.Errorf("the refusal list names %s", entry)}
}

// pass is the chains one pass read: a record set under two origins is
// read once, by whichever zone asks first, and the other waits for it.
type pass struct {
	mu    sync.Mutex
	views map[[32]byte]*reading
}

type reading struct {
	done chan struct{}
	v    *view
}

// chain is the view of chain id in this pass. The read runs under the
// zone deadline of the zone that started it.
func (r *Renderer) chain(ctx context.Context, p *pass, id [32]byte) *view {
	p.mu.Lock()
	rd, ok := p.views[id]
	if !ok {
		rd = &reading{done: make(chan struct{})}
		p.views[id] = rd
	}
	p.mu.Unlock()
	if !ok {
		rd.v = r.read(ctx, id)
		close(rd.done)
		return rd.v
	}
	select {
	case <-rd.done:
		return rd.v
	case <-ctx.Done():
		return &view{reason: ReasonUnreachable, err: ctx.Err()}
	}
}

// judge reads and judges one zone. It changes nothing of the zone: base is
// the record set the origin names, for the ask.
func (r *Renderer) judge(ctx context.Context, z *zone, p *pass) *verdict {
	if entry, ok := r.refused(z, z.cfg.key); ok {
		return refusal(entry)
	}
	chain := func(id [32]byte) *view { return r.chain(ctx, p, id) }
	ov := chain(z.cfg.id)
	out := &verdict{origin: ov}
	if ov.reason != "" {
		out.reason, out.err = ov.reason, fmt.Errorf("the origin: %w", ov.err)
		// A state that fails a check is the chain's: the record set it
		// names is asked for, so the next state renders at once.
		if ov.reason == ReasonCheck && ov.tip.St.Origin != nil && bytes.Equal(ov.tip.St.Origin.Genesis, z.cfg.key) {
			out.base = hex.EncodeToString(ov.tip.St.Origin.Base[:])
		}
		return out
	}
	o := ov.tip.St.Origin
	if o == nil {
		out.reason, out.err = ReasonNotOrigin, errors.New("the identifier is a record set's, not an origin's")
		return out
	}
	if !bytes.Equal(o.Genesis, z.cfg.key) {
		out.reason, out.err = ReasonKey, fmt.Errorf("the origin's genesis key is %s, not the pinned %s", hex.EncodeToString(o.Genesis), z.cfg.Key)
		return out
	}
	base := hex.EncodeToString(o.Base[:])
	out.base = base
	if z.cfg.RecordSet != "" && base != z.cfg.RecordSet {
		// The ask follows the origin; the zone waits for the operator.
		out.reason, out.err = ReasonNoRecordSet, fmt.Errorf("the origin's base is %s, not the configured record_set %s", base, z.cfg.RecordSet)
		return out
	}
	if entry, ok := r.refused(z, o.Owner); ok {
		v := refusal(entry)
		v.base = base
		return v
	}
	sv := chain(o.Base)
	out.set = sv
	// A signed origin renders the state it covers whatever the record set's
	// latest state fails: that one is not rendered either way.
	pairs := o.Signed() && sv.reason == ReasonCheck && sv.rd != nil
	if sv.reason != "" && !pairs {
		out.reason, out.err = sv.reason, fmt.Errorf("the record set %s: %w", base, sv.err)
		if sv.reason == ReasonNoChain {
			out.reason = ReasonNoRecordSet
		}
		return out
	}
	s := sv.tip.St.Set
	if s == nil {
		out.reason, out.err = ReasonNoRecordSet, fmt.Errorf("the origin's base %s is an origin's identifier, not a record set's", base)
		return out
	}
	if entry, ok := r.refused(z, s.Genesis, s.Owner); ok {
		v := refusal(entry)
		v.base = base
		return v
	}
	if !o.AnswersWith(s) {
		out.reason, out.err = ReasonNotAccepted, fmt.Errorf("the record set's state at seq %d does not list the origin's commitment", s.Seq)
		return out
	}
	// A signed origin renders the record set state it covers, and no
	// other: until the next signed state arrives the zone answers that
	// state whole, never a later one unsigned (spec section 6.1).
	out.paired = sv.tip
	setLeaves := sv.leaves
	if o.Signed() {
		paired, leaves, reason, err := covered(ctx, sv, o)
		if err != nil {
			out.reason, out.err = reason, fmt.Errorf("the record set %s: %w", base, err)
			return out
		}
		out.paired, setLeaves = paired, leaves
		if reason, err := r.checkPaired(z, o, paired); err != nil {
			out.reason, out.err = reason, err
			return out
		}
	}
	// Origin.Answer: in a signed origin a member rule at a cut is the child
	// zone's (spec section 6.1, "At a cut").
	answer, err := o.Answer(setLeaves, ov.leaves)
	if err != nil {
		label := zonerec.Reason(err)
		out.reason, out.err = ReasonCheck, fmt.Errorf("what the origin answers is refused by check %s (%s): %w", chainread.CheckNumber(label), label, err)
		return out
	}
	// The rendered serial rises with either chain (spec section 6).
	seq := out.paired.St.Seq()
	serial := uint64(o.Serial) + seq
	if serial > zonerec.MaxSerial {
		out.reason, out.err = ReasonSerial, fmt.Errorf("the origin's serial %d and the record set's seq %d pass %d", o.Serial, seq, uint64(zonerec.MaxSerial))
		return out
	}
	var kept []*zonerec.Leaf
	var skipped []Skipped
	out.answer, out.rules, kept, skipped = written(answer, z.cfg.Domain)
	out.zone = &Zone{Domain: z.cfg.Domain, Origin: z.cfg.id, Serial: uint32(serial), SOA: z.cfg.SOA, Leaves: kept}
	out.skipped = skipped
	if o.Signed() {
		signed, reason, err := r.signedZone(ctx, z, ov.tip, out.paired, kept, uint32(serial))
		if err != nil {
			out.reason, out.err, out.zone = reason, err, nil
			return out
		}
		out.zone.DNSSEC = signed
		// A name with a member rule in a signed origin is a cut's: its
		// records are the child zone's (docs/render.md section 10).
		r.childZones(z, out)
	}
	return out
}

// childZones makes a signed zone's child zones, one for each name with a
// member rule, and keeps the rules of those alone: a child whose domain is
// a configured zone's is that zone's, and is not written.
func (r *Renderer) childZones(z *zone, out *verdict) {
	var rules []rule
	var why []string
	for _, ru := range out.rules {
		if !isCut(out.answer, ru.name) {
			// A signed zone holds no member record: a member name that is
			// not a cut answers none (bdns sign refuses such a rule).
			why = append(why, fmt.Sprintf("%s is not a cut: a signed zone holds no member record, so it answers none", ru.name))
			continue
		}
		domain := childDomain(ru.name, z.cfg.Domain)
		if reason := childFits(domain); reason != "" {
			why = append(why, fmt.Sprintf("no child zone %s: %s", domain, reason))
			continue
		}
		if other := r.within(domain, z.cfg.Domain); other != "" {
			why = append(why, fmt.Sprintf("no child zone %s: it is at or below the configured zone %s", domain, other))
			continue
		}
		c, skipped := childOf(out.answer, ru.name, z.cfg.Domain)
		c.Origin, c.Serial, c.SOA = z.cfg.id, out.zone.Serial, z.cfg.SOA
		out.children = append(out.children, c)
		out.skipped = append(out.skipped, skipped...)
		rules = append(rules, ru)
	}
	line := ""
	if len(why) > 0 {
		line = fmt.Sprintf("zone %s: signed: %s", z.cfg.Domain, strings.Join(why, "; "))
	}
	r.logOnce("child "+z.cfg.Domain, line)
	out.rules = rules
}

// childFits is "" when a child zone at domain can be written: its name
// within 253 bytes, and its file name, <domain>.zone, within 255.
func childFits(domain string) string {
	switch {
	case len(domain) > 253:
		return "its name passes 253 bytes"
	case len(domain)+len(zoneSuffix) > 255:
		return "its file name would pass 255 bytes"
	}
	return ""
}

// within is the configured zone, other than parent and its ancestors, at
// or above the child domain, or "": such a zone (of any origin) owns that
// namespace, and a child zone there would be served inside it. parent's
// ancestors are not in the way: parent itself sits below them.
func (r *Renderer) within(domain, parent string) string {
	for _, z := range r.zones {
		d := z.cfg.Domain
		if d == parent || !strings.HasSuffix(d, "."+parent) {
			continue
		}
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return d
		}
	}
	return ""
}

// childAt is the verdict's child zone at the cut name, or nil.
func (v *verdict) childAt(name zonerec.Name, domain string) *Zone {
	d := childDomain(name, domain)
	for _, c := range v.children {
		if c.Domain == d {
			return c
		}
	}
	return nil
}

// checkPaired holds the record set state a signed origin renders, when it
// is not the latest, to what the latest is held to: the refusal list's
// keys (its genesis and owner), and that it lists the origin's commitment.
// A signed origin never serves a state that did not accept the origin or
// that the operator refuses.
func (r *Renderer) checkPaired(z *zone, o *zonerec.Origin, paired *chainread.Seen) (string, error) {
	s := paired.St.Set
	if s == nil {
		return ReasonNoRecordSet, errors.New("the state the signed origin state covers is not a record set's")
	}
	if entry, ok := r.refused(z, s.Genesis, s.Owner); ok {
		return ReasonRefused, fmt.Errorf("the refusal list names %s (the record set state the signed origin state covers, seq %d)", entry, s.Seq)
	}
	if !o.AnswersWith(s) {
		return ReasonNotAccepted, fmt.Errorf("the record set's state at seq %d, which the signed origin state covers, does not list the origin's commitment", s.Seq)
	}
	return "", nil
}

// covered is the record set state a signed origin state covers (key 22)
// and its leaves, held as the tip is: among the states this renderer
// believes, its leaves passing checks C1 to C7 and the guard check. A
// state it cannot find, or one passed over at its lapse, is ReasonDNSSEC:
// the signed state is not rendered.
func covered(ctx context.Context, sv *view, o *zonerec.Origin) (*chainread.Seen, []*zonerec.Leaf, string, error) {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	d := o.DNSSEC
	for i, st := range sv.rd.Chain {
		if [32]byte(*st.Tx.TxID()) != d.CoversTxid || st.Vout != d.CoversVout {
			continue
		}
		if i > sv.at {
			return nil, nil, ReasonDNSSEC, fmt.Errorf("the signed origin state covers the state at seq %d, which is unmined and past its lapse", st.St.Seq())
		}
		if i == sv.at {
			if sv.reason != "" {
				return nil, nil, sv.reason, sv.err
			}
			return st, sv.leaves, "", nil
		}
		leaves, err := sv.rd.Leaves(ctx, st)
		if err == nil {
			err = sv.rd.Guard(ctx, i)
		}
		if err != nil {
			var ce *chainread.CheckError
			var ge *chainread.GuardError
			var ve *chainread.VerifyError
			switch {
			case errors.As(err, &ce), errors.As(err, &ge):
				return nil, nil, ReasonCheck, fmt.Errorf("the state the signed origin state covers: %w", err)
			case errors.As(err, &ve):
				return nil, nil, ReasonVerify, err
			}
			return nil, nil, ReasonUnreachable, err
		}
		sv.keep = append(sv.keep, st.St.Data())
		return st, leaves, "", nil
	}
	return nil, nil, ReasonDNSSEC, fmt.Errorf("the signed origin state covers %s.%d, which is not a state of the record set's chain", chainhashString(d.CoversTxid), d.CoversVout)
}

// signedZone reads a signed origin state's signatures object from the
// first host that answers it whole, and verifies it over what the zone
// writes for the covered state (VerifySigned). Neither is taken on a
// host's word: the object is held to the state's keys 20 and 21, and
// every RRSIG is verified here. A verdict is kept for the same origin and
// record set states, so a pass that changes nothing verifies nothing.
func (r *Renderer) signedZone(ctx context.Context, z *zone, ot, paired *chainread.Seen, kept []*zonerec.Leaf, serial uint32) (*Signed, string, error) {
	o := ot.St.Origin
	key := ot.Outpoint().String() + " " + paired.Outpoint().String()
	if key == z.signedFor {
		if z.signedErr != nil {
			return nil, ReasonDNSSEC, z.signedErr
		}
		return z.signed, "", nil
	}
	if z.sigs == nil || z.sigsOf != o.DNSSEC.Sigs {
		z.sigs = nil
		var errs []error
		for _, host := range r.cfg.Hosts {
			s, err := chainread.Sigs(ctx, host, z.cfg.id, ot)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", host, err))
				continue
			}
			if s != nil {
				z.sigs = s
				break
			}
		}
		if z.sigs == nil {
			err := fmt.Errorf("no host answers the signatures object of the origin state at seq %d whole", ot.St.Seq())
			if len(errs) > 0 {
				err = fmt.Errorf("%w: %w", err, errors.Join(errs...))
			}
			return nil, ReasonNoSigs, err
		}
		z.sigsOf = o.DNSSEC.Sigs
	}
	z.signedFor = key
	z.signed, z.signedErr = VerifySigned(z.cfg.Domain, o.DNSSEC.DNSKEYs, z.sigs, kept, serial)
	if z.signedErr != nil {
		z.signedErr = fmt.Errorf("the origin state at seq %d: %w", ot.St.Seq(), z.signedErr)
		return nil, ReasonDNSSEC, z.signedErr
	}
	return z.signed, "", nil
}

func chainhashString(h [32]byte) string {
	b := make([]byte, 32)
	for i := range h {
		b[31-i] = h[i]
	}
	return hex.EncodeToString(b)
}

// Pass reads, judges and writes every zone once, then flushes the back
// ends. Zones are read and judged several at once (workers), each under
// its own deadline (zone_timeout_seconds), so a host or a zone that is
// slow holds no other back longer than that; the back ends are written
// from this goroutine alone, in the configuration's order. It reports
// whether an ask to the engine changed.
func (r *Renderer) Pass(ctx context.Context) (asked bool) {
	start := time.Now()
	r.refuse.Refresh()
	problems := r.refuse.Report()
	for _, p := range problems {
		r.logf("REFUSAL LIST %s: %s: the line refuses nothing; the other lines apply", r.cfg.RefuseFile, p)
	}
	r.Metrics.listProblems(r.refuse.Problems())
	for _, z := range r.zones {
		asked = r.askFor(ctx, z) || asked
	}
	verdicts := make([]*verdict, len(r.zones))
	p := &pass{views: map[[32]byte]*reading{}}
	limit := time.Duration(r.cfg.ZoneTimeoutSeconds) * time.Second
	slots := make(chan struct{}, max(r.cfg.Workers, 1))
	var wg sync.WaitGroup
	for i, z := range r.zones {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			zctx := ctx
			if limit > 0 {
				var cancel context.CancelFunc
				zctx, cancel = context.WithTimeout(ctx, limit)
				defer cancel()
			}
			v := r.judge(zctx, z, p)
			if v.reason == "" && len(v.rules) > 0 {
				// The members phase: its records read under the zone's bound,
				// its challenges under their own on top of it.
				mctx, cancel := context.WithTimeout(ctx, limit+time.Duration(r.cfg.Members.CheckerTimeoutSeconds+5)*time.Second)
				r.members(mctx, z, v)
				cancel()
				if m := v.members; m != nil && m.reason != "" {
					v.reason, v.err, v.zone = m.reason, m.err, nil
				}
			}
			verdicts[i] = v
		}()
	}
	wg.Wait()
	// A reader keeps only the leaves objects this pass rendered from.
	for _, rd := range p.views {
		if v := rd.v; v != nil && v.rd != nil {
			v.rd.Forget(v.keep...)
		}
	}
	if ctx.Err() != nil {
		return asked // stopped mid-read: nothing is concluded
	}
	for i, z := range r.zones {
		v := verdicts[i]
		if v.base != "" {
			// The record set's topic, once the origin named it.
			z.base = v.base
			asked = r.askFor(ctx, z) || asked
		}
		r.apply(z, v)
	}
	for _, b := range r.backends {
		text := ""
		if err := b.Flush(ctx); err != nil {
			if ctx.Err() != nil {
				break
			}
			r.Metrics.backendError(b.Name())
			text = err.Error()
		}
		// One line for each change of what a flush says, not one a pass.
		if text != r.flushed[b.Name()] {
			if text == "" {
				r.logf("%s back end: flushed again", b.Name())
			} else {
				r.logf("%s back end: %s", b.Name(), text)
			}
			r.flushed[b.Name()] = text
		}
	}
	r.pruneHealth()
	r.Metrics.pass(time.Since(start))
	return asked
}

// apply writes a zone's verdict to the back ends and reports it: one line
// for each change of reason, and one for each new state rendered.
func (r *Renderer) apply(z *zone, v *verdict) {
	domain := z.cfg.Domain
	state := ""
	switch v.reason {
	case ReasonRefused:
		z.state = ""
		for _, b := range r.backends {
			if err := b.Remove(domain); err != nil {
				r.Metrics.backendError(b.Name())
				r.logf("zone %s: %s back end: withdrawing it: %v", domain, b.Name(), err)
			}
		}
		if err := r.applyChildren(z, nil); err != nil {
			r.logf("zone %s: withdrawing its child zones: %v", domain, err)
		}
	case "":
		ot, st := v.origin.tip, v.paired
		state = ot.Tx.TxID().String() + " " + st.Tx.TxID().String()
		z.tokens = tokensOf(v)
		if v.members != nil {
			// What the members answer changes without a new state.
			state += " " + v.members.digest
		}
		if state == z.state && z.reason != ReasonBackend && z.reason != ReasonRefused {
			break // the back ends hold exactly this
		}
		for _, b := range r.backends {
			if err := b.Render(v.zone); err != nil {
				r.Metrics.backendError(b.Name())
				v.reason, v.err = ReasonBackend, fmt.Errorf("%s back end: %w", b.Name(), err)
			}
		}
		if err := r.applyChildren(z, v.children); err != nil {
			v.reason, v.err = ReasonBackend, errors.Join(v.err, err)
		}
	}
	r.Metrics.poll(domain, v.reason != ReasonUnreachable)
	r.Metrics.reason(domain, v.reason)
	passed, unmined := false, false
	for _, c := range []*view{v.origin, v.set} {
		if c != nil {
			passed = passed || c.passed
			unmined = unmined || (c.tip != nil && !c.tip.Mined)
		}
	}
	r.Metrics.state(domain, passed, unmined)
	if v.members != nil {
		r.reportMembers(domain, v.members)
	}
	if v.reason == "" && state != z.state {
		ot, st := v.origin.tip, v.paired
		r.Metrics.rendered(domain, v.zone.Serial, ot.St.Seq(), st.St.Seq(), len(v.zone.Leaves), len(v.skipped), r.Now())
		expires := uint32(0)
		if v.zone.DNSSEC != nil {
			expires = v.zone.DNSSEC.Expires
		}
		r.Metrics.signatures(domain, expires)
		note := ""
		if passed {
			note = "; a later state is passed over, unmined and past its lapse"
		}
		if v.zone.DNSSEC != nil {
			note += fmt.Sprintf("; signed, its signatures valid until %s", time.Unix(int64(v.zone.DNSSEC.Expires), 0).UTC().Format(time.RFC3339))
			if v.set != nil && v.set.tip != nil && v.set.tip != st {
				note += fmt.Sprintf("; the record set's latest state, seq %d, waits for a signed origin state that covers it", v.set.tip.St.Seq())
			}
		}
		r.logf("zone %s: rendered serial %d (origin seq %d, record set seq %d), %d record set(s)%s", domain, v.zone.Serial, ot.St.Seq(), st.St.Seq(), len(v.zone.Leaves), note)
		for _, k := range v.skipped {
			r.logf("zone %s: left out %s %s: %s", domain, k.Leaf.Name, present.TypeName(k.Leaf.Type), k.Why)
		}
		for _, c := range v.children {
			if z.children[c.Domain] {
				r.logf("zone %s: child zone %s rendered, %d record set(s), signed by its server", domain, c.Domain, len(c.Leaves))
			}
		}
		z.state = state
	}
	if v.reason != z.reason || !z.known {
		switch {
		case v.reason == ReasonRefused:
			r.logf("zone %s: REFUSED (%v): withdrawn from every back end", domain, v.err)
		case v.reason != "":
			r.logf("zone %s: NOT RENDERED (%s): %v; it stays as it was last rendered", domain, v.reason, firstLine(v.err))
		case z.known:
			r.logf("zone %s: rendered again", domain)
		}
	}
	z.reason, z.known = v.reason, true
}

// applyChildren writes a zone's child zones and withdraws those it had
// that children no longer holds. A child that is another configured zone's
// child already is not written, and that is said.
func (r *Renderer) applyChildren(z *zone, children []*Zone) error {
	domain := z.cfg.Domain
	if !z.childrenSeeded {
		// After a restart: the child zones the back ends kept (Reconcile).
		z.children = map[string]bool{}
		for _, b := range r.backends {
			if cl, ok := b.(childLister); ok {
				for _, d := range cl.ChildrenOf(z.cfg.id) {
					if strings.HasSuffix(d, "."+domain) && r.childOwner[d] == "" {
						z.children[d] = true
						r.childOwner[d] = domain
					}
				}
			}
		}
		z.childrenSeeded = true
	}
	var errs []error
	next := map[string]bool{}
	for _, c := range children {
		owner := r.childOwner[c.Domain]
		if owner != "" && owner != domain {
			r.logOnce("child of "+c.Domain, fmt.Sprintf("zone %s: its child zone %s is zone %s's child already: it is not written", domain, c.Domain, owner))
			continue
		}
		r.logOnce("child of "+c.Domain, "")
		r.childOwner[c.Domain], next[c.Domain] = domain, true
		for _, b := range r.backends {
			if err := b.Render(c); err != nil {
				r.Metrics.backendError(b.Name())
				errs = append(errs, fmt.Errorf("%s back end, child zone %s: %w", b.Name(), c.Domain, err))
			}
		}
	}
	for d := range z.children {
		if next[d] {
			continue
		}
		for _, b := range r.backends {
			if err := b.Remove(d); err != nil {
				r.Metrics.backendError(b.Name())
				errs = append(errs, fmt.Errorf("%s back end, child zone %s: withdrawing it: %w", b.Name(), d, err))
			}
		}
		delete(r.childOwner, d)
		r.logf("zone %s: child zone %s withdrawn", domain, d)
	}
	z.children = next
	return errors.Join(errs...)
}

func firstLine(err error) string {
	if err == nil {
		return ""
	}
	s, _, _ := strings.Cut(err.Error(), "\n")
	return s
}

// followLogs runs the certificate watcher's rounds until ctx ends. The
// first waits a poll so the first pass has set each zone's policy.
func (r *Renderer) followLogs(ctx context.Context) {
	every := time.Duration(r.cfg.Watch.PollSeconds) * time.Second
	for {
		t := time.NewTimer(every)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		r.watch.Round(ctx)
	}
}
