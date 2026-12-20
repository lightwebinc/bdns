package render

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// The reasons a zone is not rendered: the values of the reason label, and
// of a zone's outcome. A zone that is rendered has none.
const (
	ReasonRefused     = "refused"       // the refusal list names it; its files are withdrawn
	ReasonUnreachable = "unreachable"   // no overlay host answered
	ReasonNoChain     = "no-chain"      // no host holds a state it believes of the origin
	ReasonVerify      = "verify"        // what a host answered does not verify from seq 0
	ReasonNotOrigin   = "not-origin"    // the identifier is not an origin's
	ReasonKey         = "key"           // the origin's genesis key is not the pinned one
	ReasonNoRecordSet = "no-record-set" // no host holds a state it believes of the origin's record set
	ReasonNotAccepted = "not-accepted"  // the record set's latest state does not list the origin's commitment
	ReasonCritical    = "critical"      // a state has a critical extension this version does not know
	ReasonLapsed      = "lapsed"        // every state read is unmined and past its lapse
	ReasonCheck       = "check"         // what the origin answers breaks a check (spec section 8)
	ReasonSerial      = "serial"        // the origin's serial plus the record set's seq passes 4,294,967,295
	ReasonBackend     = "backend"       // a back end could not write it
	ReasonDNSSEC      = "dnssec"        // a signed origin state's signatures do not sign what is rendered (spec section 6.1)
	ReasonNoSigs      = "no-sigs"       // no host answers a signed origin state's signatures object whole
)

// Reasons are every value of the reason label.
var Reasons = []string{ReasonRefused, ReasonUnreachable, ReasonNoChain, ReasonVerify, ReasonNotOrigin, ReasonKey,
	ReasonNoRecordSet, ReasonNotAccepted, ReasonCritical, ReasonLapsed, ReasonCheck, ReasonSerial, ReasonBackend,
	ReasonDNSSEC, ReasonNoSigs}

// Metrics are the renderer's metrics, in Prometheus form. Every method is
// safe on a nil Metrics.
type Metrics struct {
	reg *prometheus.Registry

	serial      *prometheus.GaugeVec   // zone
	originSeq   *prometheus.GaugeVec   // zone
	setSeq      *prometheus.GaugeVec   // zone
	renderedAt  *prometheus.GaugeVec   // zone
	notRendered *prometheus.GaugeVec   // zone, reason
	leaves      *prometheus.GaugeVec   // zone
	skipped     *prometheus.GaugeVec   // zone
	heldBack    *prometheus.GaugeVec   // zone
	unmined     *prometheus.GaugeVec   // zone
	polls       *prometheus.CounterVec // zone, result
	asks        *prometheus.CounterVec // zone, result
	askOK       *prometheus.GaugeVec   // zone
	backendErrs *prometheus.CounterVec // backend
	hostsLeft   *prometheus.GaugeVec   // zone
	passSeconds prometheus.Histogram
	reloads     *prometheus.CounterVec // backend, result
	listBad     prometheus.Gauge

	members        *prometheus.GaugeVec     // zone, name, state
	membersRefused *prometheus.GaugeVec     // zone, name, reason
	challenges     *prometheus.CounterVec   // zone, result
	challengeTime  *prometheus.HistogramVec // result
	lastGood       *prometheus.CounterVec   // zone
	lastGoodNow    *prometheus.GaugeVec     // zone, name
	nameTopics     *prometheus.GaugeVec     // zone, name
	recordsBad     *prometheus.GaugeVec     // zone

	sigExpires *prometheus.GaugeVec // zone

	watchFindings *prometheus.CounterVec // zone, name, reason
	watchNext     *prometheus.GaugeVec   // log
	watchErrors   *prometheus.CounterVec // log
	watchParse    *prometheus.CounterVec // log
	watchShrink   *prometheus.CounterVec // log
	watchSTH      *prometheus.CounterVec // log
}

// NewMetrics are metrics for one renderer, with the Go runtime's and the
// process's own.
func NewMetrics(version string) *Metrics {
	m := &Metrics{reg: prometheus.NewRegistry()}
	f := func(c prometheus.Collector) { m.reg.MustRegister(c) }
	f(collectors.NewGoCollector())
	f(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "bdns_render_build_info", Help: "The running build."}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	f(info)
	gauge := func(name, help string, labels ...string) *prometheus.GaugeVec {
		g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, labels)
		f(g)
		return g
	}
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
		f(c)
		return c
	}
	m.serial = gauge("bdns_render_zone_serial", "The SOA serial last rendered since start: the origin state's serial plus the record set state's seq.", "zone")
	m.originSeq = gauge("bdns_render_zone_origin_seq", "The seq of the origin state last rendered since start.", "zone")
	m.setSeq = gauge("bdns_render_zone_record_set_seq", "The seq of the record set state last rendered since start.", "zone")
	m.renderedAt = gauge("bdns_render_zone_last_render_timestamp_seconds", "When the zone was last rendered at a new state, in Unix seconds; 0 before the first since start.", "zone")
	m.notRendered = gauge("bdns_render_zone_not_rendered", "1 for the reason the zone's latest state is not rendered, else 0. A zone not rendered stays on the state it was last rendered at; a refused zone is withdrawn.", "zone", "reason")
	m.leaves = gauge("bdns_render_zone_leaves", "Record sets written for the zone at the state last rendered.", "zone")
	m.skipped = gauge("bdns_render_zone_leaves_skipped", "Record sets left out of the zone at the state last rendered: a name would pass 255 bytes under the domain, or the data is not data of its type.", "zone")
	m.heldBack = gauge("bdns_render_zone_lapsed_passed_over", "1 while a later state is passed over, unmined and past its lapse, and the state before it is rendered.", "zone")
	m.unmined = gauge("bdns_render_zone_unmined", "1 while a state rendered is not known mined (origin or record set).", "zone")
	m.polls = counter("bdns_render_polls_total", "Reads of a zone's chains, by result: ok (the hosts answered), error (no host answered a chain).", "zone", "result")
	m.asks = counter("bdns_render_asks_total", "Asks sent to the engine for a zone's topics, by result: ok, failed.", "zone", "result")
	m.askOK = gauge("bdns_render_ask_ok", "1 when the engine took the zone's last ask, 0 when it refused it or did not answer.", "zone")
	m.backendErrs = counter("bdns_render_backend_errors_total", "Writes, removals and reloads a back end failed.", "backend")
	m.hostsLeft = gauge("bdns_render_dnsmasq_not_representable", "Record sets of the zone a hosts file cannot hold (not A or AAAA, or a wildcard name), at the state last rendered.", "zone")
	m.reloads = counter("bdns_render_reloads_total", "Runs of a back end's reload command, by result: ok, failed. A failed one is run again after 1 s, doubling to a minute.", "backend", "result")
	m.listBad = prometheus.NewGauge(prometheus.GaugeOpts{Name: "bdns_render_refusal_list_problems", Help: "Lines of the refusal list in force that are not entries and refuse nothing; 1 when the list cannot be read."})
	f(m.listBad)
	m.passSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "bdns_render_pass_seconds", Help: "One pass over every zone: read, verify, write.",
		Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}})
	f(m.passSeconds)
	m.members = gauge("bdns_render_members", "Members of a name with a member rule at the last pass, by state: admitted (the rule admits it and it has a host record or is a live advertisement), answered (at least one of its addresses is answered).", "zone", "name", "state")
	m.membersRefused = gauge("bdns_render_members_refused", "Members, or for address, challenge and unjudged their addresses, a name did not answer at the last pass, by reason.", "zone", "name", "reason")
	m.challenges = counter("bdns_render_challenges_total", "Verdicts the local checker answered, by result: passed, failed; and error, a question or an address it could not judge (no answer, a 503, an entry marked unjudged).", "zone", "result")
	m.challengeTime = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "bdns_render_challenge_seconds", Help: "One server's challenge, by result.",
		Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 60}}, []string{"result"})
	f(m.challengeTime)
	m.lastGood = counter("bdns_render_last_good_total", "Passes in which a name answered its last good set because every admitted server failed.", "zone")
	m.lastGoodNow = gauge("bdns_render_name_last_good", "1 while a name answers its last good set.", "zone", "name")
	m.nameTopics = gauge("bdns_render_name_topics", "Topics one front-door name costs this node: the origin's, the record set's, the bound site's and its bucket's records topic, as far as they are known.", "zone", "name")
	m.recordsBad = gauge("bdns_render_records_bad", "Records a host answered for the zone at the last pass that do not hold to their writer's signature, chain or expiry, and were left out.", "zone")
	m.sigExpires = gauge("bdns_render_zone_signatures_expire_timestamp_seconds", "A signed zone: the earliest expiration of the RRSIGs last rendered, in Unix seconds; 0 for a zone not signed.", "zone")
	m.watchFindings = counter("bdns_watch_findings_total", "Certificates logged for a grant name that the watcher reported, by reason: key (no admitted member's host record lists its key), issuer (not an authority the admitted members allow).", "zone", "name", "reason")
	m.watchNext = gauge("bdns_watch_log_next_entry", "The next entry the watcher reads of a Certificate Transparency log.", "log")
	m.watchErrors = counter("bdns_watch_log_errors_total", "Rounds in which a Certificate Transparency log could not be read.", "log")
	m.watchParse = counter("bdns_watch_parse_errors_total", "Certificate entries of a log that do not parse, passed over.", "log")
	m.watchShrink = counter("bdns_watch_log_shrunk_total", "Rounds in which a log's tree head showed fewer entries than seen before; the position is not moved back.", "log")
	m.watchSTH = counter("bdns_watch_sth_bad_total", "Signed tree heads whose signature did not verify under the log's key, not used.", "log")
	return m
}

func (m *Metrics) watchParseError(log string) {
	if m != nil {
		m.watchParse.WithLabelValues(log).Inc()
	}
}

func (m *Metrics) watchShrunk(log string) {
	if m != nil {
		m.watchShrink.WithLabelValues(log).Inc()
	}
}

func (m *Metrics) watchBadSTH(log string) {
	if m != nil {
		m.watchSTH.WithLabelValues(log).Inc()
	}
}

func (m *Metrics) watchFinding(zone, name, reason string) {
	if m != nil {
		m.watchFindings.WithLabelValues(zone, name, reason).Inc()
	}
}

func (m *Metrics) watchPosition(log string, next uint64) {
	if m != nil {
		m.watchNext.WithLabelValues(log).Set(float64(next))
	}
}

func (m *Metrics) watchError(log string) {
	if m != nil {
		m.watchErrors.WithLabelValues(log).Inc()
	}
}

// signatures sets a zone's earliest RRSIG expiration, 0 when unsigned.
func (m *Metrics) signatures(zone string, expires uint32) {
	if m != nil {
		m.sigExpires.WithLabelValues(zone).Set(float64(expires))
	}
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

// preset makes a zone's series exist from the start.
func (m *Metrics) preset(zone string, asks bool) {
	if m == nil {
		return
	}
	for _, g := range []*prometheus.GaugeVec{m.serial, m.originSeq, m.setSeq, m.renderedAt, m.leaves, m.skipped, m.heldBack, m.unmined, m.sigExpires} {
		g.WithLabelValues(zone)
	}
	for _, r := range Reasons {
		m.notRendered.WithLabelValues(zone, r)
	}
	m.polls.WithLabelValues(zone, "ok")
	m.polls.WithLabelValues(zone, "error")
	m.lastGood.WithLabelValues(zone)
	for _, r := range []string{"passed", "failed", "error"} {
		m.challenges.WithLabelValues(zone, r)
	}
	if asks {
		m.asks.WithLabelValues(zone, "ok")
		m.asks.WithLabelValues(zone, "failed")
		m.askOK.WithLabelValues(zone)
	}
}

func (m *Metrics) reason(zone, reason string) {
	if m == nil {
		return
	}
	for _, r := range Reasons {
		v := 0.0
		if r == reason {
			v = 1
		}
		m.notRendered.WithLabelValues(zone, r).Set(v)
	}
}

func oneIf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (m *Metrics) poll(zone string, ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.polls.WithLabelValues(zone, "ok").Inc()
	} else {
		m.polls.WithLabelValues(zone, "error").Inc()
	}
}

func (m *Metrics) state(zone string, passedOver, unmined bool) {
	if m != nil {
		m.heldBack.WithLabelValues(zone).Set(oneIf(passedOver))
		m.unmined.WithLabelValues(zone).Set(oneIf(unmined))
	}
}

func (m *Metrics) rendered(zone string, serial uint32, originSeq, setSeq uint64, leaves, skipped int, at time.Time) {
	if m == nil {
		return
	}
	m.serial.WithLabelValues(zone).Set(float64(serial))
	m.originSeq.WithLabelValues(zone).Set(float64(originSeq))
	m.setSeq.WithLabelValues(zone).Set(float64(setSeq))
	m.leaves.WithLabelValues(zone).Set(float64(leaves))
	m.skipped.WithLabelValues(zone).Set(float64(skipped))
	m.renderedAt.WithLabelValues(zone).Set(float64(at.Unix()))
}

func (m *Metrics) ask(zone string, ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.asks.WithLabelValues(zone, "ok").Inc()
	} else {
		m.asks.WithLabelValues(zone, "failed").Inc()
	}
	m.askOK.WithLabelValues(zone).Set(oneIf(ok))
}

func (m *Metrics) backendError(name string) {
	if m != nil {
		m.backendErrs.WithLabelValues(name).Inc()
	}
}

func (m *Metrics) notRepresentable(zone string, n int) {
	if m != nil {
		m.hostsLeft.WithLabelValues(zone).Set(float64(n))
	}
}

func (m *Metrics) pass(d time.Duration) {
	if m != nil {
		m.passSeconds.Observe(d.Seconds())
	}
}

func (m *Metrics) reload(backend string, ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.reloads.WithLabelValues(backend, "ok").Inc()
	} else {
		m.reloads.WithLabelValues(backend, "failed").Inc()
	}
}

func (m *Metrics) listProblems(n int) {
	if m != nil {
		m.listBad.Set(float64(n))
	}
}

func (m *Metrics) challenge(zone, result string, d time.Duration) {
	if m == nil {
		return
	}
	m.challenges.WithLabelValues(zone, result).Inc()
	m.challengeTime.WithLabelValues(result).Observe(d.Seconds())
}

// name reports one member name's outcome at a pass.
func (m *Metrics) name(zone string, o *nameOutcome, answeredMembers int) {
	if m == nil {
		return
	}
	n := o.name.String()
	m.members.WithLabelValues(zone, n, "admitted").Set(float64(o.admitted))
	m.members.WithLabelValues(zone, n, "answered").Set(float64(answeredMembers))
	for _, r := range MemberRefusals {
		m.membersRefused.WithLabelValues(zone, n, r).Set(float64(o.refused[r]))
	}
	m.lastGoodNow.WithLabelValues(zone, n).Set(oneIf(o.fallback))
	if o.fallback {
		m.lastGood.WithLabelValues(zone).Inc()
	}
	m.nameTopics.WithLabelValues(zone, n).Set(float64(o.topics))
}

func (m *Metrics) badRecords(zone string, n int) {
	if m != nil {
		m.recordsBad.WithLabelValues(zone).Set(float64(n))
	}
}
