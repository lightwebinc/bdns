// Package devhost is a development overlay host for bdns: bdns's module
// with an overlay engine's part played over HTTP and everything kept in
// memory. A submission goes through its topic's manager, the admitted
// outputs are stored and handed to the lookup service, and a lookup's
// outpoints are answered with their stored BEEF. It carries every zone it
// is sent a record of, with no operator's list of topics, no persistence,
// no peers and no access control: it is for trying bdns on one machine,
// never for a network. A real host is an overlay engine that mounts
// package module.
package devhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/headers"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// maxBody bounds a request body: a submission is at most the admitter's
// largest BEEF, and a lookup question is far smaller.
const maxBody = zonerec.DefaultMaxBEEF + 1<<16

// Host is the development host. Make one with New and serve it: it
// answers POST /submit (the topic in the x-topics header, the BEEF as the
// body) and POST /lookup as an overlay engine does, and GET /healthz.
type Host struct {
	hdrs    chaintracker.ChainTracker
	heights *scriptflag.ActivationHeights
	now     func() time.Time
	logf    func(format string, args ...any)
	ls      *module.Service

	mu    sync.Mutex // one submission or lookup at a time
	tms   map[string]*module.TopicManager
	shown map[string]bool

	rmu   sync.Mutex
	rows  map[transaction.Outpoint]*bmodule.Output
	score float64
}

// sink is the module's host: it logs through the Host and keeps no metrics.
type sink struct{ h *Host }

func (s sink) Log(msg string, fields map[string]any) {
	if s.h.logf != nil {
		s.h.logf("%s %v", msg, fields)
	}
}
func (s sink) Metrics() bmodule.Metrics             { return s }
func (sink) Inc(string, map[string]string, float64) {}
func (sink) Preset(string, map[string]string)       {}
func (sink) Gauge(string, func() float64)           {}

// New is a host that checks proofs against hdrs. logf, when not nil,
// receives the module's log lines. When hdrs is a bcommon headers.Client
// whose Network is set, an unmined token's scripts run under that
// network's activation heights (module.Heights), else under mainnet's.
func New(hdrs chaintracker.ChainTracker, now func() time.Time, logf func(format string, args ...any)) (*Host, error) {
	h := &Host{hdrs: hdrs, now: now, logf: logf, tms: map[string]*module.TopicManager{}, shown: map[string]bool{},
		rows: map[transaction.Outpoint]*bmodule.Output{}}
	if c, ok := hdrs.(*headers.Client); ok && c.Network != "" {
		heights, err := module.Heights(c.Network)
		if err != nil {
			return nil, err
		}
		h.heights = heights
	}
	h.ls = module.NewService(sink{h}, hdrs, now)
	h.ls.UseHeights(h.heights)
	// As a host does at startup: the service reads pieces back through storage.
	if _, err := h.ls.Restore(context.Background(), nil, h); err != nil {
		return nil, err
	}
	return h, nil
}

// Prune drops what has expired, as an engine's timer does.
func (h *Host) Prune() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ls.Prune()
}

func (h *Host) row(op transaction.Outpoint) *bmodule.Output {
	h.rmu.Lock()
	defer h.rmu.Unlock()
	return h.rows[op]
}

// FindOutput implements module.RestoreStorage.
func (h *Host) FindOutput(_ context.Context, op *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	r := h.row(*op)
	if r == nil || (topic != "" && r.Topic != topic) {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

// DeleteOutput implements the storage a service evicts a replaced or
// expired carrier from.
func (h *Host) DeleteOutput(_ context.Context, op *transaction.Outpoint, _ string) error {
	h.rmu.Lock()
	defer h.rmu.Unlock()
	delete(h.rows, *op)
	return nil
}

// zoneOf reads which chain a submission's subject is a record of.
func zoneOf(tx *transaction.Transaction) ([32]byte, bool) {
	for _, o := range tx.Outputs {
		switch zonerec.Classify(*o.LockingScript) {
		case zonerec.ClaimPiece:
			rec, _ := pushdrop.FirstPush(*o.LockingScript)
			if p, err := zonerec.DecodePiece(rec); err == nil {
				return p.Zone, true
			}
		case zonerec.ClaimRecordSet, zonerec.ClaimOrigin:
			if st, _, err := zonerec.ReadState(tx); err == nil {
				return st.ID(), true
			}
		}
	}
	return [32]byte{}, false
}

func (h *Host) submit(topic string, beef []byte) (admit, retain []uint32, status int, msg string) {
	w, err := chaintoken.ReadWire(beef, 0)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err.Error()
	}
	tx := w.SubjectTx()
	tm := h.tms[topic]
	if tm == nil {
		// The first record of a zone starts carrying it: a state or a
		// leaves piece names its zone. An attached or host record arrives
		// after its zone's first state, so its topic is known by then.
		zone, ok := zoneOf(tx)
		if !ok || zonerec.Topic(zone) != topic {
			return nil, nil, http.StatusBadRequest, "no such topic"
		}
		if tm, err = module.NewTopicManager(sink{h}, zonerec.Admitter{Zone: zone, Headers: h.hdrs, MaxBEEF: zonerec.DefaultMaxBEEF,
			Now: h.now, View: h.ls.Carry(zone), Heights: h.heights}); err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
		h.tms[topic] = tm
	}
	// An engine shows a topic's manager a transaction once.
	seen := topic + tx.TxID().String()
	if h.shown[seen] {
		return nil, nil, http.StatusOK, ""
	}
	ctx := bmodule.WithSubmission(context.Background(), beef)
	var held []uint32
	for i, in := range tx.Inputs {
		if h.row(transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}) != nil {
			held = append(held, uint32(i)) //nolint:gosec // a small count
		}
	}
	ai, err := tm.IdentifyAdmissibleOutputs(ctx, nil, nil, held)
	if err != nil {
		// As overlay-engine answers: a refusal the host may lift later is
		// "send it again", every other one a refusal of the object.
		var def bmodule.Deferral
		var ref bmodule.Refusal
		switch {
		case errors.As(err, &def) && def.Deferred():
			return nil, nil, http.StatusServiceUnavailable, err.Error()
		case errors.As(err, &ref) && ref.Refused():
			return nil, nil, http.StatusBadRequest, err.Error()
		}
		return nil, nil, http.StatusInternalServerError, err.Error()
	}
	h.shown[seen] = true
	atomic := beef
	if len(beef) < 4 || !bytes.Equal(beef[:4], []byte{1, 1, 1, 1}) {
		b, err := transaction.NewBeefFromBytes(beef)
		if err == nil {
			atomic, err = b.AtomicBytes(tx.TxID())
		}
		if err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
	}
	h.rmu.Lock()
	for _, i := range ai.CoinsToRetain {
		in := tx.Inputs[i]
		if r := h.rows[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}]; r != nil {
			r.Spent = true
		}
	}
	h.rmu.Unlock()
	for _, i := range ai.OutputsToAdmit {
		op := transaction.Outpoint{Txid: *tx.TxID(), Index: i}
		h.rmu.Lock()
		h.score++
		row := &bmodule.Output{Outpoint: op, Topic: topic, Beef: atomic, Score: h.score, OutputScript: tx.Outputs[i].LockingScript}
		if tx.MerklePath != nil {
			row.BlockHeight = tx.MerklePath.BlockHeight
		}
		h.rows[op] = row
		h.rmu.Unlock()
		if err := h.ls.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{Mode: bmodule.AdmitWholeTx, Outpoint: op, Topic: topic, AtomicBEEF: atomic}); err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
	}
	return ai.OutputsToAdmit, ai.CoinsToRetain, http.StatusOK, ""
}

// ServeHTTP answers /submit, /lookup and /healthz.
func (h *Host) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "the body is too large", http.StatusRequestEntityTooLarge)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch r.URL.Path {
	case "/submit":
		topic := r.Header.Get("x-topics")
		admit, retain, status, msg := h.submit(topic, body)
		if status != http.StatusOK {
			http.Error(w, msg, status)
			return
		}
		if admit == nil {
			admit = []uint32{}
		}
		if retain == nil {
			retain = []uint32{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{topic: map[string]any{"outputsToAdmit": admit, "coinsToRetain": retain}})
	case "/lookup":
		var q struct {
			Service string          `json:"service"`
			Query   json.RawMessage `json:"query"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ans, err := h.ls.Lookup(r.Context(), &lookup.LookupQuestion{Service: q.Service, Query: q.Query})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if ans.Type == lookup.AnswerTypeFreeform {
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "freeform", "result": ans.Result})
			return
		}
		type item struct {
			Beef        []byte `json:"beef"`
			OutputIndex uint32 `json:"outputIndex"`
		}
		outs := []item{}
		for _, f := range ans.Formulas {
			row := h.row(*f.Outpoint)
			if row == nil {
				http.Error(w, "an outpoint the store does not hold", http.StatusInternalServerError)
				return
			}
			outs = append(outs, item{Beef: row.Beef, OutputIndex: f.Outpoint.Index})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": outs})
	default:
		http.NotFound(w, r)
	}
}
