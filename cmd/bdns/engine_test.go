package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/overlay/lookup"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/chaintoken"
	bmodule "github.com/lightwebinc/bcommon/module"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// engine is an overlay host for the command's tests: bdns's module, with
// an engine's part played over HTTP. A submission goes through the topic's
// manager, its admitted outputs are stored and handed to the lookup
// service, and a lookup's outpoints are answered with their stored BEEF.
// It carries every chain it is sent a record of, and shows a topic's
// manager a transaction once.
type engine struct {
	t    *testing.T
	hdrs chaintracker.ChainTracker
	now  func() time.Time
	ls   *module.Service

	mu       sync.Mutex // one submission or lookup at a time
	tms      map[string]*module.TopicManager
	shown    map[string]bool
	admitted int
	down     bool
	// fail, when set, answers a submission whose subject it names 503.
	fail func(tx *transaction.Transaction) bool
	// strip, when set, rewrites the BEEF a lookup answers an output with.
	strip func(beef []byte) []byte
	// lookupFail, when set, answers 503 to a lookup whose raw query it names.
	lookupFail func(query []byte) bool

	rmu   sync.Mutex
	rows  map[transaction.Outpoint]*bmodule.Output
	score float64
}

type quietHost struct{}

func (quietHost) Log(string, map[string]any)             {}
func (quietHost) Metrics() bmodule.Metrics               { return quietHost{} }
func (quietHost) Inc(string, map[string]string, float64) {}
func (quietHost) Preset(string, map[string]string)       {}
func (quietHost) Gauge(string, func() float64)           {}
func (e *engine) row(op transaction.Outpoint) *bmodule.Output {
	e.rmu.Lock()
	defer e.rmu.Unlock()
	return e.rows[op]
}

// FindOutput implements module.RestoreStorage.
func (e *engine) FindOutput(_ context.Context, op *transaction.Outpoint, topic string) (*bmodule.Output, error) {
	r := e.row(*op)
	if r == nil || (topic != "" && r.Topic != topic) {
		return nil, nil
	}
	cp := *r
	return &cp, nil
}

func newEngine(t *testing.T, hdrs chaintracker.ChainTracker, now func() time.Time) *engine {
	e := &engine{t: t, hdrs: hdrs, now: now, tms: map[string]*module.TopicManager{}, shown: map[string]bool{},
		rows: map[transaction.Outpoint]*bmodule.Output{}}
	e.ls = module.NewService(quietHost{}, hdrs, now)
	// As a host does at startup: the service reads pieces back through storage.
	if _, err := e.ls.Restore(context.Background(), nil, e); err != nil {
		t.Fatal(err)
	}
	return e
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

func (e *engine) submit(topic string, beef []byte) (admit, retain []uint32, status int, msg string) {
	w, err := chaintoken.ReadWire(beef, 0)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err.Error()
	}
	tx := w.SubjectTx()
	if e.fail != nil && e.fail(tx) {
		return nil, nil, http.StatusServiceUnavailable, "down"
	}
	tm := e.tms[topic]
	if tm == nil {
		zone, ok := zoneOf(tx)
		if !ok || zonerec.Topic(zone) != topic {
			return nil, nil, http.StatusBadRequest, "no such topic"
		}
		heights, err := module.Heights("regtest")
		if err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
		if tm, err = module.NewTopicManager(quietHost{}, zonerec.Admitter{Zone: zone, Headers: e.hdrs, MaxBEEF: zonerec.DefaultMaxBEEF,
			Now: e.now, View: e.ls.Carry(zone), Heights: heights}); err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
		e.tms[topic] = tm
	}
	if e.shown[topic+tx.TxID().String()] {
		return []uint32{}, []uint32{}, http.StatusOK, ""
	}
	ctx := bmodule.WithSubmission(context.Background(), beef)
	var held []uint32
	for i, in := range tx.Inputs {
		if e.row(transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}) != nil {
			held = append(held, uint32(i)) //nolint:gosec // a small count
		}
	}
	ai, err := tm.IdentifyAdmissibleOutputs(ctx, nil, nil, held)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err.Error()
	}
	e.shown[topic+tx.TxID().String()] = true
	atomic := beef
	if !bytes.Equal(beef[:4], []byte{1, 1, 1, 1}) {
		b, err := transaction.NewBeefFromBytes(beef)
		if err == nil {
			atomic, err = b.AtomicBytes(tx.TxID())
		}
		if err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
	}
	e.rmu.Lock()
	for _, i := range ai.CoinsToRetain {
		in := tx.Inputs[i]
		e.rows[transaction.Outpoint{Txid: *in.SourceTXID, Index: in.SourceTxOutIndex}].Spent = true
	}
	e.rmu.Unlock()
	for _, i := range ai.OutputsToAdmit {
		op := transaction.Outpoint{Txid: *tx.TxID(), Index: i}
		e.rmu.Lock()
		e.score++
		row := &bmodule.Output{Outpoint: op, Topic: topic, Beef: atomic, Score: e.score, OutputScript: tx.Outputs[i].LockingScript}
		if tx.MerklePath != nil {
			row.BlockHeight = tx.MerklePath.BlockHeight
		}
		e.rows[op] = row
		e.rmu.Unlock()
		if err := e.ls.OutputAdmittedByTopic(ctx, &bmodule.OutputAdmittedByTopic{Mode: bmodule.AdmitWholeTx, Outpoint: op, Topic: topic, AtomicBEEF: atomic}); err != nil {
			return nil, nil, http.StatusInternalServerError, err.Error()
		}
		e.admitted++
	}
	return ai.OutputsToAdmit, ai.CoinsToRetain, http.StatusOK, ""
}

func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/submit":
		topic := r.Header.Get("x-topics")
		admit, retain, status, msg := e.submit(topic, body)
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
		if e.lookupFail != nil && e.lookupFail(q.Query) {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		ans, err := e.ls.Lookup(r.Context(), &lookup.LookupQuestion{Service: q.Service, Query: q.Query})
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
			row := e.row(*f.Outpoint)
			if row == nil {
				http.Error(w, "an outpoint the store does not hold", http.StatusInternalServerError)
				return
			}
			beef := row.Beef
			if e.strip != nil {
				beef = e.strip(beef)
			}
			outs = append(outs, item{Beef: beef, OutputIndex: f.Outpoint.Index})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "output-list", "outputs": outs})
	default:
		http.NotFound(w, r)
	}
}
