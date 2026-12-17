package devhost

import (
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"

	"github.com/lightwebinc/bcommon/headers"

	"github.com/lightwebinc/bdns/internal/zonetest"
	"github.com/lightwebinc/bdns/zonerec"
)

// A header source with a network gives the host that network's activation
// heights; any other chain tracker leaves mainnet's.
func TestHeightsFromNetwork(t *testing.T) {
	h, err := New(&headers.Client{Base: "http://127.0.0.1:1", Network: headers.Regtest}, time.Now, nil)
	if err != nil || h.heights == nil || h.heights.Genesis != 100 || h.heights.Chronicle != 200 {
		t.Fatalf("regtest: %+v %v", h, err)
	}
	h, err = New(&headers.Client{Base: "http://127.0.0.1:1", Network: headers.Mainnet}, time.Now, nil)
	if err != nil || h.heights == nil || *h.heights != scriptflag.MainNetActivationHeights {
		t.Fatalf("main: %+v %v", h, err)
	}
	if _, err := New(&headers.Client{Base: "http://127.0.0.1:1", Network: "elsewhere"}, time.Now, nil); err == nil {
		t.Fatal("an unknown network")
	}
	h, err = New(zonetest.NewRig(t, zonerec.ChainOrigin).C, time.Now, nil)
	if err != nil || h.heights != nil {
		t.Fatalf("another tracker: %+v %v", h, err)
	}
}
