package render

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/hostset"
	"github.com/lightwebinc/bcommon/lookup"

	"github.com/lightwebinc/bweb/siterec"
)

// SiteSource reads a bweb site's record and its live serving
// advertisements (spec B4): the site's record names the bucket, the host
// name and the documents a challenge reads, and the advertisements are the
// members of a name whose rule is advert.
type SiteSource interface {
	Site(ctx context.Context, id [32]byte) (*siterec.Site, error)
	Ads(ctx context.Context, id [32]byte, now int64) ([]*siterec.Advertisement, error)
}

// lsBweb reads sites from ls_bweb on the configured hosts: the first host
// that answers is read. Every answer is held to bweb's own rules: the site
// token's lock and signature under its owner, its identifier, and its
// proof against the headers; an advertisement's lock and signature under
// its host, its site, its expiry and its proof.
type lsBweb struct {
	hosts   []string
	headers chaintracker.ChainTracker
}

// ask puts one ls_bweb question to the hosts in turn and returns the
// outputs of the first that answers.
func (l *lsBweb) ask(ctx context.Context, q map[string]string) ([]lookup.Output, error) {
	raw, err := json.Marshal(lookup.Question{Service: siterec.LookupService, Query: q})
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, host := range l.hosts {
		outs, err := outputs(ctx, host, raw)
		if err == nil {
			return outs, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func outputs(ctx context.Context, host string, raw []byte) ([]lookup.Output, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	results, err := (&hostset.Client{}).Do(ctx, host, func(h hostset.Host) (*http.Request, error) {
		req, err := http.NewRequest(http.MethodPost, strings.TrimRight(h.Base, "/")+"/lookup", bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	for _, r := range results {
		if r.Err != nil {
			continue
		}
		if r.Status != http.StatusOK {
			return nil, fmt.Errorf("%s answered status %d", host, r.Status)
		}
		var a lookup.Answer
		if err := json.Unmarshal(r.Body, &a); err != nil {
			return nil, fmt.Errorf("%s: %w", host, err)
		}
		if a.Type != lookup.TypeOutputList {
			return nil, fmt.Errorf("%s answered a %q, not an output list", host, a.Type)
		}
		return a.Outputs, nil
	}
	return nil, fmt.Errorf("%s did not answer", host)
}

// Site reads the latest site token a host keeps. It is held to the site's
// identifier, which hashes in the owner's key and the chain's first
// outpoint, so a token of another key's chain cannot stand for it. A host
// that answers an older token of the same chain is not caught here: the
// chain is not walked (docs/render.md section 10).
func (l *lsBweb) Site(ctx context.Context, id [32]byte) (*siterec.Site, error) {
	outs, err := l.ask(ctx, map[string]string{"kind": "site", "site": hex.EncodeToString(id[:])})
	if err != nil {
		return nil, err
	}
	if len(outs) == 0 {
		return nil, fmt.Errorf("no host holds the site %x (does it carry %s?)", id, siterec.Topic(id))
	}
	tx, err := transaction.NewTransactionFromBEEF(outs[0].Beef)
	if err != nil {
		return nil, fmt.Errorf("the site token's BEEF: %w", err)
	}
	s, _, err := siterec.ReadSite(tx)
	if err != nil {
		return nil, fmt.Errorf("the site token (%s): %w", siterec.Reason(err), err)
	}
	if s.Site != id || siterec.SiteID(s.Owner, s.OriginTxid, s.OriginVout) != id {
		return nil, fmt.Errorf("the site token is not of site %x", id)
	}
	if !chaintoken.Mined(ctx, tx, l.headers) {
		return nil, errors.New("the site token carries no proof the headers hold")
	}
	if !s.Public {
		return nil, fmt.Errorf("the site %x is not public", id)
	}
	return s, nil
}

// Ads reads the site's live advertisements, each held to its host's key,
// its site, its expiry and its proof. One that does not hold is left out.
func (l *lsBweb) Ads(ctx context.Context, id [32]byte, now int64) ([]*siterec.Advertisement, error) {
	outs, err := l.ask(ctx, map[string]string{"kind": "ads", "site": hex.EncodeToString(id[:])})
	if err != nil {
		return nil, err
	}
	var ads []*siterec.Advertisement
	for _, o := range outs {
		tx, err := transaction.NewTransactionFromBEEF(o.Beef)
		if err != nil {
			continue
		}
		ad, err := siterec.ReadAd(tx, o.OutputIndex)
		if err != nil || ad.Site != id || now > 0 && ad.Expiry <= uint64(now) || !chaintoken.Mined(ctx, tx, l.headers) {
			continue
		}
		ads = append(ads, ad)
	}
	return ads, nil
}
