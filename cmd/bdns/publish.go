package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/publish"

	"github.com/lightwebinc/bdns/internal/chainread"
	"github.com/lightwebinc/bdns/zonerec"
)

// A chain is a run of state tokens under its owner's key (docs/spec.md
// section 7). Its first token spends one chain output of the pool, and that
// outpoint with the owner's key fixes the chain's identifier. Each later
// token spends the one before it and a fee coin.
//
// A state is honored before it mines (section 12.3): its token goes to the
// settlement leg and, unmined, to the overlay hosts, with its leaves pieces
// first. The state after it is published once it has mined, which a command
// asks about and never waits for unless told to.
//
// Every transaction is written to state.json with the coin it spends
// before it is sent, and a command stopped at any point is finished by
// bdns confirm.

// Token is a state's token as the home keeps it.
type Token struct {
	Tx
	Seq uint64 `json:"seq"`
	// Data names the state's leaves object, kept under objects/.
	Data string `json:"data"`
	// Sigs names a signed origin state's signatures object, kept under
	// objects/ beside the leaves (sign.go).
	Sigs string `json:"sigs,omitempty"`
	// BEEF is the token with what its inputs spend, base64, until it mined.
	BEEF string `json:"beef,omitempty"`
	// Pieces are the carriers of the state's leaves pieces, kept under
	// pieces/; none when an earlier state brought the object. A signed
	// origin state's signatures pieces follow its leaves pieces.
	Pieces []string `json:"pieces,omitempty"`
	// Coin is the fee coin the token spends, until it mined.
	Coin *bwallet.Output `json:"coin,omitempty"`
	// Settled says the settlement leg took the token.
	Settled bool `json:"settled,omitempty"`
	// Took are the pool outputs the state spends, "<txid>.<vout>": a first
	// token's chain output, and the leaves output of each carrier. Offered
	// says a host was sent its pieces.
	Took    []string `json:"took,omitempty"`
	Offered bool     `json:"offered,omitempty"`
	// Seen are the hosts that took the unmined token, Taken those that
	// hold the mined one.
	Seen  []string `json:"seen,omitempty"`
	Taken []string `json:"taken,omitempty"`
}

// Chain is one chain this home writes.
type Chain struct {
	Kind string `json:"chain"`
	// Domain is the domain an origin is kept under here. No record holds it.
	Domain string `json:"domain,omitempty"`
	// Base is an origin's record set.
	Base string `json:"base,omitempty"`
	// Anchor is the split whose output the first token spends.
	Anchor string `json:"anchor"`
	// Tip is the latest state built; Prev the one before it.
	Tip  *Token `json:"tip"`
	Prev *Token `json:"prev,omitempty"`
	// Objects are the leaves objects whose pieces were published.
	Objects []string `json:"objects,omitempty"`
	// Repieced are carriers bdns confirm -repiece minted again for an
	// earlier state, kept under pieces/, by the object's data.
	Repieced map[string][]string `json:"repieced,omitempty"`
}

func (c *Chain) kind() zonerec.Chain { return zonerec.Chain(c.Kind) }

func contains(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}

// chainHash is a txid as a hash.
func chainHash(txid string) (chainhash.Hash, error) {
	h, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		return chainhash.Hash{}, fmt.Errorf("txid %q: %w", txid, err)
	}
	return *h, nil
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func chainWord(k zonerec.Chain) string {
	if k == zonerec.ChainOrigin {
		return "origin"
	}
	return "record set"
}

func (h *home) objectPath(data string) string { return filepath.Join(h.dir, "objects", data) }
func (h *home) piecePath(txid string) string  { return filepath.Join(h.dir, "pieces", txid+".beef") }

// writeBlob writes a file a send depends on, durably: the file, its
// directory, and the directory's own entry in the home.
func (h *home) writeBlob(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); err != nil {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	return writeFile(path, raw)
}

// bounds are a chain's bounds on its leaves object.
func bounds(k zonerec.Chain) (count, size int) {
	if k == zonerec.ChainOrigin {
		return zonerec.MaxOriginCount, zonerec.MaxOriginSize
	}
	return zonerec.MaxSetCount, zonerec.MaxSetSize
}

// tipState is the chain's latest state and its token.
func (h *home) tipState(c *Chain) (*zonerec.State, *transaction.Transaction, error) {
	tx, err := c.Tip.tx()
	if err != nil {
		return nil, nil, err
	}
	st, _, err := zonerec.ReadState(tx)
	if err != nil {
		return nil, nil, fmt.Errorf("token %s in the state: %w", c.Tip.Txid, err)
	}
	return st, tx, nil
}

// leavesOf are the leaves of the chain's latest state.
func (h *home) leavesOf(c *Chain) ([]*zonerec.Leaf, error) {
	raw, err := os.ReadFile(h.objectPath(c.Tip.Data))
	if err != nil {
		return nil, fmt.Errorf("the leaves object of the latest state: %w", err)
	}
	count, size := bounds(c.kind())
	return zonerec.DecodeLeaves(raw, count, size)
}

// draft is one state on its way out.
type draft struct {
	id     string
	kind   zonerec.Chain
	chain  *Chain
	set    *zonerec.RecordSet
	origin *zonerec.Origin
	leaves []*zonerec.Leaf
	// anchor is the chain output a first state spends; prevTx the token a
	// later one spends.
	anchor *ref
	prevTx *transaction.Transaction

	state  *zonerec.State
	object []byte
	data   string
	pieces int
	// sigs is a signed origin state's signatures object and sigsData its
	// SHA-256 in hexadecimal (sign.go): every piece of it is published.
	sigs     []byte
	sigsData string
	// keys is the key set a signed state was signed with: the home's once
	// the state is recorded.
	keys *KeySet
	// What the chain's record held before, for a token that is refused.
	oldTip, oldPrev *Token
	coin            *bwallet.Output
	pay             mint.Input
	tx              *transaction.Transaction
	beef            []byte
	carriers        [][]byte
	carrierIDs      []string
	took            []string
	// domain and base are a new chain's, kept in the home.
	domain, base string
}

func (d *draft) seq() uint64 {
	if d.set != nil {
		return d.set.Seq
	}
	return d.origin.Seq
}

func (d *draft) what() string {
	return fmt.Sprintf("%s %s seq %d", chainWord(d.kind), short(d.id), d.seq())
}

// checkNumber is the check of spec section 8 a label is refused by.
func checkNumber(label string) string { return chainread.CheckNumber(label) }

func checkRefusal(err error, under string) error {
	label := zonerec.Reason(err)
	return failf(exitCheck, "refused by check %s (%s)%s: %v; nothing was signed", checkNumber(label), label, under, err)
}

// prepare commits a draft to its leaves and applies the static checks:
// C1 to C7 over the state, then C3 to C7 over what each origin this home
// holds would answer with it. Nothing is signed.
func (h *home) prepare(d *draft) error {
	zonerec.SortLeaves(d.leaves)
	if err := zonerec.CheckOrder(d.leaves); err != nil {
		return failf(exitCheck, "refused (%s): %v; nothing was signed", zonerec.Reason(err), err)
	}
	var err error
	if d.set != nil {
		d.object, err = d.set.Commit(d.leaves)
	} else {
		d.object, err = d.origin.Commit(d.leaves)
	}
	if err != nil {
		return failf(exitCheck, "refused (%s): %v; nothing was signed", zonerec.Reason(err), err)
	}
	if d.state, err = zonerec.NewState(d.set, d.origin); err != nil {
		return failf(exitCheck, "refused (%s): %v; nothing was signed", zonerec.Reason(err), err)
	}
	if _, err := d.state.Check(d.object); err != nil {
		return checkRefusal(err, "")
	}
	sum := sha256.Sum256(d.object)
	d.data = hex.EncodeToString(sum[:])
	if d.chain == nil || !contains(d.chain.Objects, d.data) {
		d.pieces = int(zonerec.Pieces(uint64(len(d.object)))) //nolint:gosec // at most 128
	}
	if d.chain == nil {
		return nil
	}
	// What an origin answers is read as one zone (section 6).
	if d.kind == zonerec.ChainOrigin {
		base := h.st.Chains[d.chain.Base]
		if base == nil {
			return nil
		}
		set, err := h.leavesOf(base)
		if err != nil {
			return err
		}
		if _, err := d.origin.Answer(set, d.leaves); err != nil {
			return checkRefusal(err, " over what the origin answers with its record set")
		}
		return nil
	}
	for _, oid := range h.chainIDs(zonerec.ChainOrigin) {
		o := h.st.Chains[oid]
		if o.Base != d.id {
			continue
		}
		own, err := h.leavesOf(o)
		if err != nil {
			return err
		}
		ost, _, err := h.tipState(o)
		if err != nil {
			return err
		}
		// A signed origin reads a cut's member rule as its own (spec
		// section 6.1, "At a cut").
		if _, err := ost.Origin.Answer(d.leaves, own); err != nil {
			return checkRefusal(err, " over what origin "+short(oid)+" answers")
		}
	}
	return nil
}

// lapseAt is when a state built now stops being believed unmined.
func (h *home) lapseAt() uint64 {
	return uint64(h.c.now().Add(h.cfg.lapse()).Unix()) //nolint:gosec // a clock after 1970
}

// next is the draft of the state after the chain's latest, with leaves.
// change edits the record before it is committed.
func (h *home) next(id string, c *Chain, leaves []*zonerec.Leaf, change func(*zonerec.RecordSet)) (*draft, error) {
	st, tx, err := h.tipState(c)
	if err != nil {
		return nil, err
	}
	d := &draft{id: id, kind: c.kind(), chain: c, leaves: leaves, prevTx: tx}
	if st.Set != nil {
		s := *st.Set
		// A guard signature is good for one state only (spec section 5.1).
		s.Seq, s.Lapse, s.GuardSig = s.Seq+1, h.lapseAt(), nil
		s.Accepts = append([][32]byte(nil), s.Accepts...)
		if change != nil {
			change(&s)
		}
		d.set = &s
		return d, nil
	}
	o := *st.Origin
	if o.Serial == zonerec.MaxSerial {
		return nil, errors.New("the origin is at the greatest serial and cannot advance: make a new origin")
	}
	o.Seq, o.Serial, o.Lapse, o.GuardSig = o.Seq+1, o.Serial+1, h.lapseAt(), nil
	d.origin = &o
	return d, nil
}

// hostLine is one host's answer for one draft.
type hostLine struct {
	host, what, text string
	ok               bool
}

// submit hands one BEEF to one host's topic. A host that admits nothing
// and raises nothing holds it already.
func submit(ctx context.Context, host, topic string, beef []byte) (held bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := (&publish.Facade{Base: host}).Submit(ctx, topic, beef)
	if err != nil {
		return false, err
	}
	return len(res.Admitted) == 0, nil
}

// send hands a state to one host: its leaves pieces, then its token. A
// token the host admits nothing of must be the one it answers at that seq.
func (h *home) send(ctx context.Context, host, id string, t *Token, beef []byte) (string, error) {
	zone, _ := parseID(id)
	topic := zonerec.Topic(zone)
	for i, p := range t.Pieces {
		raw, err := os.ReadFile(h.piecePath(p))
		if err != nil {
			return "", err
		}
		// A host that took the piece on an earlier try refuses it now
		// with the label held (spec section 12.2): it has it.
		if _, err := submit(ctx, host, topic, raw); err != nil && !strings.Contains(err.Error(), "refused, held") {
			return "", fmt.Errorf("leaves piece %d of %d: %w", i+1, len(t.Pieces), err)
		}
	}
	held, err := submit(ctx, host, topic, beef)
	if err != nil {
		return "", fmt.Errorf("token %s: %w", t.Txid, err)
	}
	text := fmt.Sprintf("%d leaves piece(s), token %s", len(t.Pieces), t.Txid)
	if !held {
		return text + " admitted", nil
	}
	seen, err := chainread.ReadLog(ctx, host, zone, t.Seq, 1)
	if err != nil {
		err = readErr(err)
		return "", fmt.Errorf("token %s: it admitted nothing, and asking for the state: %w", t.Txid, err)
	}
	if len(seen) != 1 || seen[0].Tx.TxID().String() != t.Txid {
		return "", fmt.Errorf("token %s: it admitted nothing and does not answer the token (does it carry the topic %s?)", t.Txid, topic)
	}
	return text + " held already", nil
}

// minedBEEF is the token with its parent, each proven: the form a host
// that holds nothing of the chain admits it in.
func (h *home) minedBEEF(c *Chain) ([]byte, error) {
	tx, err := c.Tip.tx()
	if err != nil {
		return nil, err
	}
	var parent *transaction.Transaction
	switch {
	case c.Tip.Seq == 0:
		for _, s := range h.st.Splits {
			if s.Txid == c.Anchor {
				if parent, err = s.tx(); err != nil {
					return nil, err
				}
			}
		}
	case c.Prev != nil:
		if parent, err = c.Prev.tx(); err != nil {
			return nil, err
		}
	}
	if parent == nil {
		return nil, fmt.Errorf("the home does not keep the transaction token %s spends", c.Tip.Txid)
	}
	return chaintoken.TokenBEEF(tx, parent)
}

// sendAll hands the chain's latest state to every host that does not hold
// it in the form it now has, and records which took it.
func (h *home) sendAll(ctx context.Context, id string, c *Chain) []hostLine {
	t := c.Tip
	mined := t.BumpHex != ""
	what := fmt.Sprintf("%s %s seq %d", chainWord(c.kind()), short(id), t.Seq)
	var beef []byte
	var err error
	if mined && t.Seq > 0 && c.Prev == nil {
		// The state a dropped token left the chain at: its parent is not
		// kept, and the hosts took it when it was the latest.
		return nil
	}
	if mined {
		beef, err = h.minedBEEF(c)
	} else {
		beef, err = base64.StdEncoding.DecodeString(t.BEEF)
	}
	var out []hostLine
	for _, host := range h.cfg.Hosts {
		if (mined && contains(t.Taken, host)) || (!mined && contains(t.Seen, host)) {
			continue
		}
		if err != nil {
			out = append(out, hostLine{host: host, what: what, text: err.Error()})
			continue
		}
		// A host that lacks earlier states would refuse this one as orphan.
		ls, lerr := h.level(ctx, host, id, c)
		if len(ls) > 0 {
			pieces := 0
			for _, l := range ls {
				pieces += len(l.pieces)
			}
			out = append(out, hostLine{host: host, ok: true, what: fmt.Sprintf("%s %s seq %d to %d", chainWord(c.kind()), short(id), ls[0].seq, ls[len(ls)-1].seq),
				text: fmt.Sprintf("brought level: %d earlier state(s) sent mined, %d leaves piece(s)", len(ls), pieces)})
		}
		if lerr != nil {
			out = append(out, hostLine{host: host, what: what, text: "bringing it level: " + lerr.Error()})
			continue
		}
		text, serr := h.send(ctx, host, id, t, beef)
		if serr != nil {
			out = append(out, hostLine{host: host, what: what, text: serr.Error()})
			continue
		}
		if mined {
			t.Taken = append(t.Taken, host)
			text += " (mined)"
		} else {
			t.Seen = append(t.Seen, host)
		}
		out = append(out, hostLine{host: host, what: what, text: text, ok: true})
	}
	return out
}

// report prints each host's answer and fails when one did not take a state.
func (h *home) report(lines []hostLine) error {
	failed := 0
	for _, l := range lines {
		if !l.ok {
			failed++
		}
		h.c.printf("host %s: %s: %s", l.host, l.what, l.text)
	}
	if failed > 0 {
		return failf(exitHosts, "%d submission(s) were not taken; what was built is kept: bdns confirm sends it again, bdns keep for a web host's records", failed)
	}
	if len(h.cfg.Hosts) == 0 {
		h.c.notef("config.json names no overlay host: nothing was submitted")
	}
	return nil
}

// spentElsewhere reports whether an output a dropped transaction took is
// spent by another transaction, and by which. cause is the refusal: one
// that names the output as spent settles it. Otherwise the chain view is
// asked. When the refusal was a double spend, an output the chain view
// cannot answer for is taken as spent: handing out a spent output fails
// the next build, and an output wrongly held back costs only itself.
func (h *home) spentElsewhere(ctx context.Context, cause error, txid string, vout uint32, dropped string) (string, bool) {
	op := fmt.Sprintf("%s.%d", txid, vout)
	var se *nodeapi.SpentError
	if errors.As(cause, &se) && se.Outpoint == op {
		return se.By, true
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	by, err := h.view.Chain.Spender(cctx, txid, vout)
	switch {
	case err != nil:
		return "", errors.Is(cause, nodeapi.ErrDoubleSpent)
	case by != "" && by != dropped:
		return by, true
	}
	return "", false
}

// markSpent records an output the network shows spent by another
// transaction, and says so.
func (h *home) markSpent(op, by, dropped string) {
	h.st.Spent = append(h.st.Spent, SpentElsewhere{Outpoint: op, By: by, Dropped: dropped})
	if by == "" {
		by = "another transaction"
	}
	h.c.notef("output %s, which the dropped %s took, is spent by %s: it is not handed out again", op, dropped, by)
}

// giveBack returns a dropped transaction's coin to the wallet, unless the
// network shows another transaction spent it: that coin is recorded as
// spent elsewhere. The caller saves.
func (h *home) giveBack(ctx context.Context, coin *bwallet.Output, dropped string, cause error) error {
	if coin == nil {
		return nil
	}
	if by, spent := h.spentElsewhere(ctx, cause, coin.TxID, coin.Vout, dropped); spent {
		h.markSpent(coin.Outpoint(), by, dropped)
		return nil
	}
	if err := h.coin.Return(*coin); err != nil {
		return fmt.Errorf("returning coin %s to the wallet: %w", coin.Outpoint(), err)
	}
	return nil
}

// drop forgets a chain's latest token, which will never mine: the chain is
// back at the state before it, and a chain with none is forgotten. What
// the token took goes back where it came from: its fee coin to the wallet,
// its chain output and its leaves outputs to the pool. An output the
// network shows spent by another transaction does not, and neither do the
// leaves outputs of pieces a host was sent: a host that holds a carrier
// reads another spend of its funding output as a conflict.
func (h *home) drop(ctx context.Context, id string, c *Chain, cause error) error {
	t := c.Tip
	if err := h.giveBack(ctx, t.Coin, t.Txid, cause); err != nil {
		return err
	}
	kept := 0
	for _, op := range t.Took {
		i := strings.LastIndexByte(op, '.')
		vout, err := strconv.ParseUint(op[i+1:], 10, 32)
		if i < 0 || err != nil {
			continue
		}
		l := h.lotOf(op[:i], uint32(vout))
		if l == nil {
			continue
		}
		if t.Offered && strings.HasPrefix(l.Kind, "leaves/") {
			kept++
			continue
		}
		if by, spent := h.spentElsewhere(ctx, cause, op[:i], uint32(vout), t.Txid); spent {
			h.markSpent(op, by, t.Txid)
			continue
		}
		free(l, uint32(vout))
	}
	if kept > 0 {
		h.c.notef("%d leaves output(s) of the dropped %s stay spent: a host was sent its pieces", kept, t.Txid)
	}
	for _, p := range t.Pieces {
		_ = os.Remove(h.piecePath(p))
	}
	if t.Seq == 0 || c.Prev == nil {
		delete(h.st.Chains, id)
	} else {
		c.Tip, c.Prev = c.Prev, nil
		for i, o := range c.Objects {
			if o == t.Data && c.Tip.Data != t.Data {
				c.Objects = append(c.Objects[:i], c.Objects[i+1:]...)
				break
			}
		}
	}
	return h.save()
}
