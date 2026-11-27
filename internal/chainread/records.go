package chainread

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/lookup"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/bdns/module"
	"github.com/lightwebinc/bdns/zonerec"
)

// ReadRecord reads one output of a records answer (spec section 13) and
// holds it to its writer: the carrier's output is the canonical PushDrop of
// the record under derive(writer, "attach") for an attached record or
// derive(host, "host") for a host record, and the field signature verifies
// over the record. An attached record must be of the chain asked about, and
// a record must be live at now (Unix seconds). The carrier's funding is the
// host's to check (spec section 12.7): a record's signature binds only its
// signer, so nothing else of it is needed to believe what it says.
func ReadRecord(o lookup.Output, zone [32]byte, now int64) (*zonerec.Kept, error) {
	tx, err := transaction.NewTransactionFromBEEF(o.Beef)
	if err != nil {
		return nil, verifyf("a record's BEEF does not parse: %v", err)
	}
	if int(o.OutputIndex) >= len(tx.Outputs) || tx.Outputs[o.OutputIndex].LockingScript == nil {
		return nil, verifyf("a record answer names output %d of %s, which has %d", o.OutputIndex, tx.TxID(), len(tx.Outputs))
	}
	out := tx.Outputs[o.OutputIndex]
	k, err := zonerec.ReadKept(out, transaction.Outpoint{Txid: *tx.TxID(), Index: o.OutputIndex})
	if err != nil {
		return nil, verifyf("%s: not a record (%s): %v", tx.TxID(), zonerec.Reason(err), err)
	}
	keyID := zonerec.KeyIDAttach
	if k.Host != nil {
		keyID = zonerec.KeyIDHost
	}
	key, err := zonerec.LockingKey(zonerec.MemberDerivation(keyID), k.Writer())
	if err != nil {
		return nil, verifyf("%s: the writer's key: %v", tx.TxID(), err)
	}
	fields, ok := pushdrop.Fields(*out.LockingScript)
	if !ok || len(fields) != 2 || !bytes.Equal(*out.LockingScript, pushdrop.Script(key, fields[:1], fields[1])) {
		return nil, verifyf("%s: not locked to its writer's %s key", tx.TxID(), keyID)
	}
	if !chaintoken.VerifyField(key, fields[0], fields[1]) {
		return nil, verifyf("%s: its writer's field signature does not verify", tx.TxID())
	}
	if k.Attached != nil && k.Attached.Zone != zone {
		return nil, verifyf("%s: attached to another chain", tx.TxID())
	}
	if !k.Live(now) {
		return nil, verifyf("%s: past its expiry %d", tx.TxID(), k.Expiry())
	}
	return k, nil
}

// Records asks host for every live record of one records kind (members,
// hosts, findings, challenges) on chain zone, page by page, and reads each
// with ReadRecord. A record that does not read is left out and counted in
// bad: one writer's bad record does not hide the others'.
func Records(ctx context.Context, host, kind string, zone [32]byte, now int64) (kept []*zonerec.Kept, bad int, err error) {
	from := uint64(0)
	for {
		outs, err := Outputs(ctx, host, module.Query{Kind: kind, Zone: hex.EncodeToString(zone[:]), From: from, Limit: module.MaxAnswer})
		if err != nil {
			return nil, 0, err
		}
		for _, o := range outs {
			k, err := ReadRecord(o, zone, now)
			if err != nil {
				bad++
				continue
			}
			kept = append(kept, k)
		}
		if len(outs) < module.MaxAnswer {
			return kept, bad, nil
		}
		from += uint64(len(outs))
		if from > 1<<20 {
			return nil, 0, fmt.Errorf("%s: more than %d %s records", host, 1<<20, kind)
		}
	}
}
