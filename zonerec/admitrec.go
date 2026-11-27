package zonerec

import (
	"bytes"
	"fmt"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// Kept is an attached or host record a topic keeps (spec section 12.7):
// the carrier's output and the record it carries.
type Kept struct {
	Outpoint transaction.Outpoint
	// Attached is an attached record's, nil for a host record.
	Attached *Attached
	// Host is a host record's, nil for an attached record.
	Host *Host
	// Names is the host key a member or a finding names, else nil.
	Names []byte
}

// RecordKind is the kind of record an attached record of kind is, and false
// for a kind version 2 does not admit.
func RecordKind(kind uint64) (Kind, bool) {
	switch kind {
	case KindMember:
		return KindMemberRecord, true
	case KindFinding:
		return KindFindingRecord, true
	case KindChallenge:
		return KindChallengeRecord, true
	}
	return "", false
}

// ReadKept reads a record off a carrier's output: its one field decoded as
// an attached or a host record by the claim it makes. It checks the
// record's own rules and nothing of the carrier.
func ReadKept(o *transaction.TransactionOutput, op transaction.Outpoint) (*Kept, error) {
	if o == nil || o.LockingScript == nil {
		return nil, fmt.Errorf("%w: no output", ErrShape)
	}
	rec, _ := recordField(o)
	switch Classify(*o.LockingScript) {
	case ClaimAttached:
		a, err := DecodeAttached(rec)
		if err != nil {
			return nil, err
		}
		k := &Kept{Outpoint: op, Attached: a}
		switch a.Kind {
		case KindMember:
			m, _ := DecodeMember(a.Body)
			k.Names = m.Host
		case KindFinding:
			f, _ := DecodeFinding(a.Body)
			k.Names = f.Host
		}
		return k, nil
	case ClaimHost:
		h, err := DecodeHost(rec)
		if err != nil {
			return nil, err
		}
		return &Kept{Outpoint: op, Host: h}, nil
	}
	return nil, fmt.Errorf("%w: not an attached or host record", ErrShape)
}

// Kind is the record's kind; "" for an attached kind version 2 does not
// admit.
func (k *Kept) Kind() Kind {
	if k.Host != nil {
		return KindHostRecord
	}
	kind, _ := RecordKind(k.Attached.Kind)
	return kind
}

// Writer is who signs the record: an attached record's writer, a host
// record's host.
func (k *Kept) Writer() []byte {
	if k.Host != nil {
		return k.Host.Host
	}
	return k.Attached.Writer
}

// Name is what an attached record is about; nil for a host record.
func (k *Kept) Name() Name {
	if k.Host != nil {
		return nil
	}
	return k.Attached.Name
}

// Expiry is the time after which the record is not believed.
func (k *Kept) Expiry() uint64 {
	if k.Host != nil {
		return k.Host.Expiry
	}
	return k.Attached.Expiry
}

// Live reports whether the record is believed at the Unix time now: now is
// at or before its expiry.
func (k *Kept) Live(now int64) bool { return now <= 0 || uint64(now) <= k.Expiry() }

// Supersedes reports whether record k takes the place of have, another
// carrier in the same place (spec section 12.7, rule 9): a strictly later
// expiry, or the same expiry and the lower txid, compared in its display
// form (hex as written), then the lower output index. Admission and a
// restore decide alike by it, so every host keeps the same record
// whatever order it saw them in.
func Supersedes(k, have *Kept) bool {
	if k.Expiry() != have.Expiry() {
		return k.Expiry() > have.Expiry()
	}
	a, b := k.Outpoint.Txid.String(), have.Outpoint.Txid.String()
	if a != b {
		return a < b
	}
	return k.Outpoint.Index < have.Outpoint.Index
}

// checkRecord is an attached or host record's rules, in the order of spec
// section 12.7: the carrier's shape and BEEF, the record's own rules, the
// zone, the kind, the carrier's rules under the record's key, the expiry
// against the host's clock, then, against what the topic holds, that a live
// member names what the record is about, that no live record of the same
// writer, kind and name is as late, and the bound on a writer's findings.
func (a *Admission) checkRecord(w *chaintoken.Wire, tx *transaction.Transaction, claim Claim, size int, h Admitter) error {
	tree, rec, err := carried(w, tx, size, MaxRecordBEEF)
	if err != nil {
		return err
	}
	k, err := ReadKept(tx.Outputs[0], transaction.Outpoint{Txid: *tx.TxID(), Index: 0})
	if err != nil {
		return err
	}
	var ahead uint64
	var d string
	if claim == ClaimAttached {
		if k.Attached.Zone != h.Zone {
			return ErrZone
		}
		var ok bool
		if ahead, ok = Ahead(k.Attached.Kind); !ok {
			return fmt.Errorf("%w: an attached record of kind %d", ErrUnsupported, k.Attached.Kind)
		}
		d = KeyIDAttach
	} else {
		ahead, d = AheadHost, KeyIDHost
	}
	funding, err := carrierSigned(tx, tree, mustLockingKey(MemberDerivation(d), k.Writer()), rec)
	if err != nil {
		return err
	}
	now := clock(h.Now)
	if past(h.Now, k.Expiry()) {
		return fmt.Errorf("%w: expiry %d", ErrLapsed, k.Expiry())
	}
	if now > 0 && k.Expiry() > uint64(now)+ahead {
		return fmt.Errorf("%w: %d is more than %d s ahead", ErrExpiry, k.Expiry(), ahead)
	}
	kind := k.Kind()
	if err := named(h.View, k, kind, now); err != nil {
		return err
	}
	have := h.View.Record(kind, k.Writer(), k.Name())
	if have != nil && have.Live(now) {
		if have.Outpoint == k.Outpoint {
			// The same carrier again: the record it keeps.
			a.Kind, a.Record, a.Outputs, a.Funding = kind, have, []int{0}, funding
			return nil
		}
		if !Supersedes(k, have) {
			return fmt.Errorf("%w: a record expiring at %d", ErrHeld, have.Expiry())
		}
	}
	if have != nil {
		op := have.Outpoint
		a.Replaces = &op
	}
	if kind == KindFindingRecord {
		live := 0
		for _, f := range h.View.Findings(k.Writer()) {
			if f.Live(now) && (have == nil || f.Outpoint != have.Outpoint) {
				live++
			}
		}
		if live >= MaxFindings {
			return fmt.Errorf("%w: %d live findings", ErrFull, live)
		}
	}
	a.Kind, a.Record, a.Outputs, a.Funding = kind, k, []int{0}, funding
	return nil
}

// named is the unnamed rule: a challenge needs a live member of its writer
// at its name; a finding a live member at its name naming the finding's
// host; a host record a live member on the topic naming its host.
func named(v View, k *Kept, kind Kind, now int64) error {
	switch kind {
	case KindChallengeRecord:
		if m := v.Record(KindMemberRecord, k.Writer(), k.Name()); m != nil && m.Live(now) {
			return nil
		}
		return fmt.Errorf("%w: no live member of the writer at %s", ErrUnnamed, k.Name())
	case KindFindingRecord:
		for _, m := range v.MembersOf(k.Names) {
			if m.Live(now) && m.Name().Equal(k.Name()) {
				return nil
			}
		}
		return fmt.Errorf("%w: no live member at %s names the host", ErrUnnamed, k.Name())
	case KindHostRecord:
		for _, m := range v.MembersOf(k.Writer()) {
			if m.Live(now) {
				return nil
			}
		}
		return fmt.Errorf("%w: no live member names the host", ErrUnnamed)
	}
	return nil
}

func recordField(o *transaction.TransactionOutput) ([]byte, bool) {
	return pushdrop.FirstPush(*o.LockingScript)
}

// clock is the host's clock in Unix seconds.
func clock(now func() time.Time) int64 {
	if now == nil {
		now = time.Now
	}
	return now().Unix()
}

// SameRecord reports whether two kept records are of one writer, kind and
// name: the place one record holds and a later one replaces.
func SameRecord(a, b *Kept) bool {
	return a.Kind() == b.Kind() && bytes.Equal(a.Writer(), b.Writer()) && a.Name().Equal(b.Name())
}
