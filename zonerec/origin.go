package zonerec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// The origin state's keys (docs/spec.md section 6). Keys 19 to 22, a signed
// state's, are in signed.go.
const (
	OKMagic      = 0
	OKID         = 1  // the origin's identifier: 32 bytes, the same in every state
	OKSeq        = 2  // 0 for the first state, then one more each state
	OKGenesis    = 3  // the owner at seq 0, 33 bytes; the same in every state
	OKOwner      = 4  // who signs this state; the genesis key at seq 0
	OKAnchor     = 5  // the outpoint the first state spent: txid || uint32be(vout)
	OKBase       = 6  // the identifier of the record set this origin answers with
	OKSecret     = 7  // opens the record set's commitment to this origin
	OKSerial     = 8  // the SOA serial, greater than the previous state's
	OKRoot       = 9  // the RFC 6962 root over this origin's own leaves
	OKCount      = 10 // the number of its own leaves
	OKData       = 11 // SHA-256 of its leaves object
	OKSize       = 12 // bytes of its leaves object
	OKRecovery   = 13 // empty, or SHA-256 of a key that may replace a lost owner key
	OKSigning    = 14 // reserved; empty in every version (signed keys are 19 to 22)
	OKExtensions = 15 // extensions, as a record set's
	OKLapse      = 16 // Unix seconds after which an unmined state is not believed
	OKGuard      = 17 // optional: the second key from this state on, as a record set's
	OKGuardSig   = 18 // optional: the previous state's guard's field signature
	OKLast       = OKCovers
)

// Origin is one state of an origin: a zone apex that answers with a record
// set's leaves and its own. It does not carry its domain.
type Origin struct {
	ID      [32]byte
	Seq     uint64
	Genesis []byte
	Owner   []byte
	// AnchorTxid and AnchorVout are the outpoint the chain's seq 0 token
	// spent (key 5), as a record set's.
	AnchorTxid [32]byte
	AnchorVout uint32
	Base       [32]byte
	Secret     [32]byte
	Serial     uint32
	Root       [32]byte
	Count      uint64
	Data       [32]byte
	Size       uint64
	Recovery   []byte
	Signing    [][]byte
	Extensions []Extension
	Lapse      uint64
	// Guard and GuardSig are keys 17 and 18, nil when absent.
	Guard    []byte
	GuardSig []byte
	// DNSSEC is keys 19 to 22, nil when the state is not signed (spec
	// section 6.1). A signed state also carries the ExtSigned extension.
	DNSSEC *DNSSEC
	// Extra holds keys above OKLast, verbatim.
	Extra cbor.Map
}

func (o *Origin) fields() cbor.Map {
	signing := make([]cbor.Value, len(o.Signing))
	for i, k := range o.Signing {
		signing[i] = append([]byte{}, k...)
	}
	m := cbor.Map{
		{Key: uint64(OKMagic), Val: MagicOrigin},
		{Key: uint64(OKID), Val: b32(o.ID)},
		{Key: uint64(OKSeq), Val: o.Seq},
		{Key: uint64(OKGenesis), Val: append([]byte{}, o.Genesis...)},
		{Key: uint64(OKOwner), Val: append([]byte{}, o.Owner...)},
		{Key: uint64(OKAnchor), Val: outpoint(o.AnchorTxid, o.AnchorVout)},
		{Key: uint64(OKBase), Val: b32(o.Base)},
		{Key: uint64(OKSecret), Val: b32(o.Secret)},
		{Key: uint64(OKSerial), Val: uint64(o.Serial)},
		{Key: uint64(OKRoot), Val: b32(o.Root)},
		{Key: uint64(OKCount), Val: o.Count},
		{Key: uint64(OKData), Val: b32(o.Data)},
		{Key: uint64(OKSize), Val: o.Size},
		{Key: uint64(OKRecovery), Val: append([]byte{}, o.Recovery...)},
		{Key: uint64(OKSigning), Val: signing},
		{Key: uint64(OKExtensions), Val: extensionValues(o.Extensions)},
		{Key: uint64(OKLapse), Val: o.Lapse},
	}
	m = appendGuard(m, OKGuard, OKGuardSig, o.Guard, o.GuardSig)
	return appendDNSSEC(m, o.DNSSEC)
}

// Encode writes the record canonically, refusing what DecodeOrigin refuses.
func (o *Origin) Encode() ([]byte, error) {
	out, err := encode(o.fields(), o.Extra)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeOrigin(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodeOrigin reads an origin state, key by key, then the rules that join
// keys, as DecodeRecordSet, and last the signed rule (ErrSigned): keys 19 to
// 22 together or not at all, and the signed extension exactly with them.
func DecodeOrigin(raw []byte) (*Origin, error) {
	f, err := record.Decode(raw, MaxRecord, OKLast, MagicOrigin)
	if err != nil {
		return nil, err
	}
	o := &Origin{Extra: f.Extra}
	if o.ID, err = read32(f, OKID); err != nil {
		return nil, err
	}
	if o.Seq, err = f.Uint(OKSeq, 0, MaxSafe); err != nil {
		return nil, err
	}
	if o.Genesis, err = readKey33(f, OKGenesis); err != nil {
		return nil, err
	}
	if o.Owner, err = readKey33(f, OKOwner); err != nil {
		return nil, err
	}
	op, err := f.BytesN(OKAnchor, 36)
	if err != nil {
		return nil, err
	}
	o.AnchorTxid, o.AnchorVout = [32]byte(op[:32]), binary.BigEndian.Uint32(op[32:])
	if o.Base, err = read32(f, OKBase); err != nil {
		return nil, err
	}
	if o.Secret, err = read32(f, OKSecret); err != nil {
		return nil, err
	}
	serial, err := f.Uint(OKSerial, 1, MaxSerial)
	if err != nil {
		return nil, err
	}
	o.Serial = uint32(serial)
	if o.Root, err = read32(f, OKRoot); err != nil {
		return nil, err
	}
	if o.Count, err = f.Uint(OKCount, 0, MaxOriginCount); err != nil {
		return nil, err
	}
	if o.Data, err = read32(f, OKData); err != nil {
		return nil, err
	}
	if o.Size, err = f.Uint(OKSize, 1, MaxOriginSize); err != nil {
		return nil, err
	}
	rec, err := f.Bytes(OKRecovery)
	if err != nil {
		return nil, err
	}
	if len(rec) != 0 && len(rec) != 32 {
		return nil, fieldErr(record.ErrRange, OKRecovery)
	}
	if len(rec) != 0 {
		o.Recovery = rec
	}
	if _, err = f.Array(OKSigning, 0); err != nil {
		return nil, err
	}
	if o.Extensions, err = readExtensions(f, OKExtensions); err != nil {
		return nil, err
	}
	if o.Lapse, err = f.Uint(OKLapse, 1, MaxSafe); err != nil {
		return nil, err
	}
	if o.Guard, o.GuardSig, err = readGuard(f, OKGuard, OKGuardSig); err != nil {
		return nil, err
	}
	d, signedKeys, err := readDNSSEC(f)
	if err != nil {
		return nil, err
	}
	if signedKeys != 0 {
		o.DNSSEC = d
	}
	if o.Seq == 0 && !bytes.Equal(o.Owner, o.Genesis) {
		return nil, fieldErr(ErrGenesis, OKOwner)
	}
	if o.ID != OriginID(o.Genesis, o.AnchorTxid, o.AnchorVout) {
		return nil, fieldErr(ErrID, OKID)
	}
	if err := checkSigned(signedKeys, o.Extensions); err != nil {
		return nil, err
	}
	return o, nil
}

// UnknownCritical is RecordSet.UnknownCritical for an origin state.
func (o *Origin) UnknownCritical(known func(kind uint64) bool) (uint64, bool) {
	return unknownCritical(o.Extensions, known)
}

// Commitment is the value a record set lists to answer for this origin.
func (o *Origin) Commitment() [32]byte { return Commitment(o.ID, o.Secret) }

// AnswersWith reports whether the origin answers with the record set's
// state s: s is a state of the origin's base, and it lists the origin's
// commitment. That s is the record set's latest state is the caller's.
func (o *Origin) AnswersWith(s *RecordSet) bool { return s.ID == o.Base && s.Lists(o.Commitment()) }

// Precedes reports whether next may follow o in one origin's chain: the
// same identifier, genesis key, outpoint and recovery, one more seq, and a
// greater serial.
func (o *Origin) Precedes(next *Origin) bool {
	return o.ID == next.ID && bytes.Equal(o.Genesis, next.Genesis) &&
		o.AnchorTxid == next.AnchorTxid && o.AnchorVout == next.AnchorVout &&
		bytes.Equal(o.Recovery, next.Recovery) && next.Seq == o.Seq+1 && next.Serial > o.Serial
}

// Answer is what an origin answers (spec section 6): the record set's
// leaves with an empty scope, then its leaves with the origin's identifier
// as scope, then the origin's own leaves; of leaves of one name and type the
// later wins. The result is ordered by name and type as leaf keys are, and
// its leaves keep the scope they were written with.
//
// Both inputs are in key order with no key twice. An own leaf with a scope
// is refused (ErrScope), and so is a result that does not hold to checks C3
// to C7 read as one zone (CheckAnswer). The origin's domain is not known
// here: a name that would pass 255 bytes under it is the renderer's to
// leave out and report.
func Answer(recordSet, own []*Leaf, originID [32]byte) ([]*Leaf, error) {
	return answer(recordSet, own, originID, false)
}

// Answer is the package's Answer for this origin state: for a signed state,
// the result is held to CheckSignedAnswer (spec section 6.1, "At a cut").
func (o *Origin) Answer(recordSet, own []*Leaf) ([]*Leaf, error) {
	return answer(recordSet, own, o.ID, o.Signed())
}

func answer(recordSet, own []*Leaf, originID [32]byte, signed bool) ([]*Leaf, error) {
	if err := CheckOrder(recordSet); err != nil {
		return nil, err
	}
	if err := CheckOrder(own); err != nil {
		return nil, err
	}
	byKey := make(map[string]*Leaf, len(recordSet)+len(own))
	isOwn := make(map[*Leaf]bool, len(own))
	for _, l := range recordSet {
		if len(l.Scope) != 0 && !bytes.Equal(l.Scope, originID[:]) {
			continue
		}
		k := string(LeafKey(l.Name, l.Type, nil))
		if have := byKey[k]; have != nil && len(l.Scope) == 0 {
			continue // the scoped leaf is already there
		}
		byKey[k] = l
	}
	for i, l := range own {
		if len(l.Scope) != 0 {
			return nil, fmt.Errorf("%w: own leaf %d", ErrScope, i)
		}
		byKey[string(LeafKey(l.Name, l.Type, nil))] = l
		isOwn[l] = true
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	leaves := make([]*Leaf, len(keys))
	for i, k := range keys {
		leaves[i] = byKey[k]
	}
	if err := checkLeaves(leaves, true, signed); err != nil {
		return nil, err
	}
	if err := checkGlueChain(leaves, func(l *Leaf) bool { return isOwn[l] }); err != nil {
		return nil, err
	}
	return leaves, nil
}

// checkGlueChain is check C5 rule 9 (spec section 8) over what an origin
// answers: a nameserver in the zone, G, is named by NS leaves of one chain
// alone, and every leaf that can answer for G's address is of that chain.
// Each chain's guard reads its own leaves (section 5.1), so glue in the
// other chain from its NS would be guarded by neither. own reports whether
// a leaf is the origin's own rather than the record set's.
//
// A leaf answers for G's address when it is an A, AAAA or CNAME leaf at G;
// one at a wildcard name *.P, P an ancestor of G, while G has no leaf of its
// own (a name that has one is never answered by a wildcard); or a DNAME leaf
// at an ancestor of G.
func checkGlueChain(leaves []*Leaf, own func(*Leaf) bool) error {
	type server struct {
		name     Name
		own, set bool
	}
	servers := map[string]*server{}
	var order []string
	for _, l := range leaves {
		if l.Type != TypeNS {
			continue
		}
		for _, d := range l.Data {
			if len(d) != 1 || !d[0].IsName || d[0].Absolute {
				continue
			}
			k := string(d[0].Name.appendKey(nil))
			s := servers[k]
			if s == nil {
				s = &server{name: d[0].Name}
				servers[k] = s
				order = append(order, k)
			}
			if own(l) {
				s.own = true
			} else {
				s.set = true
			}
		}
	}
	if len(servers) == 0 {
		return nil
	}
	chain := func(o bool) string {
		if o {
			return "the origin's own leaves"
		}
		return "the record set's leaves"
	}
	// The leaves by name, so each nameserver looks up its few names: the
	// work is one pass over the leaves and a walk up each nameserver's name.
	byName := map[string][]int{}
	for i, l := range leaves {
		k := string(l.Name.appendKey(nil))
		byName[k] = append(byName[k], i)
	}
	address := func(t uint16) bool { return t == TypeA || t == TypeAAAA || t == TypeCNAME }
	for _, k := range order {
		s := servers[k]
		if s.own && s.set {
			return fmt.Errorf("%w: nameserver %s is named by NS leaves in both the origin's own leaves and the record set's", ErrCut, s.name)
		}
		// The first leaf, in key order, that answers for the nameserver's
		// address from the other chain.
		first := -1
		other := func(i int, answers bool) {
			if answers && own(leaves[i]) != s.own && (first < 0 || i < first) {
				first = i
			}
		}
		_, exists := byName[k]
		for _, i := range byName[k] {
			other(i, address(leaves[i].Type))
		}
		for j := 1; j <= len(s.name); j++ {
			p := s.name[j:]
			for _, i := range byName[string(p.appendKey(nil))] {
				other(i, leaves[i].Type == TypeDNAME)
			}
			if !exists {
				w := append(Name{wildcard}, p...)
				for _, i := range byName[string(w.appendKey(nil))] {
					other(i, address(leaves[i].Type))
				}
			}
		}
		if first >= 0 {
			l := leaves[first]
			return fmt.Errorf("%w: leaf %d, %s type %d, answers for nameserver %s in %s, but the NS leaves that name it are in %s",
				ErrCut, first, l.Name, l.Type, s.name, chain(own(l)), chain(s.own))
		}
	}
	return nil
}
