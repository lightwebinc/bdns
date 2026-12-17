package zonerec

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/chaintoken"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/pushdrop"
	"github.com/lightwebinc/bcommon/record"
)

// KeyIDLeaves locks a leaves piece's carrier and the trees that fund them
// (docs/spec.md sections 7 and 12).
const KeyIDLeaves = "leaves"

// Chain is which of the two chains a topic carries.
type Chain string

// The chains.
const (
	ChainRecordSet Chain = "record-set"
	ChainOrigin    Chain = "origin"
)

// Chains lists them, for a host's metrics.
var Chains = []Chain{ChainRecordSet, ChainOrigin}

// Tag is the chain's token tag.
func (c Chain) Tag() []byte {
	if c == ChainOrigin {
		return TagOrigin
	}
	return TagRecordSet
}

// Protocol is the chain's BRC-43 protocol.
func (c Chain) Protocol() wallet.Protocol {
	name := ProtocolRecordSet
	if c == ChainOrigin {
		name = ProtocolOrigin
	}
	return wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: name}
}

// Derivation is the chain's derivation of keyID, with counterparty anyone,
// so anyone derives a key from the identity key alone.
func (c Chain) Derivation(keyID string) pushdrop.Derivation {
	return pushdrop.Derivation{Protocol: c.Protocol(), KeyID: keyID}
}

// ChainOf is the chain whose identifier id is, for a genesis key and an
// anchor: a record set's and an origin's are hashed under different labels.
func ChainOf(id [32]byte, genesis []byte, txid [32]byte, vout uint32) (Chain, bool) {
	switch id {
	case RecordSetID(genesis, txid, vout):
		return ChainRecordSet, true
	case OriginID(genesis, txid, vout):
		return ChainOrigin, true
	}
	return "", false
}

// LockingKey is the key an identity's output is locked to under d.
func LockingKey(d pushdrop.Derivation, identity []byte) (*ec.PublicKey, error) {
	pub, err := guard.ParsePubKey(identity)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKey, err)
	}
	return d.ExpectedLockingKey(pub)
}

func mustLockingKey(d pushdrop.Derivation, identity []byte) *ec.PublicKey {
	k, err := LockingKey(d, identity)
	if err != nil {
		panic(err) // the record's key rule already held the identity to a canonical key
	}
	return k
}

// FundingScript is a funding output locked to key: <key> OP_CHECKSIG <62 64
// 02> OP_DROP. A chain tree's outputs and a leaves tree's are each this,
// under their own key.
func FundingScript(key *ec.PublicKey) []byte { return pushdrop.Script(key, [][]byte{TagFunding}, nil) }

// TokenScript is a state token's output: <key> OP_CHECKSIG <tag> <record>
// <signature> OP_2DROP OP_DROP. The signature is over tag || record.
func TokenScript(key *ec.PublicKey, tag, rec, sig []byte) []byte {
	return pushdrop.Script(key, [][]byte{tag, rec}, sig)
}

// Claim is what an output claims to be.
type Claim string

// The claims.
const (
	ClaimNone      Claim = ""
	ClaimRecordSet Claim = "record-set"
	ClaimOrigin    Claim = "origin"
	ClaimAttached  Claim = "attached"
	ClaimHost      Claim = "host"
	ClaimPiece     Claim = "leaves"
	ClaimFunding   Claim = "funding"
	// ClaimRetired is an output that claims the retired attached or host
	// record tag, 62 64 04 or 62 64 05: a form no writer makes.
	ClaimRetired Claim = "retired"
)

// Classify says what a locking script claims, reading only its first push
// after <33-byte key> OP_CHECKSIG: a token's tag; the start of a leaves
// piece, an attached record or a host record, each a carrier's one field;
// a retired tag; or, for the whole 40-byte script <key> OP_CHECKSIG <tag>
// OP_DROP, the funding tag.
func Classify(s []byte) Claim {
	p, ok := pushdrop.FirstPush(s)
	if !ok {
		return ClaimNone
	}
	switch {
	case len(s) == 40 && s[35] == 0x03 && s[39] == 0x75 && bytes.Equal(p, TagFunding):
		return ClaimFunding
	case bytes.Equal(p, TagRecordSet):
		return ClaimRecordSet
	case bytes.Equal(p, TagOrigin):
		return ClaimOrigin
	case bytes.Equal(p, TagAttached), bytes.Equal(p, TagHost):
		return ClaimRetired
	case record.Claims(p, MagicPiece):
		return ClaimPiece
	case record.Claims(p, MagicAttached):
		return ClaimAttached
	case record.Claims(p, MagicHost):
		return ClaimHost
	}
	return ClaimNone
}

// MemberDerivation is the derivation of keyID under the attached and host
// records' protocol, [1, "bdns member"], with counterparty anyone: KeyIDAttach
// for an attached record's carrier and funding tree, KeyIDHost for a host
// record's.
func MemberDerivation(keyID string) pushdrop.Derivation {
	return pushdrop.Derivation{
		Protocol: wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProtocolMember}, KeyID: keyID,
	}
}

// State is one state of either chain, read through what the two share.
type State struct {
	Chain  Chain
	Set    *RecordSet // a record set's state
	Origin *Origin    // an origin's
	// Record is the record's bytes, as the token carries them.
	Record []byte
}

// DecodeState reads rec as a state of chain c.
func DecodeState(c Chain, rec []byte) (*State, error) {
	s := &State{Chain: c, Record: rec}
	var err error
	if c == ChainOrigin {
		s.Origin, err = DecodeOrigin(rec)
	} else {
		s.Set, err = DecodeRecordSet(rec)
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// NewState wraps a record set state or an origin state, encoded.
func NewState(set *RecordSet, origin *Origin) (*State, error) {
	var rec []byte
	var err error
	c := ChainRecordSet
	if origin != nil {
		c = ChainOrigin
		rec, err = origin.Encode()
	} else {
		rec, err = set.Encode()
	}
	if err != nil {
		return nil, err
	}
	return DecodeState(c, rec)
}

// ID is the chain's identifier.
func (s *State) ID() [32]byte {
	if s.Origin != nil {
		return s.Origin.ID
	}
	return s.Set.ID
}

// Seq is the state's place in the chain.
func (s *State) Seq() uint64 {
	if s.Origin != nil {
		return s.Origin.Seq
	}
	return s.Set.Seq
}

// Genesis is the owner at seq 0.
func (s *State) Genesis() []byte {
	if s.Origin != nil {
		return s.Origin.Genesis
	}
	return s.Set.Genesis
}

// Owner is who owns the chain from this state.
func (s *State) Owner() []byte {
	if s.Origin != nil {
		return s.Origin.Owner
	}
	return s.Set.Owner
}

// Anchor is the outpoint the chain's first token spent.
func (s *State) Anchor() transaction.Outpoint {
	if s.Origin != nil {
		return transaction.Outpoint{Txid: s.Origin.AnchorTxid, Index: s.Origin.AnchorVout}
	}
	return transaction.Outpoint{Txid: s.Set.AnchorTxid, Index: s.Set.AnchorVout}
}

// Root and Count commit to the state's leaves.
func (s *State) Root() [32]byte {
	if s.Origin != nil {
		return s.Origin.Root
	}
	return s.Set.Root
}

// Count is the number of leaves.
func (s *State) Count() uint64 {
	if s.Origin != nil {
		return s.Origin.Count
	}
	return s.Set.Count
}

// Data and Size commit to the leaves object's bytes.
func (s *State) Data() [32]byte {
	if s.Origin != nil {
		return s.Origin.Data
	}
	return s.Set.Data
}

// Size is the leaves object's length.
func (s *State) Size() uint64 {
	if s.Origin != nil {
		return s.Origin.Size
	}
	return s.Set.Size
}

// Lapse is when an unmined token of this state stops being believed.
func (s *State) Lapse() uint64 {
	if s.Origin != nil {
		return s.Origin.Lapse
	}
	return s.Set.Lapse
}

// UnknownCritical reports the first critical extension of a kind known does
// not report.
func (s *State) UnknownCritical(known func(kind uint64) bool) (uint64, bool) {
	if s.Origin != nil {
		return s.Origin.UnknownCritical(known)
	}
	return s.Set.UnknownCritical(known)
}

// HostKnows reports whether a host of this version knows a critical
// extension's kind in a state of chain c: kind 1, signed, in an origin state
// (spec section 6.1). A host applies rules 15 to 17 of section 12.2 to a
// state whose critical kinds it knows, as to any other. In a record set
// state no version defines kind 1, so it stays unknown there.
func HostKnows(c Chain, kind uint64) bool { return c == ChainOrigin && kind == ExtSigned }

// HostStops reports the first critical extension of the state whose kind a
// host of this version does not know (HostKnows): the state stops its chain
// on the host (spec section 12.4).
func (s *State) HostStops() (uint64, bool) {
	return s.UnknownCritical(func(kind uint64) bool { return HostKnows(s.Chain, kind) })
}

// Check applies checks C1 to C7 to the state and its leaves object. A
// refusal by C2 to C7 is a CheckFailure, returned with the leaves.
func (s *State) Check(object []byte) ([]*Leaf, error) {
	if s.Origin != nil {
		return s.Origin.Check(object)
	}
	return s.Set.Check(object)
}

// Signer is the key that signs a token of this state: its owner, or at a
// change of owner the previous state's. prev is nil at seq 0.
func (s *State) Signer(prev *State) []byte {
	if prev != nil && !bytes.Equal(prev.Owner(), s.Owner()) {
		return prev.Owner()
	}
	return s.Owner()
}

// Follows holds s to the continuity rules after prev (spec section 12), in
// their order: the same chain, identifier, genesis key and anchor and one
// more seq (ErrContinuity); for an origin a greater serial (ErrSerial) and
// the same recovery (ErrRecovery).
func (s *State) Follows(prev *State) error {
	if prev == nil || s.Chain != prev.Chain || s.ID() != prev.ID() || !bytes.Equal(s.Genesis(), prev.Genesis()) ||
		s.Anchor() != prev.Anchor() {
		return fmt.Errorf("%w: another chain", ErrContinuity)
	}
	if s.Seq() != prev.Seq()+1 {
		return fmt.Errorf("%w: seq %d after %d", ErrContinuity, s.Seq(), prev.Seq())
	}
	if s.Origin != nil {
		if s.Origin.Serial <= prev.Origin.Serial {
			return fmt.Errorf("%w: %d after %d", ErrSerial, s.Origin.Serial, prev.Origin.Serial)
		}
		if !bytes.Equal(s.Origin.Recovery, prev.Origin.Recovery) {
			return ErrRecovery
		}
	}
	return nil
}

// Signed is what a token's field signature covers: the tag, the record and
// the outpoint the token spends (its predecessor's, or the anchor at seq
// 0), the txid in hash byte order then the index as four big-endian bytes.
// The outpoint binds the signature to the token's place in the chain: the
// output copied into a transaction that spends anything else does not
// verify.
func Signed(tag, rec []byte, spent transaction.Outpoint) []byte {
	out := append(append(make([]byte, 0, len(tag)+len(rec)+36), tag...), rec...)
	return append(out, outpoint(spent.Txid, spent.Index)...)
}

// TokenLock builds a state token's locking script: locked to
// derive(owner, "state") and signed, over Signed's bytes for the outpoint
// the token will spend, by signer's wallet under its own "state" key.
// signer is the owner's wallet, or at a change of owner the previous
// owner's.
func TokenLock(ctx context.Context, signer wallet.Interface, originator string, s *State, spent transaction.Outpoint) (*script.Script, error) {
	if signer == nil || s == nil {
		return nil, errors.New("zonerec: a token needs a signer and a state")
	}
	d := s.Chain.Derivation(KeyIDState)
	key, err := LockingKey(d, s.Owner())
	if err != nil {
		return nil, err
	}
	tag := s.Chain.Tag()
	sig, err := signer.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: d.Protocol, KeyID: d.KeyID, Counterparty: pushdrop.Anyone()},
		Data:           Signed(tag, s.Record, spent),
	}, originator)
	if err != nil {
		return nil, err
	}
	return script.NewFromBytes(TokenScript(key, tag, s.Record, sig.Signature.Serialize())), nil
}

// readToken reads output o as a token of chain c, well formed but for its
// signature, which needs the previous state: one token output of 1 satoshi
// (ErrShape), the record, the canonical lock under derive(owner, "state")
// (ErrLock).
func readToken(c Chain, o *transaction.TransactionOutput, vout uint32) (*State, *chaintoken.Output, error) {
	to, ok := chaintoken.ReadOutput(o, vout, 2)
	if !ok {
		return nil, nil, fmt.Errorf("%w: a token is two fields, a signature and 1 satoshi", ErrShape)
	}
	s, err := DecodeState(c, to.Fields[1])
	if err != nil {
		return nil, nil, err
	}
	if !to.LockedTo(*o.LockingScript, mustLockingKey(c.Derivation(KeyIDState), s.Owner())) {
		return nil, nil, ErrLock
	}
	return s, to, nil
}

// tokenOutput finds the one token output of tx.
func tokenOutput(tx *transaction.Transaction) (Chain, int, error) {
	at, c := -1, Chain("")
	for i, o := range tx.Outputs {
		if o == nil || o.LockingScript == nil {
			continue
		}
		switch Classify(*o.LockingScript) {
		case ClaimRecordSet, ClaimOrigin:
			if at >= 0 {
				return "", 0, fmt.Errorf("%w: two tokens", ErrShape)
			}
			at, c = i, Chain(Classify(*o.LockingScript))
		}
	}
	if at < 0 {
		return "", 0, ErrNotBdns
	}
	return c, at, nil
}

// ReadState reads the one state token a stored transaction holds, without
// its parent: how an index reads a token it admitted. The field signature
// is not checked here, since it covers the outpoint spent and at a change
// of owner is the previous owner's; SignedBy checks it once both are known.
func ReadState(tx *transaction.Transaction) (*State, int, error) {
	if tx == nil {
		return nil, 0, fmt.Errorf("%w: no transaction", ErrShape)
	}
	c, at, err := tokenOutput(tx)
	if err != nil {
		return nil, 0, err
	}
	s, _, err := readToken(c, tx.Outputs[at], uint32(at)) //nolint:gosec // bounded by the transaction's outputs
	return s, at, err
}

// SignedBy reports whether the token at output vout of tx carries a strict
// field signature of identity's "state" key over its tag, its record and
// the outpoint spent.
func SignedBy(tx *transaction.Transaction, vout int, c Chain, identity []byte, spent transaction.Outpoint) bool {
	if tx == nil || vout < 0 || vout >= len(tx.Outputs) {
		return false
	}
	to, ok := chaintoken.ReadOutput(tx.Outputs[vout], uint32(vout), 2) //nolint:gosec // bounded above
	if !ok {
		return false
	}
	key, err := LockingKey(c.Derivation(KeyIDState), identity)
	return err == nil && chaintoken.VerifyField(key, Signed(to.Fields[0], to.Fields[1], spent), to.Signature)
}
