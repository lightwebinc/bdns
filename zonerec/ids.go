package zonerec

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"
)

// The domain labels of the identifiers and the commitment (spec sections 6
// and 7).
const (
	labelRecordSetID = "bdns record set id v1"
	labelOriginID    = "bdns origin id v1"
	labelCommitment  = "bdns origin commitment v1"
)

// The BRC-43 protocols, all at security level 1, and their key ids.
// Derivations are BRC-42 with the anyone counterparty.
const (
	SecurityLevel     = 1
	ProtocolRecordSet = "bdns records"
	ProtocolOrigin    = "bdns origin"
	ProtocolMember    = "bdns member" // attached and host records

	KeyIDState  = "state"  // token lock and field signature
	KeyIDChain  = "chain"  // the outputs of the tree that pays for a chain's first token
	KeyIDAttach = "attach" // an attached record's carrier lock and field signature, and its funding tree
	KeyIDHost   = "host"   // a host record's carrier lock and field signature, and its funding tree
	KeyIDGuard  = "guard"  // a guard's field signature, under the chain's own protocol
)

// The tags a script carries before its record. TagAttached and TagHost are
// retired: version 2 carries those records on carriers, claimed by their
// magic, and an output that claims either tag is refused (unsupported).
var (
	TagRecordSet = []byte{0x62, 0x64, 0x01}
	TagFunding   = []byte{0x62, 0x64, 0x02}
	TagOrigin    = []byte{0x62, 0x64, 0x03}
	TagAttached  = []byte{0x62, 0x64, 0x04}
	TagHost      = []byte{0x62, 0x64, 0x05}
)

// The topic prefix and the lookup service.
const (
	TopicPrefix   = "tm_bdns_"
	LookupService = "ls_bdns"
	TopicLetterN  = 28
)

func chainID(label string, genesis []byte, txid [32]byte, vout uint32) [32]byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(genesis)
	h.Write(txid[:])
	h.Write(binary.BigEndian.AppendUint32(nil, vout))
	return [32]byte(h.Sum(nil))
}

// RecordSetID is a record set's identifier: SHA-256 of the label, the
// genesis key, and the anchor: the outpoint its first state spent, the txid
// in hash byte order.
func RecordSetID(genesis []byte, txid [32]byte, vout uint32) [32]byte {
	return chainID(labelRecordSetID, genesis, txid, vout)
}

// OriginID is an origin's identifier, as RecordSetID under its own label.
func OriginID(genesis []byte, txid [32]byte, vout uint32) [32]byte {
	return chainID(labelOriginID, genesis, txid, vout)
}

// Commitment is what a record set lists for an origin it answers for:
// SHA-256 of the label, the origin's identifier and its secret.
func Commitment(originID, secret [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(labelCommitment))
	h.Write(originID[:])
	h.Write(secret[:])
	return [32]byte(h.Sum(nil))
}

// TopicLetters is the identifier's first 16 bytes read as a big-endian
// number and written in base 26 with the digits a to z, padded on the left
// with a to 28 letters.
func TopicLetters(id [32]byte) string {
	n := new(big.Int).SetBytes(id[:16])
	base, rem := big.NewInt(26), new(big.Int)
	out := make([]byte, TopicLetterN)
	for i := TopicLetterN - 1; i >= 0; i-- {
		n.QuoRem(n, base, rem)
		out[i] = 'a' + byte(rem.Int64())
	}
	return string(out)
}

// Topic is the topic of a record set or an origin.
func Topic(id [32]byte) string { return TopicPrefix + TopicLetters(id) }

func outpoint(txid [32]byte, vout uint32) []byte {
	b := make([]byte, 36)
	copy(b, txid[:])
	binary.BigEndian.PutUint32(b[32:], vout)
	return b
}
