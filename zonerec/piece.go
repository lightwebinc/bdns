package zonerec

import (
	"encoding/binary"
	"fmt"

	"github.com/lightwebinc/bcommon/cbor"
	"github.com/lightwebinc/bcommon/record"
)

// MagicPiece is a leaves piece's magic.
var MagicPiece = []byte("bdl\x01")

// Bounds of a leaves piece (docs/spec.md section 12).
const (
	MaxPiece       = 128 << 10      // bytes of a leaves object one piece carries
	MaxPieceRecord = MaxPiece + 512 // a piece, encoded
)

// The leaves piece's keys.
const (
	PKMagic   = 0
	PKZone    = 1 // the chain's identifier
	PKGenesis = 2 // the chain's genesis key
	PKAnchor  = 3 // the chain's anchor: txid || uint32be(vout)
	PKWriter  = 4 // who signs the piece
	PKData    = 5 // SHA-256 of the whole leaves object
	PKSize    = 6 // bytes of the whole leaves object
	PKIndex   = 7 // which piece, from 0
	PKBytes   = 8 // the object's bytes from index * MaxPiece
	PKLast    = PKBytes
)

// Piece is one piece of a leaves object: the object cut every MaxPiece
// bytes, so one object has one cutting.
type Piece struct {
	Zone       [32]byte
	Genesis    []byte
	AnchorTxid [32]byte
	AnchorVout uint32
	Writer     []byte
	Data       [32]byte
	Size       uint64
	Index      uint64
	Bytes      []byte
	// Chain is the chain Zone names, set by DecodePiece.
	Chain Chain
	// Extra holds keys above PKLast, verbatim.
	Extra cbor.Map
}

// Pieces is how many pieces an object of size bytes is cut into.
func Pieces(size uint64) uint64 { return (size + MaxPiece - 1) / MaxPiece }

// pieceLen is the length of piece index of an object of size bytes.
func pieceLen(size, index uint64) uint64 {
	if index+1 < Pieces(size) {
		return MaxPiece
	}
	return size - index*MaxPiece
}

// Encode writes the piece canonically, refusing what DecodePiece refuses.
func (p *Piece) Encode() ([]byte, error) {
	out, err := record.Encode(cbor.Map{
		{Key: uint64(PKMagic), Val: MagicPiece},
		{Key: uint64(PKZone), Val: b32(p.Zone)},
		{Key: uint64(PKGenesis), Val: append([]byte{}, p.Genesis...)},
		{Key: uint64(PKAnchor), Val: outpoint(p.AnchorTxid, p.AnchorVout)},
		{Key: uint64(PKWriter), Val: append([]byte{}, p.Writer...)},
		{Key: uint64(PKData), Val: b32(p.Data)},
		{Key: uint64(PKSize), Val: p.Size},
		{Key: uint64(PKIndex), Val: p.Index},
		{Key: uint64(PKBytes), Val: p.Bytes},
	}, p.Extra, MaxPieceRecord)
	if err != nil {
		return nil, err
	}
	if _, err := DecodePiece(out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecodePiece reads a leaves piece: the record rules with its own bound,
// key by key, then the rules that join keys, in this order: the zone is the
// identifier the genesis key and the anchor give, as a record set or as an
// origin (id); then the object is within its chain's bound (an origin's
// MaxSigSize, its greater object), the index is
// one of its pieces and the bytes are that piece's length (piece).
func DecodePiece(raw []byte) (*Piece, error) {
	f, err := record.Decode(raw, MaxPieceRecord, PKLast, MagicPiece)
	if err != nil {
		return nil, err
	}
	p := &Piece{Extra: f.Extra}
	if p.Zone, err = read32(f, PKZone); err != nil {
		return nil, err
	}
	if p.Genesis, err = readKey33(f, PKGenesis); err != nil {
		return nil, err
	}
	a, err := f.BytesN(PKAnchor, 36)
	if err != nil {
		return nil, err
	}
	p.AnchorTxid, p.AnchorVout = [32]byte(a[:32]), binary.BigEndian.Uint32(a[32:])
	if p.Writer, err = readKey33(f, PKWriter); err != nil {
		return nil, err
	}
	if p.Data, err = read32(f, PKData); err != nil {
		return nil, err
	}
	if p.Size, err = f.Uint(PKSize, 1, MaxSetSize); err != nil {
		return nil, err
	}
	if p.Index, err = f.Uint(PKIndex, 0, MaxSetSize/MaxPiece-1); err != nil {
		return nil, err
	}
	if p.Bytes, err = f.BytesRange(PKBytes, 1, MaxPiece); err != nil {
		return nil, err
	}
	var ok bool
	if p.Chain, ok = ChainOf(p.Zone, p.Genesis, p.AnchorTxid, p.AnchorVout); !ok {
		return nil, fieldErr(ErrID, PKZone)
	}
	// An origin's pieces carry its leaves object, at most MaxOriginSize,
	// or a signed state's signatures object, at most MaxSigSize: a piece
	// does not say which, so it is held to the greater.
	if p.Chain == ChainOrigin && p.Size > MaxSigSize {
		return nil, fmt.Errorf("%w: an origin's object of %d bytes", ErrPiece, p.Size)
	}
	if p.Index >= Pieces(p.Size) || uint64(len(p.Bytes)) != pieceLen(p.Size, p.Index) {
		return nil, fmt.Errorf("%w: piece %d of %d bytes in an object of %d", ErrPiece, p.Index, len(p.Bytes), p.Size)
	}
	return p, nil
}

// Cut cuts a leaves object into its pieces for a chain and a writer.
func Cut(s *State, writer, object []byte) []*Piece { return cut(s, writer, s.Data(), s.Size(), object) }

// cut cuts object into the pieces of the object of data and size: the
// object's own, unless a test cuts other bytes under them.
func cut(s *State, writer []byte, data [32]byte, size uint64, object []byte) []*Piece {
	a := s.Anchor()
	n := Pieces(uint64(len(object)))
	out := make([]*Piece, 0, n)
	for i := uint64(0); i < n; i++ {
		end := min((i+1)*MaxPiece, uint64(len(object)))
		out = append(out, &Piece{Zone: s.ID(), Genesis: s.Genesis(), AnchorTxid: a.Txid, AnchorVout: a.Index, Writer: writer,
			Data: data, Size: size, Index: i, Bytes: object[i*MaxPiece : end]})
	}
	return out
}
