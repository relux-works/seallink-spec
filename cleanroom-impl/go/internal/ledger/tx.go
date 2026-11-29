package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"seallink-cleanroom/internal/hashes"
)

// TxIn is a transaction input. PrevTxID is in internal byte order.
type TxIn struct {
	PrevTxID  []byte
	PrevVout  uint32
	ScriptSig []byte
	Sequence  uint32
	Witness   [][]byte
}

// IsNullPrevout reports a coinbase null prevout (00*32, 0xffffffff).
func (in *TxIn) IsNullPrevout() bool {
	return in.PrevVout == 0xffffffff && bytes.Equal(in.PrevTxID, make([]byte, 32))
}

// TxOut is a transaction output.
type TxOut struct {
	Value        int64
	ScriptPubKey []byte
}

// Tx is a parsed Bitcoin/Namecoin transaction.
type Tx struct {
	Version    int32
	Inputs     []TxIn
	Outputs    []TxOut
	LockTime   uint32
	HasWitness bool   // serialized with BIP-144 marker/flag 00 01
	Raw        []byte // exact input bytes
}

var errTxParse = errors.New("tx: malformed serialization")

type reader struct {
	b   []byte
	pos int
	err error
}

func (r *reader) need(n int) bool {
	if r.err != nil {
		return false
	}
	if n < 0 || r.pos+n > len(r.b) {
		r.err = errTxParse
		return false
	}
	return true
}

func (r *reader) bytes(n int) []byte {
	if !r.need(n) {
		return nil
	}
	out := append([]byte{}, r.b[r.pos:r.pos+n]...)
	r.pos += n
	return out
}

func (r *reader) u8() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}

func (r *reader) u32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(r.b[r.pos:])
	r.pos += 4
	return v
}

func (r *reader) u64() uint64 {
	if !r.need(8) {
		return 0
	}
	v := binary.LittleEndian.Uint64(r.b[r.pos:])
	r.pos += 8
	return v
}

// compact reads a canonical CompactSize (non-canonical encodings rejected,
// as Bitcoin's ReadCompactSize does).
func (r *reader) compact() uint64 {
	first := r.u8()
	if r.err != nil {
		return 0
	}
	switch first {
	case 0xfd:
		if !r.need(2) {
			return 0
		}
		v := uint64(binary.LittleEndian.Uint16(r.b[r.pos:]))
		r.pos += 2
		if v < 0xfd {
			r.err = errTxParse
		}
		return v
	case 0xfe:
		v := uint64(r.u32())
		if v < 0x10000 {
			r.err = errTxParse
		}
		return v
	case 0xff:
		v := r.u64()
		if v < 0x100000000 {
			r.err = errTxParse
		}
		return v
	}
	return uint64(first)
}

// count reads a CompactSize element count bounded by the remaining bytes.
func (r *reader) count(minElem int) int {
	n := r.compact()
	if r.err != nil {
		return 0
	}
	if minElem < 1 {
		minElem = 1
	}
	if n > uint64((len(r.b)-r.pos)/minElem) {
		r.err = errTxParse
		return 0
	}
	return int(n)
}

func (r *reader) varBytes() []byte {
	n := r.compact()
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)-r.pos) {
		r.err = errTxParse
		return nil
	}
	return r.bytes(int(n))
}

func readInputs(r *reader) []TxIn {
	n := r.count(41)
	ins := make([]TxIn, 0, n)
	for i := 0; i < n && r.err == nil; i++ {
		var in TxIn
		in.PrevTxID = r.bytes(32)
		in.PrevVout = r.u32()
		in.ScriptSig = r.varBytes()
		in.Sequence = r.u32()
		ins = append(ins, in)
	}
	return ins
}

func readOutputs(r *reader) []TxOut {
	n := r.count(9)
	outs := make([]TxOut, 0, n)
	for i := 0; i < n && r.err == nil; i++ {
		var o TxOut
		o.Value = int64(r.u64())
		o.ScriptPubKey = r.varBytes()
		outs = append(outs, o)
	}
	return outs
}

// ParseTx parses a transaction exactly as Bitcoin Core's
// UnserializeTransaction with witness allowed (BIP-144 marker/flag; an empty
// vin followed by a non-zero flag selects the extended format; unknown flag
// bits, superfluous witness records, non-canonical CompactSize and trailing
// bytes are rejected).
func ParseTx(raw []byte) (*Tx, error) {
	r := &reader{b: raw}
	tx := &Tx{Raw: append([]byte{}, raw...)}
	tx.Version = int32(r.u32())
	tx.Inputs = readInputs(r)
	var flags byte
	if r.err == nil && len(tx.Inputs) == 0 {
		flags = r.u8()
		if flags != 0 {
			tx.Inputs = readInputs(r)
			tx.Outputs = readOutputs(r)
		}
	} else {
		tx.Outputs = readOutputs(r)
	}
	if r.err == nil && flags&1 != 0 {
		flags ^= 1
		tx.HasWitness = true
		for i := range tx.Inputs {
			n := r.count(1)
			stack := make([][]byte, 0, n)
			for j := 0; j < n && r.err == nil; j++ {
				stack = append(stack, r.varBytes())
			}
			tx.Inputs[i].Witness = stack
		}
		if r.err == nil && !tx.hasNonEmptyWitness() {
			return nil, fmt.Errorf("tx: superfluous witness record")
		}
	}
	if r.err == nil && flags != 0 {
		return nil, fmt.Errorf("tx: unknown transaction optional data")
	}
	tx.LockTime = r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if r.pos != len(raw) {
		return nil, fmt.Errorf("tx: %d trailing bytes", len(raw)-r.pos)
	}
	return tx, nil
}

// ParseTxNoWitness parses the legacy (non-witness) serialization only
// (TX_NO_WITNESS); an empty vin is read literally.
func ParseTxNoWitness(raw []byte) (*Tx, error) {
	r := &reader{b: raw}
	tx := &Tx{Raw: append([]byte{}, raw...)}
	tx.Version = int32(r.u32())
	tx.Inputs = readInputs(r)
	tx.Outputs = readOutputs(r)
	tx.LockTime = r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if r.pos != len(raw) {
		return nil, fmt.Errorf("tx: %d trailing bytes", len(raw)-r.pos)
	}
	return tx, nil
}

func (tx *Tx) hasNonEmptyWitness() bool {
	for _, in := range tx.Inputs {
		if len(in.Witness) > 0 {
			return true
		}
	}
	return false
}

// AppendCompactSize appends a canonical CompactSize.
func AppendCompactSize(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		return append(b, 0xfd, byte(n), byte(n>>8))
	case n <= 0xffffffff:
		b = append(b, 0xfe)
		return binary.LittleEndian.AppendUint32(b, uint32(n))
	default:
		b = append(b, 0xff)
		return binary.LittleEndian.AppendUint64(b, n)
	}
}

func appendVarBytes(b, v []byte) []byte {
	b = AppendCompactSize(b, uint64(len(v)))
	return append(b, v...)
}

func (tx *Tx) serialize(withWitness bool) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, uint32(tx.Version))
	if withWitness {
		b = append(b, 0x00, 0x01)
	}
	b = AppendCompactSize(b, uint64(len(tx.Inputs)))
	for _, in := range tx.Inputs {
		b = append(b, in.PrevTxID...)
		b = binary.LittleEndian.AppendUint32(b, in.PrevVout)
		b = appendVarBytes(b, in.ScriptSig)
		b = binary.LittleEndian.AppendUint32(b, in.Sequence)
	}
	b = AppendCompactSize(b, uint64(len(tx.Outputs)))
	for _, o := range tx.Outputs {
		b = binary.LittleEndian.AppendUint64(b, uint64(o.Value))
		b = appendVarBytes(b, o.ScriptPubKey)
	}
	if withWitness {
		for _, in := range tx.Inputs {
			b = AppendCompactSize(b, uint64(len(in.Witness)))
			for _, w := range in.Witness {
				b = appendVarBytes(b, w)
			}
		}
	}
	return binary.LittleEndian.AppendUint32(b, tx.LockTime)
}

// SerializeNoWitness returns the legacy serialization (txid preimage).
func (tx *Tx) SerializeNoWitness() []byte { return tx.serialize(false) }

// Serialize returns the full serialization (BIP-144 when any witness is
// non-empty).
func (tx *Tx) Serialize() []byte { return tx.serialize(tx.hasNonEmptyWitness()) }

// TxID returns DSHA256(non-witness serialization), internal byte order.
func (tx *Tx) TxID() []byte { return hashes.DSHA256(tx.SerializeNoWitness()) }

// WTxID returns DSHA256(full serialization), internal byte order.
func (tx *Tx) WTxID() []byte { return hashes.DSHA256(tx.Serialize()) }

// TxOutputs returns the outputs in the ExtractSLNK view.
func (tx *Tx) TxOutputs() []TxOutput {
	out := make([]TxOutput, len(tx.Outputs))
	for i, o := range tx.Outputs {
		out[i] = TxOutput{Value: o.Value, ScriptPubKey: o.ScriptPubKey}
	}
	return out
}

// Sighash types.
const (
	SigHashAll          = 0x01
	SigHashNone         = 0x02
	SigHashSingle       = 0x03
	SigHashAnyoneCanPay = 0x80
)

// SigHashBIP143 computes the BIP-143 SegWit v0 signature hash for input idx.
// scriptCode is the script body WITHOUT its CompactSize length prefix (the
// prefix is added here): P2WPKHScriptCode(h20) for P2WPKH, the witnessScript
// for P2WSH (Namecoin name prefix already stripped). The result is the
// 32-byte message digest (DSHA256 of the preimage) that ECDSA signs.
func SigHashBIP143(tx *Tx, idx int, scriptCode []byte, amount int64, hashType uint32) ([]byte, error) {
	pre, err := BIP143Preimage(tx, idx, scriptCode, amount, hashType)
	if err != nil {
		return nil, err
	}
	return hashes.DSHA256(pre), nil
}

// BIP143Preimage returns the BIP-143 serialized preimage.
func BIP143Preimage(tx *Tx, idx int, scriptCode []byte, amount int64, hashType uint32) ([]byte, error) {
	if idx < 0 || idx >= len(tx.Inputs) {
		return nil, fmt.Errorf("bip143: input index %d out of range", idx)
	}
	base := hashType & 0x1f
	anyone := hashType&SigHashAnyoneCanPay != 0
	zero := make([]byte, 32)
	hashPrevouts, hashSequence, hashOutputs := zero, zero, zero
	if !anyone {
		var b []byte
		for _, in := range tx.Inputs {
			b = append(b, in.PrevTxID...)
			b = binary.LittleEndian.AppendUint32(b, in.PrevVout)
		}
		hashPrevouts = hashes.DSHA256(b)
	}
	if !anyone && base != SigHashSingle && base != SigHashNone {
		var b []byte
		for _, in := range tx.Inputs {
			b = binary.LittleEndian.AppendUint32(b, in.Sequence)
		}
		hashSequence = hashes.DSHA256(b)
	}
	if base != SigHashSingle && base != SigHashNone {
		var b []byte
		for _, o := range tx.Outputs {
			b = binary.LittleEndian.AppendUint64(b, uint64(o.Value))
			b = appendVarBytes(b, o.ScriptPubKey)
		}
		hashOutputs = hashes.DSHA256(b)
	} else if base == SigHashSingle && idx < len(tx.Outputs) {
		var b []byte
		b = binary.LittleEndian.AppendUint64(b, uint64(tx.Outputs[idx].Value))
		b = appendVarBytes(b, tx.Outputs[idx].ScriptPubKey)
		hashOutputs = hashes.DSHA256(b)
	}
	in := tx.Inputs[idx]
	var p []byte
	p = binary.LittleEndian.AppendUint32(p, uint32(tx.Version))
	p = append(p, hashPrevouts...)
	p = append(p, hashSequence...)
	p = append(p, in.PrevTxID...)
	p = binary.LittleEndian.AppendUint32(p, in.PrevVout)
	p = appendVarBytes(p, scriptCode)
	p = binary.LittleEndian.AppendUint64(p, uint64(amount))
	p = binary.LittleEndian.AppendUint32(p, in.Sequence)
	p = append(p, hashOutputs...)
	p = binary.LittleEndian.AppendUint32(p, tx.LockTime)
	p = binary.LittleEndian.AppendUint32(p, hashType)
	return p, nil
}

// IsValidSignatureEncoding is the BIP-66 strict DER check applied to a
// script signature INCLUDING its trailing sighash byte (Bitcoin Core
// IsValidSignatureEncoding). High-S is NOT rejected here (consensus-valid).
func IsValidSignatureEncoding(sig []byte) bool {
	if len(sig) < 9 || len(sig) > 73 {
		return false
	}
	if sig[0] != 0x30 || int(sig[1]) != len(sig)-3 {
		return false
	}
	lenR := int(sig[3])
	if 5+lenR >= len(sig) {
		return false
	}
	lenS := int(sig[5+lenR])
	if lenR+lenS+7 != len(sig) {
		return false
	}
	if sig[2] != 0x02 || lenR == 0 || sig[4]&0x80 != 0 {
		return false
	}
	if lenR > 1 && sig[4] == 0x00 && sig[5]&0x80 == 0 {
		return false
	}
	if sig[lenR+4] != 0x02 || lenS == 0 || sig[lenR+6]&0x80 != 0 {
		return false
	}
	if lenS > 1 && sig[lenR+6] == 0x00 && sig[lenR+7]&0x80 == 0 {
		return false
	}
	return true
}

// SplitScriptSig splits a script signature into DER bytes and sighash type
// after verifying BIP-66 strict encoding.
func SplitScriptSig(sig []byte) (der []byte, hashType uint32, ok bool) {
	if !IsValidSignatureEncoding(sig) {
		return nil, 0, false
	}
	return sig[:len(sig)-1], uint32(sig[len(sig)-1]), true
}

// FoldMerkleBranch folds a Bitcoin double-SHA256 Merkle branch (siblings in
// internal byte order) for leaf at index idx (CAuxPow::CheckMerkleBranch).
func FoldMerkleBranch(leaf []byte, branch [][]byte, idx uint64) []byte {
	cur := append([]byte{}, leaf...)
	for _, h := range branch {
		if idx&1 != 0 {
			cur = hashes.DSHA256(append(append([]byte{}, h...), cur...))
		} else {
			cur = hashes.DSHA256(append(append([]byte{}, cur...), h...))
		}
		idx >>= 1
	}
	return cur
}

// ReverseBytes returns a reversed copy (internal <-> display byte order).
func ReverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// FoldTxMerkleBranch folds a block transaction Merkle branch like
// FoldMerkleBranch but rejects a step where the leaf/node sits at an odd
// (right-child) position and its left sibling equals it: such a node can only
// be Bitcoin's duplicated last element, i.e. a fictitious index
// (CVE-2012-2459 guard of PROFILE-artifact-v1 SegWitNameUpdateProof check 3).
// A legitimate even-position last element whose sibling is its own duplicate
// is accepted.
func FoldTxMerkleBranch(leaf []byte, branch [][]byte, idx uint64) ([]byte, error) {
	cur := append([]byte{}, leaf...)
	for _, h := range branch {
		if idx&1 != 0 {
			if bytes.Equal(h, cur) {
				return nil, fmt.Errorf("merkle: odd-position duplicate sibling")
			}
			cur = hashes.DSHA256(append(append([]byte{}, h...), cur...))
		} else {
			cur = hashes.DSHA256(append(append([]byte{}, cur...), h...))
		}
		idx >>= 1
	}
	if idx != 0 {
		return nil, fmt.Errorf("merkle: index exceeds branch depth")
	}
	return cur, nil
}

// witnessCommitmentPrefix is OP_RETURN PUSH36 aa21a9ed (BIP-141).
var witnessCommitmentPrefix = []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}

// WitnessCommitment extracts the BIP-141 witness commitment [6:38] from the
// LAST coinbase output whose scriptPubKey starts with 6a24aa21a9ed and has
// len >= 38.
func WitnessCommitment(coinbase *Tx) ([]byte, bool) {
	for i := len(coinbase.Outputs) - 1; i >= 0; i-- {
		spk := coinbase.Outputs[i].ScriptPubKey
		if len(spk) >= 38 && bytes.HasPrefix(spk, witnessCommitmentPrefix) {
			return append([]byte{}, spk[6:38]...), true
		}
	}
	return nil, false
}

// WitnessReservedValue returns the coinbase's single 32-byte witness
// reserved value (vin[0].witness must hold exactly one 32-byte item).
func WitnessReservedValue(coinbase *Tx) ([]byte, bool) {
	if len(coinbase.Inputs) != 1 {
		return nil, false
	}
	w := coinbase.Inputs[0].Witness
	if len(w) != 1 || len(w[0]) != 32 {
		return nil, false
	}
	return append([]byte{}, w[0]...), true
}

// WitnessMerkleCommitment returns SHA256d(wtxidRoot || reserved).
func WitnessMerkleCommitment(wtxidRoot, reserved []byte) []byte {
	return hashes.DSHA256(append(append([]byte{}, wtxidRoot...), reserved...))
}

// NonWitnessSize returns len(SerializeNoWitness()) (anti-64-byte check).
func (tx *Tx) NonWitnessSize() int { return len(tx.SerializeNoWitness()) }
