package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
)

func ledgerReverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
func ledgerSHA256d(b []byte) []byte { h := sha256.Sum256(b); d := sha256.Sum256(h[:]); return d[:] }

type ledgerInput struct {
	PrevHash []byte
	Index    uint32
	Script   []byte
	Sequence uint32
	Witness  [][]byte
}
type ledgerOutput struct {
	Value  int64
	Script []byte
}
type ledgerTx struct {
	Version       int32
	Inputs        []ledgerInput
	Outputs       []ledgerOutput
	Locktime      uint32
	Stripped, Raw []byte
}

type ledgerReader struct {
	raw []byte
	pos int
	bad bool
}

func (r *ledgerReader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.raw)-r.pos {
		r.bad = true
		return nil
	}
	b := r.raw[r.pos : r.pos+n]
	r.pos += n
	return b
}
func (r *ledgerReader) sized(n int) uint64 {
	b := r.take(n)
	if r.bad {
		return 0
	}
	switch n {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(binary.LittleEndian.Uint16(b))
	case 4:
		return uint64(binary.LittleEndian.Uint32(b))
	default:
		return binary.LittleEndian.Uint64(b)
	}
}
func (r *ledgerReader) compact() uint64 {
	v := r.sized(1)
	switch v {
	case 0xfd:
		v = r.sized(2)
		if v < 0xfd {
			r.bad = true
		}
	case 0xfe:
		v = r.sized(4)
		if v <= 0xffff {
			r.bad = true
		}
	case 0xff:
		v = r.sized(8)
		if v <= 0xffffffff {
			r.bad = true
		}
	}
	return v
}
func (r *ledgerReader) variable() []byte {
	n := r.compact()
	if n > uint64(len(r.raw)-r.pos) {
		r.bad = true
		return nil
	}
	return r.take(int(n))
}
func ledgerParseTx(raw []byte) (*ledgerTx, bool) {
	r := ledgerReader{raw: raw}
	tx := &ledgerTx{Raw: raw, Version: int32(r.sized(4))}
	hasWitness := len(raw) >= 6 && raw[4] == 0 && raw[5] != 0
	if hasWitness {
		if raw[5] != 1 {
			return nil, false
		}
		r.take(2)
	}
	start := r.pos
	ic := r.compact()
	if ic == 0 || ic > uint64(len(raw)-r.pos)/41 {
		return nil, false
	}
	for i := uint64(0); i < ic; i++ {
		tx.Inputs = append(tx.Inputs, ledgerInput{PrevHash: r.take(32), Index: uint32(r.sized(4)), Script: r.variable(), Sequence: uint32(r.sized(4))})
		if r.bad {
			return nil, false
		}
	}
	oc := r.compact()
	if oc > uint64(len(raw)-r.pos)/9 {
		return nil, false
	}
	for i := uint64(0); i < oc; i++ {
		tx.Outputs = append(tx.Outputs, ledgerOutput{Value: int64(r.sized(8)), Script: r.variable()})
		if r.bad {
			return nil, false
		}
	}
	end := r.pos
	if hasWitness {
		found := false
		for i := range tx.Inputs {
			count := r.compact()
			if count > uint64(len(raw)-r.pos) {
				return nil, false
			}
			if count > 0 {
				found = true
			}
			for j := uint64(0); j < count; j++ {
				tx.Inputs[i].Witness = append(tx.Inputs[i].Witness, r.variable())
				if r.bad {
					return nil, false
				}
			}
		}
		if !found {
			return nil, false
		}
	}
	lock := r.pos
	tx.Locktime = uint32(r.sized(4))
	if r.bad || r.pos != len(raw) {
		return nil, false
	}
	if hasWitness {
		tx.Stripped = ledgerJoin(raw[:4], raw[start:end], raw[lock:])
	} else {
		tx.Stripped = raw
	}
	return tx, true
}

func ledgerBitcoinRoot(rawLeaf []byte, branch []any, index uint32) ([]byte, bool) {
	if len(rawLeaf) != 32 || len(branch) > 32 {
		return nil, false
	}
	cur := rawLeaf
	for _, v := range branch {
		other := ledgerBytes(v)
		if len(other) != 32 {
			return nil, false
		}
		other = ledgerReverse(other)
		if index&1 != 0 {
			cur = ledgerSHA256d(ledgerJoin(other, cur))
		} else {
			cur = ledgerSHA256d(ledgerJoin(cur, other))
		}
		index >>= 1
	}
	return cur, index == 0
}
func ledgerTarget(bits uint32) *big.Int {
	exponent := bits >> 24
	m := bits & 0x007fffff
	if bits&0x00800000 != 0 || m == 0 {
		return nil
	}
	target := new(big.Int).SetUint64(uint64(m))
	if exponent < 3 {
		target.Rsh(target, uint(8*(3-exponent)))
	} else {
		target.Lsh(target, uint(8*(exponent-3)))
	}
	if target.BitLen() > 256 || target.Sign() == 0 {
		return nil
	}
	return target
}
func ledgerCompact(target *big.Int) uint32 {
	n := uint32((target.BitLen() + 7) / 8)
	bits := new(big.Int).Set(target)
	if n < 3 {
		bits.Lsh(bits, uint(8*(3-n)))
	} else {
		bits.Rsh(bits, uint(8*(n-3)))
	}
	m := uint32(bits.Uint64())
	if m&0x00800000 != 0 {
		m >>= 8
		n++
	}
	return n<<24 | m
}
func ledgerRetargetAncestor(height uint64) uint64 {
	if height < 2016 {
		return 0
	}
	if height > 2016 && height-1 >= 19200 {
		return height - 2017
	}
	return height - 2016
}
func ledgerPowLimit(network string) *big.Int {
	bits := uint(224)
	if network == "regtest" {
		bits = 255
	}
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bits), big.NewInt(1))
}
func ledgerNextBits(prevBits uint32, height uint64, firstTime, prevTime int64, network string) uint32 {
	if network == "regtest" || height == 0 || height%2016 != 0 {
		return prevBits
	}
	if network != "main" {
		return 0
	}
	target := ledgerTarget(prevBits)
	if target == nil {
		return 0
	}
	delta := prevTime - firstTime
	if delta < 302400 {
		delta = 302400
	}
	if delta > 4838400 {
		delta = 4838400
	}
	target.Mul(target, big.NewInt(delta))
	target.Div(target, big.NewInt(1209600))
	limit := ledgerPowLimit(network)
	if target.Cmp(limit) > 0 {
		target = limit
	}
	return ledgerCompact(target)
}

func ledgerAuxpow(headerHex string, aux map[string]any, height uint64, network string) bool {
	h := ledgerBytes(headerHex)
	if len(h) != 80 || (network != "regtest" && network != "main") || height == 0 {
		return false
	}
	v := binary.LittleEndian.Uint32(h)
	id := v >> 16
	if ((network == "regtest" || height >= 19200) && id != 1) || (network == "main" && height >= 250000 && byte(v) < 3) || ((network == "regtest" || height >= 335000) && byte(v) < 4) {
		return false
	}
	target := ledgerTarget(binary.LittleEndian.Uint32(h[72:76]))
	if target == nil || target.Cmp(ledgerPowLimit(network)) > 0 {
		return false
	}
	checkPow := func(header []byte) bool {
		return new(big.Int).SetBytes(ledgerReverse(ledgerSHA256d(header))).Cmp(target) <= 0
	}
	if v&0x100 == 0 {
		return aux == nil && checkPow(h)
	}
	if aux == nil || (network == "main" && height < 19200) || id != 1 {
		return false
	}
	parent := ledgerBytes(aux["parent_header_hex"])
	if len(parent) != 80 {
		return false
	}
	pv := binary.LittleEndian.Uint32(parent)
	if pv&0x100 != 0 || pv>>16 == 1 || !checkPow(parent) {
		return false
	}
	tx, ok := ledgerParseTx(ledgerBytes(aux["parent_coinbase_hex"]))
	if !ok || len(tx.Inputs) == 0 {
		return false
	}
	cb, ok := aux["coinbase_branch"].([]any)
	if !ok {
		return false
	}
	cbRoot, ok := ledgerBitcoinRoot(ledgerSHA256d(tx.Stripped), cb, 0)
	if !ok || !bytes.Equal(cbRoot, parent[36:68]) {
		return false
	}
	branch, ok := aux["chain_branch"].([]any)
	if !ok || len(branch) > 30 {
		return false
	}
	size, ok := ledgerInt(aux["chain_merkle_size"])
	if !ok || size != int64(1)<<len(branch) {
		return false
	}
	nonce, ok := ledgerInt(aux["chain_merkle_nonce"])
	if !ok || nonce < 0 || nonce > 0xffffffff {
		return false
	}
	// GetExpectedIndex uses uint32 overflow at each step (PROFILE-artifact §3.1).
	r := (uint32(nonce)*1103515245+12345+id)*1103515245 + 12345
	root, ok := ledgerBitcoinRoot(ledgerSHA256d(h), branch, r%uint32(size))
	if !ok {
		return false
	}
	sig := tx.Inputs[0].Script
	rootPos := bytes.Index(sig, ledgerReverse(root))
	if rootPos < 0 {
		return false
	}
	magic := []byte{0xfa, 0xbe, 0x6d, 0x6d}
	magicPos := bytes.Index(sig, magic)
	if magicPos >= 0 {
		if rootPos != magicPos+4 || bytes.Index(sig[magicPos+4:], magic) >= 0 {
			return false
		}
	} else if rootPos > 20 {
		return false
	}
	suffix := sig[rootPos+32:]
	return len(suffix) >= 8 && binary.LittleEndian.Uint32(suffix) == uint32(size) && binary.LittleEndian.Uint32(suffix[4:]) == uint32(nonce)
}
