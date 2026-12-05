package seallink

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"slices"
)

type spvInput struct {
	out      []byte
	script   []byte
	sequence []byte
	stack    [][]byte
}
type spvOutput struct {
	value  []byte
	script []byte
	wire   []byte
}
type spvTx struct {
	ver, lock, stripped, txid, wtxid []byte
	wit                              bool
	in                               []spvInput
	out                              []spvOutput
}
type spvReader struct {
	b   []byte
	pos int
	bad bool
}

func (r *spvReader) take(n int) []byte {
	if n < 0 || n > len(r.b)-r.pos {
		r.bad = true
		return nil
	}
	r.pos += n
	return r.b[r.pos-n : r.pos]
}
func (r *spvReader) count() int {
	b := r.take(1)
	if b == nil {
		return -1
	}
	var n uint64
	switch b[0] {
	case 253:
		v := r.take(2)
		if v == nil {
			return -1
		}
		n = uint64(binary.LittleEndian.Uint16(v))
		if n < 253 {
			r.bad = true
		}
	case 254:
		v := r.take(4)
		if v == nil {
			return -1
		}
		n = uint64(binary.LittleEndian.Uint32(v))
		if n <= 65535 {
			r.bad = true
		}
	case 255:
		r.bad = true
		return -1 // A byte string / vector this large cannot fit the page.
	default:
		n = uint64(b[0])
	}
	if n > uint64(len(r.b)-r.pos) {
		r.bad = true
		return -1
	}
	return int(n)
}
func (r *spvReader) vector() []byte { return r.take(r.count()) }
func doubleSHA(b []byte) []byte     { return compactHash(compactHash(b)) }
func reverseBytes(b []byte) []byte  { v := slices.Clone(b); slices.Reverse(v); return v }
func displayHash(b []byte) string   { return hex.EncodeToString(reverseBytes(b)) }
func parseSPVTx(b []byte) *spvTx {
	if len(b) < 10 || len(b) > 1000035 {
		return nil
	}
	r := spvReader{b: b}
	tx := &spvTx{ver: r.take(4)}
	if b[r.pos] == 0 {
		if b[r.pos+1] != 1 {
			return nil
		}
		tx.wit = true
		r.take(2)
	}
	start := r.pos
	ni := r.count()
	if ni < 1 || ni > (len(b)-r.pos)/41 {
		return nil
	}
	tx.in = make([]spvInput, ni)
	for i := range tx.in {
		tx.in[i] = spvInput{out: r.take(36), script: r.vector(), sequence: r.take(4)}
		if r.bad {
			return nil
		}
	}
	no := r.count()
	if no < 0 || no > (len(b)-r.pos)/9 {
		return nil
	}
	tx.out = make([]spvOutput, no)
	for i := range tx.out {
		s := r.pos
		value, script := r.take(8), r.vector()
		if r.bad {
			return nil
		}
		tx.out[i] = spvOutput{value, script, b[s:r.pos]}
	}
	end := r.pos
	if tx.wit {
		nonempty := false
		for i := range tx.in {
			n := r.count()
			if n < 0 {
				return nil
			}
			nonempty = nonempty || n != 0
			for range n {
				item := r.vector()
				if r.bad {
					return nil
				}
				tx.in[i].stack = append(tx.in[i].stack, item)
			}
		}
		if !nonempty {
			return nil
		}
	}
	tx.lock = r.take(4)
	if r.bad || r.pos != len(b) {
		return nil
	}
	tx.stripped = bytes.Join([][]byte{tx.ver, b[start:end], tx.lock}, nil)
	tx.txid = doubleSHA(tx.stripped)
	tx.wtxid = doubleSHA(b)
	return tx
}
func spvBranch(leaf []byte, branch []any, index uint64) []byte {
	if len(branch) > 1024 || len(branch) < 64 && index >= uint64(1)<<len(branch) || len(leaf) != 32 {
		return nil
	}
	cur := leaf
	for _, item := range branch {
		s := strictHex(Str(item), 32)
		if s == nil {
			return nil
		}
		s = reverseBytes(s)
		if index&1 != 0 {
			if bytes.Equal(s, cur) {
				return nil
			}
			cur = doubleSHA(append(s, cur...))
		} else {
			cur = doubleSHA(append(slices.Clone(cur), s...))
		}
		index >>= 1
	}
	return cur
}
func parseUpdateProof(p M, hdr []byte) (*spvTx, *spvTx, bool) {
	b := strictHex(Str(p["tx_hex"]), -1)
	tx := parseSPVTx(b)
	prev := parseSPVTx(strictHex(Str(p["prevout_tx_hex"]), -1))
	cb := parseSPVTx(strictHex(Str(p["coinbase_tx_hex"]), -1))
	legacy := p["proof_kind"] == "legacy_firstupdate"
	if len(hdr) != 80 || tx == nil || prev == nil || cb == nil || tx.wit == legacy || binary.LittleEndian.Uint32(tx.ver) != 0x7100 || len(tx.stripped) == 64 || len(b) == 64 || len(prev.stripped) == 64 || len(cb.stripped) == 64 {
		return nil, nil, false
	}
	if len(cb.in) != 1 || !bytes.Equal(cb.in[0].out[:32], make([]byte, 32)) || binary.LittleEndian.Uint32(cb.in[0].out[32:]) != 0xffffffff {
		return nil, nil, false
	}
	cbBranch, txBranch, wBranch, wcbBranch := Arr(p["coinbase_merkle_branch"]), Arr(p["txid_branch"]), Arr(p["wtxid_branch"]), Arr(p["wtxid_coinbase_branch"])
	d := len(cbBranch)
	idx := Int(p["tx_index"])
	if d < 1 || d > 32 || len(txBranch) != d || idx < 1 || idx >= 1<<d {
		return nil, nil, false
	}
	if !bytes.Equal(hdr[36:68], spvBranch(cb.txid, cbBranch, 0)) || !bytes.Equal(hdr[36:68], spvBranch(tx.txid, txBranch, uint64(idx))) {
		return nil, nil, false
	}
	if legacy {
		return tx, prev, true
	}
	if len(wBranch) != d || len(wcbBranch) != d || len(cb.in[0].stack) != 1 || len(cb.in[0].stack[0]) != 32 {
		return nil, nil, false
	}
	wRoot := spvBranch(tx.wtxid, wBranch, uint64(idx))
	if wRoot == nil || !bytes.Equal(wRoot, spvBranch(make([]byte, 32), wcbBranch, 0)) {
		return nil, nil, false
	}
	var commit []byte
	for _, out := range cb.out {
		if len(out.script) >= 38 && bytes.HasPrefix(out.script, []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed}) {
			commit = out.script[6:38]
		}
	}
	if !bytes.Equal(commit, doubleSHA(append(wRoot, cb.in[0].stack[0]...))) {
		return nil, nil, false
	}
	return tx, prev, true
}
func spvCompactSize(n int) []byte {
	if n < 253 {
		return []byte{byte(n)}
	}
	if n <= 65535 {
		return binary.LittleEndian.AppendUint16([]byte{253}, uint16(n))
	}
	return binary.LittleEndian.AppendUint32([]byte{254}, uint32(n))
}
func spvSigHash(tx *spvTx, i int, value, code []byte, hashType byte) []byte {
	zero := make([]byte, 32)
	prev, seq, outs := zero, zero, zero
	base := hashType & 31
	if hashType&128 == 0 {
		var p, s []byte
		for _, in := range tx.in {
			p = append(p, in.out...)
			s = append(s, in.sequence...)
		}
		prev = doubleSHA(p)
		if base != 2 && base != 3 {
			seq = doubleSHA(s)
		}
	}
	if base != 2 && base != 3 {
		var b []byte
		for _, out := range tx.out {
			b = append(b, out.wire...)
		}
		outs = doubleSHA(b)
	} else if base == 3 && i < len(tx.out) {
		outs = doubleSHA(tx.out[i].wire)
	}
	return doubleSHA(bytes.Join([][]byte{tx.ver, prev, seq, tx.in[i].out, spvCompactSize(len(code)), code, value, tx.in[i].sequence, outs, tx.lock, binary.LittleEndian.AppendUint32(nil, uint32(hashType))}, nil))
}
func spvECDSA(pk, msg, der []byte) bool {
	if len(pk) != 33 || len(der) < 9 {
		return false
	}
	q := liftEven(pk[1:])
	if q.x == nil || pk[0] != 2 && pk[0] != 3 {
		return false
	}
	if q.y.Bit(0) != uint(pk[0]&1) {
		q.y.Sub(secP, q.y)
	}
	sAll := slices.Clone(der)
	sAll[len(sAll)-1] = 1
	if !strictSig(sAll) {
		return false
	}
	n := int(der[3])
	r := new(big.Int).SetBytes(der[4 : 4+n])
	s := new(big.Int).SetBytes(der[6+n : len(der)-1])
	if s.Sign() == 0 || s.Cmp(secN) >= 0 || r.Sign() == 0 || r.Cmp(secN) >= 0 {
		return false
	}
	s.ModInverse(s, secN)
	u := new(big.Int).SetBytes(msg)
	u.Mul(u, s)
	u.Mod(u, secN)
	v := new(big.Int).Mul(r, s)
	v.Mod(v, secN)
	table := [4]secpPoint{{}, q, secG, secAdd(q, secG)}
	var point secpPoint
	for i := 255; i >= 0; i-- {
		point = secAdd(point, point)
		point = secAdd(point, table[u.Bit(i)*2+v.Bit(i)])
	}
	return point.x != nil && new(big.Int).Mod(point.x, secN).Cmp(r) == 0
}
func spvWitnessPolicy(stack [][]byte) (M, []byte, [][]byte, [][]byte) {
	if len(stack) < 2 {
		return nil, nil, nil, nil
	}
	last := stack[len(stack)-1]
	if len(stack) == 2 && lPubkey(last) {
		spk := append([]byte{0x76, 0xa9, 20}, lHash160(last)...)
		spk = append(spk, 0x88, 0xac)
		return M{"kind": "key", "pk": lHex(last)}, spk, stack[:1], [][]byte{last}
	}
	if len(stack[0]) != 0 || len(last) < 37 || last[len(last)-1] != 0xae {
		return nil, nil, nil, nil
	}
	m, n := int(last[0])-0x50, int(last[len(last)-2])-0x50
	if m < 1 || n < m || n > 15 || len(stack) != m+2 || len(last) != 3+34*n {
		return nil, nil, nil, nil
	}
	var keys [][]byte
	var pks []any
	for off := 1; off < len(last)-2; off += 34 {
		pk := last[off+1 : off+34]
		if last[off] != 33 || !lPubkey(pk) {
			return nil, nil, nil, nil
		}
		keys = append(keys, pk)
		pks = append(pks, lHex(pk))
	}
	pol := M{"kind": "multisig", "m": m, "pks": pks}
	_, ws, c := CompilePolicy(pol)
	if c != "" || !bytes.Equal(ws, last) {
		return nil, nil, nil, nil
	}
	return pol, last, stack[1 : len(stack)-1], keys
}
func verifyUpdateWitness(tx *spvTx, i int, prev spvOutput, spk []byte) (M, bool, bool) {
	in := tx.in[i]
	if len(in.script) != 0 {
		return nil, false, false
	}
	p, code, sigs, keys := spvWitnessPolicy(in.stack)
	if p == nil {
		return nil, false, false
	}
	actual, _, c := CompilePolicy(p)
	if c != "" || !bytes.Equal(actual, spk) {
		return nil, false, false
	}
	all := true
	for _, sig := range sigs {
		if len(sig) < 1 {
			return nil, false, false
		}
		h := sig[len(sig)-1]
		all = all && h == 1
		msg := spvSigHash(tx, i, prev.value, code, h)
		matched := false
		for len(keys) > 0 {
			pk := keys[0]
			keys = keys[1:]
			if spvECDSA(pk, msg, sig) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, false, false
		}
	}
	return p, all, true
}
