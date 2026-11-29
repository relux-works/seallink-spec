package ledger

import (
	"bytes"
	"encoding/binary"
	secp "github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"math/big"
)

func sha2(b []byte) []byte { return h(h(b)) }
func reverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i, x := range b {
		r[len(b)-1-i] = x
	}
	return r
}

type cursor struct {
	b   []byte
	i   int
	bad bool
}

func (c *cursor) take(n int) []byte {
	if c.bad || n < 0 || n > len(c.b)-c.i {
		c.bad = true
		return nil
	}
	v := c.b[c.i : c.i+n]
	c.i += n
	return v
}
func (c *cursor) u32() uint32 {
	b := c.take(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}
func (c *cursor) count() int {
	b := c.take(1)
	if b == nil {
		return 0
	}
	switch b[0] {
	case 253:
		b = c.take(2)
		if b != nil && binary.LittleEndian.Uint16(b) >= 253 {
			return int(binary.LittleEndian.Uint16(b))
		}
	case 254:
		x := c.u32()
		if x > 65535 && uint64(x) <= uint64(len(c.b)) {
			return int(x)
		}
	case 255:
	default:
		return int(b[0])
	}
	c.bad = true
	return 0
}
func (c *cursor) item() []byte { return c.take(c.count()) }
func pref(b []byte) []byte {
	n := len(b)
	switch {
	case n < 253:
		return cat([]byte{byte(n)}, b)
	case n <= 65535:
		return cat([]byte{253, byte(n), byte(n >> 8)}, b)
	default:
		return cat([]byte{254}, le32(uint32(n)), b)
	}
}

type input struct {
	prev   []byte
	vout   uint32
	script []byte
	seq    uint32
	w      [][]byte
}
type output struct{ value, script, bytes []byte }
type tx struct {
	ver, lock   uint32
	seg         bool
	vin         []input
	vout        []output
	id, wid     []byte
	strippedLen int
}

func readTx(b []byte) (*tx, bool) {
	c := cursor{b: b}
	t := &tx{ver: c.u32()}
	if len(b) < 10 {
		return nil, false
	}
	if b[4] == 0 && b[5] == 1 {
		t.seg = true
		c.take(2)
	}
	start := c.i
	n := c.count()
	if n > (len(b)-c.i)/41 {
		return nil, false
	}
	for i := 0; i < n; i++ {
		t.vin = append(t.vin, input{prev: c.take(32), vout: c.u32(), script: c.item(), seq: c.u32()})
	}
	n = c.count()
	if n > (len(b)-c.i)/9 {
		return nil, false
	}
	for i := 0; i < n; i++ {
		start := c.i
		o := output{value: c.take(8), script: c.item()}
		o.bytes = b[start:c.i]
		t.vout = append(t.vout, o)
	}
	end := c.i
	if t.seg {
		anyWitness := false
		for i := range t.vin {
			n := c.count()
			if n > len(b)-c.i {
				return nil, false
			}
			if n > 0 {
				anyWitness = true
			}
			for j := 0; j < n; j++ {
				t.vin[i].w = append(t.vin[i].w, c.item())
			}
		}
		if !anyWitness {
			return nil, false
		}
	}
	t.lock = c.u32()
	if c.bad || c.i != len(b) {
		return nil, false
	}
	stripped := cat(b[:4], b[start:end], le32(t.lock))
	t.id = sha2(stripped)
	t.wid = sha2(b)
	t.strippedLen = len(stripped)
	return t, true
}
func hashbranch(x []byte, steps []any, index int, guard bool, display bool) []byte {
	if index < 0 || len(steps) > 32 {
		return nil
	}
	for _, v := range steps {
		b := raw(v)
		if display {
			b = reverse(b)
		}
		if len(b) != 32 {
			return nil
		}
		if index&1 == 1 {
			if guard && bytes.Equal(b, x) {
				return nil
			}
			x = sha2(cat(b, x))
		} else {
			x = sha2(cat(x, b))
		}
		index >>= 1
	}
	if index != 0 {
		return nil
	}
	return x
}

const auxIndexUnknown = "GetExpectedIndex nonce/chain-ID recurrence not specified for non-singleton tree"

func checkPow(header []byte, height int, network string, a obj, display bool) string {
	if len(header) != 80 {
		return "wrong header length"
	}
	ver := binary.LittleEndian.Uint32(header)
	target := compact(binary.LittleEndian.Uint32(header[72:]))
	limit := 224
	if network == "regtest" {
		limit = 255
	}
	if target.Sign() <= 0 || target.BitLen() > limit {
		return "invalid target"
	}
	if height == 0 {
		return ""
	}
	high := network == "regtest" || height >= 19200
	if high && ver>>16 != 1 {
		return "wrong chain id"
	}
	bv := ver & 255
	if (network == "regtest" || height >= 335000) && bv < 4 || network == "main" && height >= 250000 && bv < 3 {
		return "obsolete base version"
	}
	hp := sha2(header)
	pow := func(z []byte) bool { return new(big.Int).SetBytes(reverse(z)).Cmp(target) <= 0 }
	if ver&0x100 == 0 {
		if a != nil || !pow(hp) {
			return "invalid direct PoW"
		}
		return ""
	}
	if !high || ver>>16 != 1 || a == nil {
		return "invalid auxpow activation"
	}
	ph := raw(a["parent_header_hex"])
	if len(ph) != 80 {
		return "invalid parent header"
	}
	pv := binary.LittleEndian.Uint32(ph)
	if pv&0x100 != 0 {
		return "recursive AuxPoW parent"
	}
	if pv>>16 == 1 || !pow(sha2(ph)) {
		return "invalid parent PoW or chain id"
	}
	cb, ok := readTx(raw(a["parent_coinbase_hex"]))
	if !ok || len(cb.vin) == 0 || !bytes.Equal(hashbranch(cb.id, arr(a["coinbase_branch"]), 0, false, display), ph[36:68]) {
		return "invalid parent coinbase inclusion"
	}
	branch := arr(a["chain_branch"])
	if len(branch) > 30 {
		return "invalid chain branch depth"
	}
	size := uint32(1) << len(branch)
	nonce := uint32(num(a["chain_merkle_nonce"]))
	if num(a["chain_merkle_size"]) != int(size) {
		return "wrong chain tree size"
	}
	// For a singleton merge-mining tree the only possible slot is zero.
	// The allowlisted profile names GetExpectedIndex but does not specify the
	// mapping for larger trees. Do not invent a verifier for those proofs.
	if size != 1 {
		return auxIndexUnknown
	}
	mr := reverse(hashbranch(hp, branch, 0, false, display))
	if len(mr) != 32 {
		return "invalid chain branch"
	}
	sig := cb.vin[0].script
	idx := bytes.Index(sig, mr)
	if idx < 0 || idx+40 > len(sig) {
		return "missing merge mining commitment"
	}
	magic := []byte{0xfa, 0xbe, 0x6d, 0x6d}
	j := bytes.Index(sig, magic)
	if j < 0 && idx > 20 || j >= 0 && (j+4 != idx || bytes.Count(sig, magic) != 1) {
		return "wrong merge mining marker"
	}
	if binary.LittleEndian.Uint32(sig[idx+32:]) != size || binary.LittleEndian.Uint32(sig[idx+36:]) != nonce {
		return "wrong committed size or nonce"
	}
	return ""
}
func signatureHash(t *tx, i int, script, amount []byte, mode byte) []byte {
	base := mode & 31
	var prevs, seqs, outs []byte
	for _, v := range t.vin {
		prevs = append(prevs, v.prev...)
		prevs = append(prevs, le32(v.vout)...)
		seqs = append(seqs, le32(v.seq)...)
	}
	for _, o := range t.vout {
		outs = append(outs, o.bytes...)
	}
	hp, hs, ho := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	if mode&128 == 0 {
		hp = sha2(prevs)
		if base != 2 && base != 3 {
			hs = sha2(seqs)
		}
	}
	if base != 2 && base != 3 {
		ho = sha2(outs)
	} else if base == 3 && i < len(t.vout) {
		ho = sha2(t.vout[i].bytes)
	}
	v := t.vin[i]
	return sha2(cat(le32(t.ver), hp, hs, v.prev, le32(v.vout), pref(script), amount, le32(v.seq), ho, le32(t.lock), le32(uint32(mode))))
}
func parseWitness(w [][]byte) (pol obj, script []byte, sigs, keys [][]byte, ok bool) {
	if len(w) == 2 && len(w[1]) == 33 {
		key := w[1]
		if _, e := pub(hx(key)); e != nil {
			return
		}
		return obj{"kind": "key", "pk": hx(key)}, cat([]byte{0x76, 0xa9, 20}, h160(key), []byte{0x88, 0xac}), w[:1], [][]byte{key}, true
	}
	if len(w) < 3 || len(w[0]) != 0 {
		return
	}
	s := w[len(w)-1]
	if len(s) < 3 || s[0] < 0x51 || s[0] > 0x5f || s[len(s)-1] != 0xae {
		return
	}
	k := int(s[0]) - 0x50
	n := int(s[len(s)-2]) - 0x50
	if n < k || n > 15 || len(s) != 3+n*34 || len(w) != k+2 {
		return
	}
	pks := []any{}
	for i := 0; i < n; i++ {
		off := 1 + i*34
		if s[off] != 33 {
			return
		}
		b := s[off+1 : off+34]
		pks = append(pks, hx(b))
		keys = append(keys, b)
	}
	pol = obj{"kind": "multisig", "m": k, "pks": pks}
	_, ws, e := Compile(pol)
	if e != nil || !bytes.Equal(ws, s) {
		return nil, nil, nil, nil, false
	}
	return pol, s, w[1 : len(w)-1], keys, true
}
func verifySpend(t *tx, i int, o output) (pol obj, all, ok bool) {
	pol, sc, sigs, keys, ok := parseWitness(t.vin[i].w)
	if !ok {
		return nil, false, false
	}
	all = true
	j := 0
	for _, s := range sigs {
		if len(s) < 9 || len(s) > 73 {
			return nil, false, false
		}
		der, mode := s[:len(s)-1], s[len(s)-1]
		if mode != 1 {
			all = false
		}
		sig, e := ecdsa.ParseDERSignature(der)
		if e != nil || int(der[1])+2 != len(der) {
			return nil, false, false
		}
		digest := signatureHash(t, i, sc, o.value, mode)
		found := false
		for j < len(keys) {
			pk, e := secp.ParsePubKey(keys[j])
			j++
			if e == nil && sig.Verify(digest, pk) {
				found = true
				break
			}
		}
		if !found {
			return nil, false, false
		}
	}
	return pol, all, true
}
