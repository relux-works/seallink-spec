package seallink

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"slices"
	"unicode/utf8"
)

// ValidCBORMap accepts a single RFC 8949 core deterministic map. Map keys
// must be sorted by their encoded bytes; equality also compares exact numeric values.
func ValidCBORMap(b []byte) bool {
	if len(b) == 0 || b[0]>>5 != 5 {
		return false
	}
	p := cborReader{b: b}
	_, ok := p.item(0, false)
	return ok && p.i == len(b)
}

type cborReader struct {
	b []byte
	i int
}

func cborField(dst []byte, kind byte, value []byte) []byte {
	dst = append(dst, kind)
	dst = binary.AppendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}
func (p *cborReader) header() (kind, ai byte, n uint64, ok bool) {
	if p.i >= len(p.b) {
		return
	}
	h := p.b[p.i]
	p.i++
	kind, ai = h>>5, h&31
	if ai < 24 {
		return kind, ai, uint64(ai), true
	}
	if ai > 27 {
		return
	}
	count := 1 << (ai - 24)
	if len(p.b)-p.i < count {
		return
	}
	for _, x := range p.b[p.i : p.i+count] {
		n = n<<8 | uint64(x)
	}
	p.i += count
	if kind == 7 {
		return kind, ai, n, ai != 24 || n >= 32
	}
	minArg := [4]uint64{24, 256, 65536, 1 << 32}
	return kind, ai, n, n >= minArg[ai-24]
}
func halfFloat(n uint16) float64 {
	sign := 1.0
	if n>>15 != 0 {
		sign = -1
	}
	exp := n >> 10 & 31
	frac := n & 1023
	if exp == 31 {
		if frac != 0 {
			return math.NaN()
		}
		return math.Inf(int(sign))
	}
	if exp == 0 {
		return math.Copysign(math.Ldexp(float64(frac), -24), sign)
	}
	return sign * math.Ldexp(float64(1024+frac), int(exp)-25)
}
func halfExact(f float64) bool {
	f = math.Abs(f)
	if f == 0 || math.IsInf(f, 1) {
		return true
	}
	if math.IsNaN(f) || f > 65504 {
		return false
	}
	_, e := math.Frexp(f)
	v := math.Ldexp(f, -max(e-11, -24))
	return v == math.Trunc(v)
}

// Integer and floating keys share the same representation iff numerically equal.
func cborNumber(v *big.Int) []byte {
	kind := byte('i')
	if v.Sign() < 0 {
		kind = 'n'
	}
	return cborField(nil, kind, v.Bytes())
}

func (p *cborReader) item(depth int, key bool) ([]byte, bool) {
	start := p.i
	kind, ai, n, ok := p.header()
	if !ok {
		return nil, false
	}
	// Every wrapper, including a bignum tag, contributes one level.
	var tags []byte
	var bignumTag uint64
	for kind == 6 {
		depth++
		if depth > wireDepth {
			return nil, false
		}
		if n == 2 || n == 3 {
			bignumTag = n
			kind, ai, n, ok = p.header()
			// RFC 8949 preferred bignums wrap a byte string and encode a
			// magnitude too large for major type 0 or 1, without leading zeroes.
			if !ok || kind != 2 || n < 9 || n > uint64(len(p.b)-p.i) || p.b[p.i] == 0 {
				return nil, false
			}
			break
		}
		if key {
			tags = binary.AppendUvarint(tags, n)
		}
		kind, ai, n, ok = p.header()
		if !ok {
			return nil, false
		}
	}
	var id []byte
	switch kind {
	case 0, 1:
		if key {
			z := new(big.Int).SetUint64(n)
			if kind == 1 {
				z.Not(z)
			}
			id = cborNumber(z)
		}
	case 2, 3:
		if n > uint64(len(p.b)-p.i) {
			return nil, false
		}
		s := p.b[p.i : p.i+int(n)]
		p.i += int(n)
		if kind == 3 && !utf8.Valid(s) {
			return nil, false
		}
		if key {
			if bignumTag == 0 {
				id = cborField(nil, kind, s)
			} else {
				z := new(big.Int).SetBytes(s)
				if bignumTag == 3 {
					z.Not(z)
				}
				id = cborNumber(z)
			}
		}
	case 4, 5:
		if depth >= wireDepth || n > uint64(len(p.b)-p.i) {
			return nil, false
		}
		var members []byte
		var pairs [][]byte
		var prev []byte
		seen := map[string]struct{}{}
		for j := uint64(0); j < n; j++ {
			offset := p.i
			sub, ok := p.item(depth+1, key || kind == 5)
			if !ok {
				return nil, false
			}
			if key && kind == 4 {
				members = cborField(members, 'e', sub)
			}
			if kind == 5 {
				raw := p.b[offset:p.i]
				if prev != nil && bytes.Compare(prev, raw) >= 0 {
					return nil, false
				}
				prev = raw
				if _, dup := seen[string(sub)]; dup {
					return nil, false
				}
				seen[string(sub)] = struct{}{}
				val, ok := p.item(depth+1, key)
				if !ok {
					return nil, false
				}
				if key {
					pair := cborField(nil, 'e', sub)
					pairs = append(pairs, cborField(pair, 'v', val))
				}
			}
		}
		if key {
			// Semantic map equality is order independent after numeric normalization.
			slices.SortFunc(pairs, bytes.Compare)
			for _, pair := range pairs {
				members = append(members, pair...)
			}
			id = cborField(nil, kind, members)
		}
	case 7:
		if ai >= 25 {
			var f float64
			switch ai {
			case 25:
				f = halfFloat(uint16(n))
				if math.IsNaN(f) && n != 0x7e00 {
					return nil, false
				}
			case 26:
				f = float64(math.Float32frombits(uint32(n)))
				if math.IsNaN(f) || halfExact(f) {
					return nil, false
				}
			case 27:
				f = math.Float64frombits(n)
				if math.IsNaN(f) || float64(float32(f)) == f {
					return nil, false
				}
			}
			if key {
				if !math.IsInf(f, 0) && !math.IsNaN(f) && math.Trunc(f) == f {
					z, _ := big.NewFloat(f).Int(nil)
					id = cborNumber(z)
				} else {
					id = cborField(nil, 'f', binary.BigEndian.AppendUint64(nil, math.Float64bits(f)))
				}
			}
		} else if key {
			id = cborField(nil, 7, []byte{byte(n)})
		}
	default:
		return nil, false
	}
	if key && len(tags) > 0 {
		id = append(cborField(nil, 't', tags), id...)
	}
	return id, p.i > start
}
