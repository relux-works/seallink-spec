// Package ledger implements the Namecoin binding and the binary commitments
// used by the SealLink ledger, from SPEC-02 and the artifact profile.
package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/ripemd160"
	"seallink.audit/go/internal/wire"
)

type obj = map[string]any

var scriptErr = errors.New("CHAIN_SCRIPT_UNSUPPORTED")
var keyErr = errors.New("WIRE_KEY")
var frameErr = errors.New("CHAIN_FRAME_INVALID")

func str(v any) string { s, _ := v.(string); return s }
func dict(v any) obj   { m, _ := v.(map[string]any); return m }
func arr(v any) []any  { a, _ := v.([]any); return a }
func num(v any) int {
	switch n := v.(type) {
	case json.Number:
		i, e := strconv.Atoi(n.String())
		if e == nil {
			return i
		}
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		if n <= 1<<53-1 {
			return int(n)
		}
	}
	return -1
}
func raw(v any) []byte {
	b, e := hex.DecodeString(str(v))
	if e != nil {
		return nil
	}
	return b
}
func hx(v []byte) string               { return hex.EncodeToString(v) }
func h(v []byte) []byte                { d := sha256.Sum256(v); return d[:] }
func h160(v []byte) []byte             { r := ripemd160.New(); r.Write(h(v)); return r.Sum(nil) }
func cat(v ...[]byte) []byte           { return bytes.Join(v, nil) }
func tag(t string, v ...[]byte) []byte { d := h([]byte(t)); return h(cat(d, d, cat(v...))) }
func eq(a, b any) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}
func scriptNum(d int) []byte {
	if d < 1 || d > 65535 {
		return nil
	}
	if d <= 16 {
		return []byte{byte(0x50 + d)}
	}
	var r []byte
	for d != 0 {
		r = append(r, byte(d))
		d >>= 8
	}
	if r[len(r)-1]&128 != 0 {
		r = append(r, 0)
	}
	return append([]byte{byte(len(r))}, r...)
}
func exact(m obj, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

var p, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

func pub(v any) ([]byte, error) {
	s := str(v)
	b := raw(v)
	if len(b) != 33 || strings.ToLower(s) != s || b[0] != 2 && b[0] != 3 {
		return nil, keyErr
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(p) >= 0 {
		return nil, keyErr
	}
	y := new(big.Int).Exp(x, big.NewInt(3), p)
	y.Add(y, big.NewInt(7))
	if new(big.Int).ModSqrt(y, p) == nil {
		return nil, keyErr
	}
	return b, nil
}

// Compile returns the trailing witness program and, for P2WSH, its witness script.
func Compile(policy obj) ([]byte, []byte, error) {
	seen := map[string]bool{}
	key := func(v any) ([]byte, error) {
		b, e := pub(v)
		if e != nil {
			return nil, e
		}
		id := string(b[1:])
		if seen[id] {
			return nil, scriptErr
		}
		seen[id] = true
		return b, nil
	}
	multi := func(m int, keys []any, min, max int, op byte) ([]byte, error) {
		if m < 1 || m > len(keys) || len(keys) < min || len(keys) > max {
			return nil, scriptErr
		}
		r := scriptNum(m)
		prev := ""
		for _, v := range keys {
			b, e := key(v)
			if e != nil {
				return nil, e
			}
			if str(v) <= prev {
				return nil, scriptErr
			}
			prev = str(v)
			r = append(r, 33)
			r = append(r, b...)
		}
		return append(r, byte(0x50+len(keys)), op), nil
	}
	clause := func(v any, allowMulti, verify bool) ([]byte, error) {
		op := byte(0xac)
		if verify {
			op++
		}
		if m := dict(v); m != nil {
			if !allowMulti || !exact(m, "m", "pks") {
				return nil, scriptErr
			}
			return multi(num(m["m"]), arr(m["pks"]), 2, 5, op+2)
		}
		b, e := key(v)
		if e != nil {
			return nil, e
		}
		return cat([]byte{33}, b, []byte{op}), nil
	}
	var w []byte
	var err error
	switch str(policy["kind"]) {
	case "key":
		if !exact(policy, "kind", "pk") {
			return nil, nil, scriptErr
		}
		b, e := key(policy["pk"])
		if e != nil {
			return nil, nil, e
		}
		return cat([]byte{0, 20}, h160(b)), nil, nil
	case "multisig":
		if !exact(policy, "kind", "m", "pks") {
			return nil, nil, scriptErr
		}
		w, err = multi(num(policy["m"]), arr(policy["pks"]), 1, 15, 0xae)
	case "branch":
		ks := dict(policy["keys"])
		t := str(policy["template"])
		if t == "guardian_slot_pending" {
			if !exact(policy, "kind", "template", "keys", "delay_blocks") {
				return nil, nil, scriptErr
			}
		} else if !exact(policy, "kind", "template", "keys") {
			return nil, nil, scriptErr
		}
		switch t {
		case "either_of_2", "both_of_2", "arbiter_or_both":
			if t == "arbiter_or_both" {
				if !exact(ks, "a", "b", "arbiter") {
					return nil, nil, scriptErr
				}
			} else if !exact(ks, "a", "b") {
				return nil, nil, scriptErr
			}
			a, b := ks["a"], ks["b"]
			aj, e1 := wire.Canonical(a)
			bj, e2 := wire.Canonical(b)
			if e1 != nil || e2 != nil || bytes.Compare(aj, bj) >= 0 {
				return nil, nil, scriptErr
			}
			if str(a) != "" && str(b) != "" {
				n := 2
				if t == "either_of_2" {
					n = 1
				}
				w, err = multi(n, []any{a, b}, 2, 2, 0xae)
				if err != nil {
					return nil, nil, err
				}
				if t == "arbiter_or_both" {
					c, e := clause(ks["arbiter"], true, false)
					if e != nil {
						return nil, nil, e
					}
					w = cat([]byte{0x63}, w, []byte{0x67}, c, []byte{0x68})
				}
			} else {
				if t == "arbiter_or_both" {
					return nil, nil, scriptErr
				}
				u, e := clause(a, true, t == "both_of_2")
				if e != nil {
					return nil, nil, e
				}
				v, e := clause(b, true, false)
				if e != nil {
					return nil, nil, e
				}
				if t == "both_of_2" {
					w = cat(u, v)
				} else {
					w = cat([]byte{0x63}, u, []byte{0x67}, v, []byte{0x68})
				}
			}
		case "single_use_1_of_2":
			if !exact(ks, "issuer", "grantee") {
				return nil, nil, scriptErr
			}
			u, e := clause(ks["issuer"], false, false)
			if e != nil {
				return nil, nil, e
			}
			v, e := clause(ks["grantee"], false, false)
			if e != nil {
				return nil, nil, e
			}
			w = cat([]byte{0x63}, u, []byte{0x67}, v, []byte{0x68})
		case "guardian_slot_pending":
			if !exact(ks, "disposer", "challenger", "guardian") {
				return nil, nil, scriptErr
			}
			u, e := clause(ks["disposer"], true, false)
			if e != nil {
				return nil, nil, e
			}
			v, e := clause(ks["challenger"], true, false)
			if e != nil {
				return nil, nil, e
			}
			g, e := clause(ks["guardian"], false, false)
			if e != nil {
				return nil, nil, e
			}
			d := scriptNum(num(policy["delay_blocks"]))
			if d == nil {
				return nil, nil, scriptErr
			}
			w = cat([]byte{0x63}, u, []byte{0x67, 0x63}, v, []byte{0x67}, d, []byte{0xb2, 0x75}, g, []byte{0x68, 0x68})
		default:
			return nil, nil, scriptErr
		}
	default:
		return nil, nil, scriptErr
	}
	if err != nil {
		return nil, nil, err
	}
	return cat([]byte{0, 32}, h(w)), w, nil
}

// ParseName returns nil for ordinary witness programs, which share the NAME_NEW opcode.
func ParseName(s []byte) (obj, error) {
	if len(s) >= 2 && (s[0] == 0 || s[0] >= 0x51 && s[0] <= 0x60) && int(s[1])+2 == len(s) && s[1] >= 2 && s[1] <= 40 {
		return nil, nil
	}
	if len(s) == 0 {
		return nil, scriptErr
	}
	op := s[0]
	s = s[1:]
	r := obj{}
	var fields []string
	var clean []byte
	switch op {
	case 0x51:
		r["op"] = "NAME_NEW"
		fields = []string{"hash20"}
		clean = []byte{0x6d}
	case 0x52:
		r["op"] = "NAME_FIRSTUPDATE"
		fields = []string{"name", "rand", "value"}
		clean = []byte{0x6d, 0x6d}
	case 0x53:
		r["op"] = "NAME_UPDATE"
		fields = []string{"name", "value"}
		clean = []byte{0x6d, 0x75}
	default:
		return nil, scriptErr
	}
	for _, k := range fields {
		if len(s) < 1 {
			return nil, scriptErr
		}
		n := int(s[0])
		s = s[1:]
		switch {
		case n <= 75:
		case n == 76 && len(s) >= 1:
			n = int(s[0])
			s = s[1:]
			if n < 76 {
				return nil, scriptErr
			}
		case n == 77 && len(s) >= 2:
			n = int(binary.LittleEndian.Uint16(s))
			s = s[2:]
			if n < 256 || n > 520 {
				return nil, scriptErr
			}
		default:
			return nil, scriptErr
		}
		if len(s) < n {
			return nil, scriptErr
		}
		v := s[:n]
		s = s[n:]
		if k == "hash20" && n != 20 {
			return nil, scriptErr
		}
		if k == "hash20" || k == "rand" {
			r[k] = hx(v)
		} else {
			r[k] = string(v)
		}
	}
	if !bytes.HasPrefix(s, clean) {
		return nil, scriptErr
	}
	s = s[len(clean):]
	if len(s) != 22 && len(s) != 34 || s[0] != 0 || int(s[1])+2 != len(s) {
		return nil, scriptErr
	}
	r["trailing_script_pubkey"] = hx(s)
	return r, nil
}

// Frame decodes one zero-value SLNK script. The transaction-level caller checks value and uniqueness.
func Frame(s []byte) (obj, error) {
	if len(s) >= 6 && bytes.Equal(s[:6], []byte{0x6a, 5, 'S', 'L', 'S', 'C'}) {
		return nil, nil
	}
	if len(s) < 9 || len(s) > 83 || !bytes.Equal(s[:6], []byte{0x6a, 5, 'S', 'L', 'N', 'K'}) || int(s[7])+8 != len(s) || s[7] < 1 || s[7] > 75 {
		return nil, frameErr
	}
	a := s[6]
	f := obj{"action": fmt.Sprintf("0x%02x", a)}
	if a >= 0x15 && a <= 0x1f {
		f["critical_scope"] = "forward_only"
		return f, nil
	}
	if a == 0 || a == 6 || a > 0x2f || s[8] != 1 {
		return nil, frameErr
	}
	if a >= 0x20 {
		f["advisory"] = true
	}
	if len(s) < 42 {
		return nil, frameErr
	}
	f["version"] = 1
	f["commitment"] = hx(s[9:41])
	loc := s[41]
	if a == 0x0b {
		if len(s) != 50 || s[49] != 0 {
			return nil, frameErr
		}
		loc = 0
		f["h_c"] = binary.LittleEndian.Uint64(s[41:49])
	} else {
		if loc > 5 || a <= 0x14 && loc == 2 && a != 2 || loc != 0 && (a == 0xe || a == 0x10 || a == 0x11) {
			return nil, frameErr
		}
		if loc == 0 && len(s) != 42 || loc != 0 && len(s) != 74 {
			return nil, frameErr
		}
		if loc != 0 {
			f["pointer"] = hx(s[42:])
		}
	}
	f["loc_type"] = fmt.Sprintf("0x%02x", loc)
	return f, nil
}
