package seallink

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

const badScript = "CHAIN_SCRIPT_UNSUPPORTED"
const badFrame = "CHAIN_FRAME_INVALID"

func lMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func lList(v any) []any         { a, _ := v.([]any); return a }
func lStr(v any) string         { s, _ := v.(string); return s }
func lNum(v any) int64 {
	var n int64
	switch a := v.(type) {
	case json.Number:
		x, e := a.Int64()
		if e != nil {
			return -1
		}
		n = x
	case int:
		n = int64(a)
	case uint32:
		n = int64(a)
	case int64:
		n = a
	case float64:
		if a < 0 || a > 9007199254740991 || a != float64(int64(a)) {
			return -1
		}
		n = int64(a)
	default:
		return -1
	}
	if n < 0 || n > 9007199254740991 {
		return -1
	}
	return n
}
func lBytes(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || s != strings.ToLower(s) {
		return nil, false
	}
	b, e := hex.DecodeString(s)
	return b, e == nil
}
func lHex(v []byte) string { return hex.EncodeToString(v) }
func lHash160(v []byte) []byte {
	a := sha256.Sum256(v)
	h := ripemd160.New()
	h.Write(a[:])
	return h.Sum(nil)
}

var scriptField, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)

func lPubkey(pk []byte) bool {
	if len(pk) != 33 || (pk[0] != 2 && pk[0] != 3) {
		return false
	}
	x := new(big.Int).SetBytes(pk[1:])
	if x.Cmp(scriptField) >= 0 {
		return false
	}
	rhs := new(big.Int).Exp(x, big.NewInt(3), scriptField)
	rhs.Add(rhs, big.NewInt(7))
	rhs.Mod(rhs, scriptField)
	return new(big.Int).ModSqrt(rhs, scriptField) != nil
}
func v0Program(b []byte) bool {
	return (len(b) == 22 || len(b) == 34) && b[0] == 0 && int(b[1]) == len(b)-2
}
func witnessProgram(b []byte) bool {
	return len(b) >= 4 && len(b) <= 42 && (b[0] == 0 || b[0] >= 0x51 && b[0] <= 0x60) && int(b[1]) == len(b)-2
}

// readNamePush accepts every consensus PUSHDATA encoding without allocating
// according to its declared length. The strict bit is used only after authorship.
func readNamePush(b []byte) (v, rest []byte, strict, ok bool) {
	if len(b) == 0 {
		return
	}
	op := b[0]
	b = b[1:]
	var n uint64
	switch {
	case op <= 75:
		n = uint64(op)
	case op == 76 && len(b) >= 1:
		n = uint64(b[0])
		b = b[1:]
	case op == 77 && len(b) >= 2:
		n = uint64(binary.LittleEndian.Uint16(b))
		b = b[2:]
	case op == 78 && len(b) >= 4:
		n = uint64(binary.LittleEndian.Uint32(b))
		b = b[4:]
	default:
		return
	}
	if n > uint64(len(b)) {
		return
	}
	strict = op <= 75 || op == 76 && n >= 76 || op == 77 && n >= 256 && n <= 1023
	return b[:n], b[n:], strict, true
}

// parseConsensusName preserves arbitrary name/value bytes in Go strings. It
// separates observed consensus grammar from SealLink wallet construction policy.
func parseConsensusName(b []byte) (M, bool) {
	return parseNamePrefix(b, false)
}

func parseNamePrefix(b []byte, walletForm bool) (m M, strict bool) {
	if len(b) == 0 || witnessProgram(b) {
		return nil, false
	}
	op := b[0]
	b = b[1:]
	var keys []string
	var operation string
	var cleanup []byte
	switch op {
	case 0x51:
		operation = "NAME_NEW"
		keys = []string{"hash20"}
		cleanup = []byte{0x6d}
	case 0x52:
		operation = "NAME_FIRSTUPDATE"
		keys = []string{"name", "rand", "value"}
		cleanup = []byte{0x6d, 0x6d}
	case 0x53:
		operation = "NAME_UPDATE"
		keys = []string{"name", "value"}
		cleanup = []byte{0x6d, 0x75}
	default:
		return nil, false
	}
	m = M{"op": operation}
	strict = true
	for _, k := range keys {
		v, rest, minimal, ok := readNamePush(b)
		if !ok {
			return nil, false
		}
		b = rest
		strict = strict && minimal
		if k == "hash20" || k == "rand" {
			if k == "hash20" && len(v) != 20 {
				return nil, false
			}
			m[k] = lHex(v)
		} else {
			m[k] = string(v)
		}
	}
	n := 0
	for n < len(b) && (b[n] == 0x61 || b[n] == 0x6d || b[n] == 0x75) {
		n++
	}
	if n == 0 {
		return nil, false
	}
	m["trailing_script_pubkey"] = lHex(b[n:])
	return m, strict && (!walletForm || bytes.Equal(b[:n], cleanup)) && v0Program(b[n:])
}

// ParseNameScript checks the restricted form required for a SealLink-authored output.
func ParseNameScript(b []byte) (M, string) {
	m, strict := parseNamePrefix(b, true)
	if !strict {
		return nil, badScript
	}
	return m, ""
}

// DecodeFrame returns a nil frame for unrelated OP_RETURN namespaces.
func DecodeFrame(b []byte) (map[string]any, string) {
	if !bytes.HasPrefix(b, []byte{0x6a, 5, 'S', 'L', 'N', 'K'}) {
		// A malformed first push of the protocol magic is still an SLNK candidate.
		if len(b) > 1 && b[0] == 0x6a {
			start := 2
			switch b[1] {
			case 0x4c:
				start = 3
			case 0x4d:
				start = 4
			case 0x4e:
				start = 6
			}
			if len(b) >= start+4 && string(b[start:start+4]) == "SLNK" {
				return nil, badFrame
			}
		}
		return nil, ""
	}
	if len(b) < 9 || len(b) > 83 || int(b[7]) != len(b)-8 || b[7] < 1 || b[7] > 75 {
		return nil, badFrame
	}
	a := b[6]
	p := b[8:]
	m := map[string]any{"action": fmt.Sprintf("0x%02x", a)}
	if a >= 0x15 && a <= 0x1f {
		m["critical_scope"] = "forward_only"
		return m, ""
	}
	if a == 0 || a == 6 || a >= 0x30 || p[0] != 1 {
		return nil, badFrame
	}
	if len(p) < 34 {
		return nil, badFrame
	}
	m["version"] = 1
	m["commitment"] = lHex(p[1:33])
	loc := p[33]
	switch a {
	case 0x0b:
		if len(p) != 42 || p[41] != 0 {
			return nil, badFrame
		}
		loc = 0
		m["h_c"] = binary.LittleEndian.Uint64(p[33:41])
	case 0x0c:
		if len(p) != 70 || p[69] != 0 {
			return nil, badFrame
		}
		loc = 0
		m["reg_txid"] = lHex(p[33:65])
		m["reg_vout"] = binary.LittleEndian.Uint32(p[65:69])
	case 0x13:
		if len(p) != 74 || p[73] != 0 {
			return nil, badFrame
		}
		loc = 0
		m["b2_reg_txid"] = lHex(p[33:65])
		m["b2_reg_vout"] = binary.LittleEndian.Uint32(p[65:69])
		m["delay_blocks"] = binary.LittleEndian.Uint32(p[69:73])
	default:
		if loc > 5 || loc == 0 && len(p) != 34 || loc != 0 && len(p) != 66 {
			return nil, badFrame
		}
		if a < 0x20 && (loc == 2 && a != 2 || loc != 0 && (a == 14 || a == 16 || a == 17)) {
			return nil, badFrame
		}
		if loc != 0 {
			m["pointer"] = lHex(p[34:])
		}
		if a >= 0x20 {
			m["advisory"] = true
		}
	}
	m["loc_type"] = fmt.Sprintf("0x%02x", loc)
	return m, ""
}

// EncodeFrame emits the canonical direct-push script of a known v1 frame.
func EncodeFrame(frame M) ([]byte, string) {
	action := lStr(frame["action"])
	loc := lStr(frame["loc_type"])
	if len(action) != 4 || !strings.HasPrefix(action, "0x") || len(loc) != 4 || !strings.HasPrefix(loc, "0x") {
		return nil, badFrame
	}
	a, ok := lBytes(action[2:])
	if !ok || a[0] == 0 || a[0] > 0x14 || a[0] == 6 {
		return nil, badFrame
	}
	l, ok := lBytes(loc[2:])
	if !ok || l[0] > 5 {
		return nil, badFrame
	}
	digest, ok := lBytes(frame["commitment"])
	if !ok || len(digest) != 32 || lNum(frame["version"]) != 1 {
		return nil, badFrame
	}
	payload := append([]byte{1}, digest...)
	switch a[0] {
	case 0x0b:
		height, err := strconv.ParseUint(fmt.Sprint(frame["h_c"]), 10, 64)
		if err != nil {
			return nil, badFrame
		}
		payload = binary.LittleEndian.AppendUint64(payload, height)
	case 0x0c:
		txid, ok := lBytes(frame["reg_txid"])
		vout := lNum(frame["reg_vout"])
		if !ok || len(txid) != 32 || vout < 0 || vout > 0xffffffff {
			return nil, badFrame
		}
		payload = append(payload, txid...)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(vout))
	case 0x13:
		txid, ok := lBytes(frame["b2_reg_txid"])
		vout := lNum(frame["b2_reg_vout"])
		delay := lNum(frame["delay_blocks"])
		if !ok || len(txid) != 32 || vout < 0 || vout > 0xffffffff || delay < 0 || delay > 0xffffffff {
			return nil, badFrame
		}
		payload = append(payload, txid...)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(vout))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(delay))
	}
	payload = append(payload, l[0])
	if l[0] != 0 {
		pointer, ok := lBytes(frame["pointer"])
		if !ok || len(pointer) != 32 {
			return nil, badFrame
		}
		payload = append(payload, pointer...)
	}
	out := append([]byte{0x6a, 5, 'S', 'L', 'N', 'K', a[0], byte(len(payload))}, payload...)
	decoded, code := DecodeFrame(out)
	if code != "" || !lEqual(decoded, frame) {
		return nil, badFrame
	}
	return out, ""
}

func lScriptNum(n int64) []byte {
	if n < 1 || n > 65535 {
		return nil
	}
	if n <= 16 {
		return []byte{byte(0x50 + n)}
	}
	var b []byte
	for n > 0 {
		b = append(b, byte(n))
		n >>= 8
	}
	if b[len(b)-1]&0x80 != 0 {
		b = append(b, 0)
	}
	return append([]byte{byte(len(b))}, b...)
}

type policyCompiler struct {
	seen map[string]bool
	err  string
}

func (c *policyCompiler) key(v any) []byte {
	b, ok := lBytes(v)
	if !ok || !lPubkey(b) {
		if c.err == "" {
			c.err = "WIRE_KEY"
		}
		return nil
	}
	x := string(b[1:])
	if c.seen[x] {
		c.err = badScript
	}
	c.seen[x] = true
	return append([]byte{33}, b...)
}
func (c *policyCompiler) multi(p map[string]any, minKeys, maxKeys int, verify bool) []byte {
	keys := lList(p["pks"])
	m := lNum(p["m"])
	if len(keys) < minKeys || len(keys) > maxKeys || m < 1 || m > int64(len(keys)) {
		c.err = badScript
		return nil
	}
	out := lScriptNum(m)
	prev := ""
	for _, v := range keys {
		s := lStr(v)
		if s <= prev {
			c.err = badScript
		}
		prev = s
		out = append(out, c.key(v)...)
	}
	op := byte(0xae)
	if verify {
		op++
	}
	return append(out, byte(0x50+len(keys)), op)
}
func (c *policyCompiler) clause(v any, verify bool) []byte {
	if spec := lMap(v); spec != nil {
		if len(spec) != 2 {
			c.err = badScript
			return nil
		}
		return c.multi(spec, 2, 5, verify)
	}
	op := byte(0xac)
	if verify {
		op++
	}
	return append(c.key(v), op)
}
func scriptConcat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
func (c *policyCompiler) branch(p map[string]any) []byte {
	k := lMap(p["keys"])
	a, b := k["a"], k["b"]
	tmpl := lStr(p["template"])
	switch tmpl {
	case "either_of_2", "both_of_2", "arbiter_or_both":
		if spec := lMap(a); tmpl == "either_of_2" && lNum(spec["m"]) == 2 && len(lList(spec["pks"])) == 2 {
			c.err = badScript
			return nil
		}
		aa, _ := json.Marshal(a)

		bb, _ := json.Marshal(b)
		if bytes.Compare(aa, bb) >= 0 {
			c.err = badScript
			return nil
		}
		if tmpl == "arbiter_or_both" && len(k) != 3 || tmpl != "arbiter_or_both" && len(k) != 2 {
			c.err = badScript
			return nil
		}
		if tmpl == "arbiter_or_both" || lMap(a) == nil && lMap(b) == nil {
			t := byte(0x52)
			if tmpl == "either_of_2" {
				t = 0x51
			}
			ab := scriptConcat([]byte{t}, c.key(a), c.key(b), []byte{0x52, 0xae})
			if tmpl != "arbiter_or_both" {
				return ab
			}
			return scriptConcat([]byte{0x63}, ab, []byte{0x67}, c.clause(k["arbiter"], false), []byte{0x68})
		}
		if tmpl == "both_of_2" {
			return scriptConcat(c.clause(a, true), c.clause(b, false))
		}
		return scriptConcat([]byte{0x63}, c.clause(a, false), []byte{0x67}, c.clause(b, false), []byte{0x68})
	case "single_use_1_of_2":
		if len(k) != 2 {
			break
		}
		return scriptConcat([]byte{0x63}, c.key(k["issuer"]), []byte{0xac, 0x67}, c.key(k["grantee"]), []byte{0xac, 0x68})
	case "guardian_slot_pending":
		d := lScriptNum(lNum(p["delay_blocks"]))
		if len(d) == 0 || len(k) != 3 {
			break
		}
		return scriptConcat([]byte{0x63}, c.clause(k["disposer"], false), []byte{0x67, 0x63}, c.clause(k["challenger"], false), []byte{0x67}, d, []byte{0xb2, 0x75}, c.key(k["guardian"]), []byte{0xac, 0x68, 0x68})
	}
	c.err = badScript
	return nil
}
func CompilePolicy(p map[string]any) (spk, wscript []byte, refusal string) {
	c := policyCompiler{seen: map[string]bool{}}
	switch p["kind"] {
	case "key":
		if len(p) != 2 {
			return nil, nil, badScript
		}
		pk := c.key(p["pk"])
		if c.err != "" {
			return nil, nil, c.err
		}
		return append([]byte{0, 20}, lHash160(pk[1:])...), nil, ""
	case "multisig":
		if len(p) != 3 {
			return nil, nil, badScript
		}
		wscript = c.multi(p, 1, 15, false)
	case "branch":
		size := 3
		if p["template"] == "guardian_slot_pending" {
			size = 4
		}
		if len(p) != size {
			return nil, nil, badScript
		}
		wscript = c.branch(p)
		if c.err != "" {
			return nil, nil, badScript
		}
	default:
		return nil, nil, badScript
	}
	if c.err != "" {
		return nil, nil, c.err
	}
	d := sha256.Sum256(wscript)
	return append([]byte{0, 32}, d[:]...), wscript, ""
}
func lOut(tx map[string]any, v any) map[string]any {
	return lMap(lMap(tx["outputs"])[strconv.FormatInt(lNum(v), 10)])
}
