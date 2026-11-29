package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ripemd160"
)

const (
	ledgerBadScript = "CHAIN_SCRIPT_UNSUPPORTED"
	ledgerBadFrame  = "CHAIN_FRAME_INVALID"
)

func ledgerInt(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case int64:
		return x, true
	case int:
		return int64(x), true
	case uint32:
		return int64(x), true
	}
	return 0, false
}
func ledgerNumber(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }
func ledgerHex(bytes []byte) string    { return hex.EncodeToString(bytes) }
func ledgerBytes(v any) []byte {
	s, ok := v.(string)
	if !ok || strings.ToLower(s) != s {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
func ledgerHash160(raw []byte) []byte {
	h := sha256.Sum256(raw)
	r := ripemd160.New()
	r.Write(h[:])
	return r.Sum(nil)
}
func ledgerJoin(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func ledgerScriptNum(v int64) []byte {
	if v < 1 || v > 65535 {
		return nil
	}
	if v <= 16 {
		return []byte{0x50 + byte(v)}
	}
	var payload []byte
	for ; v > 0; v >>= 8 {
		payload = append(payload, byte(v))
	}
	if payload[len(payload)-1]&0x80 != 0 {
		payload = append(payload, 0)
	}
	return append([]byte{byte(len(payload))}, payload...)
}

// Compile policies only after their closed schema passes at wire Step 8.
func ledgerCompile(policy map[string]any) (spk, witness []byte, code string) {
	used := map[string]bool{}
	key := func(v any) ([]byte, string) {
		b := ledgerBytes(v)
		if !cryptoKeyValid("secp256k1", ledgerHex(b)) {
			return nil, "WIRE_KEY"
		}
		if used[string(b[1:])] {
			return nil, ledgerBadScript
		}
		used[string(b[1:])] = true
		return b, ""
	}
	multi := func(p map[string]any, minKeys, maxKeys int) ([]byte, string) {
		threshold, ok := ledgerInt(p["m"])
		keys, _ := p["pks"].([]any)
		if !ok || len(keys) < minKeys || len(keys) > maxKeys || threshold < 1 || threshold > int64(len(keys)) {
			return nil, ledgerBadScript
		}
		script := []byte{0x50 + byte(threshold)}
		var prev []byte
		for _, v := range keys {
			b, err := key(v)
			if err != "" {
				return nil, err
			}
			if prev != nil && bytes.Compare(prev, b) >= 0 {
				return nil, ledgerBadScript
			}
			prev = b
			script = append(script, 0x21)
			script = append(script, b...)
		}
		return append(script, 0x50+byte(len(keys)), 0xae), ""
	}
	clause := func(v any, allowMulti bool) ([]byte, string) {
		if p, ok := v.(map[string]any); ok && allowMulti {
			return multi(p, 2, 5)
		}
		b, err := key(v)
		if err != "" {
			return nil, err
		}
		return append(append([]byte{0x21}, b...), 0xac), ""
	}
	var w []byte
	switch policy["kind"] {
	case "key":
		b, err := key(policy["pk"])
		if err != "" {
			return nil, nil, err
		}
		return append([]byte{0, 20}, ledgerHash160(b)...), nil, ""
	case "multisig":
		var err string
		w, err = multi(policy, 1, 15)
		if err != "" {
			return nil, nil, err
		}
	case "branch":
		keys, _ := policy["keys"].(map[string]any)
		cond := func(a, b []byte) []byte { return ledgerJoin([]byte{0x63}, a, []byte{0x67}, b, []byte{0x68}) }
		switch policy["template"] {
		case "either_of_2", "both_of_2", "arbiter_or_both":
			either := policy["template"] == "either_of_2"
			arb := policy["template"] == "arbiter_or_both"
			// The only non-string JCS operands here contain ASCII field names,
			// unsigned integer m and ASCII hex-string pks, a JSON/JCS common subset.
			aBytes, _ := json.Marshal(keys["a"])
			bBytes, _ := json.Marshal(keys["b"])
			if bytes.Compare(aBytes, bBytes) >= 0 {
				return nil, nil, ledgerBadScript
			}
			a, err := clause(keys["a"], !arb)
			if err != "" {
				return nil, nil, err
			}
			b, err := clause(keys["b"], !arb)
			if err != "" {
				return nil, nil, err
			}
			_, singleA := keys["a"].(string)
			_, singleB := keys["b"].(string)
			if singleA && singleB {
				m := byte(0x52)
				if either {
					m = 0x51
				}
				w = ledgerJoin([]byte{m}, a[:len(a)-1], b[:len(b)-1], []byte{0x52, 0xae})
			} else if either {
				w = cond(a, b)
			} else {
				a[len(a)-1]++
				w = ledgerJoin(a, b)
			}
			if arb {
				c, err := clause(keys["arbiter"], true)
				if err != "" {
					return nil, nil, err
				}
				w = cond(w, c)
			}
		case "single_use_1_of_2":
			a, err := clause(keys["issuer"], false)
			if err != "" {
				return nil, nil, err
			}
			b, err := clause(keys["grantee"], false)
			if err != "" {
				return nil, nil, err
			}
			w = cond(a, b)
		case "guardian_slot_pending":
			a, err := clause(keys["disposer"], true)
			if err != "" {
				return nil, nil, err
			}
			b, err := clause(keys["challenger"], true)
			if err != "" {
				return nil, nil, err
			}
			g, err := clause(keys["guardian"], false)
			if err != "" {
				return nil, nil, err
			}
			delay, _ := ledgerInt(policy["delay_blocks"])
			num := ledgerScriptNum(delay)
			if num == nil {
				return nil, nil, ledgerBadScript
			}
			w = cond(a, cond(b, ledgerJoin(num, []byte{0xb2, 0x75}, g)))
		default:
			return nil, nil, ledgerBadScript
		}
	default:
		return nil, nil, ledgerBadScript
	}
	h := sha256.Sum256(w)
	return append([]byte{0, 32}, h[:]...), w, ""
}

func ledgerReadPush(script []byte) (data, rest []byte, ok bool) {
	if len(script) == 0 {
		return nil, nil, false
	}
	size, offset := int(script[0]), 1
	switch {
	case size <= 75:
	case size == 0x4c && len(script) >= 2:
		size = int(script[1])
		offset = 2
		if size < 76 {
			return nil, nil, false
		}
	case size == 0x4d && len(script) >= 3:
		size = int(binary.LittleEndian.Uint16(script[1:]))
		offset = 3
		if size < 256 || size > 520 {
			return nil, nil, false
		}
	default:
		return nil, nil, false
	}
	if size > len(script)-offset {
		return nil, nil, false
	}
	return script[offset : offset+size], script[offset+size:], true
}

func ledgerName(script []byte) (map[string]any, string) {
	if len(script) < 1 || script[0] < 0x51 || script[0] > 0x53 {
		return nil, ""
	}
	// Witness v1+ (including P2A and taproot) can share a name opcode.
	if len(script) >= 4 && script[1] >= 2 && script[1] <= 40 && len(script) == int(script[1])+2 {
		return nil, ""
	}
	op := script[0]
	script = script[1:]
	var fields []string
	var cleanup []byte
	result := map[string]any{}
	switch op {
	case 0x51:
		result["op"] = "NAME_NEW"
		fields = []string{"hash20"}
		cleanup = []byte{0x6d}
	case 0x52:
		result["op"] = "NAME_FIRSTUPDATE"
		fields = []string{"name", "rand", "value"}
		cleanup = []byte{0x6d, 0x6d}
	case 0x53:
		result["op"] = "NAME_UPDATE"
		fields = []string{"name", "value"}
		cleanup = []byte{0x6d, 0x75}
	}
	for _, f := range fields {
		v, rest, ok := ledgerReadPush(script)
		if !ok {
			return nil, ledgerBadScript
		}
		script = rest
		if f == "hash20" && len(v) != 20 {
			return nil, ledgerBadScript
		}
		if f == "hash20" || f == "rand" {
			result[f] = ledgerHex(v)
		} else {
			result[f] = string(v)
		}
	}
	if !bytes.HasPrefix(script, cleanup) {
		return nil, ledgerBadScript
	}
	script = script[len(cleanup):]
	if !((len(script) == 22 && script[0] == 0 && script[1] == 20) || (len(script) == 34 && script[0] == 0 && script[1] == 32)) {
		return nil, ledgerBadScript
	}
	result["trailing_script_pubkey"] = ledgerHex(script)
	return result, ""
}

func ledgerLocatorAllowed(action, loc byte) bool {
	if loc > 5 || action == 0 || action == 6 || action > 0x2f {
		return false
	}
	if loc == 2 {
		return action == 2
	}
	if loc == 0 {
		return true
	}
	switch action {
	case 0x0b, 0x0e, 0x10, 0x11:
		return false
	}
	return true
}

func ledgerFrame(script []byte, value int64, height *uint64) (map[string]any, string) {
	if len(script) == 0 || script[0] != 0x6a {
		return nil, ""
	}
	// Identify the actual first pushed bytes even when the length encoding
	// itself is malformed/nonminimal. Other application namespaces are inert.
	if len(script) < 2 {
		return nil, ""
	}
	offset := 2
	switch script[1] {
	case 0x4c:
		offset = 3
	case 0x4d:
		offset = 4
	case 0x4e:
		offset = 6
	}
	if len(script) < offset+4 || string(script[offset:offset+4]) != "SLNK" {
		return nil, ""
	}
	if value != 0 || len(script) < 9 || len(script) > 83 || script[1] != 5 || script[7] < 1 || script[7] > 75 || int(script[7]) != len(script)-8 {
		return nil, ledgerBadFrame
	}
	act := script[6]
	action := fmt.Sprintf("0x%02x", act)
	if act >= 0x15 && act <= 0x1f {
		return map[string]any{"action": action, "critical_scope": "forward_only"}, ""
	}
	if act == 0 || act == 6 || act > 0x2f || script[8] != 1 {
		return nil, ledgerBadFrame
	}
	special := act == 0x0b
	if (special && len(script) != 50) || (!special && len(script) != 42 && len(script) != 74) {
		return nil, ledgerBadFrame
	}
	locOffset := 41
	if special {
		locOffset += 8
	}
	loc := script[locOffset]
	if !ledgerLocatorAllowed(act, loc) || ((loc == 0) != (len(script) == locOffset+1)) {
		return nil, ledgerBadFrame
	}
	fields := map[string]any{"version": ledgerNumber(1), "action": action, "commitment": ledgerHex(script[9:41]), "loc_type": fmt.Sprintf("0x%02x", loc)}
	if loc != 0 {
		fields["pointer"] = ledgerHex(script[locOffset+1:])
	}
	if special {
		hc := binary.LittleEndian.Uint64(script[41:])
		if height != nil && hc > *height {
			return nil, ledgerBadFrame
		}
		fields["h_c"] = json.Number(strconv.FormatUint(hc, 10))
	}
	if act >= 0x20 {
		fields["advisory"] = true
	}
	return fields, ""
}

func runLedgerPrimitive(runner string, in map[string]any) (string, bool) {
	script := ledgerBytes(in["script_hex"])
	switch runner {
	case "script_parse":
		_, code := ledgerName(script)
		return coreResult(code)
	case "opreturn_decode":
		_, code := ledgerFrame(script, 0, nil)
		return coreResult(code)
	default:
		return "", false
	}
}
