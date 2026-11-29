package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func wireSHA(p []byte) []byte { h := sha256.Sum256(p); return h[:] }
func wireTag(tag string, parts ...[]byte) []byte {
	t := wireSHA([]byte(tag))
	h := sha256.New()
	h.Write(t)
	h.Write(t)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}
func wireHex(v any) []byte {
	s, _ := v.(string)
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
func wirePayload(doc map[string]any) map[string]any {
	if p, ok := doc["payload"].(map[string]any); ok {
		return p
	}
	return doc
}
func wireQuote(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 32 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// wireJCS serializes JSON values in the subset used by SealLink and its vector runner.
// Wire limits are enforced on the receiver by wireParse before round-trip comparison.
func wireJCS(v any) []byte {
	var b bytes.Buffer
	var put func(any)
	put = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				return slices.Compare(utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))) < 0
			})
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				wireQuote(&b, k)
				b.WriteByte(':')
				put(x[k])
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, y := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				put(y)
			}
			b.WriteByte(']')
		case string:
			wireQuote(&b, x)
		case bool:
			b.WriteString(strconv.FormatBool(x))
		case nil:
			b.WriteString("null")
		case json.Number:
			b.WriteString(string(x))
		case int, int64, uint, uint64:
			uintText := fmt.Sprint(x)
			b.WriteString(uintText)
		default:
			panic(fmt.Sprintf("unsupported JCS value %T", v))
		}
	}
	put(v)
	return b.Bytes()
}

type wireParser struct {
	raw                                           []byte
	pos                                           int
	syntax, duplicate, null, badNumber, badString bool
}

func (p *wireParser) space() {
	for p.pos < len(p.raw) && strings.ContainsRune(" \n\r\t", rune(p.raw[p.pos])) {
		p.pos++
	}
}
func (p *wireParser) take(c byte) bool {
	if p.pos < len(p.raw) && p.raw[p.pos] == c {
		p.pos++
		return true
	}
	return false
}
func (p *wireParser) unit() (uint16, bool) {
	if p.pos+4 > len(p.raw) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(p.raw[p.pos:p.pos+4]), 16, 16)
	if err != nil {
		return 0, false
	}
	p.pos += 4
	return uint16(n), true
}
func (p *wireParser) str() string {
	var b strings.Builder
	for p.pos < len(p.raw) {
		c := p.raw[p.pos]
		p.pos++
		if c == '"' {
			return b.String()
		}
		if c < 32 {
			break
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if p.pos == len(p.raw) {
			break
		}
		c = p.raw[p.pos]
		p.pos++
		switch c {
		case '"', '/', '\\':
			b.WriteByte(c)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'r':
			b.WriteByte('\r')
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'u':
			u, ok := p.unit()
			if !ok {
				p.syntax = true
				return ""
			}
			if u >= 0xd800 && u <= 0xdfff {
				if u <= 0xdbff && bytes.HasPrefix(p.raw[p.pos:], []byte(`\u`)) {
					saved := p.pos
					p.pos += 2
					l, ok := p.unit()
					if ok && l >= 0xdc00 && l <= 0xdfff {
						b.WriteRune(utf16.DecodeRune(rune(u), rune(l)))
						continue
					}
					p.pos = saved
				}
				// Keep an unpaired surrogate distinct from every valid UTF-8 key for Step 3.
				p.badString = true
				b.Write([]byte{0xff, byte(u >> 8), byte(u)})
			} else {
				b.WriteRune(rune(u))
			}
		default:
			p.syntax = true
			return ""
		}
	}
	p.syntax = true
	return ""
}
func (p *wireParser) value() any {
	p.space()
	if p.pos >= len(p.raw) {
		p.syntax = true
		return nil
	}
	if p.take('{') {
		o := map[string]any{}
		p.space()
		if p.take('}') {
			return o
		}
		for !p.syntax {
			p.space()
			if !p.take('"') {
				break
			}
			k := p.str()
			p.space()
			if !p.take(':') {
				break
			}
			if _, exists := o[k]; exists {
				p.duplicate = true
			}
			o[k] = p.value()
			p.space()
			if p.take('}') {
				return o
			}
			if !p.take(',') {
				break
			}
		}
	} else if p.take('[') {
		a := []any{}
		p.space()
		if p.take(']') {
			return a
		}
		for !p.syntax {
			a = append(a, p.value())
			p.space()
			if p.take(']') {
				return a
			}
			if !p.take(',') {
				break
			}
		}
	} else if p.take('"') {
		return p.str()
	} else {
		for _, s := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(p.raw[p.pos:], []byte(s)) {
				p.pos += len(s)
				if s == "null" {
					p.null = true
					return nil
				}
				return s == "true"
			}
		}
		start := p.pos
		for p.pos < len(p.raw) && strings.ContainsRune("0123456789+-.Ee", rune(p.raw[p.pos])) {
			p.pos++
		}
		if start != p.pos && (p.raw[start] >= '0' && p.raw[start] <= '9' || p.raw[start] == '-' || p.raw[start] == '+' || p.raw[start] == '.') {
			token := string(p.raw[start:p.pos])
			valid := len(token) <= 16 && (len(token) == 1 || token[0] != '0')
			for i := range len(token) {
				if token[i] < '0' || token[i] > '9' {
					valid = false
					break
				}
			}
			if valid {
				n, err := strconv.ParseUint(token, 10, 64)
				valid = err == nil && n < 1<<53
			}
			p.badNumber = p.badNumber || !valid
			return json.Number(token)
		}
	}
	p.syntax = true
	return nil
}
func wireDepthOK(raw []byte) bool {
	d := 0
	quoted := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quoted {
			if c == '\\' {
				i++
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			d++
			if d > 16 {
				return false
			}
		case '}', ']':
			d--
		}
	}
	return true
}
func wireStringOK(s string, lf bool) bool {
	for _, r := range s {
		if r < 32 && !(lf && r == '\n') || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
func wireStrings(v any, path []string, typ string, clause bool) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if !wireStringOK(k, false) || !wireStrings(y, append(path, k), typ, clause) {
				return false
			}
		}
	case []any:
		for _, y := range x {
			if !wireStrings(y, append(path, "[]"), typ, clause) {
				return false
			}
		}
	case string:
		field := path
		if len(field) == 2 && field[0] == "payload" {
			field = field[1:]
		}
		lf := len(field) == 1 && ((typ == "seallink-grant/1" && field[0] == "terms_text") || (typ == "seallink-termination/1" && field[0] == "reason") || (typ == "seallink-card/1" && len(path) == 1 && field[0] == "role") || (clause && len(path) == 1 && field[0] == "text"))
		return wireStringOK(x, lf)
	}
	return true
}
func wireParse(raw []byte) (map[string]any, string) { return wireParseWithContext(raw, false) }
func wireParseWithContext(raw []byte, clause bool) (map[string]any, string) {
	if len(raw) > 1<<20 {
		return nil, "WIRE_SIZE"
	}
	if len(raw) < 2 || !utf8.Valid(raw) || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil, "WIRE_JSON"
	}
	if !wireDepthOK(raw) {
		return nil, "WIRE_SIZE"
	}
	p := wireParser{raw: raw}
	v := p.value()
	if p.syntax || p.pos != len(raw) {
		return nil, "WIRE_JSON"
	}
	if p.duplicate {
		return nil, "WIRE_DUPLICATE"
	}
	if p.null {
		return nil, "WIRE_VALUE"
	}
	if p.badNumber {
		return nil, "WIRE_NUMBER"
	}
	doc := v.(map[string]any)
	typ, _ := wirePayload(doc)["type"].(string)
	if p.badString || !wireStrings(doc, nil, typ, clause) {
		return nil, "WIRE_STRING"
	}
	if !bytes.Equal(raw, wireJCS(doc)) {
		return nil, "WIRE_NOT_CANONICAL"
	}
	return doc, ""
}
func wireTypeGate(doc map[string]any, n int, enabled map[string]bool) string {
	p := wirePayload(doc)
	typ, _ := p["type"].(string)
	reg := schemaTypeRecord(typ)
	if reg == nil {
		return "WIRE_TYPE"
	}
	limit, err := strconv.Atoi(fmt.Sprint(reg["max_bytes"]))
	if err != nil || n > limit {
		return "WIRE_SIZE"
	}
	mod, _ := reg["module"].(string)
	switch {
	case typ == "seallink-statement/1" && (p["statement_kind"] == "migration-accept" || p["statement_kind"] == "migration-fence"),
		typ == "seallink-assent/1" && p["target_type"] == "seallink-migration/1":
		mod = "service-migration"
	case typ == "seallink-owner-command/1" && p["command"] == "approve-pii-disclosure":
		mod = "federated-screening"
	}
	if mod != "" && mod != "core" && !enabled[mod] {
		return "ACTION_UNSUPPORTED"
	}
	return ""
}
