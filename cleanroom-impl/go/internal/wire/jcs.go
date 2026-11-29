// Package wire validates restricted JCS and typed SealLink protocol objects.
package wire

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxWire = 1048576

func fail(code string) error { return errors.New(code) }

type obj = map[string]any

func m(v any) obj      { x, _ := v.(map[string]any); return x }
func a(v any) []any    { x, _ := v.([]any); return x }
func s(v any) string   { x, _ := v.(string); return x }
func num(v any) uint64 { n, _ := strconv.ParseUint(numberText(v), 10, 64); return n }
func numberText(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case int:
		return strconv.Itoa(x)
	case int8:
		return strconv.FormatInt(int64(x), 10)
	case int16:
		return strconv.FormatInt(int64(x), 10)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint:
		return strconv.FormatUint(uint64(x), 10)
	case uint8:
		return strconv.FormatUint(uint64(x), 10)
	case uint16:
		return strconv.FormatUint(uint64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case string:
		return x
	}
	return ""
}
func contains(v any, k string) bool {
	switch x := v.(type) {
	case []any:
		for _, z := range x {
			if t, ok := z.(string); ok && t == k {
				return true
			}
		}
	case []string:
		for _, t := range x {
			if t == k {
				return true
			}
		}
	}
	return false
}
func payload(v obj) obj {
	if p := m(v["payload"]); p != nil {
		return p
	}
	return v
}
func digestHex(b []byte) string { return hex.EncodeToString(b) }
func unhex(v any) []byte {
	b, e := hex.DecodeString(s(v))
	if e != nil {
		return nil
	}
	return b
}

type parser struct {
	b                         []byte
	i, limit                  int
	dup, invalidNum, unpaired bool
	general                   bool
}

func (p *parser) ws() {
	for p.i < len(p.b) && strings.IndexByte(" \t\n\r", p.b[p.i]) >= 0 {
		p.i++
	}
}
func (p *parser) ch(c byte) bool {
	if p.i < len(p.b) && p.b[p.i] == c {
		p.i++
		return true
	}
	return false
}
func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var n rune
	for _, c := range b[:4] {
		n *= 16
		switch {
		case c >= '0' && c <= '9':
			n += rune(c - '0')
		case c >= 'a' && c <= 'f':
			n += rune(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			n += rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return n, true
}
func (p *parser) str() (string, error) {
	if !p.ch('"') {
		return "", fail("WIRE_JSON")
	}
	var w strings.Builder
	for p.i < len(p.b) {
		c := p.b[p.i]
		p.i++
		switch c {
		case '"':
			return w.String(), nil
		case '\\':
			if p.i >= len(p.b) {
				return "", fail("WIRE_JSON")
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				w.WriteByte(e)
			case 'b':
				w.WriteByte(8)
			case 'f':
				w.WriteByte(12)
			case 'n':
				w.WriteByte(10)
			case 'r':
				w.WriteByte(13)
			case 't':
				w.WriteByte(9)
			case 'u':
				r, ok := hex4(p.b[p.i:])
				if !ok {
					return "", fail("WIRE_JSON")
				}
				p.i += 4
				if utf16.IsSurrogate(r) {
					if r <= 0xdbff && bytes.HasPrefix(p.b[p.i:], []byte("\\u")) {
						if low, ok := hex4(p.b[p.i+2:]); ok && low >= 0xdc00 && low <= 0xdfff {
							r = utf16.DecodeRune(r, low)
							p.i += 6
						}
					}
					if utf16.IsSurrogate(r) {
						p.unpaired = true
						w.WriteByte(byte(0xe0 | r>>12))
						w.WriteByte(byte(0x80 | (r>>6)&63))
						w.WriteByte(byte(0x80 | r&63))
						continue
					}
				}
				w.WriteRune(r)
			default:
				return "", fail("WIRE_JSON")
			}
		default:
			if c < 32 {
				return "", fail("WIRE_JSON")
			}
			w.WriteByte(c)
		}
	}
	return "", fail("WIRE_JSON")
}
func validUint(t string) bool {
	if len(t) == 0 || len(t) > 16 || (len(t) > 1 && t[0] == '0') {
		return false
	}
	for i := range t {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return len(t) < 16 || t <= "9007199254740991"
}
func (p *parser) value(depth int) (any, error) {
	p.ws()
	if p.i >= len(p.b) {
		return nil, fail("WIRE_JSON")
	}
	c := p.b[p.i]
	if (c == '{' || c == '[') && depth > p.limit {
		return nil, fail("WIRE_SIZE")
	}
	switch c {
	case '{':
		p.i++
		v := obj{}
		p.ws()
		if p.ch('}') {
			return v, nil
		}
		for {
			p.ws()
			k, e := p.str()
			if e != nil {
				return nil, e
			}
			p.ws()
			if !p.ch(':') {
				return nil, fail("WIRE_JSON")
			}
			q, e := p.value(depth + 1)
			if e != nil {
				return nil, e
			}
			if _, ok := v[k]; ok {
				p.dup = true
			}
			v[k] = q
			p.ws()
			if p.ch('}') {
				return v, nil
			}
			if !p.ch(',') {
				return nil, fail("WIRE_JSON")
			}
		}
	case '[':
		p.i++
		v := []any{}
		p.ws()
		if p.ch(']') {
			return v, nil
		}
		for {
			q, e := p.value(depth + 1)
			if e != nil {
				return nil, e
			}
			v = append(v, q)
			p.ws()
			if p.ch(']') {
				return v, nil
			}
			if !p.ch(',') {
				return nil, fail("WIRE_JSON")
			}
		}
	case '"':
		return p.str()
	case 'n', 't', 'f':
		var word string
		var v any
		switch c {
		case 'n':
			word = "null"
		case 't':
			word = "true"
			v = true
		case 'f':
			word = "false"
			v = false
		}
		if !bytes.HasPrefix(p.b[p.i:], []byte(word)) {
			return nil, fail("WIRE_JSON")
		}
		p.i += len(word)
		return v, nil
	default:
		if strings.IndexByte("+-0123456789.", c) < 0 {
			return nil, fail("WIRE_JSON")
		}
		start := p.i
		for p.i < len(p.b) && strings.IndexByte("+-0123456789.eE", p.b[p.i]) >= 0 {
			p.i++
		}
		t := string(p.b[start:p.i])
		if p.general {
			if !json.Valid([]byte(t)) {
				return nil, fail("WIRE_JSON")
			}
		} else if !validUint(t) {
			p.invalidNum = true
		}
		return json.Number(t), nil
	}
}
func less16(l, r string) bool {
	x, y := utf16.Encode([]rune(l)), utf16.Encode([]rune(r))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}
func forbidden(t string, lf bool) bool {
	if !utf8.ValidString(t) {
		return true
	}
	for _, r := range t {
		if (r < 32 && !(lf && r == 10)) || (r >= 127 && r <= 159) {
			return true
		}
	}
	return false
}
func canonical(v any, clause bool) ([]byte, error) {
	var buf bytes.Buffer
	typ := s(payload(m(v))["type"])
	var depthBad, nullBad, numBad, strBad bool
	lf := func(path []string) bool {
		if len(path) == 1 && clause {
			return path[0] == "text"
		}
		if len(path) == 2 && path[0] == "payload" {
			path = path[1:]
		} else if len(path) != 1 {
			return false
		}
		return (typ == "seallink-grant/1" && path[0] == "terms_text") || (typ == "seallink-termination/1" && path[0] == "reason") || (typ == "seallink-card/1" && path[0] == "role" && m(m(v)["payload"]) == nil)
	}
	quote := func(t string, okLF bool) {
		if forbidden(t, okLF) {
			strBad = true
		}
		buf.WriteByte('"')
		for _, r := range t {
			switch r {
			case '\\', '"':
				buf.WriteByte('\\')
				buf.WriteRune(r)
			case '\n':
				buf.WriteString("\\n")
			default:
				buf.WriteRune(r)
			}
		}
		buf.WriteByte('"')
	}
	var write func(any, []string)
	write = func(z any, path []string) {
		switch x := z.(type) {
		case obj:
			if len(path) >= 16 {
				depthBad = true
				return
			}
			buf.WriteByte('{')
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return less16(keys[i], keys[j]) })
			for i, k := range keys {
				if i > 0 {
					buf.WriteByte(',')
				}
				quote(k, false)
				buf.WriteByte(':')
				write(x[k], append(path, k))
			}
			buf.WriteByte('}')
		case []any:
			if len(path) >= 16 {
				depthBad = true
				return
			}
			buf.WriteByte('[')
			for i, y := range x {
				if i > 0 {
					buf.WriteByte(',')
				}
				write(y, append(path, "[]"))
			}
			buf.WriteByte(']')
		case string:
			quote(x, lf(path))
		case bool:
			buf.WriteString(strconv.FormatBool(x))
		case json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			t := numberText(x)
			if !validUint(t) {
				numBad = true
			}
			buf.WriteString(t)
		case nil:
			nullBad = true
		default:
			numBad = true
		}
	}
	write(v, nil)
	switch {
	case depthBad:
		return nil, fail("WIRE_SIZE")
	case nullBad:
		return nil, fail("WIRE_VALUE")
	case numBad:
		return nil, fail("WIRE_NUMBER")
	case strBad:
		return nil, fail("WIRE_STRING")
	}
	return buf.Bytes(), nil
}

// Canonical serializes a restricted JCS value. It never performs Unicode normalization.
func Canonical(v any) ([]byte, error) { return canonical(v, false) }

// ClauseBytes serializes a standalone, schema-identified ClauseObject (including its LF exception).
func ClauseBytes(v any) ([]byte, error) { return canonical(v, true) }
func parseWire(raw []byte) (obj, error) {
	if len(raw) > maxWire {
		return nil, fail("WIRE_SIZE")
	}
	if !utf8.Valid(raw) || len(raw) == 0 || raw[0] != '{' {
		return nil, fail("WIRE_JSON")
	}
	// Test lexical nesting before recursive construction, ignoring quoted brackets.
	level := 0
	quoted, escape := false, false
	for _, c := range raw {
		if quoted {
			if escape {
				escape = false
			} else if c == '\\' {
				escape = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			level++
			if level > 16 {
				return nil, fail("WIRE_SIZE")
			}
		case '}', ']':
			level--
		}
	}
	p := parser{b: raw, limit: 16}
	v, e := p.value(1)
	if e != nil {
		return nil, e
	}
	if p.i != len(raw) {
		return nil, fail("WIRE_JSON")
	}
	if p.dup {
		return nil, fail("WIRE_DUPLICATE")
	}
	out, e := Canonical(v)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(raw, out) {
		return nil, fail("WIRE_NOT_CANONICAL")
	}
	return m(v), nil
}
