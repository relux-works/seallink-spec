package seallink

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const wireLimit = 1 << 20
const wireDepth = 16
const maxExact = 1<<53 - 1

var errWireString = errors.New("invalid wire string")

func noncharacter(r rune) bool {
	return r >= 0xfdd0 && r <= 0xfdef || r&0xffff >= 0xfffe
}

func utf16Compare(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// Canonical serializes JSON values with UTF-16 member ordering and exact integers.
// Parsing an incoming protocol document additionally checks the typed string rules.
func Canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	err := writeCanonical(&b, v, 0)
	return b.Bytes(), err
}
func writeCanonical(b *bytes.Buffer, v any, depth int) error {
	if depth > 128 {
		return errors.New("excessive encoder depth")
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		if !utf8.ValidString(x) {
			return errWireString
		}
		b.WriteByte('"')
		for _, r := range x {
			if noncharacter(r) {
				return errWireString
			}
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
	case json.Number:
		if !wireUint(string(x)) {
			return errors.New("invalid wire number")
		}
		b.WriteString(string(x))
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		s := fmt.Sprint(v)
		if !wireUint(s) {
			return errors.New("invalid wire integer")
		}
		b.WriteString(s)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, utf16Compare)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if e := writeCanonical(b, k, depth+1); e != nil {
				return e
			}
			b.WriteByte(':')
			if e := writeCanonical(b, x[k], depth+1); e != nil {
				return e
			}
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if e := writeCanonical(b, item, depth+1); e != nil {
				return e
			}
		}
		b.WriteByte(']')
	default:
		return fmt.Errorf("unsupported JSON type %T", v)
	}
	return nil
}

func wireUint(s string) bool {
	if len(s) == 0 || len(s) > 16 || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n <= maxExact
}

type jsonReader struct {
	b                                                 []byte
	i                                                 int
	ijson, duplicate, null, badNum, surrogate, clause bool
}

func (p *jsonReader) take(b byte) bool {
	if p.i < len(p.b) && p.b[p.i] == b {
		p.i++
		return true
	}
	return false
}
func (p *jsonReader) ws() {
	for p.i < len(p.b) && strings.IndexByte(" \t\r\n", p.b[p.i]) >= 0 {
		p.i++
	}
}
func (p *jsonReader) str() (string, bool) {
	if !p.take('"') {
		return "", false
	}
	var b strings.Builder
	for p.i < len(p.b) {
		ch := p.b[p.i]
		p.i++
		if ch == '"' {
			return b.String(), true
		}
		if ch < 0x20 {
			return "", false
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		if p.i >= len(p.b) {
			return "", false
		}
		esc := p.b[p.i]
		p.i++
		switch esc {
		case '"', '\\', '/':
			b.WriteByte(esc)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			cp, ok := p.hex4()
			if !ok {
				return "", false
			}
			if cp >= 0xd800 && cp <= 0xdbff && len(p.b)-p.i >= 6 && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
				mark := p.i
				p.i += 2
				low, good := p.hex4()
				if !good {
					return "", false
				}
				if low >= 0xdc00 && low <= 0xdfff {
					b.WriteRune(utf16.DecodeRune(cp, low))
					continue
				}
				p.i = mark
			}
			if utf16.IsSurrogate(cp) {
				// Preserve identity of malformed scalar keys until the duplicate-name pass.
				p.surrogate = true
				b.WriteByte(0xff)
				b.WriteByte(byte(cp >> 8))
				b.WriteByte(byte(cp))
				continue
			}
			b.WriteRune(cp)
		default:
			return "", false
		}
	}
	return "", false
}
func (p *jsonReader) hex4() (rune, bool) {
	if len(p.b)-p.i < 4 {
		return 0, false
	}
	n, e := strconv.ParseUint(string(p.b[p.i:p.i+4]), 16, 16)
	if e != nil {
		return 0, false
	}
	p.i += 4
	return rune(n), true
}
func (p *jsonReader) value(depth int) (any, string) {
	p.ws()
	if p.i >= len(p.b) {
		return nil, "WIRE_JSON"
	}
	c := p.b[p.i]
	if c == '{' || c == '[' {
		if depth > wireDepth {
			return nil, "WIRE_SIZE"
		}
		p.i++
		p.ws()
		if c == '{' {
			m := map[string]any{}
			if p.take('}') {
				return m, ""
			}
			for {
				k, ok := p.str()
				if !ok {
					return nil, "WIRE_JSON"
				}
				p.ws()
				if !p.take(':') {
					return nil, "WIRE_JSON"
				}
				v, r := p.value(depth + 1)
				if r != "" {
					return nil, r
				}
				if _, exists := m[k]; exists {
					p.duplicate = true
				}
				m[k] = v
				p.ws()
				if p.take('}') {
					return m, ""
				}
				if !p.take(',') {
					return nil, "WIRE_JSON"
				}
				p.ws()
			}
		}
		list := []any{}
		if p.take(']') {
			return list, ""
		}
		for {
			v, r := p.value(depth + 1)
			if r != "" {
				return nil, r
			}
			list = append(list, v)
			p.ws()
			if p.take(']') {
				return list, ""
			}
			if !p.take(',') {
				return nil, "WIRE_JSON"
			}
		}
	}
	if c == '"' {
		s, ok := p.str()
		if !ok {
			return nil, "WIRE_JSON"
		}
		return s, ""
	}
	start := p.i
	for p.i < len(p.b) && strings.IndexByte(" \t\r\n,]}", p.b[p.i]) < 0 {
		p.i++
	}
	raw := string(p.b[start:p.i])
	switch raw {
	case "true":
		return true, ""
	case "false":
		return false, ""
	case "null":
		p.null = true
		return nil, ""
	}
	if raw == "" {
		return nil, "WIRE_JSON"
	}
	for i := range len(raw) {
		if strings.IndexByte("0123456789eE.-+", raw[i]) < 0 {
			return nil, "WIRE_JSON"
		}
	}
	if strings.IndexByte("-+.0123456789", raw[0]) < 0 {
		return nil, "WIRE_JSON"
	}
	if p.ijson {
		if !json.Valid([]byte(raw)) {
			return nil, "WIRE_JSON"
		}
		if !validClientNumber(raw) {
			p.badNum = true
		}
	} else if !wireUint(raw) {
		p.badNum = true
	}
	return json.Number(raw), ""
}

// Client data can contain fractions. Integer-valued decimal and exponent forms
// obey the same safe range as ordinary I-JSON integers.
func validClientNumber(raw string) bool {
	if !strings.ContainsAny(raw, ".eE") {
		n, err := strconv.ParseInt(raw, 10, 64)
		return err == nil && n >= -maxExact && n <= maxExact
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return false
	}
	if f == 0 {
		significand, _, _ := strings.Cut(strings.ToLower(raw), "e")
		return !strings.ContainsAny(significand, "123456789")
	}
	// Every binary64 with magnitude at least 2^53 is integral.
	if math.Abs(f) != maxExact {
		return math.Abs(f) < maxExact
	}
	exact, ok := new(big.Rat).SetString(raw)
	return ok && exact.Abs(exact).Cmp(big.NewRat(maxExact, 1)) <= 0
}

func (p *jsonReader) parse() (map[string]any, string) {
	if !utf8.Valid(p.b) {
		return nil, "WIRE_JSON"
	}
	if p.ijson {
		p.ws()
	}
	if p.i >= len(p.b) || p.b[p.i] != '{' {
		return nil, "WIRE_JSON"
	}
	v, r := p.value(1)
	if r != "" {
		return nil, r
	}
	if p.ijson {
		p.ws()
	}
	if p.i != len(p.b) {
		return nil, "WIRE_JSON"
	}
	if p.duplicate {
		return nil, "WIRE_DUPLICATE"
	}
	if !p.ijson && p.null {
		return nil, "WIRE_VALUE"
	}
	if p.badNum {
		return nil, "WIRE_NUMBER"
	}
	root := v.(map[string]any)
	if p.surrogate || !validWireStrings(root, p.ijson, p.clause) {
		return nil, "WIRE_STRING"
	}
	return root, ""
}
func validWireStrings(m map[string]any, ijson, clause bool) bool {
	typ, _ := m["type"].(string)
	prefix := ""
	if raw, envelope := m["payload"]; envelope {
		p := Obj(raw)
		typ, _ = p["type"].(string)
		prefix = "payload/"
	}
	allowed := ""
	switch typ {
	case "seallink-grant/1":
		allowed = prefix + "terms_text"
	case "seallink-termination/1":
		allowed = prefix + "reason"
	case "seallink-card/1":
		if prefix == "" {
			allowed = "role"
		}
	}
	if clause {
		clauseShape := true
		for key := range m {
			if key != "title" && key != "machine_terms" && key != "text" {
				clauseShape = false
				break
			}
		}
		if clauseShape {
			allowed = "text"
		}
	}
	var scan func(any, string) bool
	good := func(s string, lf bool) bool {
		for _, c := range s {
			if noncharacter(c) || c >= 128 && c <= 159 || !ijson && (c == 127 || c < 32 && !(lf && c == '\n')) {
				return false
			}
		}
		return true
	}
	scan = func(v any, path string) bool {
		switch x := v.(type) {
		case string:
			return good(x, allowed != "" && path == allowed)
		case map[string]any:
			for k, c := range x {
				if !good(k, false) {
					return false
				}
				next := "!"
				if k != "" && !strings.Contains(k, "/") {
					if path == "" {
						next = k
					} else {
						next = path + "/" + k
					}
				}
				if !scan(c, next) {
					return false
				}
			}
		case []any:
			for _, c := range x {
				if !scan(c, "!") {
					return false
				}
			}
		}
		return true
	}
	return scan(m, "")
}
func ParseJCS(b []byte) (map[string]any, string) { return parseJCSKind(b, false) }

// ParseClauseJCS checks the standalone schema-typed ClauseObject, whose text
// member is the fourth permitted multiline path.
func ParseClauseJCS(root string, b []byte) (map[string]any, string) {
	m, r := parseJCSLimited(b, true, 65536)
	if r != "" {
		return nil, r
	}
	if r = ValidateSchema(root, "schemas/contract.schema.json#/$defs/ClauseObject", m); r != "" {
		return nil, r
	}
	terms := Obj(m["machine_terms"])
	if hi, has := terms["not_after_height"]; has && terms["not_before_height"] != nil && Int(hi) <= Int(terms["not_before_height"]) {
		return nil, "WIRE_INTEGER"
	}
	w, err := loadWire(root)
	if err != nil {
		return nil, "SCHEMA_UNAVAILABLE"
	}
	for _, raw := range Arr(terms["capabilities"]) {
		if !w.validCapability(Obj(raw)) {
			return nil, "WIRE_CONSTRAINT"
		}
	}
	return m, ""
}
func parseJCSKind(b []byte, clause bool) (map[string]any, string) {
	return parseJCSLimited(b, clause, wireLimit)
}

// Count containers outside strings before parsing, even for malformed JSON.
func exceedsWireDepth(b []byte) bool {
	depth, quoted, escaped := 0, false, false
	for _, c := range b {
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			depth++
			if depth > wireDepth {
				return true
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return false
}

func parseJCSLimited(b []byte, clause bool, limit int) (map[string]any, string) {
	if len(b) > limit {
		return nil, "WIRE_SIZE"
	}
	if !utf8.Valid(b) {
		return nil, "WIRE_JSON"
	}
	if exceedsWireDepth(b) {
		return nil, "WIRE_SIZE"
	}
	p := jsonReader{b: b, clause: clause}
	m, r := p.parse()
	if r != "" {
		return nil, r
	}
	out, e := Canonical(m)
	if e != nil || !bytes.Equal(out, b) {
		return nil, "WIRE_NOT_CANONICAL"
	}
	return m, ""
}
func ParseIJSON(b []byte) (map[string]any, error) {
	p := jsonReader{b: b, ijson: true}
	m, r := p.parse()
	if r != "" {
		return nil, errors.New(r)
	}
	return m, nil
}
