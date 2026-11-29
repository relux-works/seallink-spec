package jcs

import (
	"bytes"
	"encoding/json"
	"math/big"
	"unicode/utf8"
)

// Refusal codes produced by the lexical layer (SPEC-01 §7 Steps 2-5).
const (
	WireJSON         = "WIRE_JSON"
	WireSize         = "WIRE_SIZE"
	WireDuplicate    = "WIRE_DUPLICATE"
	WireValue        = "WIRE_VALUE"
	WireNumber       = "WIRE_NUMBER"
	WireString       = "WIRE_STRING"
	WireNotCanonical = "WIRE_NOT_CANONICAL"
)

// MaxDepth is the container nesting bound (SL-WIRE-001).
const MaxDepth = 16

var maxUint53 = big.NewInt(9007199254740991)

// Parsed is the result of lexical parsing (Steps 2-4c). Strings may contain
// WTF-8 encoded lone surrogates; StringScan (Step 4d) rejects them.
type Parsed struct {
	Value map[string]any
	// flags discovered during parsing, applied with fixed precedence
	dup, hasNull, badNumber bool
}

type parser struct {
	b   []byte
	i   int
	res *Parsed
}

type syntaxErr struct{}

// ParseLexical runs Steps 2, 3, 4a, 4b, 4c and returns the parsed root object or the
// first refusal code in pipeline precedence.
func ParseLexical(b []byte) (map[string]any, string) {
	// Step 2: BOM, UTF-8, root/leading byte.
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return nil, WireJSON
	}
	if !utf8.Valid(b) {
		return nil, WireJSON
	}
	if len(b) == 0 || b[0] != '{' {
		return nil, WireJSON
	}
	// Step 2: lexical container depth pre-scan (iterative, string-aware).
	if lexicalDepth(b) > MaxDepth {
		return nil, WireSize
	}
	p := &parser{b: b, res: &Parsed{}}
	v, ok := p.parseDoc()
	if !ok {
		return nil, WireJSON
	}
	// Step 3
	if p.res.dup {
		return nil, WireDuplicate
	}
	// Step 4a (already enforced by pre-scan; kept for completeness)
	// Step 4b
	if p.res.hasNull {
		return nil, WireValue
	}
	// Step 4c
	if p.res.badNumber {
		return nil, WireNumber
	}
	return v, ""
}

func lexicalDepth(b []byte) int {
	depth, max := 0, 0
	inStr, esc := false, false
	for _, c := range b {
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > max {
				max = depth
			}
		case '}', ']':
			depth--
		}
	}
	return max
}

func (p *parser) parseDoc() (map[string]any, bool) {
	defer func() { recover() }()
	v, ok := p.parseValue()
	if !ok {
		return nil, false
	}
	if p.i != len(p.b) { // trailing bytes (incl. whitespace)
		return nil, false
	}
	m, isObj := v.(map[string]any)
	if !isObj {
		return nil, false
	}
	return m, true
}

func isWS(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func (p *parser) skipWS() {
	for p.i < len(p.b) && isWS(p.b[p.i]) {
		p.i++
	}
}

func (p *parser) parseValue() (any, bool) {
	if p.i >= len(p.b) {
		return nil, false
	}
	c := p.b[p.i]
	switch {
	case c == '{':
		return p.parseObject()
	case c == '[':
		return p.parseArray()
	case c == '"':
		s, ok := p.parseString()
		return s, ok
	case c == 't':
		return true, p.lit("true")
	case c == 'f':
		return false, p.lit("false")
	case c == 'n':
		if p.lit("null") {
			p.res.hasNull = true
			return nil, true
		}
		return nil, false
	case c == '-' || c == '+' || c == '.' || (c >= '0' && c <= '9'):
		start := p.i
		for p.i < len(p.b) {
			d := p.b[p.i]
			if (d >= '0' && d <= '9') || d == '.' || d == 'e' || d == 'E' || d == '+' || d == '-' {
				p.i++
				continue
			}
			break
		}
		tok := string(p.b[start:p.i])
		if !validUint53Token(tok) {
			p.res.badNumber = true
		}
		return json.Number(tok), true
	}
	return nil, false
}

// validUint53Token implements SL-WIRE-007 lexically (<= 16 digits checked before conversion).
func validUint53Token(tok string) bool {
	if !isCanonicalUint(tok) {
		return false
	}
	if len(tok) > 16 {
		return false
	}
	n, ok := new(big.Int).SetString(tok, 10)
	return ok && n.Cmp(maxUint53) <= 0
}

func (p *parser) lit(s string) bool {
	if bytes.HasPrefix(p.b[p.i:], []byte(s)) {
		p.i += len(s)
		return true
	}
	return false
}

func (p *parser) parseObject() (any, bool) {
	p.i++ // '{'
	m := map[string]any{}
	p.skipWS()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return m, true
	}
	for {
		p.skipWS()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, false
		}
		k, ok := p.parseString()
		if !ok {
			return nil, false
		}
		p.skipWS()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, false
		}
		p.i++
		p.skipWS()
		v, ok := p.parseValue()
		if !ok {
			return nil, false
		}
		if _, exists := m[k]; exists {
			p.res.dup = true
		} else {
			m[k] = v
		}
		p.skipWS()
		if p.i >= len(p.b) {
			return nil, false
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == '}' {
			p.i++
			return m, true
		}
		return nil, false
	}
}

func (p *parser) parseArray() (any, bool) {
	p.i++ // '['
	arr := []any{}
	p.skipWS()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return arr, true
	}
	for {
		p.skipWS()
		v, ok := p.parseValue()
		if !ok {
			return nil, false
		}
		arr = append(arr, v)
		p.skipWS()
		if p.i >= len(p.b) {
			return nil, false
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == ']' {
			p.i++
			return arr, true
		}
		return nil, false
	}
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (p *parser) hex4() (int, bool) {
	if p.i+4 > len(p.b) {
		return 0, false
	}
	v := 0
	for k := 0; k < 4; k++ {
		h := hexVal(p.b[p.i+k])
		if h < 0 {
			return 0, false
		}
		v = v<<4 | h
	}
	p.i += 4
	return v, true
}

// appendWTF8 encodes r (possibly a lone surrogate) as WTF-8.
func appendWTF8(out []byte, r int) []byte {
	if r >= 0xD800 && r <= 0xDFFF {
		return append(out, byte(0xE0|(r>>12)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
	}
	return utf8.AppendRune(out, rune(r))
}

func (p *parser) parseString() (string, bool) {
	p.i++ // opening quote
	var out []byte
	for {
		if p.i >= len(p.b) {
			return "", false
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), true
		case c < 0x20:
			// RFC 8259 §7: control characters MUST be escaped -> syntax error (Step 2).
			return "", false
		case c == '\\':
			p.i++
			if p.i >= len(p.b) {
				return "", false
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case '"':
				out = append(out, '"')
			case '\\':
				out = append(out, '\\')
			case '/':
				out = append(out, '/')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", false
				}
				if r >= 0xD800 && r <= 0xDBFF && p.i+1 < len(p.b) && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
					save := p.i
					p.i += 2
					r2, ok2 := p.hex4()
					if ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
						r = 0x10000 + ((r - 0xD800) << 10) + (r2 - 0xDC00)
					} else {
						p.i = save
					}
				}
				out = appendWTF8(out, r)
			default:
				return "", false
			}
		default:
			out = append(out, c)
			p.i++
		}
	}
}

// StringOK reports whether every code point of s is permitted (SL-WIRE-005)
// given whether LF is allowed at this path.
func StringOK(s string, allowLF bool) bool {
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && w == 1 {
			return false // lone surrogate (WTF-8) or invalid
		}
		i += w
		if r == '\n' {
			if !allowLF {
				return false
			}
			continue
		}
		if r < 0x20 || (r >= 0x7F && r <= 0x9F) {
			return false
		}
	}
	return true
}
