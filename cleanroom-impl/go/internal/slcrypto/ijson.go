package slcrypto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Strict RFC 8259 / RFC 7493 (I-JSON) parser for WebAuthn clientDataJSON
// (SPEC-01 §4.1 webauthn-fido2 rule 3).
//
// clientDataJSON is produced by browsers / platform clients and is NOT a
// SealLink canonical document, so the SealLink JCS rules (SL-WIRE-002..007)
// deliberately do NOT apply. Decisions (see SPEC-GAPS-notes.md G-IJSON):
//   - Input MUST be valid UTF-8 (no overlong forms, no encoded surrogates,
//     <= U+10FFFF) and MUST NOT start with a U+FEFF BOM.
//   - RFC 8259 insignificant whitespace (SP, HT, LF, CR) is accepted between
//     tokens and before/after the root value.
//   - The root value MUST be an object.
//   - Duplicate member names (compared after escape decoding) are rejected at
//     every depth.
//   - `NaN`, `Infinity`, `-Infinity` and any other non-RFC-8259 token are
//     rejected (they are not part of the grammar).
//   - Numbers: the full RFC 8259 grammar (sign, fraction, exponent) is
//     accepted and validated lexically but never converted; no member SealLink
//     reads is numeric.
//   - `null`, `true`, `false` are accepted as values (I-JSON allows them);
//     member-specific type rules are applied by the clientData checks.
//   - Strings: raw control characters U+0000..U+001F are rejected (RFC 8259
//     §7); escaped unpaired surrogates and Unicode noncharacters (raw or
//     escaped) are rejected (RFC 7493 §2.1 "MUST NOT").
//   - Container nesting depth is bounded by ijsonMaxDepth (root object = 1),
//     mirroring SL-WIRE-001's bound of 16.

const ijsonMaxDepth = 16

type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

// jsonValue is a minimal parsed JSON value. Object members preserve order.
type jsonValue struct {
	kind    jsonKind
	b       bool
	s       string // decoded string, or raw number token
	arr     []*jsonValue
	members []jsonMember
}

type jsonMember struct {
	name  string
	value *jsonValue
}

// get returns the member named name of an object value (nil if absent).
func (v *jsonValue) get(name string) *jsonValue {
	for i := range v.members {
		if v.members[i].name == name {
			return v.members[i].value
		}
	}
	return nil
}

type ijsonParser struct {
	in  []byte
	pos int
}

var errIJSONBOM = errors.New("i-json: UTF-8 BOM forbidden")

// parseIJSONObject parses b as exactly one strict I-JSON object.
func parseIJSONObject(b []byte) (*jsonValue, error) {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return nil, errIJSONBOM
	}
	if !utf8.Valid(b) {
		return nil, errors.New("i-json: invalid UTF-8")
	}
	p := &ijsonParser{in: b}
	p.ws()
	if p.pos >= len(p.in) || p.in[p.pos] != '{' {
		return nil, errors.New("i-json: root value is not an object")
	}
	v, err := p.value(1)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.pos != len(p.in) {
		return nil, fmt.Errorf("i-json: trailing bytes at offset %d", p.pos)
	}
	return v, nil
}

func (p *ijsonParser) ws() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *ijsonParser) errf(format string, a ...any) error {
	return fmt.Errorf("i-json: offset %d: %s", p.pos, fmt.Sprintf(format, a...))
}

// value parses one value; depth is the depth a container starting here would
// have.
func (p *ijsonParser) value(depth int) (*jsonValue, error) {
	if p.pos >= len(p.in) {
		return nil, p.errf("unexpected end of input")
	}
	switch c := p.in[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return &jsonValue{kind: jsonString, s: s}, nil
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	case c == 't':
		return p.literal("true", &jsonValue{kind: jsonBool, b: true})
	case c == 'f':
		return p.literal("false", &jsonValue{kind: jsonBool, b: false})
	case c == 'n':
		return p.literal("null", &jsonValue{kind: jsonNull})
	default:
		// Covers NaN, Infinity, single quotes, bare words, '+', etc.
		return nil, p.errf("invalid token starting with %q", c)
	}
}

func (p *ijsonParser) literal(lit string, v *jsonValue) (*jsonValue, error) {
	if !bytes.HasPrefix(p.in[p.pos:], []byte(lit)) {
		return nil, p.errf("invalid literal")
	}
	p.pos += len(lit)
	return v, nil
}

func (p *ijsonParser) object(depth int) (*jsonValue, error) {
	if depth > ijsonMaxDepth {
		return nil, p.errf("nesting depth exceeds %d", ijsonMaxDepth)
	}
	p.pos++ // '{'
	v := &jsonValue{kind: jsonObject}
	seen := map[string]struct{}{}
	p.ws()
	if p.pos < len(p.in) && p.in[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		p.ws()
		if p.pos >= len(p.in) || p.in[p.pos] != '"' {
			return nil, p.errf("expected member name")
		}
		name, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[name]; dup {
			return nil, p.errf("duplicate member name %q", name)
		}
		seen[name] = struct{}{}
		p.ws()
		if p.pos >= len(p.in) || p.in[p.pos] != ':' {
			return nil, p.errf("expected ':'")
		}
		p.pos++
		p.ws()
		mv, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		v.members = append(v.members, jsonMember{name: name, value: mv})
		p.ws()
		if p.pos >= len(p.in) {
			return nil, p.errf("unterminated object")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return v, nil
		default:
			return nil, p.errf("expected ',' or '}'")
		}
	}
}

func (p *ijsonParser) array(depth int) (*jsonValue, error) {
	if depth > ijsonMaxDepth {
		return nil, p.errf("nesting depth exceeds %d", ijsonMaxDepth)
	}
	p.pos++ // '['
	v := &jsonValue{kind: jsonArray}
	p.ws()
	if p.pos < len(p.in) && p.in[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		p.ws()
		ev, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		v.arr = append(v.arr, ev)
		p.ws()
		if p.pos >= len(p.in) {
			return nil, p.errf("unterminated array")
		}
		switch p.in[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return v, nil
		default:
			return nil, p.errf("expected ',' or ']'")
		}
	}
}

// number validates the RFC 8259 §6 grammar:
// -? (0 | [1-9][0-9]*) (\.[0-9]+)? ([eE][+-]?[0-9]+)?
func (p *ijsonParser) number() (*jsonValue, error) {
	start := p.pos
	digits := func() int {
		n := 0
		for p.pos < len(p.in) && p.in[p.pos] >= '0' && p.in[p.pos] <= '9' {
			p.pos++
			n++
		}
		return n
	}
	if p.in[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.in) {
		return nil, p.errf("truncated number")
	}
	if p.in[p.pos] == '0' {
		p.pos++
	} else if digits() == 0 {
		return nil, p.errf("invalid number") // e.g. "-Infinity", "-x"
	}
	if p.pos < len(p.in) && p.in[p.pos] == '.' {
		p.pos++
		if digits() == 0 {
			return nil, p.errf("invalid number fraction")
		}
	}
	if p.pos < len(p.in) && (p.in[p.pos] == 'e' || p.in[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.in) && (p.in[p.pos] == '+' || p.in[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return nil, p.errf("invalid number exponent")
		}
	}
	return &jsonValue{kind: jsonNumber, s: string(p.in[start:p.pos])}, nil
}

func isNoncharacter(r rune) bool {
	return (r >= 0xFDD0 && r <= 0xFDEF) || (r&0xFFFE) == 0xFFFE
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v rune
	for _, c := range b[:4] {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

// str parses a JSON string starting at '"' and returns its decoded value.
func (p *ijsonParser) str() (string, error) {
	p.pos++ // opening quote
	var sb strings.Builder
	for {
		if p.pos >= len(p.in) {
			return "", p.errf("unterminated string")
		}
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return sb.String(), nil
		case c < 0x20:
			return "", p.errf("raw control character U+%04X in string", c)
		case c == '\\':
			if p.pos+1 >= len(p.in) {
				return "", p.errf("truncated escape")
			}
			e := p.in[p.pos+1]
			p.pos += 2
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				r, ok := hex4(p.in[p.pos:])
				if !ok {
					return "", p.errf("invalid \\u escape")
				}
				p.pos += 4
				switch {
				case r >= 0xD800 && r <= 0xDBFF:
					// High surrogate: MUST be followed by an escaped low surrogate.
					if p.pos+6 > len(p.in) || p.in[p.pos] != '\\' || p.in[p.pos+1] != 'u' {
						return "", p.errf("unpaired high surrogate")
					}
					lo, ok := hex4(p.in[p.pos+2:])
					if !ok || lo < 0xDC00 || lo > 0xDFFF {
						return "", p.errf("unpaired high surrogate")
					}
					p.pos += 6
					r = 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00)
				case r >= 0xDC00 && r <= 0xDFFF:
					return "", p.errf("unpaired low surrogate")
				}
				if isNoncharacter(r) {
					return "", p.errf("noncharacter U+%04X", r)
				}
				sb.WriteRune(r)
			default:
				return "", p.errf("invalid escape \\%c", e)
			}
		case c < 0x80:
			sb.WriteByte(c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && size <= 1 {
				return "", p.errf("invalid UTF-8") // unreachable after utf8.Valid
			}
			if isNoncharacter(r) {
				return "", p.errf("noncharacter U+%04X", r)
			}
			sb.WriteRune(r)
			p.pos += size
		}
	}
}
