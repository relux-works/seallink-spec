// Package jcs implements Restricted RFC 8785 JCS (SPEC-01 §1).
//
// JSON value representation used across the whole implementation:
//   object  -> map[string]any
//   array   -> []any
//   string  -> string
//   integer -> json.Number (canonical decimal digits only)
//   bool    -> bool
// null is never produced by the strict wire parser.
package jcs

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf16"
)

// Canonical serializes v under RFC 8785 restricted to SealLink value forms.
// Strings are emitted literally; only '"', '\\' and LF ("\n") are escaped,
// other control characters are escaped with \u00XX so that the output stays
// valid JSON (the wire validator rejects them separately).
func Canonical(v any) ([]byte, error) {
	var sb strings.Builder
	if err := writeValue(&sb, v, false); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

// MustCanonical panics on error.
func MustCanonical(v any) []byte {
	b, err := Canonical(v)
	if err != nil {
		panic(err)
	}
	return b
}

// CanonicalLenient is Canonical but emits numeric tokens verbatim (even when not
// canonical uint53 forms) so the strict parser can classify them (runner `object` inputs).
func CanonicalLenient(v any) ([]byte, error) {
	var sb strings.Builder
	if err := writeValue(&sb, v, true); err != nil {
		return nil, err
	}
	return []byte(sb.String()), nil
}

func writeValue(sb *strings.Builder, v any, lenient bool) error {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		SortUTF16(keys)
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			writeString(sb, k)
			sb.WriteByte(':')
			if err := writeValue(sb, t[k], lenient); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	case []any:
		sb.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := writeValue(sb, e, lenient); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case string:
		writeString(sb, t)
	case bool:
		if t {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case json.Number:
		s := string(t)
		if !lenient && !isCanonicalUint(s) {
			return fmt.Errorf("jcs: non-canonical integer %q", s)
		}
		sb.WriteString(s)
	case int:
		sb.WriteString(fmt.Sprintf("%d", t))
	case int64:
		sb.WriteString(fmt.Sprintf("%d", t))
	case uint64:
		sb.WriteString(fmt.Sprintf("%d", t))
	case nil:
		sb.WriteString("null")
	default:
		return fmt.Errorf("jcs: unsupported value type %T", v)
	}
	return nil
}

func isCanonicalUint(s string) bool {
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func writeString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20:
			sb.WriteString(fmt.Sprintf(`\u%04x`, r))
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

// LessUTF16 compares two strings by UTF-16 code units (RFC 8785 §3.2.3).
func LessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// SortUTF16 sorts keys by UTF-16 code units.
func SortUTF16(keys []string) {
	sort.Slice(keys, func(i, j int) bool { return LessUTF16(keys[i], keys[j]) })
}
