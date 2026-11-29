package jcs

// LFAllow decides whether LF is permitted at a path, given the root type
// (top-level "type" or "payload.type"). path is the list of member names /
// array indices (as "#") from the root.
type LFAllow func(rootType string, path []string) bool

// DefaultLFAllow implements the exact 4-path allowlist of SL-WIRE-005.
// "ClauseObject" is a pseudo root type used only when a caller validates a
// standalone disclosed ClauseObject against its schema.
func DefaultLFAllow(rootType string, path []string) bool {
	p := ""
	for i, s := range path {
		if i > 0 {
			p += "."
		}
		p += s
	}
	switch rootType {
	case "seallink-grant/1":
		return p == "payload.terms_text" || p == "terms_text"
	case "seallink-termination/1":
		return p == "payload.reason" || p == "reason"
	case "seallink-card/1":
		return p == "role"
	case "ClauseObject":
		return p == "text"
	}
	return false
}

// RootType returns the root `type` (unsigned) or `payload.type` (signed) string, or "".
func RootType(v map[string]any) string {
	if p, ok := v["payload"].(map[string]any); ok {
		if t, ok := p["type"].(string); ok {
			return t
		}
		return ""
	}
	if t, ok := v["type"].(string); ok {
		return t
	}
	return ""
}

// ScanStrings runs Step 4d over keys and values. It returns false on the first
// forbidden code point.
func ScanStrings(v map[string]any, allow LFAllow) bool {
	return ScanStringsTyped(v, RootType(v), allow)
}

// ScanStringsTyped is ScanStrings with an explicit root type.
func ScanStringsTyped(v any, rootType string, allow LFAllow) bool {
	var walk func(x any, path []string) bool
	walk = func(x any, path []string) bool {
		switch t := x.(type) {
		case map[string]any:
			for k, e := range t {
				if !StringOK(k, false) {
					return false
				}
				if !walk(e, append(append([]string{}, path...), k)) {
					return false
				}
			}
		case []any:
			for _, e := range t {
				if !walk(e, append(append([]string{}, path...), "#")) {
					return false
				}
			}
		case string:
			return StringOK(t, allow(rootType, path))
		}
		return true
	}
	return walk(v, nil)
}
