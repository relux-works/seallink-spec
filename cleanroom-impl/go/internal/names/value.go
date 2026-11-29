// Package names implements SealLink name resolution (SPEC-03 §1, SPEC-02 §2-§3, §5.2).
package names

import (
	"encoding/json"
	"encoding/hex"
	"sort"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/schema"
)

// MaxValueBytes is the SealLink name value budget (SL-IDEN-001).
const MaxValueBytes = 520

var caseFoldAliases = map[string]bool{}

func init() {
	for _, a := range []string{"LINK", "LINk", "LINK", "LInK", "LInk", "LInK", "LiNK", "LiNk", "LiNK", "LinK", "Link", "LinK", "M", "NOSTR", "NOSTr", "NOStR", "NOStr", "NOsTR", "NOsTr", "NOstR", "NOstr", "NOſTR", "NOſTr", "NOſtR", "NOſtr", "NoSTR", "NoSTr", "NoStR", "NoStr", "NosTR", "NosTr", "NostR", "Nostr", "NoſTR", "NoſTr", "NoſtR", "Noſtr", "lINK", "lINk", "lINK", "lInK", "lInk", "lInK", "liNK", "liNk", "liNK", "linK", "linK", "nOSTR", "nOSTr", "nOStR", "nOStr", "nOsTR", "nOsTr", "nOstR", "nOstr", "nOſTR", "nOſTr", "nOſtR", "nOſtr", "noSTR", "noSTr", "noStR", "noStr", "nosTR", "nosTr", "nostR", "noſTR", "noſTr", "noſtR", "noſtr"} {
		caseFoldAliases[a] = true
	}
}

// ParseValue parses a 520-byte name value (SL-IDEN-001/002). Duplicate keys and case-fold
// aliases refuse WIRE_DUPLICATE; any other malformation refuses NAME_VALUE_INVALID.
func ParseValue(b []byte) (map[string]any, string) {
	if len(b) > MaxValueBytes {
		return nil, "NAME_VALUE_INVALID"
	}
	v, code := jcs.ParseLexical(b)
	if code == jcs.WireDuplicate {
		return nil, "WIRE_DUPLICATE"
	}
	if code != "" {
		return nil, "NAME_VALUE_INVALID"
	}
	for k := range v {
		if caseFoldAliases[k] {
			return nil, "WIRE_DUPLICATE"
		}
	}
	// Untyped objects have no LF exception.
	if !jcs.ScanStringsTyped(v, "", jcs.DefaultLFAllow) {
		return nil, "NAME_VALUE_INVALID"
	}
	if c, err := jcs.Canonical(v); err != nil || string(c) != string(b) {
		return nil, "NAME_VALUE_INVALID"
	}
	if !schema.Valid("schemas/name-value.schema.json", v) {
		return nil, "NAME_VALUE_INVALID"
	}
	return v, ""
}

// Roles are the four authority roles of link.
var Roles = []string{"grant", "cred", "notary", "release"}

// RolePin describes link.<role>.
type RolePin struct {
	Present bool
	Key     string // direct xonly key
	PinHash string // {"p": H}
	Bad     bool
}

// Role extracts link.<role> from a parsed value.
func Role(value map[string]any, role string) RolePin {
	link, _ := value["link"].(map[string]any)
	if link == nil {
		return RolePin{}
	}
	r, ok := link[role]
	if !ok {
		return RolePin{}
	}
	switch t := r.(type) {
	case string:
		return RolePin{Present: true, Key: t}
	case map[string]any:
		if p, ok := t["p"].(string); ok && len(t) == 1 {
			return RolePin{Present: true, PinHash: p}
		}
	}
	return RolePin{Present: true, Bad: true}
}

// PolicyHash returns SHA256(JCS(policy)) hex.
func PolicyHash(policy map[string]any) string {
	return hex.EncodeToString(hashes.SHA256(jcs.MustCanonical(policy)))
}

// SingleKeyPolicy returns {"m":1,"pks":[k]}.
func SingleKeyPolicy(k string) map[string]any {
	return map[string]any{"m": jsonNum(1), "pks": []any{k}}
}

// CanonHash returns the canonical role policy hash of a pin (direct keys are expanded).
func (r RolePin) CanonHash() string {
	if r.Key != "" {
		return PolicyHash(SingleKeyPolicy(r.Key))
	}
	return r.PinHash
}

// OwnerKeys returns 32-byte x-coordinates (hex) of every compressed key in a ScriptPolicy.
func OwnerKeys(policy any) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			if len(t) == 66 && (t[:2] == "02" || t[:2] == "03") {
				out = append(out, t[2:])
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if k == "kind" || k == "template" || k == "m" || k == "delay_blocks" {
					continue
				}
				walk(t[k])
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(policy)
	return out
}

func nostrKeys(value map[string]any) []string {
	switch t := value["nostr"].(type) {
	case string:
		return []string{t}
	case map[string]any:
		if n, ok := t["names"].(map[string]any); ok {
			if u, ok := n["_"].(string); ok {
				return []string{u}
			}
		}
	}
	return nil
}

// Disjoint enforces SL-IDEN-003 pairwise key disjointness over every observable key
// (owner policy, link roles direct keys or expanded role policies, nostr, extra disclosed keys)
// and distinct role policy hashes, plus dormant pin collisions. Returns "" or NAME_VALUE_INVALID.
func Disjoint(value map[string]any, ownerPolicy any, rolePolicies map[string]map[string]any, extra []string) string {
	seen := map[string]bool{}
	var known []string
	add := func(x string) bool {
		if seen[x] {
			return false
		}
		seen[x] = true
		known = append(known, x)
		return true
	}
	for _, k := range OwnerKeys(ownerPolicy) {
		if !add(k) {
			return "NAME_VALUE_INVALID"
		}
	}
	hashesSeen := map[string]bool{}
	var dormant []string
	for _, role := range Roles {
		rp := Role(value, role)
		if !rp.Present || rp.Bad {
			continue
		}
		h := rp.CanonHash()
		if hashesSeen[h] {
			return "NAME_VALUE_INVALID"
		}
		hashesSeen[h] = true
		if rp.Key != "" {
			if !add(rp.Key) {
				return "NAME_VALUE_INVALID"
			}
		} else if pol, ok := rolePolicies[role]; ok && PolicyHash(pol) == rp.PinHash {
			for _, pk := range arr(pol["pks"]) {
				s, _ := pk.(string)
				if !add(s) {
					return "NAME_VALUE_INVALID"
				}
			}
		} else {
			dormant = append(dormant, rp.PinHash)
		}
	}
	for _, k := range nostrKeys(value) {
		if !add(k) {
			return "NAME_VALUE_INVALID"
		}
	}
	for _, k := range extra {
		if !add(k) {
			return "NAME_VALUE_INVALID"
		}
	}
	for _, d := range dormant {
		for _, k := range known {
			if PolicyHash(SingleKeyPolicy(k)) == d {
				return "NAME_VALUE_INVALID"
			}
		}
	}
	return ""
}

func arr(v any) []any { a, _ := v.([]any); return a }

// JSONNum builds a json.Number.
func JSONNum(i int64) json.Number { return jsonNum(i) }

// SamePolicy compares two policies by canonical JCS bytes.
func SamePolicy(a, b any) bool { return samePolicy(a, b) }
