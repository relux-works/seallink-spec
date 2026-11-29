// Package wire implements the SealLink deterministic wire validation pipeline
// (SPEC-01 §7, SL-WIRE-018): Steps 1-9b.
package wire

import (
	"encoding/json"
	"strings"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/schema"
)

// GlobalMaxBytes is the Step 1 pre-parse ceiling (SL-WIRE-001).
const GlobalMaxBytes = 1048576

// Options configure one wire verification.
type Options struct {
	// MaxBytesOverride replaces the Step 1 global ceiling when > 0 (runner input max_bytes).
	MaxBytesOverride int
	// Modules is the enabled module set; nil means {"core"} (CONFORMANCE.md §1.1).
	Modules map[string]bool
	// ExpectedType, when set, must equal the identified type (WIRE_TYPE).
	ExpectedType string
	// AllowedFido2Origins is the native-client allowlist (SPEC-01 §4.1 rule 3).
	AllowedFido2Origins []string
	// SkipSignatures disables the cryptographic part of the Step 9b WIRE_SIGNATURE pass
	// (structural checks still run). Used only by callers that verify signatures themselves.
	SkipSignatures bool
}

func (o *Options) enabled(m string) bool {
	if m == "core" {
		return true
	}
	if o == nil || o.Modules == nil {
		return false
	}
	return o.Modules[m]
}

// Result of a wire verification.
type Result struct {
	Obj     map[string]any
	Type    string
	Payload map[string]any // payload for signed envelopes, else Obj
	Code    string         // "" on success
}

// Digest returns the typed signing digest H_tag(payload.type, JCS(payload)).
func Digest(payload map[string]any) []byte {
	t, _ := payload["type"].(string)
	return hashes.Tagged(t, jcs.MustCanonical(payload))
}

// ObjectID returns SHA256(payload_bytes) (signed) or SHA256(document) (unsigned).
func ObjectID(obj map[string]any) []byte {
	if p, ok := obj["payload"].(map[string]any); ok {
		return hashes.SHA256(jcs.MustCanonical(p))
	}
	return hashes.SHA256(jcs.MustCanonical(obj))
}

// ContentAddr returns SHA256(signed_bytes) (whole document).
func ContentAddr(obj map[string]any) []byte { return hashes.SHA256(jcs.MustCanonical(obj)) }

// VerifyBytes runs Steps 1-9b over raw wire bytes.
func VerifyBytes(b []byte, opts *Options) Result {
	if opts == nil {
		opts = &Options{}
	}
	ceiling := GlobalMaxBytes
	if opts.MaxBytesOverride > 0 {
		ceiling = opts.MaxBytesOverride
	}
	// Step 1
	if len(b) > ceiling {
		return Result{Code: "WIRE_SIZE"}
	}
	// Steps 2-4c
	obj, code := jcs.ParseLexical(b)
	if code != "" {
		return Result{Code: code}
	}
	// Step 4d
	if !jcs.ScanStrings(obj, jcs.DefaultLFAllow) {
		return Result{Code: "WIRE_STRING"}
	}
	// Step 5
	c, err := jcs.Canonical(obj)
	if err != nil || string(c) != string(b) {
		return Result{Code: "WIRE_NOT_CANONICAL"}
	}
	return verifyParsed(obj, len(b), opts)
}

// VerifyObject runs the pipeline over an already-decoded object (runner `object` input):
// the object is serialized under JCS (numbers verbatim) and fed to VerifyBytes.
func VerifyObject(v any, opts *Options) Result {
	m, ok := v.(map[string]any)
	if !ok {
		return Result{Code: "WIRE_JSON"}
	}
	b, err := jcs.CanonicalLenient(m)
	if err != nil {
		return Result{Code: "WIRE_JSON"}
	}
	return VerifyBytes(b, opts)
}

// IdentifyType implements Step 6 type location.
func IdentifyType(obj map[string]any) (string, map[string]any, string) {
	if p, has := obj["payload"]; has {
		pm, ok := p.(map[string]any)
		if !ok {
			// SPEC-GAP: spec does not say how a non-object payload is classified; vectors expect WIRE_MEMBER.
			return "", nil, "WIRE_MEMBER"
		}
		t, ok := pm["type"].(string)
		if !ok {
			return "", nil, "WIRE_TYPE"
		}
		if _, reg := registry.Get().Types[t]; !reg {
			return "", nil, "WIRE_TYPE"
		}
		return t, pm, ""
	}
	t, ok := obj["type"].(string)
	if !ok {
		return "", nil, "WIRE_TYPE"
	}
	if _, reg := registry.Get().Types[t]; !reg {
		return "", nil, "WIRE_TYPE"
	}
	return t, obj, ""
}

func verifyParsed(obj map[string]any, size int, opts *Options) Result {
	// Step 6
	typ, payload, code := IdentifyType(obj)
	if code != "" {
		return Result{Obj: obj, Code: code}
	}
	if opts.ExpectedType != "" && typ != opts.ExpectedType {
		return Result{Obj: obj, Type: typ, Code: "WIRE_TYPE"}
	}
	ot := registry.Get().Types[typ]
	res := Result{Obj: obj, Type: typ, Payload: payload}
	// Step 7
	if size > ot.MaxBytes {
		res.Code = "WIRE_SIZE"
		return res
	}
	// Step 7b
	if m := ModuleOf(typ, payload); m != "core" && !opts.enabled(m) {
		res.Code = "ACTION_UNSUPPORTED"
		return res
	}
	// Step 8
	if c := Step8(obj, typ, payload); c != "" {
		res.Code = c
		return res
	}
	// Step 9a
	if !opts.enabled("webauthn-fido2") && HasFido2Construct(obj) {
		res.Code = "ACTION_UNSUPPORTED"
		return res
	}
	// Step 9b
	if c := Step9b(obj, typ, payload, opts); c != "" {
		res.Code = c
		return res
	}
	return res
}

// ModuleOf returns the conformance module owning the object type / sub-kind (Step 7b).
func ModuleOf(typ string, payload map[string]any) string {
	switch typ {
	case "seallink-session-open/1":
		return "bearer-sessions"
	case "seallink-migration/1":
		return "service-migration"
	case "seallink-statement/1":
		if k, _ := payload["statement_kind"].(string); k == "migration-accept" || k == "migration-fence" {
			return "service-migration"
		}
	case "seallink-assent/1":
		if t, _ := payload["target_type"].(string); t == "seallink-migration/1" {
			return "service-migration"
		}
	case "seallink-owner-command/1":
		if c, _ := payload["command"].(string); c == "approve-pii-disclosure" {
			return "federated-screening"
		}
	case "seallink-ticket/1", "seallink-tier2-name-history/1":
		return "artifact-notarization"
	}
	if ot, ok := registry.Get().Types[typ]; ok {
		return ot.Module
	}
	return "core"
}

// Step8 validates against the closed schema plus cross-field membership invariants.
func Step8(obj map[string]any, typ string, payload map[string]any) string {
	ot := registry.Get().Types[typ]
	s, err := schema.Get(ot.Schema)
	if err != nil {
		return "WIRE_MEMBER"
	}
	if s.Validate(obj) != nil {
		return "WIRE_MEMBER"
	}
	switch typ {
	case "seallink-receipt/1":
		if rc, ok := payload["refusal_code"].(string); ok && !registry.Get().IsRefusal(rc) {
			return "WIRE_MEMBER"
		}
	case "seallink-contract/1":
		seen := map[string]bool{}
		for _, p := range arr(payload["parties"]) {
			id, _ := p.(map[string]any)["party_id"].(string)
			if seen[id] {
				return "WIRE_MEMBER"
			}
			seen[id] = true
		}
	case "seallink-notary/1":
		if k, _ := payload["act_kind"].(string); k == "contract-ruling" {
			d, _ := payload["details"].(map[string]any)
			if d == nil || payload["target_sha256"] != d["contract_id"] {
				return "WIRE_MEMBER"
			}
		}
	case "seallink-journal-entry/1":
		// SPEC-GAP: not listed among SPEC-01 Step 8 cross-field invariants, but required by
		// vectors (d16-mut-raw-wire-journal-uncertain-settlement-released-nonzero-refuse):
		// an `uncertain` settlement retains the full reservation (SPEC-06 §2.2 item 4).
		if payload["kind"] == "settlement" {
			body, _ := payload["body"].(map[string]any)
			if body != nil && body["outcome"] == "uncertain" {
				for _, st := range arr(body["settlements"]) {
					sm, _ := st.(map[string]any)
					if r, _ := sm["released"].(string); r != "0" {
						return "WIRE_MEMBER"
					}
				}
			}
		}
	case "seallink-manifest/1":
		seen := map[string]bool{}
		for _, p := range arr(payload["providers"]) {
			pm, _ := p.(map[string]any)
			st, _ := pm["service_type"].(string)
			lb, _ := pm["label"].(string)
			k := st + "\x00" + lb
			if seen[k] {
				return "WIRE_MEMBER"
			}
			seen[k] = true
		}
	}
	return ""
}

// HasFido2Construct implements the Step 9a scan.
func HasFido2Construct(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			s, _ := e.(string)
			switch k {
			case "alg", "auth_alg":
				if s == "fido2-es256" || s == "fido2-eddsa" {
					return true
				}
			case "presence", "min_presence":
				if s == "up" || s == "uv" {
					return true
				}
			case "authenticator_data_hex", "client_data_hex":
				return true
			}
			if HasFido2Construct(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if HasFido2Construct(e) {
				return true
			}
		}
	}
	return false
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

// Int parses a json.Number/uint53 value.
func Int(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func pathStr(p []string) string { return strings.Join(p, ".") }
