package slcrypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// Optional module `webauthn-fido2` (SPEC-01 §4.1 "Optional Module
// webauthn-fido2 Normative Verification Rules" 1–4; registry
// crypto-algorithms.json `fido2-es256` / `fido2-eddsa`). Module gating
// (ACTION_UNSUPPORTED when disabled) and authoritative derivation of rp_id /
// presence / allowlist are the caller's responsibility; every failure here
// maps to WIRE_SIGNATURE.

// Fido2Params carries the authoritative verification context.
type Fido2Params struct {
	RpID           string   // from the (authoritative) policy
	Presence       string   // required presence: "up" or "uv"
	AllowedOrigins []string // explicit native allowlist (exact string match), empty by default
}

// Fido2Error reports which SPEC-01 §4.1 webauthn-fido2 rule failed.
type Fido2Error struct {
	Rule   string // e.g. "1.rp_id", "2.UP", "3.origin", "sig"
	Detail string
}

func (e *Fido2Error) Error() string {
	return "webauthn-fido2 rule " + e.Rule + ": " + e.Detail
}

func ferr(rule, format string, a ...any) error {
	return &Fido2Error{Rule: rule, Detail: fmt.Sprintf(format, a...)}
}

// authenticatorData flag bits (WebAuthn L2 §6.1).
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
	flagED = 0x80
)

// Size bounds from schemas/common.schema.json DeviceSignatureEntry
// (authenticator_data_hex 74..2048 hex chars, client_data_hex 4..4096 hex
// chars); enforced here too as defense in depth.
const (
	maxAuthDataBytes   = 1024
	minClientDataBytes = 2
	maxClientDataBytes = 2048
	authDataFixedLen   = 37
)

// rpIDPattern is the exact `RpIdStr` pattern of schemas/common.schema.json.
// Go RE2 `$` only matches at end of text, so no trailing-newline loophole.
var rpIDPattern = regexp.MustCompile(`^(localhost|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$`)

// ValidRpID reports whether s satisfies `RpIdStr` (schemas/common.schema.json;
// SPEC-01 §4.1 rule 1): "localhost" or a lowercase LDH multi-label DNS name of
// >= 2 labels, 3..253 characters, no '/', '_', port, or bare TLD.
func ValidRpID(s string) bool {
	if len(s) < 3 || len(s) > 253 || strings.ContainsRune(s, '\n') {
		return false
	}
	return rpIDPattern.MatchString(s)
}

// validDNSLabels reports whether s is a non-empty dot-separated sequence of
// lowercase LDH labels using the same per-label grammar as RpIdStr
// ([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?). Empty labels (leading, trailing or
// doubled dots) are rejected.
func validDNSLabels(s string) bool {
	if s == "" {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validPort accepts a canonical decimal port 1..65535 (no sign, no leading
// zero, 1..5 digits).
func validPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return false
	}
	v := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		v = v*10 + int(p[i]-'0')
	}
	return v >= 1 && v <= 65535
}

// ValidFido2Origin implements the SPEC-01 §4.1 rule 3 "Strict origin
// validation": origin MUST be a non-empty string that either
//
//	(a) exactly equals an entry of the explicitly configured native-client
//	    allowlist (e.g. "android:apk-key-hash:..."), or
//	(b) is a strict lowercase web origin "https://<ascii-host>[:<port>]" with
//	    no path, query, fragment, backslash or userinfo, port in 1..65535,
//	    and <ascii-host> == rp_id or <ascii-host> ends with "." + rp_id; for
//	    rp_id == "localhost", exactly "http://localhost[:port]" or
//	    "https://localhost[:port]".
//
// Interpretation choices (SPEC-GAPS-notes.md G-ORIGIN): the subdomain prefix
// of <ascii-host> must itself be lowercase LDH labels (no empty labels, no
// trailing dot); an explicit default port (":443") is accepted since the rule
// only requires 1..65535; ports with leading zeros are rejected; for
// rp_id == "localhost" the host must be exactly "localhost" (no
// "*.localhost").
func ValidFido2Origin(origin, rpID string, allowed []string) bool {
	if origin == "" {
		return false
	}
	for _, a := range allowed {
		if origin == a {
			return true
		}
	}
	if !ValidRpID(rpID) {
		return false
	}
	var rest string
	switch {
	case strings.HasPrefix(origin, "https://"):
		rest = origin[len("https://"):]
	case rpID == "localhost" && strings.HasPrefix(origin, "http://"):
		rest = origin[len("http://"):]
	default:
		return false // any other scheme, including "HTTPS://", "http://" for non-localhost, "javascript:"
	}
	if strings.ContainsAny(rest, "/?#\\@") {
		return false // path, query, fragment, backslash, userinfo
	}
	host, port, hasPort := strings.Cut(rest, ":")
	if hasPort && !validPort(port) {
		return false
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if rpID == "localhost" {
		return host == "localhost"
	}
	if host == rpID {
		return true
	}
	if !strings.HasSuffix(host, "."+rpID) {
		return false
	}
	return validDNSLabels(host[:len(host)-len(rpID)-1])
}

// checkAuthenticatorData enforces SPEC-01 §4.1 rule 2.
func checkAuthenticatorData(ad []byte, rpID, presence string) error {
	if len(ad) < authDataFixedLen {
		return ferr("2.length", "authenticator_data is %d bytes, need >= %d", len(ad), authDataFixedLen)
	}
	if len(ad) > maxAuthDataBytes {
		return ferr("2.length", "authenticator_data is %d bytes, max %d", len(ad), maxAuthDataBytes)
	}
	want := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], want[:]) {
		return ferr("2.rpIdHash", "authenticator_data[0:32] != SHA256(UTF8(rp_id))")
	}
	flags := ad[32]
	if flags&flagUP == 0 {
		return ferr("2.UP", "user presence flag not set (flags=0x%02x)", flags)
	}
	if presence == "uv" && flags&flagUV == 0 {
		return ferr("2.UV", "user verification required but UV flag not set (flags=0x%02x)", flags)
	}
	if flags&flagAT != 0 {
		return ferr("2.AT", "attested credential data flag set on assertion (flags=0x%02x)", flags)
	}
	// BE/BS (0x08/0x10), RFU bits (0x02/0x20) and signCount (ad[33:37]) are
	// not constrained by default (SPEC-01 §4.1: BS == 0 is an optional
	// verifier policy).
	if flags&flagED == 0 {
		if len(ad) != authDataFixedLen {
			return ferr("2.ED", "ED=0 but authenticator_data has %d trailing byte(s)", len(ad)-authDataFixedLen)
		}
		return nil
	}
	if err := CheckCBORMapWellFormed(ad[authDataFixedLen:]); err != nil {
		return ferr("2.ED", "ED=1 extension data: %v", err)
	}
	return nil
}

// checkClientData enforces SPEC-01 §4.1 rule 3.
func checkClientData(cd, digest32 []byte, rpID string, allowed []string) error {
	if len(cd) < minClientDataBytes || len(cd) > maxClientDataBytes {
		return ferr("3.length", "client_data_json is %d bytes, allowed %d..%d", len(cd), minClientDataBytes, maxClientDataBytes)
	}
	root, err := parseIJSONObject(cd)
	if err != nil {
		return ferr("3.ijson", "%v", err)
	}
	t := root.get("type")
	if t == nil || t.kind != jsonString || t.s != "webauthn.get" {
		return ferr("3.type", `clientData.type must be the string "webauthn.get"`)
	}
	ch := root.get("challenge")
	if ch == nil || ch.kind != jsonString || ch.s != base64.RawURLEncoding.EncodeToString(digest32) {
		return ferr("3.challenge", "clientData.challenge != base64url_nopad(digest)")
	}
	if co := root.get("crossOrigin"); co != nil && !(co.kind == jsonBool && !co.b) {
		return ferr("3.crossOrigin", "clientData.crossOrigin present and not false")
	}
	if root.get("topOrigin") != nil {
		return ferr("3.topOrigin", "clientData.topOrigin must not be present")
	}
	o := root.get("origin")
	if o == nil || o.kind != jsonString {
		return ferr("3.origin", "clientData.origin missing or not a string")
	}
	if !ValidFido2Origin(o.s, rpID, allowed) {
		return ferr("3.origin", "origin %q not allowed for rp_id %q", o.s, rpID)
	}
	// Other members (e.g. "tokenBinding", "other_keys_can_be_added_here") are
	// ignored, as WebAuthn L2 §5.8.1 requires (SPEC-GAPS-notes.md G-IJSON).
	return nil
}

// VerifyFido2 verifies one `fido2-es256` / `fido2-eddsa` DeviceSignatureEntry
// against the 32-byte typed signing digest (SPEC-01 §4.1 webauthn-fido2 rules
// 1–3, then the signature):
//
//	fido2-es256: strict low-S raw r||s P-256 ECDSA (pk 33B compressed) over
//	             e = SHA256(authenticator_data || SHA256(client_data_json))
//	fido2-eddsa: strict cofactorless Ed25519 (pk 32B) over the message
//	             authenticator_data || SHA256(client_data_json)
//
// It returns nil on success and a *Fido2Error naming the failed rule
// otherwise. Rules are checked in spec order (1, 2, 3, signature) so the
// reported rule is deterministic.
func VerifyFido2(alg string, pk, digest32, sig64, authData, clientDataJSON []byte, p Fido2Params) error {
	if alg != AlgFido2ES256 && alg != AlgFido2EdDSA {
		return ferr("alg", "unsupported algorithm %q", alg)
	}
	if p.Presence != "up" && p.Presence != "uv" {
		return ferr("presence", `required presence %q is not "up" or "uv"`, p.Presence)
	}
	if len(digest32) != 32 {
		return ferr("digest", "signing digest must be 32 bytes")
	}
	// Rule 1.
	if !ValidRpID(p.RpID) {
		return ferr("1.rp_id", "rp_id %q does not satisfy RpIdStr", p.RpID)
	}
	// Rule 2.
	if err := checkAuthenticatorData(authData, p.RpID, p.Presence); err != nil {
		return err
	}
	// Rule 3.
	if err := checkClientData(clientDataJSON, digest32, p.RpID, p.AllowedOrigins); err != nil {
		return err
	}
	// Signature (rule 4 normalization is the client's duty; the verifier
	// accepts only canonical low-S raw r||s).
	cdHash := sha256.Sum256(clientDataJSON)
	msg := make([]byte, 0, len(authData)+32)
	msg = append(msg, authData...)
	msg = append(msg, cdHash[:]...)
	switch alg {
	case AlgFido2ES256:
		if !ValidP256Compressed(pk) {
			return ferr("key", "invalid compressed P-256 public key")
		}
		e := sha256.Sum256(msg)
		if !VerifyP256LowS(pk, e[:], sig64) {
			return ferr("sig", "ES256 signature does not verify (or is not canonical low-S r||s)")
		}
	default:
		if !ValidEd25519Strict(pk) {
			return ferr("key", "invalid strict Ed25519 public key")
		}
		if !VerifyEd25519Strict(pk, msg, sig64) {
			return ferr("sig", "EdDSA signature does not verify")
		}
	}
	return nil
}
