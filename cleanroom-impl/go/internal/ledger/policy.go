package ledger

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strconv"

	"seallink-cleanroom/internal/jcs"
)

// ScriptPolicy templates (SPEC-02 §3.1).
const (
	TemplateEitherOf2     = "either_of_2"
	TemplateBothOf2       = "both_of_2"
	TemplateArbiterOrBoth = "arbiter_or_both"
	TemplateSingleUse     = "single_use_1_of_2"
	TemplateGuardianSlot  = "guardian_slot_pending"
)

// KeySpec is a parsed BranchKeySpec: a single compressed key (M == 0) or a
// compact m-of-n multisig object.
type KeySpec struct {
	PK  []byte   // single key (33 bytes) when M == 0
	M   int      // threshold for the object form
	PKs [][]byte // object form keys (ascending)
}

// IsSingle reports whether the spec is a single key.
func (k *KeySpec) IsSingle() bool { return k.M == 0 }

// canonicalJCS returns canonical_JCS(spec) (SPEC-01 §1).
func (k *KeySpec) canonicalJCS() []byte {
	var v any
	if k.IsSingle() {
		v = hex.EncodeToString(k.PK)
	} else {
		pks := make([]any, len(k.PKs))
		for i, p := range k.PKs {
			pks[i] = hex.EncodeToString(p)
		}
		v = map[string]any{"m": json.Number(strconv.Itoa(k.M)), "pks": pks}
	}
	b, err := jcs.Canonical(v)
	if err != nil {
		// Unreachable: hex strings and canonical integers only.
		panic(err)
	}
	return b
}

func (k *KeySpec) clause(verify bool) []byte {
	var out []byte
	if k.IsSingle() {
		out = append(out, PushData(k.PK)...)
		if verify {
			return append(out, OP_CHECKSIGVERIFY)
		}
		return append(out, OP_CHECKSIG)
	}
	out = append(out, ScriptNum(int64(k.M))...)
	for _, p := range k.PKs {
		out = append(out, PushData(p)...)
	}
	out = append(out, ScriptNum(int64(len(k.PKs)))...)
	if verify {
		return append(out, OP_CHECKMULTISIGVERIFY)
	}
	return append(out, OP_CHECKMULTISIG)
}

func (k *KeySpec) keys() [][]byte {
	if k.IsSingle() {
		return [][]byte{k.PK}
	}
	return k.PKs
}

// Policy is a parsed, semantically validated ScriptPolicy.
type Policy struct {
	Kind     string // key | multisig | branch
	Template string // branch only
	PK       []byte // key
	M        int    // multisig
	PKs      [][]byte
	Keys     map[string]*KeySpec // branch roles
	Delay    int64               // guardian_slot_pending delay_blocks
}

// AllKeys returns every compressed key in the policy.
func (p *Policy) AllKeys() [][]byte {
	switch p.Kind {
	case "key":
		return [][]byte{p.PK}
	case "multisig":
		return p.PKs
	}
	var out [][]byte
	for _, role := range branchRoles[p.Template] {
		out = append(out, p.Keys[role].keys()...)
	}
	return out
}

var branchRoles = map[string][]string{
	TemplateEitherOf2:     {"a", "b"},
	TemplateBothOf2:       {"a", "b"},
	TemplateArbiterOrBoth: {"a", "b", "arbiter"},
	TemplateSingleUse:     {"issuer", "grantee"},
	TemplateGuardianSlot:  {"disposer", "challenger", "guardian"},
}

// roles that MUST be single keys (others accept BranchKeySpec).
var singleOnlyRoles = map[string]map[string]bool{
	TemplateArbiterOrBoth: {"a": true, "b": true},
	TemplateSingleUse:     {"issuer": true, "grantee": true},
	TemplateGuardianSlot:  {"guardian": true},
}

// IsOwnerTemplate reports whether a parsed policy is an OwnerScriptPolicy
// (key, multisig, either_of_2, both_of_2, arbiter_or_both).
func (p *Policy) IsOwnerTemplate() bool {
	if p.Kind != "branch" {
		return true
	}
	return p.Template == TemplateEitherOf2 || p.Template == TemplateBothOf2 || p.Template == TemplateArbiterOrBoth
}

var (
	secpP, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)
	bigSeven = big.NewInt(7)
)

// IsValidCompressedPubkey reports whether b is a SEC1 compressed secp256k1
// point (02/03 prefix, x < p, x^3 + 7 a quadratic residue mod p).
func IsValidCompressedPubkey(b []byte) bool {
	if len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return false
	}
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(secpP) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(x, x)
	y2.Mul(y2, x)
	y2.Add(y2, bigSeven)
	y2.Mod(y2, secpP)
	return big.Jacobi(y2, secpP) == 1
}

// parseKeyHex decodes a CompressedPubkey66 string (^0[23][0-9a-f]{64}$).
func parseKeyHex(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok || len(s) != 66 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// collectKeyValues walks every key position of a (possibly malformed)
// policy leniently, for the WIRE_KEY pass.
func collectKeyValues(policy map[string]any) []any {
	var out []any
	addSpec := func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if arr, ok := t["pks"].([]any); ok {
				out = append(out, arr...)
			}
		default:
			out = append(out, v)
		}
	}
	if pk, ok := policy["pk"]; ok {
		out = append(out, pk)
	}
	if arr, ok := policy["pks"].([]any); ok {
		out = append(out, arr...)
	}
	if keys, ok := policy["keys"].(map[string]any); ok {
		for _, v := range keys {
			addSpec(v)
		}
	}
	return out
}

// ValidatePolicyKeys is the SPEC-01 §7 Step 9b item 3 WIRE_KEY pass for one
// ScriptPolicy: every compressed secp256k1 key must be a valid curve point.
func ValidatePolicyKeys(policy map[string]any) error {
	for _, v := range collectKeyValues(policy) {
		b, ok := parseKeyHex(v)
		if !ok || !IsValidCompressedPubkey(b) {
			return ErrWireKey
		}
	}
	return nil
}

// ValidatePolicySemantics runs the WIRE_KEY pass (invalid curve points ->
// WIRE_KEY) followed by the CHAIN_SCRIPT_UNSUPPORTED pass (SPEC-02 §3.1,
// SPEC-01 §7 Step 9b item 6).
func ValidatePolicySemantics(policy map[string]any) error {
	if err := ValidatePolicyKeys(policy); err != nil {
		return err
	}
	_, err := ParsePolicy(policy)
	return err
}

// ValidateOwnerPolicySemantics additionally restricts the template set to
// OwnerScriptPolicy (CHAIN_SCRIPT_UNSUPPORTED otherwise).
func ValidateOwnerPolicySemantics(policy map[string]any) error {
	if err := ValidatePolicyKeys(policy); err != nil {
		return err
	}
	p, err := ParsePolicy(policy)
	if err != nil {
		return err
	}
	if !p.IsOwnerTemplate() {
		return ErrScriptUnsupported
	}
	return nil
}

func intOf(v any) (int64, bool) {
	switch t := v.(type) {
	case json.Number:
		s := string(t)
		if s == "" || len(s) > 16 {
			return 0, false
		}
		if s != "0" && s[0] == '0' {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	case int:
		return int64(t), true
	case int64:
		return t, true
	case float64:
		if t != float64(int64(t)) {
			return 0, false
		}
		return int64(t), true
	}
	return 0, false
}

func onlyMembers(m map[string]any, allowed ...string) bool {
	if len(m) != len(allowed) {
		return false
	}
	for _, k := range allowed {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

// parseSortedKeys parses a pks array, requiring strictly ascending
// lowercase hex order (which also excludes duplicates).
func parseSortedKeys(v any) ([][]byte, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([][]byte, 0, len(arr))
	prev := ""
	for i, e := range arr {
		b, ok := parseKeyHex(e)
		if !ok {
			return nil, false
		}
		s := e.(string)
		if i > 0 && !(prev < s) {
			return nil, false
		}
		prev = s
		out = append(out, b)
	}
	return out, true
}

func parseKeySpec(v any, singleOnly bool) (*KeySpec, bool) {
	switch t := v.(type) {
	case string:
		b, ok := parseKeyHex(t)
		if !ok {
			return nil, false
		}
		return &KeySpec{PK: b}, true
	case map[string]any:
		if singleOnly || !onlyMembers(t, "m", "pks") {
			return nil, false
		}
		m, ok := intOf(t["m"])
		if !ok {
			return nil, false
		}
		pks, ok := parseSortedKeys(t["pks"])
		if !ok {
			return nil, false
		}
		n := int64(len(pks))
		// 2 <= n <= 5, 1 <= m <= n (1-of-1 object form forbidden).
		if n < 2 || n > 5 || m < 1 || m > n {
			return nil, false
		}
		return &KeySpec{M: int(m), PKs: pks}, true
	}
	return nil, false
}

// ParsePolicy parses and semantically validates a ScriptPolicy JSON object
// (CHAIN_SCRIPT_UNSUPPORTED on any template/ordering/threshold/x-coordinate
// violation or unknown template). It does NOT check curve validity (use
// ValidatePolicySemantics for the full WIRE_KEY -> CHAIN_SCRIPT_UNSUPPORTED
// sequence).
func ParsePolicy(policy map[string]any) (*Policy, error) {
	kind, _ := policy["kind"].(string)
	p := &Policy{Kind: kind}
	switch kind {
	case "key":
		if !onlyMembers(policy, "kind", "pk") {
			return nil, ErrScriptUnsupported
		}
		b, ok := parseKeyHex(policy["pk"])
		if !ok {
			return nil, ErrScriptUnsupported
		}
		p.PK = b
	case "multisig":
		if !onlyMembers(policy, "kind", "m", "pks") {
			return nil, ErrScriptUnsupported
		}
		m, ok := intOf(policy["m"])
		if !ok {
			return nil, ErrScriptUnsupported
		}
		pks, ok := parseSortedKeys(policy["pks"])
		if !ok {
			return nil, ErrScriptUnsupported
		}
		n := int64(len(pks))
		if n < 1 || n > 15 || m < 1 || m > n {
			return nil, ErrScriptUnsupported
		}
		p.M, p.PKs = int(m), pks
	case "branch":
		tmpl, _ := policy["template"].(string)
		roles, ok := branchRoles[tmpl]
		if !ok {
			return nil, ErrScriptUnsupported
		}
		p.Template = tmpl
		if tmpl == TemplateGuardianSlot {
			if !onlyMembers(policy, "kind", "template", "keys", "delay_blocks") {
				return nil, ErrScriptUnsupported
			}
			d, ok := intOf(policy["delay_blocks"])
			if !ok || d < 1 || d > 65535 {
				return nil, ErrScriptUnsupported
			}
			p.Delay = d
		} else if !onlyMembers(policy, "kind", "template", "keys") {
			return nil, ErrScriptUnsupported
		}
		keys, ok := policy["keys"].(map[string]any)
		if !ok || !onlyMembers(keys, roles...) {
			return nil, ErrScriptUnsupported
		}
		p.Keys = map[string]*KeySpec{}
		for _, role := range roles {
			ks, ok := parseKeySpec(keys[role], singleOnlyRoles[tmpl][role])
			if !ok {
				return nil, ErrScriptUnsupported
			}
			p.Keys[role] = ks
		}
		// Canonical unordered pair (a, b): a < b as lowercase hex for single
		// keys, canonical_JCS(a) < canonical_JCS(b) when either is an object.
		if tmpl == TemplateEitherOf2 || tmpl == TemplateBothOf2 || tmpl == TemplateArbiterOrBoth {
			a, b := p.Keys["a"], p.Keys["b"]
			if a.IsSingle() && b.IsSingle() {
				if !(hex.EncodeToString(a.PK) < hex.EncodeToString(b.PK)) {
					return nil, ErrScriptUnsupported
				}
			} else if bytes.Compare(a.canonicalJCS(), b.canonicalJCS()) >= 0 {
				return nil, ErrScriptUnsupported
			}
		}
	default:
		return nil, ErrScriptUnsupported
	}
	// Pairwise distinct 32-byte x-coordinates across the whole policy.
	seen := map[string]bool{}
	for _, k := range p.AllKeys() {
		x := string(k[1:])
		if seen[x] {
			return nil, ErrScriptUnsupported
		}
		seen[x] = true
	}
	return p, nil
}

// WitnessScript returns the P2WSH witnessScript (nil for kind == key).
func (p *Policy) WitnessScript() []byte {
	var ws []byte
	switch p.Kind {
	case "key":
		return nil
	case "multisig":
		ws = append(ws, (&KeySpec{M: p.M, PKs: p.PKs}).clause(false)...)
	case "branch":
		k := p.Keys
		switch p.Template {
		case TemplateEitherOf2:
			if k["a"].IsSingle() && k["b"].IsSingle() {
				ws = append(ws, (&KeySpec{M: 1, PKs: [][]byte{k["a"].PK, k["b"].PK}}).clause(false)...)
			} else {
				ws = append(ws, OP_IF)
				ws = append(ws, k["a"].clause(false)...)
				ws = append(ws, OP_ELSE)
				ws = append(ws, k["b"].clause(false)...)
				ws = append(ws, OP_ENDIF)
			}
		case TemplateBothOf2:
			if k["a"].IsSingle() && k["b"].IsSingle() {
				ws = append(ws, (&KeySpec{M: 2, PKs: [][]byte{k["a"].PK, k["b"].PK}}).clause(false)...)
			} else {
				ws = append(ws, k["a"].clause(true)...)
				ws = append(ws, k["b"].clause(false)...)
			}
		case TemplateArbiterOrBoth:
			ws = append(ws, OP_IF)
			ws = append(ws, (&KeySpec{M: 2, PKs: [][]byte{k["a"].PK, k["b"].PK}}).clause(false)...)
			ws = append(ws, OP_ELSE)
			ws = append(ws, k["arbiter"].clause(false)...)
			ws = append(ws, OP_ENDIF)
		case TemplateSingleUse:
			ws = append(ws, OP_IF)
			ws = append(ws, k["issuer"].clause(false)...)
			ws = append(ws, OP_ELSE)
			ws = append(ws, k["grantee"].clause(false)...)
			ws = append(ws, OP_ENDIF)
		case TemplateGuardianSlot:
			ws = append(ws, OP_IF)
			ws = append(ws, k["disposer"].clause(false)...)
			ws = append(ws, OP_ELSE, OP_IF)
			ws = append(ws, k["challenger"].clause(false)...)
			ws = append(ws, OP_ELSE)
			ws = append(ws, ScriptNum(p.Delay)...)
			ws = append(ws, OP_CHECKSEQUENCEVERIFY, OP_DROP)
			ws = append(ws, k["guardian"].clause(false)...)
			ws = append(ws, OP_ENDIF, OP_ENDIF)
		}
	}
	return ws
}

// ScriptPubKey returns the compiled trailing native SegWit v0 scriptPubKey.
func (p *Policy) ScriptPubKey() []byte {
	if p.Kind == "key" {
		return P2WPKH(Hash160(p.PK))
	}
	return P2WSH(p.WitnessScript())
}

// CompilePolicy validates (WIRE_KEY, then CHAIN_SCRIPT_UNSUPPORTED) and
// compiles a ScriptPolicy to its exact trailing scriptPubKey (P2WPKH 22B or
// P2WSH 34B) and witnessScript (nil for kind == key).
func CompilePolicy(policy map[string]any) (scriptPubKey []byte, witnessScript []byte, err error) {
	if err := ValidatePolicyKeys(policy); err != nil {
		return nil, nil, err
	}
	p, err := ParsePolicy(policy)
	if err != nil {
		return nil, nil, err
	}
	return p.ScriptPubKey(), p.WitnessScript(), nil
}

// PolicyMatchesScript reports whether compile(policy) equals the trailing
// scriptPubKey of spk (name prefix stripped). Mismatch, unknown template or
// a malformed name script refuse CHAIN_SCRIPT_UNSUPPORTED (SPEC-02 §3.2
// item 2).
func PolicyMatchesScript(policy map[string]any, spk []byte) error {
	want, _, err := CompilePolicy(policy)
	if err != nil {
		return err
	}
	tail, err := StripNamePrefix(spk)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, tail) {
		return ErrScriptUnsupported
	}
	return nil
}
