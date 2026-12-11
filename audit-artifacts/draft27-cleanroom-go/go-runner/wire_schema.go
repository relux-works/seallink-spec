package seallink

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"

	js "github.com/santhosh-tekuri/jsonschema/v6"
)

type wireRegistry struct {
	locators       locatorRules
	compiler       *js.Compiler
	schemas        map[string]*js.Schema
	types, actions map[string]M
	codes          map[string]bool
	urls           map[string]string
	mu             sync.Mutex
}

var wireCache sync.Map

func wireRead(path string) (M, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	v, e := js.UnmarshalJSON(f)
	return Obj(v), e
}
func loadWire(root string) (*wireRegistry, error) {
	abs, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	build := sync.OnceValues(func() (*wireRegistry, error) {
		w := &wireRegistry{compiler: js.NewCompiler(), types: map[string]M{}, actions: map[string]M{}, schemas: map[string]*js.Schema{}, urls: map[string]string{}, codes: map[string]bool{}}
		files, e := filepath.Glob(filepath.Join(abs, "schemas", "*.schema.json"))
		if e != nil {
			return nil, e
		}
		files = append(files, filepath.Join(abs, "conformance", "schemas", "chainview.schema.json"))
		for _, path := range files {
			doc, e := wireRead(path)
			if e != nil {
				return nil, e
			}
			url := Str(doc["$id"])
			if e = w.compiler.AddResource(url, doc); e != nil {
				return nil, e
			}
			rel, e := filepath.Rel(abs, path)
			if e != nil {
				return nil, e
			}
			w.urls[filepath.ToSlash(rel)] = url
		}
		for _, entry := range []struct {
			file, list, key string
			out             map[string]M
		}{{"object-types", "types", "type", w.types}, {"actions", "actions", "action", w.actions}, {"refusal-codes", "codes", "code", nil}} {
			data, e := wireRead(filepath.Join(abs, "registry", entry.file+".json"))
			if e != nil {
				return nil, e
			}
			for _, item := range Arr(data[entry.list]) {
				m := Obj(item)
				k := Str(m[entry.key])
				if entry.out == nil {
					w.codes[k] = true
				} else {
					entry.out[k] = m
				}
			}
		}
		registry, e := wireRead(filepath.Join(abs, "registry", "locator-schemes.json"))
		if e != nil {
			return nil, e
		}
		w.locators, e = loadLocatorRules(registry)
		return w, e
	})
	get, _ := wireCache.LoadOrStore(abs, build)
	return get.(func() (*wireRegistry, error))()
}
func (w *wireRegistry) schema(path string) (*js.Schema, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s := w.schemas[path]; s != nil {
		return s, nil
	}
	base, frag, exists := strings.Cut(path, "#")
	loc, ok := w.urls[base]
	if !ok {
		return nil, fmt.Errorf("unregistered schema %s", base)
	}
	if exists {
		loc += "#" + frag
	}
	s, e := w.compiler.Compile(loc)
	if e == nil {
		w.schemas[path] = s
	}
	return s, e
}

// ValidateRunnerCase checks the published envelope and the conditional
// input contract selected by the runner field.
func ValidateRunnerCase(root, suite string, fixture M) error {
	var name string
	switch {
	case suite == "refusal-coverage-matrix":
		name = "MatrixCase"
	case isSecuritySuite(suite):
		name = "SecurityCase"
	default:
		return fmt.Errorf("no per-case runner schema for %s", suite)
	}
	w, err := loadWire(root)
	if err != nil {
		return err
	}
	s, err := w.schema("schemas/runner-contract.schema.json#/$defs/" + name)
	if err != nil {
		return err
	}
	if err := s.Validate(fixture); err != nil {
		return err
	}
	// RUNNERS §4.1 requires exactly one raw source. The published schema
	// closes the property list but does not express this cardinality.
	if fixture["runner"] == "raw_wire" {
		inputs := Obj(fixture["inputs"])
		count := 0
		for _, key := range []string{"object", "raw_bytes_hex", "raw_bytes_utf8"} {
			if _, ok := inputs[key]; ok {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("raw_wire requires exactly one input source, got %d", count)
		}
	}
	return nil
}
func ValidateSchema(root, path string, v any) string {
	w, e := loadWire(root)
	if e != nil {
		return "SCHEMA_UNAVAILABLE"
	}
	s, e := w.schema(path)
	if e != nil {
		return "SCHEMA_UNAVAILABLE"
	}
	if s.Validate(v) != nil {
		return "WIRE_MEMBER"
	}
	return ""
}

// Walk only the applicable schema branches. This gives key semantics to typed
// fields without interpreting arbitrary claim names or user-supplied arguments.
func walkSchema(s *js.Schema, v any, f func(*js.Schema, any)) {
	if s == nil {
		return
	}
	f(s, v)
	walkSchema(s.Ref, v, f)
	for _, a := range s.AllOf {
		walkSchema(a, v, f)
	}
	for _, choices := range [][]*js.Schema{s.OneOf, s.AnyOf} {
		for _, a := range choices {
			if a.Validate(v) == nil {
				walkSchema(a, v, f)
			}
		}
	}
	if s.If != nil {
		if s.If.Validate(v) == nil {
			walkSchema(s.Then, v, f)
		} else {
			walkSchema(s.Else, v, f)
		}
	}
	if m := Obj(v); m != nil {
		for k, x := range m {
			matched := false
			if prop := s.Properties[k]; prop != nil {
				matched = true
				walkSchema(prop, x, f)
			}
			for re, prop := range s.PatternProperties {
				if re.MatchString(k) {
					matched = true
					walkSchema(prop, x, f)
				}
			}
			if a, ok := s.AdditionalProperties.(*js.Schema); ok && !matched {
				walkSchema(a, x, f)
			}
		}
	}
	for i, x := range Arr(v) {
		if i < len(s.PrefixItems) {
			walkSchema(s.PrefixItems[i], x, f)
		} else {
			walkSchema(s.Items2020, x, f)
		}
	}
}
func wireGate(typ string, p M, enveloped bool, w *wireRegistry, modules []string) bool {
	mod := Str(w.types[typ]["module"])
	body := Obj(p["body"])
	hasSession := func(entries any) bool {
		for _, v := range Arr(entries) {
			if Obj(v)["account"] == "session" {
				return true
			}
		}
		return false
	}
	switch typ {
	case "seallink-journal-entry/1":
		switch p["kind"] {
		case "session-state", "session-use":
			mod = "bearer-sessions"
		case "nonce":
			if body["scope"] == "session-open" {
				mod = "bearer-sessions"
			}
		case "reservation":
			if hasSession(body["reservations"]) {
				mod = "bearer-sessions"
			}
		case "settlement":
			if hasSession(body["settlements"]) {
				mod = "bearer-sessions"
			}
		case "migration-applied":
			mod = "service-migration"
		case "statement-head":
			if body["statement_kind"] == "migration-accept" || body["statement_kind"] == "migration-fence" {
				mod = "service-migration"
			}
		}
	case "seallink-receipt/1":
		if enveloped && hasSession(p["settlements"]) {
			mod = "bearer-sessions"
		}
	case "seallink-cert-entry/1":
		if p["statement_kind"] == "migration-accept" || p["statement_kind"] == "migration-fence" {
			mod = "service-migration"
		}
	case "seallink-statement/1":
		if enveloped && (p["statement_kind"] == "migration-accept" || p["statement_kind"] == "migration-fence") {
			mod = "service-migration"
		}
	case "seallink-assent/1":
		if enveloped && p["target_type"] == "seallink-migration/1" {
			mod = "service-migration"
		}
	case "seallink-owner-command/1":
		if enveloped && p["command"] == "approve-pii-disclosure" {
			mod = "federated-screening"
		}
	}
	return mod == "core" || slices.Contains(modules, mod)
}
func wireMemberExtra(typ string, p M, w *wireRegistry) bool {
	switch typ {
	case "seallink-receipt/1":
		if code, ok := p["refusal_code"].(string); ok && !w.codes[code] {
			return false
		}
	case "seallink-contract/1":
		seen := map[string]bool{}
		for _, v := range Arr(p["parties"]) {
			id := Str(Obj(v)["party_id"])
			if seen[id] {
				return false
			}
			seen[id] = true
		}
	case "seallink-notary/1":
		if p["act_kind"] == "contract-ruling" && p["target_sha256"] != Obj(p["details"])["contract_id"] {
			return false
		}
	case "seallink-manifest/1":
		seen := map[[2]string]bool{}
		for _, v := range Arr(p["providers"]) {
			m := Obj(v)
			k := [2]string{Str(m["service_type"]), Str(m["label"])}
			if seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	return true
}
func quotaDistinct(v any) bool {
	seen := map[[4]string]bool{}
	for _, x := range Arr(v) {
		m := Obj(x)
		b, e := Canonical(m["window"])
		if e != nil {
			return false
		}
		k := [4]string{Str(m["kind"]), Str(m["resource"]), Str(m["unit"]), string(b)}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func (w *wireRegistry) validCapability(cap M) bool {
	if !quotaDistinct(cap["quotas"]) {
		return false
	}
	act := w.actions[Str(cap["action"])]
	allowed := Obj(act["allowed_where_predicates"])
	for key, v := range Obj(cap["where"]) {
		pred := Obj(v)
		op, _ := predicateParts(pred)
		if !validPredicate(pred) || act != nil && !containsString(Arr(allowed[key]), op) {
			return false
		}
	}
	return true
}
func wireIntegerRules(typ string, p M) bool {
	window := p
	if typ == "seallink-contract/1" {
		window = Obj(p["window"])
	}
	switch typ {
	case "seallink-origin/1":
		if policy := Obj(p["guardian_policy"]); policy != nil && guardianPolicyRule(policy, nil) == "WIRE_INTEGER" {
			return false
		}
	case "seallink-guardian-roster/1":
		if prev, ok := p["prev_revision"]; ok && Int(p["revision"]) != Int(prev)+1 {
			return false
		}
		if guardianPolicyRule(p, nil) == "WIRE_INTEGER" {
			return false
		}
	case "seallink-grant/1", "seallink-credential/1", "seallink-contract/1":
		hi, has := window["not_after_height"]
		lo, exists := window["not_before_height"]
		if has && exists && Int(hi) <= Int(lo) {
			return false
		}
		if typ == "seallink-grant/1" && Obj(p["revocation"])["mode"] == "window_only" && Int(hi)-Int(lo) > 12 {
			return false
		}
	}
	if typ == "seallink-receipt/1" {
		for _, v := range Arr(p["settlements"]) {
			m := Obj(v)
			r, _ := decimalU64(m["reserved"])
			s, _ := decimalU64(m["settled"])
			l, _ := decimalU64(m["released"])
			if s > r || r-s != l {
				return false
			}
		}
	}
	var indices []any
	if typ == "seallink-contract/1" {
		indices = Arr(p["machine_clause_indices"])
	} else if typ == "seallink-notary/1" {
		indices = Arr(Obj(p["details"])["disclosed_clause_indices"])
	}
	for i, v := range indices {
		if i > 0 && Int(indices[i-1]) >= Int(v) || typ == "seallink-contract/1" && Int(v) >= int64(len(Arr(p["clause_commitments"]))) {
			return false
		}
	}
	return true
}
func wireOriginStructural(p M) string {
	policy := Obj(p["guardian_policy"])
	recovery := Obj(p["name_recovery"])
	points := []any{p["binding_seal"], p["status_seal"], policy["roster_seal"], recovery["recovery_seal"]}
	for _, s := range Arr(policy["slots"]) {
		points = append(points, Obj(s)["vacant_utxo"])
	}
	seen := map[wireOutpoint]bool{}
	for _, v := range points {
		if m := Obj(v); m != nil {
			k := wireOutpoint{Str(m["txid"]), Int(m["vout"])}
			if seen[k] {
				return "ORIGIN_UNVERIFIED"
			}
			seen[k] = true
		}
	}
	if policy != nil {
		if r := guardianPolicyRule(policy, nil); r != "" {
			return r
		}
	}
	if recovery["mode"] == "dual_party_delayed" {
		a, b := recovery["disposer_pk"], recovery["arbiter_pk"]
		if !disjointKeys(a, b) {
			return "ORIGIN_UNVERIFIED"
		}
		pol := Obj(Obj(recovery["recovery_seal"])["script_policy"])
		keys := Obj(pol["keys"])
		if pol["template"] != "both_of_2" || !(reflect.DeepEqual(keys["a"], a) && reflect.DeepEqual(keys["b"], b) || reflect.DeepEqual(keys["a"], b) && reflect.DeepEqual(keys["b"], a)) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	return ""
}
func wireVerifySignatures(env, p M, opts CryptoOptions) string {
	if entries := Arr(env["guardian_approvals"]); entries != nil {
		raw, e := Canonical(p)
		if e != nil {
			return "WIRE_SIGNATURE"
		}
		digest := taggedBytes(Str(p["type"]), raw)
		var last int64
		for _, v := range entries {
			a := Obj(v)
			slot := Int(a["slot"])
			if slot <= last {
				return "WIRE_SIGNATURE"
			}
			last = slot
			sub := taggedBytes("seallink-guardian-approval/1", digest, binary.BigEndian.AppendUint32(nil, uint32(slot)), []byte(Str(a["guardian_name"])))
			if r := VerifyPrimitiveSet("seallink-guardian-approval/1", sub, Obj(a["signatures"]), opts); r != "" {
				return r
			}
		}
		return ""
	}
	if _, ok := env["signatures"]; ok {
		return CryptoEnvelope(env, opts)
	}
	return ""
}
func (w *wireRegistry) validate(m M, size int, expected string, modules []string, opts CryptoOptions) string {
	opts.FIDO = slices.Contains(modules, "webauthn-fido2")
	p := m
	if v, exists := m["payload"]; exists {
		p = Obj(v)
		if p == nil {
			return "WIRE_MEMBER"
		}
	}
	typ := Str(p["type"])
	meta := w.types[typ]
	if meta == nil || expected != "" && typ != expected {
		return "WIRE_TYPE"
	}
	if int64(size) > Int(meta["max_bytes"]) {
		return "WIRE_SIZE"
	}
	if !wireGate(typ, p, m["payload"] != nil, w, modules) {
		return "ACTION_UNSUPPORTED"
	}
	s, e := w.schema(Str(meta["schema"]))
	if e != nil {
		return "SCHEMA_UNAVAILABLE"
	}
	if s.Validate(m) != nil || typ == "seallink-grant/1" && Obj(p["revocation"])["kind"] == "single_use" && p["delegate"] != nil || !wireMemberExtra(typ, p, w) {
		return "WIRE_MEMBER"
	}
	var fido, badInteger, badString, badKey, badPolicy, badConstraint, badScript bool
	walkSchema(s, m, func(s *js.Schema, v any) {
		def := ""
		if _, d, ok := strings.Cut(s.Location, "#/$defs/"); ok {
			def = d
		}
		obj := Obj(v)
		if s.Properties["type"] != nil {
			if typ := Str(obj["type"]); w.types[typ] != nil && !wireIntegerRules(typ, obj) {
				badInteger = true
			}
		}
		// The FIDO gate only sees properties actually defined at this schema path.
		for k := range s.Properties {
			val, exists := obj[k]
			if !exists {
				continue
			}
			switch k {
			case "alg", "auth_alg":
				if val == "fido2-es256" || val == "fido2-eddsa" {
					fido = true
				}
			case "presence", "min_presence":
				if val == "up" || val == "uv" {
					fido = true
				}
			case "authenticator_data_hex", "client_data_hex":
				fido = true
			}
		}
		alg := ""
		switch def {
		case "XOnlyPubkey64":
			alg = "bip340"
		case "CompressedPubkey66":
			alg = "compressed-secp256k1"
		case "P256Pubkey66":
			alg = "p256"
		case "Ed25519Pubkey64":
			alg = "ed25519"
		case "X25519Pubkey64":
			alg = "x25519"
		case "RelayUri":
			if !w.locators.publicNetworkURI(Str(v), "wss") {
				badString = true
			}
		case "HttpsUri":
			if !w.locators.publicNetworkURI(Str(v), "https") {
				badString = true
			}
		case "LocatorUri":
			if !w.locators.validLocator(Str(v)) {
				badString = true
			}
		case "ThresholdPolicy", "DeviceThresholdPolicy":
			keys := Arr(obj["pks"])
			if Int(obj["m"]) > int64(len(keys)) {
				badPolicy = true
			}
			if !policyKeysDistinct(Str(obj["alg"]), keys) {
				badPolicy = true
			}

		case "SignatureSet", "DeviceSignatureSet":
			entryAlg := Str(Obj(obj["policy"])["alg"])
			if entryAlg == "" {
				entryAlg = "bip340"
			}
			for _, entry := range Arr(obj["sigs"]) {
				if !CryptoKeyValid(entryAlg, Str(Obj(entry)["pk"])) {
					badKey = true
				}
			}
		case "ConstraintPredicate":
			if !validPredicate(obj) {
				badConstraint = true
			}
		case "Capability":
			if !w.validCapability(obj) {
				badConstraint = true
			}
		case "ScriptPolicy", "OwnerScriptPolicy", "P2wpkhScriptPolicy", "SingleUseScriptPolicy":
			if _, _, r := CompilePolicy(obj); r != "" {
				badScript = true
			}
		case "BranchKeySpec":
			if obj != nil {
				keys := Arr(obj["pks"])
				if Int(obj["m"]) > int64(len(keys)) {
					badScript = true
				}
				seen := map[string]bool{}
				for i, x := range keys {
					k := Str(x)
					if len(k) < 2 || seen[k[2:]] || i > 0 && Str(keys[i-1]) >= k {
						badScript = true
						break
					}
					seen[k[2:]] = true
				}
			}
		}
		if alg != "" && !CryptoKeyValid(alg, Str(v)) {
			badKey = true
		}
	})
	if fido && !slices.Contains(modules, "webauthn-fido2") {
		return "ACTION_UNSUPPORTED"
	}
	if badInteger || !wireIntegerRules(typ, p) {
		return "WIRE_INTEGER"
	}
	if typ == "seallink-card/1" {
		for _, raw := range Arr(p["transports"]) {
			transport := Obj(raw)
			if !w.locators.transportAddress(Str(transport["transport"]), Str(transport["address"])) {
				badString = true
			}
		}
	}
	if typ == "seallink-statement/1" && p["statement_kind"] == "transport-binding" {
		sub := Obj(p["subject"])
		if !w.locators.transportAddress(Str(sub["transport"]), Str(sub["endpoint"])) {
			badString = true
		}
	}
	if badString {
		return "WIRE_STRING"
	}
	if badKey {
		return "WIRE_KEY"
	}
	if badPolicy {
		return "WIRE_SIGNATURE"
	}
	if r := wireVerifySignatures(m, p, opts); r != "" {
		return r
	}
	if badConstraint || typ == "seallink-session-open/1" && !quotaDistinct(p["quotas"]) ||
		typ == "seallink-grant/1" && !quotaDistinct(Obj(p["delegate"])["pools"]) {
		return "WIRE_CONSTRAINT"
	}
	if typ == "seallink-grant/1" {
		for _, g := range Arr(Obj(p["delegate"])["groups"]) {
			for _, r := range Arr(Obj(g)["ranges"]) {
				d := Obj(r)
				count := Int(d["count"])
				if Int(d["first"])+count > 1<<32 || Int(d["stop_first"])+count > 1<<32 {
					return "WIRE_CONSTRAINT"
				}
			}
		}
	}
	if typ == "seallink-tier2-name-history/1" {
		for _, v := range []any{p["cursor_owner_policy"], Obj(p["next_cursor"])["owner_policy"], p["final_owner_policy"], Obj(Obj(p["next_cursor"])["at_height_snapshot"])["owner_policy"]} {
			if Obj(v)["kind"] == "branch" {
				badScript = true
			}
		}
	}
	if badScript {
		return "CHAIN_SCRIPT_UNSUPPORTED"
	}
	if typ == "seallink-origin/1" {
		return wireOriginStructural(p)
	}
	return ""
}
func ValidateWire(root string, b []byte, expected string, modules []string) string {
	return ValidateWireOpts(root, b, expected, modules, CryptoOptions{})
}
func ValidateWireOpts(root string, b []byte, expected string, modules []string, opts CryptoOptions) string {
	return validateWireInput(root, b, expected, modules, opts, false)
}
func validateWireInput(root string, b []byte, expected string, modules []string, opts CryptoOptions, allowClause bool) string {
	limit := wireLimit
	if expected == "seallink-tier2-name-history/1" {
		limit = 4 << 20
	}
	if allowClause {
		_, code := ParseClauseJCS(root, b)
		return code
	}
	m, r := parseJCSLimited(b, false, limit)
	if r != "" {
		return r
	}
	w, e := loadWire(root)
	if e != nil {
		return "SCHEMA_UNAVAILABLE"
	}
	return w.validate(m, len(b), expected, modules, opts)
}
func WireRun(runner string, in M, modules []string, root string) (Result, bool) {
	if runner != "raw_wire" && runner != "wire_raw" {
		return Result{}, false
	}
	var b []byte
	var e error
	if v, ok := in["object"]; ok {
		if Obj(v) == nil {
			return refused("WIRE_JSON"), true
		}
		b, e = Canonical(v)
		if e == errWireString {
			return refused("WIRE_STRING"), true
		}
		if e != nil {
			return refused("WIRE_NUMBER"), true
		}
	} else if s, ok := in["raw_bytes_utf8"].(string); ok {
		b = []byte(s)
	} else {
		s := Str(in["raw_hex"])
		if h, ok := in["raw_bytes_hex"].(string); ok {
			s = h
		}
		b, e = hex.DecodeString(s)
		if e != nil {
			return refused("WIRE_JSON"), true
		}
	}
	for _, k := range []string{"max_wire_bytes", "max_bytes_override", "max_bytes"} {
		if lim, ok := in[k]; ok && int64(len(b)) > Int(lim) {
			return refused("WIRE_SIZE"), true
		}
	}
	r := validateWireInput(root, b, Str(in["expected_type"]), modules, CryptoOptions{}, in["allow_untyped"] == true && in["object"] == nil)
	if r == "SCHEMA_UNAVAILABLE" {
		return incomplete("schema or registry unavailable"), true
	}
	if r != "" {
		return refused(r), true
	}
	return Result{Verdict: "ADMIT"}, true
}
