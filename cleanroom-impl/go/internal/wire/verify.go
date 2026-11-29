package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
)

// Parse validates restricted JCS bytes before the registered-type check (Steps 1–5).
func Parse(raw []byte) (map[string]any, error) { return parseWire(raw) }
func hasFido(v any) bool {
	switch x := v.(type) {
	case obj:
		for k, y := range x {
			switch k {
			case "authenticator_data_hex", "client_data_hex":
				return true
			case "alg", "auth_alg":
				if y == "fido2-es256" || y == "fido2-eddsa" {
					return true
				}
			case "presence", "min_presence":
				if y == "up" || y == "uv" {
					return true
				}
			}
			if hasFido(y) {
				return true
			}
		}
	case []any:
		for _, y := range x {
			if hasFido(y) {
				return true
			}
		}
	}
	return false
}
func distinct(rows []any, keys ...string) bool {
	set := map[string]bool{}
	for _, r := range rows {
		var p []string
		for _, k := range keys {
			p = append(p, s(m(r)[k]))
		}
		id := strings.Join(p, "\x00")
		if set[id] {
			return false
		}
		set[id] = true
	}
	return true
}
func orderedIndices(xs []any, lim int) bool {
	for i, x := range xs {
		if lim >= 0 && num(x) >= uint64(lim) || i > 0 && num(xs[i-1]) >= num(x) {
			return false
		}
	}
	return true
}
func integerOK(p obj, t string) bool {
	window := func(o obj) bool { x, ok := o["not_after_height"]; return !ok || num(x) > num(o["not_before_height"]) }
	switch t {
	case "seallink-contract/1":
		return window(m(p["window"])) && orderedIndices(a(p["machine_clause_indices"]), len(a(p["clause_commitments"])))
	case "seallink-grant/1":
		return window(p) && (m(p["revocation"])["mode"] != "window_only" || num(p["not_after_height"])-num(p["not_before_height"]) <= 12)
	case "seallink-credential/1":
		return window(p)
	case "seallink-notary/1":
		return p["act_kind"] != "contract-ruling" || orderedIndices(a(m(p["details"])["disclosed_clause_indices"]), -1)
	case "seallink-receipt/1":
		for _, v := range a(p["settlements"]) {
			q := m(v)
			sum, carry := bits.Add64(num(q["settled"]), num(q["released"]), 0)
			if carry != 0 || sum != num(q["reserved"]) {
				return false
			}
		}
	}
	return true
}
func scriptOK(v any) bool {
	o := m(v)
	if o == nil {
		return true
	}
	if keys := a(o["pks"]); keys != nil {
		if num(o["m"]) < 1 || num(o["m"]) > uint64(len(keys)) || !sortedStrings(keys) {
			return false
		}
	}
	seen := map[string]bool{}
	var add func(any) bool
	add = func(x any) bool {
		switch z := x.(type) {
		case string:
			if len(z) != 66 || seen[z[2:]] {
				return false
			}
			seen[z[2:]] = true
		case []any:
			for _, e := range z {
				if !add(e) {
					return false
				}
			}
		case obj:
			if _, ok := z["pks"]; ok {
				return scriptOK(z) && add(z["pks"])
			}
			for _, e := range z {
				if !add(e) {
					return false
				}
			}
		}
		return true
	}
	if x := o["pks"]; x != nil {
		return add(x)
	}
	if keys := m(o["keys"]); keys != nil {
		if av, ok := keys["a"]; ok {
			bv := keys["b"]
			a, e := Canonical(av)
			b, f := Canonical(bv)
			if e != nil || f != nil || bytes.Compare(a, b) >= 0 {
				return false
			}
		}
		return add(keys)
	}
	return true
}
func constraintOK(v obj, c *catalog) bool {
	if !distinct(a(v["quotas"]), "kind", "resource", "unit", "window") {
		return false
	}
	if action, ok := c.actions[s(v["action"])]; ok {
		allowed := m(action["allowed_where_predicates"])
		for field, p := range m(v["where"]) {
			for op := range m(p) {
				if !contains(allowed[field], op) {
					return false
				}
			}
		}
	}
	return true
}
func Verify(root string, raw []byte, cfg map[string]any) error {
	if override, ok := cfg["max_bytes_override"]; ok && uint64(len(raw)) > num(override) {
		return fail("WIRE_SIZE")
	}
	o, e := parseWire(raw)
	if e != nil {
		return e
	}
	c, e := loadCatalog(root)
	if e != nil {
		return e
	}
	p := payload(o)
	t := s(p["type"])
	entry, ok := c.types[t]
	if !ok {
		return fail("WIRE_TYPE")
	}
	if expected := s(cfg["expected_type"]); expected != "" && expected != t {
		return fail("WIRE_TYPE")
	}
	if uint64(len(raw)) > num(entry["max_bytes"]) {
		return fail("WIRE_SIZE")
	}
	module := s(entry["module"])
	switch {
	case t == "seallink-owner-command/1" && p["command"] == "approve-pii-disclosure":
		module = "federated-screening"
	case t == "seallink-statement/1" && (p["statement_kind"] == "migration-accept" || p["statement_kind"] == "migration-fence"), t == "seallink-assent/1" && p["target_type"] == "seallink-migration/1":
		module = "service-migration"
	}
	if module != "core" && !contains(cfg["enabled_modules"], module) {
		return fail("ACTION_UNSUPPORTED")
	}
	sc, e := c.compile(s(entry["schema"]))
	if e != nil {
		return e
	}
	if e = sc.Validate(o); e != nil {
		return fail("WIRE_MEMBER")
	}
	switch t {
	case "seallink-receipt/1":
		if v, ok := p["refusal_code"]; ok && !c.codes[s(v)] {
			return fail("WIRE_MEMBER")
		}
	case "seallink-contract/1":
		if !distinct(a(p["parties"]), "party_id") {
			return fail("WIRE_MEMBER")
		}
	case "seallink-manifest/1":
		if !distinct(a(p["providers"]), "service_type", "label") {
			return fail("WIRE_MEMBER")
		}
	case "seallink-notary/1":
		if p["act_kind"] == "contract-ruling" && p["target_sha256"] != m(p["details"])["contract_id"] {
			return fail("WIRE_MEMBER")
		}
	}
	if !contains(cfg["enabled_modules"], "webauthn-fido2") && hasFido(o) {
		return fail("ACTION_UNSUPPORTED")
	}
	if !integerOK(p, t) {
		return fail("WIRE_INTEGER")
	}
	locOK, keyOK, thresholdOK, predOK, scriptsOK := true, true, true, true, true
	visit(sc, o, "", map[[2]string]bool{}, func(n string, v any) {
		var alg string
		switch n {
		case "LocatorUri":
			if !locatorOK(s(v), c.loc) {
				locOK = false
			}
		case "XOnlyPubkey64":
			alg = "bip340"
		case "CompressedPubkey66":
			alg = "secp256k1"
		case "P256Pubkey66":
			alg = "p256"
		case "Ed25519Pubkey64":
			alg = "ed25519"
		case "X25519Pubkey64":
			alg = "x25519"
		case "ThresholdPolicy", "DeviceThresholdPolicy":
			if !validThreshold(m(v)) {
				thresholdOK = false
			}
		case "DeviceSignatureSet":
			set := m(v)
			for _, row := range a(set["sigs"]) {
				if !validKey(s(m(set["policy"])["alg"]), unhex(m(row)["pk"])) {
					keyOK = false
				}
			}
		case "BranchKeySpec", "ScriptPolicy", "OwnerScriptPolicy", "P2wpkhScriptPolicy", "ContractSealScriptPolicy", "SingleUseScriptPolicy":
			if !scriptOK(v) {
				scriptsOK = false
			}
		case "ConstraintPredicate":
			q := m(v)
			for _, n := range []string{"in", "not_in"} {
				if !sortedStrings(a(q[n])) {
					predOK = false
				}
			}
			if r := a(q["range"]); len(r) == 2 && num(r[0]) > num(r[1]) {
				predOK = false
			}
		case "Capability":
			if !constraintOK(m(v), c) {
				predOK = false
			}
		}
		if alg != "" && !validKey(alg, unhex(v)) {
			keyOK = false
		}
	})
	if !locOK {
		return fail("WIRE_STRING")
	}
	if !keyOK {
		return fail("WIRE_KEY")
	}
	if !thresholdOK {
		return fail("WIRE_SIGNATURE")
	}
	if entry["signed"] == true {
		b, e := Canonical(p)
		if e != nil {
			return e
		}
		d := CryptoDigest(t, b)
		if set := m(o["signatures"]); set != nil {
			pol := m(set["policy"])
			if (t == "seallink-auth-challenge/1" || t == "seallink-auth-upgrade/1") && strings.HasPrefix(s(pol["alg"]), "fido2-") && p["rp_id"] != pol["rp_id"] {
				return fail("WIRE_SIGNATURE")
			}
			if e = VerifySet(set, d, cfg); e != nil {
				return e
			}
		} else if aa := a(o["guardian_approvals"]); aa != nil {
			var prev uint64
			for _, x := range aa {
				en := m(x)
				slot := num(en["slot"])
				if slot <= prev {
					return fail("WIRE_SIGNATURE")
				}
				prev = slot
				msg := binary.BigEndian.AppendUint32(append([]byte{}, d...), uint32(slot))
				msg = append(msg, s(en["guardian_name"])...)
				if e = VerifySet(m(en["signatures"]), CryptoDigest("seallink-guardian-approval/1", msg), nil); e != nil {
					return e
				}
			}
		} else {
			return fail("WIRE_SIGNATURE")
		}
	}
	if !predOK {
		return fail("WIRE_CONSTRAINT")
	}
	if t == "seallink-tier2-name-history/1" {
		for _, x := range []any{p["cursor_owner_policy"], m(p["next_cursor"])["owner_policy"], p["final_owner_policy"]} {
			if m(x)["kind"] == "branch" {
				scriptsOK = false
			}
		}
	}
	if !scriptsOK {
		return fail("CHAIN_SCRIPT_UNSUPPORTED")
	}
	return nil
}
func Raw(root string, input, cfg map[string]any) error {
	settings := obj{}
	for k, v := range cfg {
		settings[k] = v
	}
	for _, k := range []string{"enabled_modules", "max_bytes_override", "max_wire_bytes", "expected_type", "allowed_fido2_origins"} {
		if v, ok := input[k]; ok {
			settings[k] = v
		}
	}
	if v, ok := input["max_bytes"]; ok {
		settings["max_bytes_override"] = v
	}
	var raw []byte
	var e error
	switch {
	case input["raw_hex"] != nil:
		raw, e = hex.DecodeString(s(input["raw_hex"]))
	case input["raw_bytes_hex"] != nil:
		raw, e = hex.DecodeString(s(input["raw_bytes_hex"]))
	case input["raw_bytes_utf8"] != nil:
		raw = []byte(s(input["raw_bytes_utf8"]))
	default:
		v, ok := input["object"]
		if !ok || m(v) == nil {
			return fail("WIRE_JSON")
		}
		raw, e = Canonical(v)
	}
	if e != nil {
		return e
	}
	if e = Verify(root, raw, settings); e != nil {
		return e
	}
	if n, ok := settings["max_wire_bytes"]; ok && uint64(len(raw)) > num(n) {
		return fail("WIRE_SIZE")
	}
	return nil
}
