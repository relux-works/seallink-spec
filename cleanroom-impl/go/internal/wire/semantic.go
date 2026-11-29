package wire

import (
	"encoding/hex"
	"math/big"
	"sort"
	"strings"

	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/registry"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/slcrypto"
)

// Node is one schema-typed instance location found by the walker.
type Node struct {
	Def  string
	File string
	Inst any
	Path []string
}

// Collect walks obj along its type schema and returns typed nodes grouped by $defs name
// (deduplicated per path).
func Collect(obj map[string]any, typ string) map[string][]Node {
	ot := registry.Get().Types[typ]
	s, err := schema.Get(ot.Schema)
	out := map[string][]Node{}
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	schema.Walk(s, obj, func(def, file string, inst any, path []string) {
		k := def + "|" + strings.Join(path, "\x00")
		if seen[k] {
			return
		}
		seen[k] = true
		out[def] = append(out[def], Node{Def: def, File: file, Inst: inst, Path: path})
	})
	return out
}

// CollectWith walks inst against an explicit schema reference.
func CollectWith(ref string, inst any) map[string][]Node {
	out := map[string][]Node{}
	s, err := schema.Get(ref)
	if err != nil {
		return out
	}
	seen := map[string]bool{}
	schema.Walk(s, inst, func(def, file string, v any, path []string) {
		k := def + "|" + strings.Join(path, "\x00")
		if seen[k] {
			return
		}
		seen[k] = true
		out[def] = append(out[def], Node{Def: def, File: file, Inst: v, Path: path})
	})
	return out
}

// Step9b runs the fixed-order semantic passes.
func Step9b(obj map[string]any, typ string, payload map[string]any, opts *Options) string {
	nodes := Collect(obj, typ)
	if c := passInteger(typ, payload); c != "" {
		return c
	}
	if c := passString(nodes); c != "" {
		return c
	}
	if c := passKey(nodes); c != "" {
		return c
	}
	if c := passSignature(obj, typ, payload, nodes, opts); c != "" {
		return c
	}
	if c := passConstraint(nodes); c != "" {
		return c
	}
	if c := passScript(typ, payload, nodes); c != "" {
		return c
	}
	return ""
}

// ---- 9b.1 WIRE_INTEGER ----

func bigOf(v any) (*big.Int, bool) {
	switch t := v.(type) {
	case string:
		n, ok := new(big.Int).SetString(t, 10)
		return n, ok
	default:
		if i, ok := Int(v); ok {
			return big.NewInt(i), true
		}
	}
	return nil, false
}

func strictlyAscending(a []any) bool {
	prev := int64(-1)
	for _, e := range a {
		i, ok := Int(e)
		if !ok || i <= prev {
			return false
		}
		prev = i
	}
	return true
}

func passInteger(typ string, p map[string]any) string {
	switch typ {
	case "seallink-receipt/1":
		for _, s := range arr(p["settlements"]) {
			m, _ := s.(map[string]any)
			r, ok1 := bigOf(m["reserved"])
			st, ok2 := bigOf(m["settled"])
			rl, ok3 := bigOf(m["released"])
			if !ok1 || !ok2 || !ok3 || r.Cmp(new(big.Int).Add(st, rl)) != 0 {
				return "WIRE_INTEGER"
			}
		}
	case "seallink-contract/1":
		if w, ok := p["window"].(map[string]any); ok {
			if na, ok := Int(w["not_after_height"]); ok {
				nb, _ := Int(w["not_before_height"])
				if na <= nb {
					return "WIRE_INTEGER"
				}
			}
		}
		if mci, ok := p["machine_clause_indices"].([]any); ok {
			if !strictlyAscending(mci) {
				return "WIRE_INTEGER"
			}
			n := int64(len(arr(p["clause_commitments"])))
			for _, e := range mci {
				if i, _ := Int(e); i >= n {
					return "WIRE_INTEGER"
				}
			}
		}
	case "seallink-notary/1":
		if k, _ := p["act_kind"].(string); k == "contract-ruling" {
			d, _ := p["details"].(map[string]any)
			if dci, ok := d["disclosed_clause_indices"].([]any); ok && !strictlyAscending(dci) {
				return "WIRE_INTEGER"
			}
		}
	case "seallink-grant/1":
		na, ok1 := Int(p["not_after_height"])
		nb, ok2 := Int(p["not_before_height"])
		if ok1 && ok2 {
			if na <= nb {
				return "WIRE_INTEGER"
			}
			if rv, _ := p["revocation"].(map[string]any); rv != nil && rv["mode"] == "window_only" && na-nb > 12 {
				return "WIRE_INTEGER"
			}
		}
	case "seallink-credential/1":
		if na, ok := Int(p["not_after_height"]); ok {
			nb, _ := Int(p["not_before_height"])
			if na <= nb {
				return "WIRE_INTEGER"
			}
		}
	}
	return ""
}

// ---- 9b.2 WIRE_STRING (LocatorUri) ----

func passString(nodes map[string][]Node) string {
	for _, n := range nodes["LocatorUri"] {
		s, _ := n.Inst.(string)
		if !LocatorOK(s) {
			return "WIRE_STRING"
		}
	}
	return ""
}

// ---- 9b.3 WIRE_KEY ----

func hexBytes(v any, n int) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, false
	}
	return b, true
}

// KeyValid validates a typed key leaf by its schema $defs name.
func KeyValid(def string, v any) bool {
	switch def {
	case "XOnlyPubkey64":
		b, ok := hexBytes(v, 32)
		return ok && slcrypto.ValidXOnly(b)
	case "CompressedPubkey66":
		b, ok := hexBytes(v, 33)
		return ok && slcrypto.ValidSecp256k1Compressed(b)
	case "P256Pubkey66":
		b, ok := hexBytes(v, 33)
		return ok && slcrypto.ValidP256Compressed(b)
	case "Ed25519Pubkey64":
		b, ok := hexBytes(v, 32)
		return ok && slcrypto.ValidEd25519Strict(b)
	case "X25519Pubkey64":
		b, ok := hexBytes(v, 32)
		return ok && slcrypto.ValidX25519(b)
	}
	return true
}

var keyDefs = []string{"XOnlyPubkey64", "CompressedPubkey66", "P256Pubkey66", "Ed25519Pubkey64", "X25519Pubkey64"}

func passKey(nodes map[string][]Node) string {
	bad := false
	for _, d := range keyDefs {
		for _, n := range nodes[d] {
			if !KeyValid(d, n.Inst) {
				bad = true // accumulate across the whole document (no short-circuit)
			}
		}
	}
	if bad {
		return "WIRE_KEY"
	}
	return ""
}

// ---- 9b.4 WIRE_SIGNATURE ----

func policyStructOK(pol map[string]any) bool {
	m, ok := Int(pol["m"])
	pks := arr(pol["pks"])
	if !ok || m < 1 || int(m) > len(pks) || len(pks) > 32 {
		return false
	}
	for i := 1; i < len(pks); i++ {
		a, _ := pks[i-1].(string)
		b, _ := pks[i].(string)
		if !(a < b) {
			return false
		}
	}
	return true
}

func passSignature(obj map[string]any, typ string, payload map[string]any, nodes map[string][]Node, opts *Options) string {
	for _, d := range []string{"ThresholdPolicy", "DeviceThresholdPolicy"} {
		for _, n := range nodes[d] {
			pm, _ := n.Inst.(map[string]any)
			if !policyStructOK(pm) {
				return "WIRE_SIGNATURE"
			}
		}
	}
	if _, isSigned := obj["payload"]; !isSigned {
		return ""
	}
	digest := Digest(payload)
	if sigs, ok := obj["signatures"].(map[string]any); ok {
		if typ == "seallink-auth-challenge/1" || typ == "seallink-auth-upgrade/1" {
			pol, _ := sigs["policy"].(map[string]any)
			if a, _ := pol["alg"].(string); strings.HasPrefix(a, "fido2-") && payload["rp_id"] != pol["rp_id"] {
				return "WIRE_SIGNATURE"
			}
		}
		if !VerifySignatureSet(sigs, digest, opts, "up") {
			return "WIRE_SIGNATURE"
		}
	}
	if ga, ok := obj["guardian_approvals"].([]any); ok {
		prev := int64(0)
		for _, e := range ga {
			em, _ := e.(map[string]any)
			slot, _ := Int(em["slot"])
			if slot <= prev {
				return "WIRE_SIGNATURE"
			}
			prev = slot
			name, _ := em["guardian_name"].(string)
			ad := ApprovalDigest(digest, uint32(slot), name)
			sigs, _ := em["signatures"].(map[string]any)
			if !VerifySignatureSet(sigs, ad, opts, "up") {
				return "WIRE_SIGNATURE"
			}
		}
	}
	return ""
}

// ApprovalDigest is the slot-bound guardian approval digest (SL-WIRE-013 item 5).
func ApprovalDigest(digest []byte, slot uint32, guardianName string) []byte {
	return hashes.Tagged("seallink-guardian-approval/1", digest, hashes.Uint32BE(slot), []byte(guardianName))
}

// VerifySignatureSet verifies a (Device)SignatureSet against its own embedded policy:
// strictly ascending sigs[].pk, each pk in policy.pks, every entry verifies, count >= m.
// presence is the minimum FIDO2 presence ("up" or "uv") demanded for fido2-* entries.
func VerifySignatureSet(sigs map[string]any, digest []byte, opts *Options, presence string) bool {
	pol, _ := sigs["policy"].(map[string]any)
	if pol == nil || !policyStructOK(pol) {
		return false
	}
	alg, _ := pol["alg"].(string)
	rpID, _ := pol["rp_id"].(string)
	inPol := map[string]bool{}
	for _, p := range arr(pol["pks"]) {
		s, _ := p.(string)
		inPol[s] = true
	}
	m, _ := Int(pol["m"])
	entries := arr(sigs["sigs"])
	prev := ""
	count := int64(0)
	var allowed []string
	if opts != nil {
		allowed = opts.AllowedFido2Origins
	}
	for i, e := range entries {
		em, _ := e.(map[string]any)
		pk, _ := em["pk"].(string)
		if i > 0 && !(prev < pk) {
			return false
		}
		prev = pk
		if !inPol[pk] {
			return false
		}
		if opts != nil && opts.SkipSignatures {
			count++
			continue
		}
		pkb, err1 := hex.DecodeString(pk)
		sigb, err2 := hex.DecodeString(str(em["sig"]))
		if err1 != nil || err2 != nil {
			return false
		}
		if strings.HasPrefix(alg, "fido2-") {
			ad, e1 := hex.DecodeString(str(em["authenticator_data_hex"]))
			cd, e2 := hex.DecodeString(str(em["client_data_hex"]))
			if e1 != nil || e2 != nil {
				return false
			}
			if slcrypto.VerifyFido2(alg, pkb, digest, sigb, ad, cd, slcrypto.Fido2Params{RpID: rpID, Presence: presence, AllowedOrigins: allowed}) != nil {
				return false
			}
		} else if !slcrypto.VerifyByAlg(alg, pkb, digest, sigb) {
			return false
		}
		count++
	}
	return count >= m
}

func str(v any) string { s, _ := v.(string); return s }

// ---- 9b.5 WIRE_CONSTRAINT ----

func passConstraint(nodes map[string][]Node) string {
	for _, n := range nodes["ConstraintPredicate"] {
		if !PredicateWellFormed(n.Inst) {
			return "WIRE_CONSTRAINT"
		}
	}
	// Quota tuple uniqueness for every quotas[] array (Capability.quotas and SessionOpen.quotas).
	groups := map[string]map[string]bool{}
	for _, n := range nodes["Quota"] {
		if len(n.Path) == 0 {
			continue
		}
		parent := strings.Join(n.Path[:len(n.Path)-1], "\x00")
		qm, _ := n.Inst.(map[string]any)
		k := str(qm["kind"]) + "\x00" + str(qm["resource"]) + "\x00" + str(qm["unit"]) + "\x00" + str(qm["window"])
		if groups[parent] == nil {
			groups[parent] = map[string]bool{}
		}
		if groups[parent][k] {
			return "WIRE_CONSTRAINT"
		}
		groups[parent][k] = true
	}
	for _, n := range nodes["Capability"] {
		c, _ := n.Inst.(map[string]any)
		if !CapabilityWellFormed(c) {
			return "WIRE_CONSTRAINT"
		}
	}
	return ""
}

// PredicateWellFormed checks sorted in/not_in operands and range min <= max.
func PredicateWellFormed(v any) bool {
	m, _ := v.(map[string]any)
	for _, op := range []string{"in", "not_in"} {
		if a, ok := m[op].([]any); ok {
			for i := 1; i < len(a); i++ {
				x, _ := a[i-1].(string)
				y, _ := a[i].(string)
				if !jcs.LessUTF16(x, y) {
					return false
				}
			}
		}
	}
	if r, ok := m["range"].([]any); ok && len(r) == 2 {
		lo, ok1 := bigOf(r[0])
		hi, ok2 := bigOf(r[1])
		if !ok1 || !ok2 || lo.Cmp(hi) > 0 {
			return false
		}
	}
	return true
}

// CapabilityWellFormed checks allowed_where_predicates and quota tuple uniqueness.
func CapabilityWellFormed(c map[string]any) bool {
	action, _ := c["action"].(string)
	if a, ok := registry.Get().Actions[action]; ok {
		allowed, _ := a["allowed_where_predicates"].(map[string]any)
		if w, ok := c["where"].(map[string]any); ok {
			for arg, pred := range w {
				ops := map[string]bool{}
				for _, o := range arr(allowed[arg]) {
					ops[str(o)] = true
				}
				pm, _ := pred.(map[string]any)
				for op := range pm {
					if !ops[op] {
						return false
					}
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, q := range arr(c["quotas"]) {
		qm, _ := q.(map[string]any)
		k := str(qm["kind"]) + "\x00" + str(qm["resource"]) + "\x00" + str(qm["unit"]) + "\x00" + str(qm["window"])
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

// ---- 9b.6 CHAIN_SCRIPT_UNSUPPORTED ----

var policyDefs = map[string]bool{"ScriptPolicy": true, "OwnerScriptPolicy": true, "ContractSealScriptPolicy": true}

func passScript(typ string, payload map[string]any, nodes map[string][]Node) string {
	var policyPaths []string
	for d := range policyDefs {
		for _, n := range nodes[d] {
			pm, ok := n.Inst.(map[string]any)
			if !ok {
				continue
			}
			policyPaths = append(policyPaths, strings.Join(n.Path, "\x00"))
			if err := ledger.ValidatePolicySemantics(pm); err != nil {
				return "CHAIN_SCRIPT_UNSUPPORTED"
			}
		}
	}
	sort.Strings(policyPaths)
	for _, n := range nodes["BranchKeySpec"] {
		p := strings.Join(n.Path, "\x00")
		inside := false
		for _, pp := range policyPaths {
			if strings.HasPrefix(p, pp) {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		if !BranchKeySpecOK(n.Inst) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	if typ == "seallink-tier2-name-history/1" {
		check := func(v any) bool {
			m, ok := v.(map[string]any)
			if !ok {
				return true
			}
			k, _ := m["kind"].(string)
			return k == "key" || k == "multisig"
		}
		if v, ok := payload["cursor_owner_policy"]; ok && !check(v) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
		if nc, ok := payload["next_cursor"].(map[string]any); ok {
			if v, ok := nc["owner_policy"]; ok && !check(v) {
				return "CHAIN_SCRIPT_UNSUPPORTED"
			}
		}
		if v, ok := payload["final_owner_policy"]; ok && !check(v) {
			return "CHAIN_SCRIPT_UNSUPPORTED"
		}
	}
	return ""
}

// BranchKeySpecOK validates a standalone BranchKeySpec (single key or m-of-n object).
func BranchKeySpecOK(v any) bool {
	switch t := v.(type) {
	case string:
		return true
	case map[string]any:
		m, ok := Int(t["m"])
		pks := arr(t["pks"])
		if !ok || m < 1 || int(m) > len(pks) || len(pks) < 2 || len(pks) > 5 {
			return false
		}
		xs := map[string]bool{}
		for i, p := range pks {
			s, _ := p.(string)
			if i > 0 && !(str(pks[i-1]) < s) {
				return false
			}
			if len(s) != 66 || xs[s[2:]] {
				return false
			}
			xs[s[2:]] = true
		}
		return true
	}
	return false
}
