package contracts

import (
	"bytes"
	"encoding/hex"
	"sort"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/journal"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// ContractBundle is the off-chain contract material presented with a contract-bound grant
// (invocation `bundle`, or a bearer-session `contract_env`).
type ContractBundle struct {
	// Contract is the bound seallink-contract/1 (nil => CONTRACT_NOT_PRESENTED).
	Contract map[string]any
	// Framework is the framework seallink-contract/1, required iff contract.framework_id.
	Framework map[string]any
	// Assents are the seallink-assent/1 envelopes covering every party of Contract.
	Assents []any
	// DisclosedClauses maps "<index>" -> {"salt_hex": "<64hex>", "clause": ClauseObject}.
	DisclosedClauses map[string]any
	// ContractAnchorTxid is the optional confirmed 0x07 contract anchor (gives h_anchor and
	// the freshness block_time; missing tx / frame / block_time => CHAIN_FRAME_INVALID).
	ContractAnchorTxid string
	// AssentAnchors optionally maps party_id -> {"assent_anchor_txid", "assent_batch_proof"}
	// (mandatory for ward parties of anchored contracts, SPEC-05 §2.2 item 3).
	AssentAnchors map[string]any
}

// BundleOpts configures the executor-side parts of SPEC-06 §4 Step 8.
type BundleOpts struct {
	// Now is the decision time for not_after_unix (nil = ChainView `now`).
	Now *int64
	// AnchorTime is the freshness reference for contracts WITHOUT a presented 0x07 anchor
	// (e.g. the confirmed 0x01 grant anchor block_time). nil => decision clock (see
	// SPEC-GAPS-notes.md G-3).
	AnchorTime *int64
	// RequireConfig marks an action that launches a configured agent (PROFILE-agent-v1 §6:
	// agent/session op="start"): contract.config_sha256 becomes mandatory.
	RequireConfig bool
	// RuntimeConfigSHA256 is the executor-computed hash of the runtime it is about to launch
	// ("" = executor does not launch a configured runtime).
	RuntimeConfigSHA256 string
	// ArgsConfigSHA256 is invocation arguments.config_sha256 ("" = absent).
	ArgsConfigSHA256 string
	// SkipParticipantBinding disables the issuer/recipient <-> party binding (e.g. for
	// callers verifying a non-leaf grant whose participants are checked elsewhere).
	SkipParticipantBinding bool
}

// VerifyContractBundle implements SPEC-06 §4 Step 8 after GRANT_CONTRACT_REQUIRED (which is
// the caller's): grant is the seallink-grant/1 payload carrying contract_id. Strict order:
//
//	persisted contract/framework closure (SEAL_SPENT; Step 6d, keyed by grant.contract_id and
//	contract.framework_id) -> presentation (CONTRACT_NOT_PRESENTED) -> wire / chain pin
//	(WIRE_* / CHAIN_MISMATCH) -> ID recomputation (CONTRACT_ID_MISMATCH) -> 0x07 anchor
//	(CHAIN_FRAME_INVALID) -> party assents
//	(CONTRACT_ASSENT_INVALID, or the SL-ORIG-006 codes of ward parties) -> seal presence &
//	ContractSealScriptPolicy match (CONTRACT_SEAL_MISSING) -> seal spend (SEAL_SPENT, closure
//	written) / inconclusive (SEAL_UNAVAILABLE) -> machine_clause_indices disclosure &
//	narrowing (CONTRACT_TERMS_MISMATCH; machine_terms.config_sha256 -> CONTRACT_CONFIG_MISMATCH)
//	-> framework depth, distinct party identities, grant-participant binding, window nesting
//	(CONTRACT_TERMS_MISMATCH) -> calendar not_after_unix (GRANT_WINDOW_CLOSED) -> runtime
//	config_sha256 (CONTRACT_CONFIG_MISMATCH).
func VerifyContractBundle(e *Env, grant map[string]any, b ContractBundle, o BundleOpts) string {
	v := e.V
	if v == nil {
		return "CHAIN_UNHEALTHY"
	}
	ct, fw := b.Contract, b.Framework
	fwID := chain.S(ct, "framework_id")
	// persisted contract / framework closures (SPEC-06 §4 Step 6d precedes Step 8: the
	// framework_id named by the presented contract is closure-checked even when the framework
	// document itself is not presented)
	if e.contractClosed(chain.S(grant, "contract_id")) || (fwID != "" && e.contractClosed(fwID)) {
		return "SEAL_SPENT"
	}
	// presentation
	if ct == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	if fwID != "" && fw == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	// wire + chain pin
	if code := e.verifyContractWire(ct); code != "" {
		return code
	}
	if fwID != "" {
		if code := e.verifyContractWire(fw); code != "" {
			return code
		}
	}
	// ID recomputation
	cid := ContractID(ct)
	if chain.S(grant, "contract_id") != cid {
		return "CONTRACT_ID_MISMATCH"
	}
	if fwID != "" && ContractID(fw) != fwID {
		return "CONTRACT_ID_MISMATCH"
	}
	// contract anchor (h_anchor, block_time)
	ao := AssentOpts{AnchorTime: o.AnchorTime}
	if b.ContractAnchorTxid != "" {
		h, t, code := e.contractAnchor(b.ContractAnchorTxid, cid)
		if code != "" {
			return code
		}
		ao = AssentOpts{AnchorHeight: i64p(h), AnchorTime: i64p(t), ContractAnchorTxid: b.ContractAnchorTxid}
	}
	// party assents
	if code := VerifyContractAssents(e, ct, b.Assents, ao, b.AssentAnchors); code != "" {
		return code
	}
	// seal presence (contract, framework), then seal state
	if code := e.sealPresent(ct); code != "" {
		return code
	}
	if fwID != "" {
		if code := e.sealPresent(fw); code != "" {
			return code
		}
	}
	if code := e.sealLive(ct, cid); code != "" {
		return code
	}
	if fwID != "" {
		if code := e.sealLive(fw, fwID); code != "" {
			return code
		}
	}
	// machine clauses
	if code := VerifyMachineClauses(ct, b.DisclosedClauses, grant); code != "" {
		return code
	}
	// terms: framework depth, distinct parties, participant binding, window nesting
	if fwID != "" && chain.S(fw, "framework_id") != "" {
		return "CONTRACT_TERMS_MISMATCH"
	}
	if !DistinctParties(ct) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	if !o.SkipParticipantBinding && !ParticipantsBound(ct, grant) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	if !windowNests(chain.Mp(ct, "window"), grant) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	if fwID != "" && !windowNests(chain.Mp(fw, "window"), chain.Mp(ct, "window")) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	now := v.Now()
	if o.Now != nil {
		now = *o.Now
	}
	if WindowClosedUnix(ct, now) || (fwID != "" && WindowClosedUnix(fw, now)) {
		return "GRANT_WINDOW_CLOSED"
	}
	// runtime configuration
	return ConfigCheck(ct, o)
}

// ConfigCheck implements SL-CONT-006 / PROFILE-agent-v1 §6 (CONTRACT_CONFIG_MISMATCH).
func ConfigCheck(ct map[string]any, o BundleOpts) string {
	cfg := chain.S(ct, "config_sha256")
	if o.RequireConfig && cfg == "" {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	if cfg == "" {
		return ""
	}
	if o.RuntimeConfigSHA256 != "" && o.RuntimeConfigSHA256 != cfg {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	if o.ArgsConfigSHA256 != "" && o.ArgsConfigSHA256 != cfg {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	return ""
}

// WindowClosedUnix reports now >= contract.window.not_after_unix (GRANT_WINDOW_CLOSED).
func WindowClosedUnix(ct map[string]any, now int64) bool {
	na, ok := chain.I(chain.Mp(ct, "window"), "not_after_unix")
	return ok && now >= na
}

// windowNests reports that inner's [not_before_height, not_after_height) nests inside
// outer's window (outer.not_after_height optional = unbounded).
func windowNests(outer, inner map[string]any) bool {
	onb, _ := chain.I(outer, "not_before_height")
	inb, ok := chain.I(inner, "not_before_height")
	if !ok || inb < onb {
		return false
	}
	if ona, has := chain.I(outer, "not_after_height"); has {
		ina, ok := chain.I(inner, "not_after_height")
		if !ok || ina > ona {
			return false
		}
	}
	return true
}

func (e *Env) contractClosed(id string) bool {
	if e.Journal == nil {
		return false
	}
	_, closed := e.Journal.Closed("contract", id)
	return closed
}

// contractAnchor verifies a confirmed 0x07 frame committing contract_id and returns
// (h_anchor, block_time).
func (e *Env) contractAnchor(txid, cid string) (int64, int64, string) {
	h, ok := e.V.Confirmed(txid)
	if !ok {
		return 0, 0, "CHAIN_FRAME_INVALID"
	}
	tx := e.V.Tx(txid)
	f, code := slnkFrame(tx)
	if code != "" || f == nil || f.Action != 0x07 || hexOf(f.Commitment) != cid {
		return 0, 0, "CHAIN_FRAME_INVALID"
	}
	bt, ok := chain.I(tx, "block_time")
	if !ok {
		return 0, 0, "CHAIN_FRAME_INVALID"
	}
	return h, bt, ""
}

// sealPresent checks a confirmed seal whose output script matches the compiled
// ContractSealScriptPolicy (CONTRACT_SEAL_MISSING on conclusive absence / mismatch,
// SEAL_UNAVAILABLE on an inconclusive read).
func (e *Env) sealPresent(ct map[string]any) string {
	seal := chain.Mp(ct, "seal")
	if seal == nil {
		return "CONTRACT_SEAL_MISSING"
	}
	if !schema.Valid("schemas/common.schema.json#/$defs/ContractSealScriptPolicy", seal["script_policy"]) {
		return "CONTRACT_SEAL_MISSING"
	}
	want, _, err := ledger.CompilePolicy(chain.Mp(seal, "script_policy"))
	if err != nil {
		return "CONTRACT_SEAL_MISSING"
	}
	if nr, ok := chain.B(e.V.M, "node_reachable"); !ok || !nr {
		return "SEAL_UNAVAILABLE"
	}
	txid, vout := outpoint(seal)
	tx := e.V.Tx(txid)
	if tx == nil {
		return "CONTRACT_SEAL_MISSING"
	}
	if _, ok := e.V.Confirmed(txid); !ok {
		return "SEAL_UNAVAILABLE"
	}
	got, ok := e.V.OutputScript(txid, vout)
	if !ok || !bytes.Equal(got, want) {
		return "CONTRACT_SEAL_MISSING"
	}
	return ""
}

// sealLive evaluates the contract seal state at effective depth; a spend durably records a
// `contract` closure (subject_id = contract_id / framework_id) before refusing SEAL_SPENT.
func (e *Env) sealLive(ct map[string]any, id string) string {
	seal := chain.Mp(ct, "seal")
	if e.Journal != nil {
		if txid, vout := outpoint(seal); e.Journal.SealClosed(txid, vout) {
			return "SEAL_SPENT"
		}
	}
	r := e.V.EvaluateSeal(seal, e.minDepth())
	switch r.Code {
	case "":
		return ""
	case "SEAL_SPENT":
		if e.Journal != nil && !e.contractClosed(id) {
			e.Journal.AddClosure(map[string]any{"subject_kind": "contract", "subject_id": id}, "SEAL_SPENT", e.V.Now(),
				map[string]any{"observed_height": journal.Num(e.V.TipHeight())})
		}
		return "SEAL_SPENT"
	case "CHAIN_SCRIPT_UNSUPPORTED":
		return "CONTRACT_SEAL_MISSING"
	}
	return r.Code
}

// VerifyMachineClauses implements SPEC-05 §2.1 item 3: every index in
// contract.machine_clause_indices[] must be disclosed, recommit to clause_commitments[i],
// validate as a ClauseObject carrying machine_terms; every grant capability must narrow
// (SL-WIRE-017) at least one disclosed machine capability; machine_terms.config_sha256 must
// equal contract.config_sha256; the grant window must nest in machine_terms heights.
func VerifyMachineClauses(ct, disclosed, grant map[string]any) string {
	idx := chain.A(ct, "machine_clause_indices")
	if len(idx) == 0 {
		return ""
	}
	commits := chain.A(ct, "clause_commitments")
	var caps []map[string]any
	keys := make([]int64, 0, len(idx))
	for _, x := range idx {
		i, ok := wire.Int(x)
		if !ok || i < 0 || i >= int64(len(commits)) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		keys = append(keys, i)
	}
	sort.Slice(keys, func(a, b int) bool { return keys[a] < keys[b] })
	for _, i := range keys {
		d := chain.Mp(disclosed, strconv.FormatInt(i, 10))
		if d == nil {
			return "CONTRACT_TERMS_MISMATCH"
		}
		salt, err := hex.DecodeString(chain.S(d, "salt_hex"))
		clause := chain.Mp(d, "clause")
		if err != nil || len(salt) != 32 || clause == nil {
			return "CONTRACT_TERMS_MISMATCH"
		}
		want, _ := commits[i].(string)
		got, err := merkle.ClauseCommit(salt, clause)
		if err != nil || hexOf(got) != want {
			return "CONTRACT_TERMS_MISMATCH"
		}
		if !schema.Valid("schemas/contract.schema.json#/$defs/ClauseObject", clause) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		mt := chain.Mp(clause, "machine_terms")
		if mt == nil {
			return "CONTRACT_TERMS_MISMATCH"
		}
		if c := chain.S(mt, "config_sha256"); c != "" && c != chain.S(ct, "config_sha256") {
			// SPEC-05 §2.1 item 3(b) says CONTRACT_TERMS_MISMATCH; vectors expect
			// CONTRACT_CONFIG_MISMATCH (SPEC-GAPS-notes.md G-4).
			return "CONTRACT_CONFIG_MISMATCH"
		}
		if !windowNests(mt, grant) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		for _, c := range chain.A(mt, "capabilities") {
			if cm, ok := c.(map[string]any); ok {
				caps = append(caps, cm)
			}
		}
	}
	for _, x := range chain.A(grant, "capabilities") {
		gc, _ := x.(map[string]any)
		ok := false
		for _, mc := range caps {
			if constraints.CapabilityNarrows(gc, mc) {
				ok = true
				break
			}
		}
		if !ok {
			return "CONTRACT_TERMS_MISMATCH"
		}
	}
	return ""
}

// partyKeys returns the identity keys of a party (SPEC-05 §2.1 item 1 "Distinct party
// identities"): name_pin triple when present, ward_origin_id, or the canonical signing_policy
// of key-only parties.
func partyKeys(p map[string]any) []string {
	var out []string
	if np := chain.Mp(p, "name_pin"); np != nil {
		rt, rv := outpoint(chain.Mp(np, "registration"))
		out = append(out, "pin\x00"+chain.S(np, "name")+"\x00"+rt+":"+strconv.FormatInt(rv, 10)+"\x00"+canon(np["owner_policy"]))
	}
	if oid := chain.S(p, "ward_origin_id"); oid != "" {
		out = append(out, "ward\x00"+oid)
	}
	if len(out) == 0 {
		out = append(out, "key\x00"+canon(p["signing_policy"]))
	}
	return out
}

func canon(v any) string { b, _ := jcs.CanonicalLenient(v); return string(b) }

// DistinctParties reports pairwise-distinct party identities.
func DistinctParties(ct map[string]any) bool {
	seen := map[string]bool{}
	for _, x := range chain.A(ct, "parties") {
		pm, _ := x.(map[string]any)
		for _, k := range partyKeys(pm) {
			if seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	return true
}

// issuerParty returns the index of the party matching the grant issuer: ward issuers via
// guardian_context.origin_id == ward_origin_id (or name_pin), autonomous issuers via exact
// name_pin (name, registration, owner_policy) or signing_policy == issuer.role_policy.
func issuerParty(ct, grant map[string]any) int {
	iss := chain.Mp(grant, "issuer")
	gc := chain.Mp(grant, "guardian_context")
	pin := map[string]any{"name": iss["name"], "registration": iss["registration"], "owner_policy": iss["owner_policy"]}
	for i, x := range chain.A(ct, "parties") {
		pm, _ := x.(map[string]any)
		if gc != nil {
			if oid := chain.S(pm, "ward_origin_id"); oid != "" && oid == chain.S(gc, "origin_id") {
				return i
			}
			continue
		}
		if np := chain.Mp(pm, "name_pin"); np != nil && namePinEqual(np, pin) {
			return i
		}
		if sp := chain.Mp(pm, "signing_policy"); sp != nil && iss["role_policy"] != nil && names.SamePolicy(sp, iss["role_policy"]) {
			return i
		}
	}
	return -1
}

// recipientParty returns the index of the party matching grant.recipient.
func recipientParty(ct, grant map[string]any) int {
	rc := chain.Mp(grant, "recipient")
	for i, x := range chain.A(ct, "parties") {
		pm, _ := x.(map[string]any)
		sp := chain.Mp(pm, "signing_policy")
		switch chain.S(rc, "mode") {
		case "name":
			pin := map[string]any{"name": rc["name"], "registration": rc["registration"], "owner_policy": rc["owner_policy"]}
			if np := chain.Mp(pm, "name_pin"); np != nil && namePinEqual(np, pin) {
				return i
			}
		case "key":
			if _, hasAlg := rc["alg"]; !hasAlg && sp != nil && names.SamePolicy(sp, names.SingleKeyPolicy(chain.S(rc, "key"))) {
				return i
			}
		case "group":
			th := chain.Mp(rc, "threshold")
			if _, hasAlg := th["alg"]; !hasAlg && sp != nil && names.SamePolicy(sp, th) {
				return i
			}
		}
	}
	return -1
}

// ParticipantsBound implements the grant participant binding: issuer and recipient MUST
// correspond to DISTINCT contract parties (child grants without `issuer` bind only the
// recipient).
func ParticipantsBound(ct, grant map[string]any) bool {
	r := recipientParty(ct, grant)
	if r < 0 {
		return false
	}
	if _, root := grant["issuer"]; !root {
		return true
	}
	i := issuerParty(ct, grant)
	return i >= 0 && i != r
}
