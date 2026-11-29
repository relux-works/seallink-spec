package services

import (
	"fmt"
	"math/big"
	"seallink.audit/go/internal/domain"
	"strings"
)

func (v verifier) window(p M) string {
	h := n(v.ch["tip_height"])
	if before := p["not_before_height"]; before != nil && h < n(before) {
		return "GRANT_WINDOW_CLOSED"
	}
	if after := p["not_after_height"]; after != nil && h >= n(after) {
		return "GRANT_WINDOW_CLOSED"
	}
	if after := p["not_after_unix"]; after != nil && v.now() >= n(after) {
		return "GRANT_WINDOW_CLOSED"
	}
	return ""
}
func (v verifier) checkContract(id any, co M, extra M, framework bool) string {
	if id == nil {
		return ""
	}
	if co == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	if hash(co) != id {
		return "CONTRACT_ID_MISMATCH"
	}
	if code := v.wire(co, "seallink-contract/1", nil); code != "" {
		return code
	}
	if c := v.window(m(co["window"])); c != "" {
		return c
	}
	grant := m(extra["checked_grant_payload"])
	assents := extra["contract_assents"]
	if framework {
		assents = extra["framework_assents"]
	}
	if c := v.callCode("contract_assents", copyM(extra, M{"contract": co, "assents": assents})); c != "" {
		return c
	}
	if co["seal"] == nil {
		return "CONTRACT_SEAL_MISSING"
	}
	if seal := m(co["seal"]); seal != nil {
		if c := v.callCode("seal", M{"seal": seal}); c != "" {
			return c
		}
	}
	if !v.terms(grant, co, extra) {
		return "CONTRACT_TERMS_MISMATCH"
	}
	w := m(co["window"])
	if n(grant["not_before_height"]) < n(w["not_before_height"]) || w["not_after_height"] != nil && n(grant["not_after_height"]) > n(w["not_after_height"]) || w["not_after_unix"] != nil && (grant["not_after_unix"] == nil || n(grant["not_after_unix"]) > n(w["not_after_unix"])) {
		return "GRANT_WINDOW_CLOSED"
	}
	if co["config_sha256"] != nil && co["config_sha256"] != m(extra["executor_cfg"])["runtime_config_sha256"] {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	if !framework {
		fw := m(extra["framework_contract_env"])
		if fw == nil {
			fw = m(extra["framework_contract"])
		}
		return v.checkContract(co["framework_id"], fw, extra, true)
	}
	if co["framework_id"] != nil {
		return "CONTRACT_TERMS_MISMATCH"
	}
	return ""
}
func (v verifier) closed(st, p M, recentHeight uint64) string {
	cl := m(st["closures"])
	issuer := m(p["issuer"])
	rp := m(issuer["role_policy"])
	seal := m(m(p["revocation"])["seal"])
	sid := s(seal["txid"]) + ":" + fmt.Sprint(n(seal["vout"]))
	for _, cause := range []string{"CRED_ISSUER_CLOSED", "NAME_ROLE_CHANGED"} {
		for _, x := range cl {
			b := m(x)
			sub := m(b["subject"])
			if b["cause"] == cause && sub["subject_kind"] == "role" && sub["name"] == issuer["name"] && equal(sub["registration"], issuer["registration"]) && sub["role"] == "grant" && sub["policy_sha256"] == hash(rp) {
				if cause == "CRED_ISSUER_CLOSED" && n(v.ch["tip_height"]) >= n(sub["cutoff_height"]) || cause == "NAME_ROLE_CHANGED" && recentHeight < n(sub["retired_before_height"]) {
					return cause
				}
			}
		}
	}
	if cl[hash(p)] != nil {
		return "GRANT_CLOSED"
	}
	if cl["seal:"+sid] != nil || cl[sid] != nil {
		return "SEAL_SPENT"
	}
	return ""
}

// backing checks an ordinary root grant against live authority and its committed issuance frame.
// Each non-implemented evidence class is kept distinct from a protocol refusal.
func (v verifier) backing(grant, path, st, extra M, session bool) string {
	p := m(grant["payload"])
	if c := v.wire(grant, "seallink-grant/1", nil); c != "" {
		return c
	}
	if c := v.window(p); c != "" {
		return c
	}
	rev := m(p["revocation"])
	if rev["mode"] != "seal" || rev["kind"] == "single_use" {
		if session {
			return "SESSION_INVALID"
		}
		return "FEDERATION_POLICY_DENIED"
	}
	if p["executor_ref"] != nil && !session {
		return "FEDERATION_POLICY_DENIED"
	}
	blocks := m(v.ch["blocks"])
	height := blocks[s(p["recent_block"])]
	if height == nil {
		return "CHAIN_RECENCY_INVALID"
	}
	h := n(height)
	if h > n(v.ch["tip_height"]) {
		return "CHAIN_RECENCY_INVALID"
	}
	if c := v.closed(st, p, h); c != "" {
		return c
	}
	issuer := m(p["issuer"])
	if p["parent"] != nil || issuer == nil {
		return "incomplete: delegated backing grant's parent proof, stop seal and full attenuation"
	}
	if p["guardian_context"] != nil {
		return "incomplete: backing grant needs an active, slot-bound guardian quorum"
	}
	if c := domain.Issuer(v.root, v.ch, issuer, grant, "grant", -1, copyM(v.cfg, v.i, extra)); c != "" {
		return c
	}
	if c := v.callCode("name_resolve", M{"name": issuer["name"], "check_role": "grant", "expected_registration": issuer["registration"], "expected_owner_policy": issuer["owner_policy"], "presented_role_policy": issuer["role_policy"], "recent_block_height": height}); c != "" {
		return c
	}
	if _, _, c := v.resolve(issuer, false, true); c != "" {
		return c
	}
	if path["issuance_txid"] == nil {
		return "CHAIN_FRAME_INVALID"
	}
	if c := domain.Issuance(v.root, v.ch, grant, path, copyM(v.cfg, v.i, extra)); c != "" {
		return c
	}
	if c := v.callCode("seal", M{"seal": rev["seal"], "required_depth": max(uint64(1), n(p["min_depth"]), n(v.cfg["operator_min_depth"]))}); c != "" {
		return c
	}
	// Expiry at issuance is an authenticated historical name-state property.
	tx, ok := domain.Confirmed(v.ch, s(path["issuance_txid"]))
	if !ok {
		return "CHAIN_FRAME_INVALID"
	}
	anchors := n(tx["confirmed_height"])
	name := m(m(v.ch["names"])[s(issuer["name"])])
	var expiry uint64
	var d uint64
	switch v.ch["network"] {
	case "main":
		d = 36000
	case "regtest":
		d = 30
	default:
		return "CHAIN_MISMATCH"
	}
	for _, row := range a(name["updates"]) {
		u := m(row)
		if n(u["confirmed_height"]) <= anchors {
			expiry = max(expiry, n(u["confirmed_height"])+d)
		}
	}
	if expiry == 0 {
		return "incomplete: authenticated issuer expiry at the grant's issuance height"
	}
	if n(p["not_after_height"]) > expiry {
		return "GRANT_WINDOW_CLOSED"
	}
	contract := m(extra["contract_env"])
	if contract == nil {
		contract = m(extra["contract"])
	}
	if p["contract_id"] != nil && contract == nil && session {
		return "SESSION_INVALID"
	}
	if c := v.checkContract(p["contract_id"], contract, copyM(extra, M{"checked_grant_payload": p}), false); c != "" {
		return c
	}
	return ""
}
func exactDecimal(v any) (*big.Int, bool) {
	text := s(v)
	if text == "" {
		if _, ok := v.(fmt.Stringer); ok {
			text = fmt.Sprint(v)
		}
	}
	if text == "" || len(text) > 1 && text[0] == '0' || strings.Trim(text, "0123456789") != "" {
		return nil, false
	}
	i, ok := new(big.Int).SetString(text, 10)
	return i, ok && i.BitLen() <= 64
}
