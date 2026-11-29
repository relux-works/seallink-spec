package services

import (
	"encoding/hex"
	"seallink.audit/go/internal/algebra"
	"seallink.audit/go/internal/wire"
	"strconv"
)

func capNarrows(child, parent M) bool {
	if child["action"] != parent["action"] || child["target"] != parent["target"] {
		return false
	}
	for k, p := range m(parent["where"]) {
		c := m(m(child["where"])[k])
		if c == nil || !algebra.Narrows(m(p), c) {
			return false
		}
	}
	cb := a(child["quotas"])
	for _, r := range a(parent["quotas"]) {
		q := m(r)
		candidate := hasQuota(cb, qkey(q))
		if candidate == nil || n(candidate["max"]) > n(q["max"]) {
			return false
		}
		for _, x := range cb {
			t := m(x)
			if t["kind"] == q["kind"] && t["unit"] == q["unit"] && t["resource"] == q["resource"] && t["window"] != q["window"] {
				return false
			}
		}
	}
	return true
}
func (v verifier) terms(grant, co, extra M) bool {
	indices := a(co["machine_clause_indices"])
	if len(indices) == 0 {
		return true
	}
	disclosures := m(extra["disclosed_clauses"])
	commitments := a(co["clause_commitments"])
	var parents []any
	for _, x := range indices {
		idx := n(x)
		if idx >= uint64(len(commitments)) {
			return false
		}
		row := m(disclosures[strconv.FormatUint(idx, 10)])
		cl := m(row["clause"])
		terms := m(cl["machine_terms"])
		if terms == nil || wire.ValidateSchema(v.root, "schemas/contract.schema.json#/$defs/ClauseObject", cl) != nil {
			return false
		}
		salt, e := hex.DecodeString(s(row["salt_hex"]))
		if e != nil || len(salt) != 32 {
			return false
		}
		data, e := wire.ClauseBytes(cl)
		if e != nil || hex.EncodeToString(wire.CryptoDigest("seallink-clause/1", append(salt, data...))) != commitments[idx] {
			return false
		}
		if terms["config_sha256"] != nil && terms["config_sha256"] != co["config_sha256"] {
			return false
		}
		if terms["not_before_height"] != nil && n(grant["not_before_height"]) < n(terms["not_before_height"]) {
			return false
		}
		if terms["not_after_height"] != nil && n(grant["not_after_height"]) > n(terms["not_after_height"]) {
			return false
		}
		parents = append(parents, a(terms["capabilities"])...)
	}
	for _, x := range a(grant["capabilities"]) {
		allowed := false
		for _, y := range parents {
			if capNarrows(m(x), m(y)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}
