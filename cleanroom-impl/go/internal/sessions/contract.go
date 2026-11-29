package sessions

import (
	"encoding/hex"
	"sort"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/schema"
	"seallink-cleanroom/internal/wire"
)

// contractCheck performs the live contract / framework verification that SPEC-06 §5 item 2
// requires on every bearer use (and that the open re-runs as part of §4 Step 8 / Step 12):
//
//	durable contract closure (SEAL_SPENT) -> presentation (CONTRACT_NOT_PRESENTED) -> wire /
//	chain pin / ID recomputation -> framework presentation, wire, ID -> live contract_seal and
//	framework seal (SEAL_SPENT, closure journaled) -> height window [not_before_height,
//	not_after_height) and calendar not_after_unix (GRANT_WINDOW_CLOSED) -> machine clause
//	disclosure (CONTRACT_TERMS_MISMATCH) -> runtime config (CONTRACT_CONFIG_MISMATCH).
//
// cid is the backing grant contract_id; requireConfig marks an agent/session backing grant
// (PROFILE-agent-v1 §6: contract.config_sha256 mandatory).
func contractCheck(req *exec.Request, cid string, grant, contract, framework, disclosed map[string]any, requireConfig bool) string {
	v, j := req.V, req.J
	now := v.Now()
	closed := func(id string) bool {
		if j == nil || id == "" {
			return false
		}
		_, ok := j.Closed("contract", id)
		return ok
	}
	if closed(cid) {
		return "SEAL_SPENT"
	}
	if contract == nil {
		return "CONTRACT_NOT_PRESENTED"
	}
	fid := chain.S(contract, "framework_id")
	if closed(fid) {
		return "SEAL_SPENT"
	}
	check := func(doc map[string]any, id string) string {
		if w := wire.VerifyObject(doc, &wire.Options{Modules: req.O.Modules, ExpectedType: "seallink-contract/1"}); w.Code != "" {
			return w.Code
		}
		if chain.S(doc, "network") != v.Network() || chain.S(doc, "genesis") != v.Genesis() {
			return "CHAIN_MISMATCH"
		}
		if hex.EncodeToString(wire.ObjectID(doc)) != id {
			return "CONTRACT_ID_MISMATCH"
		}
		return ""
	}
	if c := check(contract, cid); c != "" {
		return c
	}
	if fid != "" {
		if framework == nil {
			return "CONTRACT_NOT_PRESENTED"
		}
		if c := check(framework, fid); c != "" {
			return c
		}
	}
	depth := req.O.OperatorMinDepth
	if depth < 1 {
		depth = 1
	}
	live := func(doc map[string]any, id string) string {
		seal := chain.Mp(doc, "seal")
		if seal == nil {
			return "CONTRACT_SEAL_MISSING"
		}
		if j != nil && j.SealClosed(chain.S(seal, "txid"), pnum(seal, "vout")) {
			return "SEAL_SPENT"
		}
		r := v.EvaluateSeal(seal, depth)
		switch r.Code {
		case "":
			return ""
		case "SEAL_SPENT":
			if j != nil {
				extra := map[string]any{"observed_height": num(v.TipHeight())}
				if r.Spend != nil && r.Spend.Txid != "" {
					extra["spend_txid"] = r.Spend.Txid
				}
				j.AddClosure(map[string]any{"subject_kind": "contract", "subject_id": id}, "SEAL_SPENT", now, extra)
			}
			return "SEAL_SPENT"
		case "CHAIN_SCRIPT_UNSUPPORTED":
			return "CONTRACT_SEAL_MISSING"
		}
		return r.Code
	}
	if c := live(contract, cid); c != "" {
		return c
	}
	if fid != "" {
		if c := live(framework, fid); c != "" {
			return c
		}
	}
	if windowClosed(chain.Mp(contract, "window"), v.TipHeight(), now) {
		return "GRANT_WINDOW_CLOSED"
	}
	if fid != "" && windowClosed(chain.Mp(framework, "window"), v.TipHeight(), now) {
		return "GRANT_WINDOW_CLOSED"
	}
	if c := machineClauses(contract, disclosed, grant); c != "" {
		return c
	}
	cfg := chain.S(contract, "config_sha256")
	if requireConfig && cfg == "" {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	if rt := chain.S(req.Cfg, "runtime_config_sha256"); rt != "" && rt != cfg {
		return "CONTRACT_CONFIG_MISMATCH"
	}
	return ""
}

// windowClosed reports a closed contract window: tip outside [not_before_height,
// not_after_height) or now >= not_after_unix.
func windowClosed(w map[string]any, tip, now int64) bool {
	if nb, ok := chain.I(w, "not_before_height"); ok && tip < nb {
		return true
	}
	if na, ok := chain.I(w, "not_after_height"); ok && tip >= na {
		return true
	}
	if nau, ok := chain.I(w, "not_after_unix"); ok && now >= nau {
		return true
	}
	return false
}

// machineClauses implements SPEC-05 §2.1 item 3 against the presented disclosed_clauses:
// every machine_clause_indices[] entry must be disclosed, recommit to clause_commitments[i],
// validate as a ClauseObject carrying machine_terms, and every grant capability must narrow at
// least one disclosed machine capability.
func machineClauses(ct, disclosed, grant map[string]any) string {
	idx := chain.A(ct, "machine_clause_indices")
	if len(idx) == 0 {
		return ""
	}
	commits := chain.A(ct, "clause_commitments")
	keys := make([]int64, 0, len(idx))
	for _, x := range idx {
		i, ok := wire.Int(x)
		if !ok || i < 0 || i >= int64(len(commits)) {
			return "CONTRACT_TERMS_MISMATCH"
		}
		keys = append(keys, i)
	}
	sort.Slice(keys, func(a, b int) bool { return keys[a] < keys[b] })
	var caps []map[string]any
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
		got, err := merkle.ClauseCommit(salt, clause)
		want, _ := commits[i].(string)
		if err != nil || hex.EncodeToString(got) != want {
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
			return "CONTRACT_CONFIG_MISMATCH"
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
