package seallink

import (
	"encoding/hex"
	"maps"
)

func verifyModeratorVerdict(in M, mods []string, root string) Result {
	ch := Obj(in["chain"])
	observation := maps.Clone(in)
	observation["risk_class"] = 2
	if c := ObserveChain(ch, observation); c != "" {
		return refused(c)
	}
	contract, c := checkedDoc(root, in["contract"], "seallink-contract/1", mods, in)
	if c != "" {
		return refused(c)
	}
	cp := docPayload(contract)
	scope := journalRunnerScope(in)
	if !scoped(cp, scope) {
		return refused("CHAIN_MISMATCH")
	}
	var j *FencedJournal
	if seed := Obj(in["journal"]); seed != nil {
		j, c = JournalFromSeed(seed, scope, root, mods...)
		if c != "" {
			return refused(c)
		}
		if c = j.Check(scope); c != "" {
			return refused(c)
		}
	}
	mod := Obj(cp["moderation"])
	opts := CryptoOptions{ExpectedPolicy: expectedSigner("bip340", Str(mod["moderator_key"]), "")}
	check := func(v any) (M, string) {
		env, c := checkedDoc(root, v, "seallink-verdict/1", mods, in)
		if c != "" {
			return nil, c
		}
		p := docPayload(env)
		if !scoped(p, scope) {
			return nil, "CHAIN_MISMATCH"
		}
		if mod == nil || p["contract_id"] != contentID(cp) || p["rules_sha256"] != mod["rules_sha256"] {
			return nil, "CONTRACT_TERMS_MISMATCH"
		}
		if c = CryptoEnvelope(env, opts); c != "" {
			return nil, c
		}
		return p, ""
	}
	p, c := check(in["verdict"])
	if c != "" {
		return refused(c)
	}
	if partyKeysOverlap(Arr(cp["parties"])) {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	checker := contractCheck{in: in, chain: ch, contract: cp, modules: mods, root: root, scope: scope,
		height: Int(ch["tip_height"]), clock: Int(ch["now"])}
	// Checking a moderator's separation from a ward uses verified origin
	// history. This detached check must not advance persistent state.
	if j != nil {
		checker.journal, c = j.commandPreview(scope)
		if c != "" {
			return refused(c)
		}
	}
	if c = checker.neutralSigner(M{"m": 1, "pks": []any{mod["moderator_key"]}}); c != "" {
		return refused(c)
	}
	if Int(p["ordinal"]) > 1 {
		if in["prev_verdict"] == nil {
			return refused("CONTRACT_TERMS_MISMATCH")
		}
		prev, c := check(in["prev_verdict"])
		if c != "" {
			return refused(c)
		}
		if prev["grant_id"] != p["grant_id"] || Int(prev["ordinal"])+1 != Int(p["ordinal"]) || p["prev_verdict_id"] != contentID(prev) {
			return refused("CONTRACT_TERMS_MISMATCH")
		}
	} else if p["prev_verdict_id"] != nil {
		return refused("CONTRACT_TERMS_MISMATCH")
	}
	if id, ok := in["anchor_txid"]; ok {
		tx := Obj(Obj(ch["txs"])[Str(id)])
		if tx == nil || !activeRecord(ch, tx) {
			return refused("CHAIN_FRAME_INVALID")
		}
		f, c := txFrame(tx)
		b, _ := Canonical(p)
		if c != "" || f["action"] != "0x03" || f["commitment"] != hex.EncodeToString(taggedBytes("seallink-verdict/1", b)) {
			return refused("CHAIN_FRAME_INVALID")
		}
		if c := CheckWitness(ch, tx); c != "" {
			return refused(c)
		}
		if Int(ch["tip_height"])-Int(tx["confirmed_height"])+1 < max(int64(1), Int(in["operator_min_depth"])) {
			return refused("CHAIN_DEPTH_INSUFFICIENT")
		}
	}
	return ledgerVerdict("")
}
func domainRun(runner string, in M, mods []string, root string) (Result, bool) {
	switch runner {
	case "verdict":
		return verifyModeratorVerdict(in, mods, root), true
	case "historical_rereg":
		for _, holder := range []string{"new", "old"} {
			x := maps.Clone(in)
			x["expected_owner_policy"] = in[holder+"_owner_policy"]
			x["expected_registration"] = in[holder+"_registration"]
			r, _ := ResolveName(x, mods, root, nil)
			want := ""
			if holder == "old" {
				want = "NAME_OWNER_MISMATCH"
			}
			if expected := ledgerVerdict(want); r.Refusal != expected.Refusal || r.Verdict != expected.Verdict {
				return traceFailure(holder+" live registration", r, expected.Verdict, expected.Refusal), true
			}
		}
		for _, phase := range []string{"old", "post_expiry"} {
			x := maps.Clone(in)
			x["credential"] = in[phase+"_credential"]
			x["anchor_txid"] = in[phase+"_anchor_txid"]
			r, ok := LogRun("credential", x, mods, root)
			if !ok {
				return incomplete("historical credential"), true
			}
			want := "ADMIT"
			if phase == "post_expiry" {
				want = "REFUSE"
			}
			if r.Verdict != want || phase == "post_expiry" && r.Refusal != "NAME_EXPIRED" {
				code := ""
				if phase == "post_expiry" {
					code = "NAME_EXPIRED"
				}
				return traceFailure(phase+" credential", r, want, code), true
			}
		}
		return ledgerVerdict(""), true
	}
	return Result{}, false
}
