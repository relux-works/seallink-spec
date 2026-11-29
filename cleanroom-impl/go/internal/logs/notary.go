package logs

import (
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/wire"
)

// targetBound checks target_sha256 == artifact_target_id(identity) (SL-ARTF-002, SL-CONT-013).
func targetBound(identity map[string]any, target string) bool {
	tid, err := merkle.ArtifactTargetID(identity)
	return err == nil && hx(tid) == target
}

// VerifyNotary implements verify_notary_act (SPEC-05 §5 item 3).
func (x *Ctx) VerifyNotary(envAny any, o DocOpts) string {
	if x.V == nil {
		return cUnhealthy
	}
	r := wire.VerifyObject(envAny, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-notary/1"})
	if r.Code != "" {
		return r.Code
	}
	env, p := r.Obj, r.Payload
	det := mp(p["details"])
	kind := str(p["act_kind"])
	if kind == "artifact-notarization" && !targetBound(mp(det["artifact_identity"]), str(p["target_sha256"])) {
		return cWireMember
	}
	if kind == "contract-ruling" && o.ContractObj != nil {
		if hx(wire.ObjectID(o.ContractObj)) != str(det["contract_id"]) {
			return "CONTRACT_ID_MISMATCH"
		}
		cc := contractClauses(o.ContractObj)
		for _, i := range arr(det["disclosed_clause_indices"]) {
			if n, _ := num(i); n >= int64(len(cc)) {
				// SPEC-05 §5 item 1 says CONTRACT_TERMS_MISMATCH; vectors pin WIRE_INTEGER (SPEC-GAP L-05).
				return "WIRE_INTEGER"
			}
		}
	}
	if c := x.chainMatch(p); c != "" {
		return c
	}
	lifecycle := str(p["lifecycle"])
	pin := mp(p["notary"])
	id := objectID(env)
	var hAnchor int64
	switch lifecycle {
	case "eternal", "revocable":
		h, code := x.anchored(o.AnchorTxid, ledger.ActionNotaryAct, env)
		if code != "" {
			return code
		}
		hAnchor = h
	case "log_tracked":
		res, code := x.logTracked(env, p, pin, "notary", "act:"+id+"|*", o)
		if code != "" {
			return code
		}
		if tp := mp(o.LogCtx["target_smt_proof"]); tp != nil {
			d := x.CheckDenial(res.Head, "target:"+str(p["target_sha256"])+"|*", tp, mp(o.LogCtx["target_state_record"]),
				mp(o.LogCtx["target_state_inclusion"]), o.AllowReinstatement)
			if d.Code != "" {
				return d.Code
			}
		}
		hAnchor = res.HAnchor
	default:
		return cWireMember
	}
	if c := x.signerAt(pin, env, "notary", hAnchor, lifecycle == "revocable"); c != "" {
		return c
	}
	if c := x.docClosed(env); c != "" {
		return c
	}
	if lifecycle == "revocable" {
		if c := x.revocableSeal(env, p, mp(p["notary_seal"]), ledger.ActionNotaryWithdrawal, nil); c != "" {
			return c
		}
	}
	// Step 5: parent-grant notary requirements.
	if ec := o.ExpectedChild; ec != nil {
		if kind != "child-within-parent" || str(det["parent_grant_id"]) != str(ec["parent_grant_id"]) ||
			str(det["child_grant_id"]) != str(ec["child_grant_id"]) || !sameJSON(det["ordinal"], ec["ordinal"]) {
			return "NOTARY_REQUIRED"
		}
	}
	if o.HasAllowed {
		ok := false
		for _, a := range o.AllowedNotaries {
			am := mp(a)
			if am != nil && str(am["name"]) == str(pin["name"]) && sameJSON(am["registration"], pin["registration"]) && sameJSON(am["owner_policy"], pin["owner_policy"]) {
				ok = true
			}
		}
		if !ok {
			return "NOTARY_REQUIRED"
		}
	}
	if o.ExpectedNotaryName != "" && str(pin["name"]) != o.ExpectedNotaryName {
		return "NOTARY_REQUIRED"
	}
	return ""
}

func contractClauses(c map[string]any) []any {
	if p := mp(c["payload"]); p != nil {
		return arr(p["clause_commitments"])
	}
	return arr(c["clause_commitments"])
}

// VerifyRelease implements verify_release (SPEC-05 §7, SL-CONT-013).
func (x *Ctx) VerifyRelease(envAny any, o DocOpts) string {
	_, code := x.VerifyReleaseH(envAny, o)
	return code
}

// VerifyReleaseH verifies a release and returns its anchor height.
func (x *Ctx) VerifyReleaseH(envAny any, o DocOpts) (int64, string) {
	if x.V == nil {
		return 0, cUnhealthy
	}
	r := wire.VerifyObject(envAny, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-release/1"})
	if r.Code != "" {
		return 0, r.Code
	}
	env, p := r.Obj, r.Payload
	if !targetBound(mp(p["artifact_identity"]), str(p["target_sha256"])) {
		return 0, cWireMember
	}
	if c := x.chainMatch(p); c != "" {
		return 0, c
	}
	pin := mp(p["issuer"])
	id := objectID(env)
	var hAnchor int64
	switch str(p["lifecycle"]) {
	case "eternal":
		h, code := x.anchored(o.AnchorTxid, ledger.ActionCredentialOrOrigin, env)
		if code != "" {
			return 0, code
		}
		hAnchor = h
	case "log_tracked":
		res, code := x.logTracked(env, p, pin, "release", "rel:"+id+"|*", o)
		if code != "" {
			return 0, code
		}
		hAnchor = res.HAnchor
	default:
		return 0, cWireMember
	}
	if c := x.signerAt(pin, env, "release", hAnchor, false); c != "" {
		return hAnchor, c
	}
	if c := x.docClosed(env); c != "" {
		return hAnchor, c
	}
	return hAnchor, ""
}
