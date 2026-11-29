package logs

import (
	"seallink-cleanroom/internal/authz"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

// DocOpts configures verify_credential / verify_notary_act / verify_release.
type DocOpts struct {
	AnchorTxid         string
	LogCtx             map[string]any
	HasLogCtx          bool
	ExpectedLogID      string
	Heartbeat          int64
	HasHeartbeat       bool
	AllowReinstatement bool
	OriginBundle       map[string]any
	TrustedPins        []any
	MaxAutomatonSteps  int64
	// credential only
	SupportedKinds []string
	HasSupported   bool
	WithdrawalDoc  map[string]any
	// notary only
	ExpectedNotaryName string
	AllowedNotaries    []any
	HasAllowed         bool
	ExpectedChild      map[string]any
	ContractObj        map[string]any
}

func (o DocOpts) itemOpts(role string) ItemOpts {
	return ItemOpts{Role: role, EntryKind: merkle.LogEntryIssue, ExpectedLogID: o.ExpectedLogID, Heartbeat: o.Heartbeat,
		HasHeartbeat: o.HasHeartbeat, AllowReinstatement: o.AllowReinstatement}
}

// anchored verifies the presenter-supplied signed-form anchor (action) and its depth.
func (x *Ctx) anchored(txid string, action byte, env map[string]any) (int64, string) {
	h, code := x.AnchorFrame(txid, action, contentAddr(env))
	if code != "" {
		return 0, code
	}
	if x.V.Depth(h) < x.EffDepth() {
		return h, cDepth
	}
	return h, ""
}

// logTracked verifies a log_tracked document: inclusion in its role-scoped 0x14 log, issuer
// binding to the log, and the canonical SMT denial proof under `key` (plus optional extra keys).
func (x *Ctx) logTracked(env, p map[string]any, pin map[string]any, role, key string, o DocOpts) (*ItemResult, string) {
	lc := o.LogCtx
	res, code := x.VerifyLogItem(env, str(p["log_id"]), lc, o.itemOpts(role))
	if code != "" {
		return nil, code
	}
	hi := mp(res.Head.P["issuer"])
	if !sameIssuer(str(pin["name"]), pin["registration"], str(hi["name"]), hi["registration"]) {
		return nil, frame()
	}
	d := x.CheckDenial(res.Head, key, mp(lc["smt_proof"]), mp(lc["state_record"]), mp(lc["state_record_inclusion"]), o.AllowReinstatement)
	if d.Code != "" {
		return nil, d.Code
	}
	return res, ""
}

// signerAt verifies env under pin's link.<role> at h (eternal/log_tracked) or at tip with the
// 0x0b cutoff evaluated at h (revocable).
func (x *Ctx) signerAt(pin, env map[string]any, role string, h int64, atTip bool) string {
	hh := h
	r, code := authz.VerifyIssuerRole(x.V, pin, env, role, &hh, authz.IssuerOpts{MaxHistorySteps: x.MaxHistorySteps,
		Profile: x.Profile, RequireWriter: x.RequireWriter, ResolveAtTip: atTip, VerifyEnvelope: true})
	if x.J == nil || r == nil || r.Policy == nil {
		return code
	}
	ph := names.PolicyHash(r.Policy)
	name := str(pin["name"])
	switch code {
	case cIssuerClose:
		// persist a cutoff-scoped role closure (SPEC-02 §6 / SPEC-06 §4 Step 7 analogue) so
		// later evaluations stay closed even if the 0x0b leaves the chain view.
		if hc, ok := authz.MinHC(r.Breaks, role, ph); ok {
			var reg any
			if r.Res != nil {
				reg = r.Res.Registration
			}
			subj := map[string]any{"subject_kind": "role", "name": name, "registration": reg, "role": role, "policy_sha256": ph, "cutoff_height": jnum(hc)}
			x.J.AddClosure(subj, cIssuerClose, x.V.Now(), map[string]any{"observed_height": jnum(x.V.TipHeight())})
		}
	case "":
		for _, cl := range x.J.Closures {
			sj := cl.Subject
			if cl.Cause != cIssuerClose || sj == nil || str(sj["subject_kind"]) != "role" || str(sj["role"]) != role || str(sj["name"]) != name || str(sj["policy_sha256"]) != ph {
				continue
			}
			if co, ok := num(sj["cutoff_height"]); !ok || h >= co {
				return cIssuerClose
			}
		}
	}
	return code
}

// docClosed checks a persisted journal `credential` closure for a document.
func (x *Ctx) docClosed(env map[string]any) string {
	if x.J == nil {
		return ""
	}
	for _, id := range []string{objectID(env), contentAddr(env)} {
		if cause, ok := x.J.Closed("credential", id); ok {
			if cause == "" {
				cause = cForCause
			}
			return cause
		}
	}
	return ""
}

// revocableSeal evaluates a document's revocation / notary seal; a spend carrying the
// cause action (0x0a / 0x05) refuses CRED_REVOKED_FOR_CAUSE, a plain spend SEAL_SPENT.
func (x *Ctx) revocableSeal(env, p map[string]any, seal map[string]any, causeAction byte, doc map[string]any) string {
	sr := x.V.EvaluateSeal(seal, x.EffDepth())
	if sr.Code == "" {
		return ""
	}
	if sr.Code != cSealSpent {
		return sr.Code
	}
	id := objectID(env)
	subj := map[string]any{"subject_kind": "credential", "subject_id": id}
	if sr.Spend != nil && sr.Spend.Tx != nil {
		if f, _, ok := frameIn(sr.Spend.Tx, causeAction, ""); ok {
			if doc != nil {
				r := wire.VerifyObject(doc, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-credential-withdrawal/1"})
				if r.Code != "" {
					return frame()
				}
				if str(doc["credential_id"]) != id || str(doc["genesis"]) != str(p["genesis"]) || hx(wire.Digest(doc)) != hx(f.Commitment) {
					return frame()
				}
			}
			if x.J != nil {
				if c := x.J.AddClosure(subj, cForCause, x.V.Now(), map[string]any{"spend_txid": sr.Spend.Txid}); c != "" {
					return c
				}
			}
			return cForCause
		}
	}
	if x.J != nil {
		extra := map[string]any{}
		if sr.Spend != nil && hex64.MatchString(sr.Spend.Txid) {
			extra["spend_txid"] = sr.Spend.Txid
		}
		if c := x.J.AddClosure(subj, cSealSpent, x.V.Now(), extra); c != "" {
			return c
		}
	}
	return cSealSpent
}

// subjectNameAt verifies a NamePin subject at height h (nil = tip), consulting the subject's
// origin bundle when supplied.
func (x *Ctx) subjectNameAt(pin map[string]any, h *int64, o DocOpts, historical bool) string {
	res, code := names.Resolve(x.V, str(pin["name"]), names.Opts{ExpectedRegistration: mp(pin["registration"]),
		ExpectedOwnerPolicy: mp(pin["owner_policy"]), AtHeight: h, MaxHistorySteps: x.MaxHistorySteps,
		RequireWriter: x.RequireWriter, Profile: x.Profile, HasOriginBundle: o.OriginBundle != nil})
	if code != "" {
		return code
	}
	if o.OriginBundle != nil {
		st, code := origin.Gate(x.V, res, origin.GateOpts{TrustedPins: o.TrustedPins, AtHeight: h, Bundle: o.OriginBundle,
			Journal: x.J, OperatorMinDepth: x.OperatorMinDepth, MaxAutomatonSteps: o.MaxAutomatonSteps,
			MaxHistorySteps: x.MaxHistorySteps, HistoricalOnly: historical})
		if code != "" {
			return code
		}
		// SPEC-04 §6.1 item 4: exact canonical NamePin equality with the active binding
		// (ORIGIN_BINDING_INVALID when the pinned binding was superseded).
		if st != nil && st.OriginID != "" && st.EffectiveName != "" {
			if st.EffectiveName != str(pin["name"]) || (st.EffectiveOwnerPolicy != nil && !sameJSON(st.EffectiveOwnerPolicy, pin["owner_policy"])) {
				return "ORIGIN_BINDING_INVALID"
			}
		}
	}
	return ""
}

// subjectOrigin verifies an origin-mode subject against the presented origin bundle.
func (x *Ctx) subjectOrigin(originID string, h *int64, o DocOpts, historical bool) string {
	if o.OriginBundle == nil {
		return cOrigin
	}
	st, code := origin.VerifyStatus(x.V, o.OriginBundle, origin.GateOpts{TrustedPins: o.TrustedPins, AtHeight: h,
		Bundle: o.OriginBundle, Journal: x.J, OperatorMinDepth: x.OperatorMinDepth, MaxAutomatonSteps: o.MaxAutomatonSteps,
		MaxHistorySteps: x.MaxHistorySteps, HistoricalOnly: historical})
	if code != "" {
		return code
	}
	if st == nil || st.OriginID != originID {
		return cOrigin
	}
	return ""
}

// VerifyCredential implements verify_credential (SPEC-05 §4.2, SL-CONT-010).
func (x *Ctx) VerifyCredential(envAny any, o DocOpts) string {
	if x.V == nil {
		return cUnhealthy
	}
	r := wire.VerifyObject(envAny, &wire.Options{Modules: x.Modules, ExpectedType: "seallink-credential/1"})
	if r.Code != "" {
		return r.Code
	}
	env, p := r.Obj, r.Payload
	if o.HasSupported {
		ok := false
		for _, k := range o.SupportedKinds {
			if k == str(p["credential_kind"]) {
				ok = true
			}
		}
		if !ok {
			return cWireType
		}
	}
	if c := x.chainMatch(p); c != "" {
		return c
	}
	lifecycle := str(p["lifecycle"])
	pin := mp(p["issuer"])
	id := objectID(env)
	var hAnchor int64
	switch lifecycle {
	case "eternal", "revocable":
		h, code := x.anchored(o.AnchorTxid, ledger.ActionCredentialOrOrigin, env)
		if code != "" {
			return code
		}
		hAnchor = h
	case "log_tracked":
		res, code := x.logTracked(env, p, pin, "cred", "cred:"+id+"|*", o)
		if code != "" {
			return code
		}
		hAnchor = res.HAnchor
	default:
		return cWireMember
	}
	historical := lifecycle != "revocable"
	var at *int64
	if historical {
		at = &hAnchor
	}
	// Step 5: subject.
	subj := mp(p["subject"])
	switch str(subj["mode"]) {
	case "name":
		if c := x.subjectNameAt(mp(subj["name_pin"]), at, o, historical); c != "" {
			return c
		}
	case "origin":
		if c := x.subjectOrigin(str(subj["origin_id"]), at, o, historical); c != "" {
			return c
		}
	}
	// Step 6: issuer link.cred + 0x0b.
	if c := x.signerAt(pin, env, "cred", hAnchor, !historical); c != "" {
		return c
	}
	// Step 7: windows.
	if c := x.window(p); c != "" {
		return c
	}
	// Step 8: persisted closure & revocable seal.
	if c := x.docClosed(env); c != "" {
		return c
	}
	if lifecycle == "revocable" {
		if c := x.revocableSeal(env, p, mp(p["revocation_seal"]), ledger.ActionCredentialWithdrawal, o.WithdrawalDoc); c != "" {
			return c
		}
	}
	return ""
}

// window enforces not_before_height <= tip < not_after_height and now < not_after_unix.
func (x *Ctx) window(p map[string]any) string {
	tip := x.V.TipHeight()
	if nb, ok := num(p["not_before_height"]); ok && tip < nb {
		return cWindow
	}
	if na, ok := num(p["not_after_height"]); ok && tip >= na {
		return cWindow
	}
	if nu, ok := num(p["not_after_unix"]); ok && x.V.Now() >= nu {
		return cWindow
	}
	return ""
}
