package sessions

import (
	"crypto/rand"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strconv"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/wire"
)

// OpenOpts configures one verify_session_open call.
type OpenOpts struct {
	// Token, when set, replaces the CSPRNG output (deterministic conformance harness hook);
	// it is still subject to the strict 64-lowercase-hex format gate.
	Token    string
	HasToken bool
}

// OpenResult is the outcome of verify_session_open.
type OpenResult struct {
	Code      string
	Token     string // bearer_token returned once on op = "open"
	SessionID string
	Entry     map[string]any
	Detail    string // diagnostic only (refusal site)
}

func fail(c string) OpenResult { return OpenResult{Code: c, Detail: site()} }

// site returns the caller's caller source position (diagnostics only).
func site() string {
	_, f, l, ok := runtime.Caller(2)
	if !ok {
		return ""
	}
	return filepath.Base(f) + ":" + strconv.Itoa(l)
}

// presented resolves proof_path entry i to the presented grant envelope (by grant_id, else
// positionally, mirroring the §4 Step 3a presentation-bundle lookup).
func presented(bundle map[string]any, pp []any) ([]map[string]any, bool) {
	byID := map[string]map[string]any{}
	var ordered []map[string]any
	for _, g := range chain.A(bundle, "grants") {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		byID[hex.EncodeToString(wire.ObjectID(gm))] = gm
		ordered = append(ordered, gm)
	}
	var out []map[string]any
	for i, e := range pp {
		em, _ := e.(map[string]any)
		if g, ok := byID[chain.S(em, "grant_id")]; ok {
			out = append(out, g)
		} else if i < len(ordered) {
			out = append(out, ordered[i])
		} else {
			return nil, false
		}
	}
	return out, true
}

// forbiddenForm reports a backing grant form that can never back a bearer session
// (single_use revocation or window_only mode).
func forbiddenForm(p map[string]any) bool {
	rv := chain.Mp(p, "revocation")
	return chain.S(rv, "kind") == "single_use" || chain.S(rv, "mode") == "window_only"
}

// activeNAU returns every active calendar not_after_unix over leaf, root, contract, framework.
func activeNAU(b *exec.Backing, contract, framework map[string]any) []int64 {
	var out []int64
	for _, p := range []map[string]any{b.Leaf, b.Root} {
		if n, ok := chain.I(p, "not_after_unix"); ok {
			out = append(out, n)
		}
	}
	for _, c := range []map[string]any{contract, framework} {
		if n, ok := chain.I(chain.Mp(c, "window"), "not_after_unix"); ok {
			out = append(out, n)
		}
	}
	return out
}

func contractIDOf(b *exec.Backing) string {
	if c := chain.S(b.Leaf, "contract_id"); c != "" {
		return c
	}
	return chain.S(b.Root, "contract_id")
}

// Open implements verify_session_open (SPEC-06 §5 item 1) for op = open | extend | close.
// req carries the chain, fenced journal, executor_cfg (req.Cfg), local options and the
// presentation bundle (grants, contract, framework_contract, disclosed_clauses, manifests,
// recipient_auth_proof, recipient_manifest, origin bundles).
func Open(req *exec.Request, so any, o OpenOpts) OpenResult {
	// Module gate (CONFORMANCE.md §1.1): fail closed with zero journal writes.
	if !enabled(req) {
		return fail("ACTION_UNSUPPORTED")
	}
	w := wire.VerifyObject(so, &wire.Options{Modules: req.O.Modules, AllowedFido2Origins: req.O.AllowedFido2Origins, ExpectedType: "seallink-session-open/1"})
	if w.Code != "" {
		return fail(w.Code)
	}
	env, p := w.Obj, w.Payload
	v, j := req.V, req.J
	if v == nil {
		return fail("CHAIN_UNHEALTHY")
	}
	op := chain.S(p, "op")
	now := v.Now()
	// executor binding of the session-open itself
	ex := chain.Mp(p, "executor")
	if chain.S(ex, "name") != chain.S(req.Cfg, "name") || chain.S(ex, "key") != chain.S(req.Cfg, "key") {
		return fail("GRANT_EXECUTOR_MISMATCH")
	}
	// time bounds
	exp := pnum(p, "exp")
	if pnum(p, "iat") > now {
		return fail("SESSION_INVALID")
	}
	if op != "close" && (exp <= now || exp > now+MaxSessionSeconds) {
		return fail("SESSION_INVALID")
	}
	// consistent chain observation (strictest class: the session spans every capability)
	if c := v.CheckObservation(chain.ObsConfig{PinnedNetwork: req.O.PinnedNetwork, PinnedGenesis: req.O.PinnedGenesis, RequireBracket: req.O.RequireBracket, RiskClass: 1}); c != "" {
		return fail(c)
	}
	if chain.S(p, "network") != v.Network() || chain.S(p, "genesis") != v.Genesis() {
		return fail("CHAIN_MISMATCH")
	}
	// backing grant presentation and forbidden forms
	pp := chain.A(p, "proof_path")
	grants, ok := presented(req.Bundle, pp)
	if !ok {
		return fail("SESSION_INVALID")
	}
	for _, g := range grants {
		if forbiddenForm(chain.Mp(g, "payload")) {
			return fail("SESSION_INVALID")
		}
	}
	// complete SPEC-06 §4 backing-grant chain admission
	b, code := exec.VerifyBacking(&exec.BackingRequest{V: req, ProofPath: pp})
	if code != "" {
		return OpenResult{Code: code, Detail: "backing"}
	}
	leafID := b.IDs[len(b.IDs)-1]
	contract, _ := req.Bundle["contract"].(map[string]any)
	framework, _ := req.Bundle["framework_contract"].(map[string]any)
	disclosed := chain.Mp(req.Bundle, "disclosed_clauses")
	// per-capability admission (registered + supported, bearer-eligible, contract, text ban)
	requireConfig := false
	for _, c := range chain.A(b.Leaf, "capabilities") {
		cm, _ := c.(map[string]any)
		action := chain.S(cm, "action")
		reg := actionReg(req.Cfg, action)
		if reg == nil || !supported(req.Cfg, action) {
			return fail("INVOKE_ACTION_DENIED")
		}
		if ab, _ := chain.B(reg, "allows_bearer_session"); !ab {
			return fail("SESSION_INVALID")
		}
		if rc, _ := chain.B(reg, "requires_contract"); rc && contractIDOf(b) == "" {
			return fail("GRANT_CONTRACT_REQUIRED")
		}
		if mech, _ := chain.B(reg, "mechanical"); mech {
			for _, x := range []map[string]any{b.Root, b.Leaf} {
				if _, has := x["terms_text"]; has {
					return fail("GRANT_TEXT_FORBIDDEN")
				}
			}
		}
		if action == "agent/session" {
			requireConfig = true
		}
	}
	// Step 8 contract / framework verification + Step 12 calendar recheck
	if cid := contractIDOf(b); cid != "" {
		if c := contractCheck(req, cid, b.Leaf, contract, framework, disclosed, requireConfig); c != "" {
			return fail(c)
		}
	}
	// recipient authentication (close: recipient OR autonomous root issuer via link.grant)
	if c := recipientAuth(req, env, p, chain.Mp(b.Leaf, "recipient")); c != "" {
		issuerOK := op == "close" && !b.Ward && signedBy(req, env, p, chain.Mp(chain.Mp(b.RootEnv, "signatures"), "policy"), "up")
		if !issuerOK {
			return fail(c)
		}
	}
	// replay: a session-open nonce is single-use across the journal
	tab := Load(j)
	nonce := chain.S(p, "nonce")
	if tab.Nonces[nonce] {
		return fail("INVOKE_REPLAY")
	}
	if j != nil {
		if _, used := j.Nonces[nonce]; used {
			return fail("INVOKE_REPLAY")
		}
	}
	slot := chain.S(p, "slot_binding")
	quotas, _ := p["quotas"].([]any)
	if quotas == nil {
		quotas = []any{}
	}
	body := map[string]any{"grant_id": leafID, "slot_binding": slot, "op": op, "nonce": nonce, "expires_at": num(exp), "recorded_at": num(now)}
	res := OpenResult{}
	switch op {
	case "open":
		if c := openQuotaChecks(req, b, quotas); c != "" {
			return fail(c)
		}
		if c := expWithinNAU(exp, activeNAU(b, contract, framework)); c != "" {
			return fail(c)
		}
		sid := hex.EncodeToString(wire.ObjectID(env))
		if _, exists := tab.ByID[sid]; exists {
			return fail("INVOKE_REPLAY")
		}
		tok := o.Token
		if !o.HasToken {
			var buf [32]byte
			if _, err := rand.Read(buf[:]); err != nil {
				return fail("SESSION_INVALID")
			}
			tok = hex.EncodeToString(buf[:])
		}
		if !TokenOK(tok) {
			return fail("SESSION_INVALID")
		}
		rrh, ok := chain.I(chain.Mp(v.M, "blocks"), chain.S(b.Root, "recent_block"))
		if !ok {
			return fail("SESSION_INVALID")
		}
		body["session_id"] = sid
		body["token_sha256"] = TokenHash(tok)
		body["quotas"] = quotas
		body["proof_path"] = pp
		body["root_recent_height"] = num(rrh)
		res.Token, res.SessionID = tok, sid
	case "extend", "close":
		sid := chain.S(p, "session_id")
		s := tab.ByID[sid]
		if s == nil || s.Closed || s.GrantID != leafID || s.Slot != slot {
			return fail("SESSION_INVALID")
		}
		body["session_id"] = sid
		res.SessionID = sid
		if op == "close" {
			break
		}
		if now >= s.Exp {
			return fail("SESSION_INVALID")
		}
		if !nonWidening(s.Quotas, quotas) {
			return fail("SESSION_INVALID")
		}
		if c := openQuotaChecks(req, b, quotas); c != "" {
			return fail(c)
		}
		if c := expWithinNAU(exp, activeNAU(b, contract, framework)); c != "" {
			return fail(c)
		}
		if TokenOK(s.TokenHash) {
			body["token_sha256"] = s.TokenHash
		}
		body["quotas"] = quotas
		body["proof_path"] = pp
		if s.HasRRH {
			body["root_recent_height"] = num(s.RRH)
		}
	default:
		return fail("SESSION_INVALID")
	}
	if j == nil {
		return fail("JOURNAL_LOST")
	}
	e, code := j.Append("session-state", body)
	if code != "" {
		return fail(code)
	}
	res.Entry = e
	return res
}

func supported(cfg map[string]any, action string) bool {
	// SPEC-GAP (shared with exec): an omitted executor_cfg.actions list means every
	// registered action is supported.
	if cfg["actions"] == nil {
		return true
	}
	for _, a := range chain.A(cfg, "actions") {
		if a == action {
			return true
		}
	}
	return false
}

// openQuotaChecks enforces the session quota ceilings (<= backing grant, SESSION_INVALID)
// and the registry required_quotas of every backing capability (QUOTA_EXCEEDED).
func openQuotaChecks(req *exec.Request, b *exec.Backing, quotas []any) string {
	if !quotasBounded(quotas, b.Leaf) {
		return "SESSION_INVALID"
	}
	for _, c := range chain.A(b.Leaf, "capabilities") {
		cm, _ := c.(map[string]any)
		reg := actionReg(req.Cfg, chain.S(cm, "action"))
		if !requiredQuotasPresent(reg, chain.S(cm, "target"), chain.A(cm, "quotas"), quotas) {
			return "QUOTA_EXCEEDED"
		}
	}
	return ""
}

func expWithinNAU(exp int64, naus []int64) string {
	for _, n := range naus {
		if exp > n {
			return "SESSION_INVALID"
		}
	}
	return ""
}
