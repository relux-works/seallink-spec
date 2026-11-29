// Package services implements the SPEC-07 optional-module verifiers: federated screening &
// progressive PII disclosure (verify_federation_disclosure, SPEC-07 §3, module
// `federated-screening`) and replaceable-service migration (verify_migration, SPEC-07 §2,
// module `service-migration`).
package services

import (
	"encoding/hex"
	"sync"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/contracts"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/identity"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/wire"
)

const (
	ModFederation = "federated-screening"
	ModMigration  = "service-migration"
	fpd           = "FEDERATION_POLICY_DENIED"
)

// FedReq is one verify_federation_disclosure call.
type FedReq struct {
	Exec     *exec.Request  // chain, journal, executor opts; Bundle/Cfg are filled by the verifier
	Id       *identity.Env  // identity verifier env (same chain + journal) for the L2 approval
	Grant    map[string]any // seallink-grant/1 envelope
	Peer     map[string]any // peer_ctx
	Policy   map[string]any // pinned local trust policy
	Modules  map[string]bool
	Obs      chain.ObsConfig
	NameOpts names.Opts
}

func strIn(list []any, s string) bool {
	for _, x := range list {
		if y, _ := x.(string); y == s {
			return true
		}
	}
	return false
}

// VerifyFederationDisclosure implements SPEC-07 §3 (both phases).
func VerifyFederationDisclosure(r *FedReq) string {
	if !r.Modules[ModFederation] {
		return "ACTION_UNSUPPORTED"
	}
	v := r.Exec.V
	if v == nil {
		return fpd
	}
	w := wire.VerifyObject(r.Grant, &wire.Options{Modules: r.Modules, AllowedFido2Origins: r.Exec.O.AllowedFido2Origins, ExpectedType: "seallink-grant/1"})
	if w.Code != "" {
		return w.Code
	}
	g := w.Payload
	if c := v.CheckObservation(r.Obs); c != "" {
		return c
	}
	if chain.S(g, "network") != v.Network() || chain.S(g, "genesis") != v.Genesis() {
		return "CHAIN_MISMATCH"
	}
	if r.Exec.J == nil || r.Policy == nil || r.Peer == nil {
		return fpd
	}
	phase := chain.S(r.Peer, "phase")
	if phase != "screening" && phase != "pii_disclosure" {
		return fpd
	}
	// concrete executor only (never executor_ref)
	if _, ok := g["executor_ref"]; ok || chain.Mp(g, "executor") == nil {
		return fpd
	}
	// a dedicated live revocable UTXO seal (never window_only, never single_use)
	rv := chain.Mp(g, "revocation")
	if chain.S(rv, "mode") != "seal" || chain.S(rv, "kind") == "single_use" || chain.Mp(rv, "seal") == nil {
		return fpd
	}
	grantID := hex.EncodeToString(wire.ObjectID(r.Grant))
	// presentation bundle for the shared SPEC-06 §4 backing-grant admission
	b := map[string]any{"grants": []any{r.Grant}}
	for _, k := range []string{"contract", "framework_contract", "origin_bundle", "origin_bundles_by_oid", "manifests"} {
		if x, ok := r.Peer[k]; ok {
			b[k] = x
		}
	}
	r.Exec.Bundle = b
	if c := r.unrelatedOriginBundle(g); c != "" {
		return c
	}
	pp := map[string]any{"grant_id": grantID}
	if tx, ok := r.Peer["issuance_txid"].(string); ok {
		pp["issuance_txid"] = tx
	}
	if bp, ok := r.Peer["batch_proof"]; ok {
		pp["batch_proof"] = bp
	}
	br := &exec.BackingRequest{V: r.Exec, ProofPath: []any{pp}, SkipExecutorBinding: true}
	if le := chain.Mp(r.Policy, "local_executor"); le != nil {
		r.Exec.Cfg = le
		br.SkipExecutorBinding = false
	}
	if phase == "pii_disclosure" {
		// Phase-2 pii_disclosure is defined for autonomous holders only in v1.0; a
		// ward-represented (guardian-quorum) grant is refused before any chain admission.
		if _, ok := g["guardian_context"]; ok {
			return "WARD_AUTONOMOUS_FORBIDDEN"
		}
	}
	back, code := r.backing(br, g)
	if code == "CHAIN_RECENCY_INVALID" && r.anchorNotAfterRecent(g) {
		// SPEC-GAP G-FED-RECENCY-CODE: an issuance anchor at or below recent_block is an
		// invalid anchor placement (CHAIN_FRAME_INVALID) for the federation live re-check.
		return "CHAIN_FRAME_INVALID"
	}
	if code != "" {
		return code
	}
	if phase == "screening" {
		return r.screening(g)
	}
	return r.disclosure(g, grantID, back)
}

// contractHookMu serializes the Step 8 hook override below.
var contractHookMu sync.Mutex

// backing runs the shared SPEC-06 §4 backing-grant admission with the federation-specific
// Step 8 contract/framework verification (SPEC-07 §3; see SPEC-GAP G-FED-CONTRACT).
//
// exec.VerifyBacking offers no per-call Step 8 override, so the package-level
// exec.ContractCheck hook is swapped for the duration of the call (runners are sequential).
func (r *FedReq) backing(br *exec.BackingRequest, g map[string]any) (*exec.Backing, string) {
	contractHookMu.Lock()
	prev := exec.ContractCheck
	exec.ContractCheck = func(*chain.View, *exec.Request, map[string]any, map[string]any) string { return r.contract(g) }
	defer func() { exec.ContractCheck = prev; contractHookMu.Unlock() }()
	return exec.VerifyBacking(br)
}

// anchorNotAfterRecent reports a known recent_block at or above the confirmed issuance anchor.
func (r *FedReq) anchorNotAfterRecent(g map[string]any) bool {
	v := r.Exec.V
	rh, ok := chain.I(chain.Mp(v.M, "blocks"), chain.S(g, "recent_block"))
	if !ok {
		return false
	}
	ah, ok := v.Confirmed(chain.S(r.Peer, "issuance_txid"))
	return ok && rh >= ah
}

// unrelatedOriginBundle: an origin_bundle presented for a non-origin-bound issuer must still
// verify and bind the exact issuer registration (the backing admission only consults bundles
// of origin-bound issuers).
func (r *FedReq) unrelatedOriginBundle(g map[string]any) string {
	bundle := chain.Mp(r.Peer, "origin_bundle")
	if bundle == nil {
		return ""
	}
	iss := chain.Mp(g, "issuer")
	o := r.NameOpts
	o.ExpectedRegistration = chain.Mp(iss, "registration")
	o.HasOriginBundle = true
	res, code := names.Resolve(r.Exec.V, chain.S(iss, "name"), o)
	if code != "" || origin.DetectOrigin(r.Exec.V, res) != "" {
		return "" // reported (or verified) by the backing admission
	}
	return bindsPin(r.Exec.V, bundle, r.gateOpts(), chain.S(iss, "name"), chain.Mp(iss, "registration"))
}

func (r *FedReq) gateOpts() origin.GateOpts {
	return origin.GateOpts{TrustedPins: r.Exec.O.TrustedPins, Journal: r.Exec.J, OperatorMinDepth: r.Exec.O.OperatorMinDepth,
		MaxAutomatonSteps: r.Exec.O.MaxAutomatonSteps, MaxHistorySteps: r.Exec.O.MaxHistorySteps}
}

// bindsPin verifies an origin bundle and requires its effective (active) binding to be the
// given (name, registration) (ORIGIN_BINDING_INVALID otherwise).
func bindsPin(v *chain.View, bundle map[string]any, o origin.GateOpts, name string, reg map[string]any) string {
	ctx, code := origin.Run(v, bundle, o)
	if code != "" {
		if ctx == nil || ctx.ActiveBinding == nil {
			return code
		}
	}
	ab := ctx.ActiveBinding
	if chain.S(ab, "name") != name || !names.SamePolicy(chain.Mp(ab, "registration"), reg) {
		return "ORIGIN_BINDING_INVALID"
	}
	return code
}

// contract verifies the contract / framework bound by grant.contract_id (SPEC-07 §3: live
// contract/framework seal, contract window & not_after_unix, disclosed machine clauses).
func (r *FedReq) contract(g map[string]any) string {
	v := r.Exec.V
	ct := chain.Mp(r.Peer, "contract")
	if ct == nil {
		return fpd
	}
	if c := wire.VerifyObject(ct, &wire.Options{Modules: r.Modules, ExpectedType: "seallink-contract/1"}).Code; c != "" {
		return c
	}
	if chain.S(ct, "network") != v.Network() || chain.S(ct, "genesis") != v.Genesis() {
		return "CHAIN_MISMATCH"
	}
	if contracts.ContractID(ct) != chain.S(g, "contract_id") {
		return "CONTRACT_ID_MISMATCH"
	}
	docs := []map[string]any{ct}
	if fid := chain.S(ct, "framework_id"); fid != "" {
		fw := chain.Mp(r.Peer, "framework_contract")
		if fw == nil {
			return fpd
		}
		if c := wire.VerifyObject(fw, &wire.Options{Modules: r.Modules, ExpectedType: "seallink-contract/1"}).Code; c != "" {
			return c
		}
		if chain.S(fw, "network") != v.Network() || chain.S(fw, "genesis") != v.Genesis() {
			return "CHAIN_MISMATCH"
		}
		if contracts.ContractID(fw) != fid {
			return "CONTRACT_ID_MISMATCH"
		}
		if chain.S(fw, "framework_id") != "" {
			return "CONTRACT_TERMS_MISMATCH"
		}
		docs = append(docs, fw)
	}
	tip, now := v.TipHeight(), v.Now()
	for _, d := range docs {
		id := contracts.ContractID(d)
		if _, closed := r.Exec.J.Closed("contract", id); closed {
			return "SEAL_SPENT"
		}
		if seal := chain.Mp(d, "seal"); seal != nil {
			d := r.Exec.O.OperatorMinDepth
			if d < 1 {
				d = 1
			}
			res := v.EvaluateSeal(seal, d)
			if res.Code != "" {
				if res.Closing {
					extra := map[string]any{"observed_height": names.JSONNum(tip)}
					if res.Spend != nil && len(res.Spend.Txid) == 64 {
						extra["spend_txid"] = res.Spend.Txid
					}
					if c := r.Exec.J.AddClosure(map[string]any{"subject_kind": "contract", "subject_id": id}, "SEAL_SPENT", now, extra); c != "" {
						return c
					}
				}
				return res.Code
			}
		}
		win := chain.Mp(d, "window")
		if nb, ok := chain.I(win, "not_before_height"); ok && tip < nb {
			return fpd
		}
		if na, ok := chain.I(win, "not_after_height"); ok && tip >= na {
			return fpd
		}
		if contracts.WindowClosedUnix(d, now) {
			return fpd
		}
	}
	if dc, ok := r.Peer["disclosed_clauses"].(map[string]any); ok {
		if c := contracts.VerifyMachineClauses(ct, dc, g); c != "" {
			return c
		}
	}
	return ""
}

// screening implements the Phase 1 admission gate.
func (r *FedReq) screening(g map[string]any) string {
	peer := chain.S(r.Peer, "peer_id")
	if peer == "" || !strIn(chain.A(r.Policy, "trusted_peers"), peer) {
		return fpd
	}
	if rec := chain.Mp(g, "recipient"); chain.S(rec, "mode") == "name" && chain.S(rec, "name") != peer {
		return fpd
	}
	if min, ok := chain.I(r.Policy, "peer_min_tier"); ok {
		if t, ok := chain.I(r.Peer, "peer_tier"); !ok || t < min {
			return fpd
		}
	}
	caps := chain.A(g, "capabilities")
	if len(caps) == 0 {
		return fpd
	}
	for _, c := range caps {
		if len(chain.A(c.(map[string]any), "quotas")) == 0 {
			return fpd
		}
	}
	return ""
}

var forbiddenHopRoles = map[string]bool{"screening_agent": true, "hub": true, "relay": true}

// disclosure implements the Phase 2 targeted (Contour A) disclosure gate.
func (r *FedReq) disclosure(g map[string]any, grantID string, back *exec.Backing) string {
	if back != nil && back.Ward {
		// guardian-quorum PII disclosure for a ward is deferred to a post-v1.0 SLIP
		return "WARD_AUTONOMOUS_FORBIDDEN"
	}
	rec := chain.Mp(g, "recipient")
	if chain.S(rec, "mode") != "name" {
		return fpd
	}
	rname := chain.S(rec, "name")
	if pp := chain.Mp(chain.Mp(r.Policy, "peer_policies"), rname); pp != nil {
		if allow, ok := chain.B(pp, "allow_pii"); ok && !allow {
			return fpd
		}
	}
	hops := chain.A(r.Peer, "route_hops")
	if len(hops) != 1 {
		return fpd
	}
	hop, _ := hops[0].(map[string]any)
	if chain.S(hop, "actor") != rname || forbiddenHopRoles[chain.S(hop, "role")] {
		return fpd
	}
	fields := chain.S(r.Peer, "fields_sha256")
	if fields == "" {
		return fpd
	}
	cmd := chain.Mp(r.Peer, "approval_command")
	cp := chain.Mp(cmd, "payload")
	if cp == nil || chain.S(cp, "command") != "approve-pii-disclosure" {
		return fpd
	}
	if l, _ := chain.I(cp, "level"); l != 2 {
		return fpd
	}
	args := chain.Mp(cp, "arguments")
	if chain.S(args, "grant_id") != grantID || chain.S(args, "recipient_name") != rname ||
		chain.S(args, "route_mode") != "direct" || chain.S(args, "fields_sha256") != fields {
		return fpd
	}
	if chain.S(cp, "owner") != chain.S(chain.Mp(g, "issuer"), "name") {
		return fpd
	}
	target := chain.S(chain.Mp(g, "executor"), "name")
	if et := chain.S(r.Policy, "expected_target_executor"); et != "" && et != target {
		return "DEVICE_UNAUTHORIZED"
	}
	return r.Id.VerifyOwnerCommand(&identity.OwnerCommandReq{
		Command:                cmd,
		DeviceProof:            r.Peer["device_proof"],
		ExpectedTargetExecutor: &target,
	})
}
