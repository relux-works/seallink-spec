package identity

import (
	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/names"
)

// OwnerCommandReq is one verify_owner_command call (SPEC-03 §6).
type OwnerCommandReq struct {
	Command                map[string]any
	DeviceProof            any
	OwnerManifest          map[string]any
	ExpectedTargetExecutor *string
}

// VerifyOwnerCommand implements verify_owner_command (SPEC-03 §6 items 1-2).
func (e *Env) VerifyOwnerCommand(r *OwnerCommandReq) string {
	if c := wireVerify(r.Command, e.wireOpts("seallink-owner-command/1")); c != "" {
		return c
	}
	p := chain.Mp(r.Command, "payload")
	if c := e.Journal.CheckContinuity(); c != "" {
		return c
	}
	if c := e.V.CheckObservation(e.Obs); c != "" {
		return c
	}
	if c := e.chainID(p); c != "" {
		return c
	}
	// Foreign boundary: device keys are never accepted by foreign services.
	if e.IsForeignService {
		return "DEVICE_UNAUTHORIZED"
	}
	if r.ExpectedTargetExecutor != nil && chain.S(p, "target_executor") != *r.ExpectedTargetExecutor {
		return "DEVICE_UNAUTHORIZED"
	}
	iat, _ := chain.I(p, "iat")
	exp, _ := chain.I(p, "exp")
	now := e.V.Now()
	if !(iat < exp && iat <= now && now < exp) {
		return "INVOKE_TIME_INVALID"
	}
	nonce := chain.S(p, "nonce")
	if _, seen := e.Journal.Nonces[nonce]; seen {
		return "INVOKE_REPLAY"
	}
	level, _ := chain.I(p, "level")
	owner := chain.S(p, "owner")
	res, code := e.resolve(owner, nil, nil)
	if code != "" {
		return code
	}
	if _, code := e.gate(res, true); code != "" {
		return code
	}
	if r.DeviceProof == nil {
		if _, code := e.manifest(res, r.OwnerManifest); code != "" {
			return code
		}
		return "DEVICE_UNAUTHORIZED"
	}
	req := &SetEntryReq{
		Kind: merkle.SetKindDevices, OwnerName: owner, Proof: r.DeviceProof, OwnerManifest: r.OwnerManifest, Res: res,
		Unpinned: "DEVICE_UNAUTHORIZED",
		Check: func(entry map[string]any) string {
			if !names.SamePolicy(chain.Mp(chain.Mp(r.Command, "signatures"), "policy"), entryPolicy(entry)) {
				return "DEVICE_UNAUTHORIZED"
			}
			if c, _ := chain.I(entry, "ceiling"); c < level {
				return "DEVICE_UNAUTHORIZED"
			}
			if level == 2 && chain.S(entry, "presence") == "none" {
				return "DEVICE_UNAUTHORIZED"
			}
			return ""
		},
		Post: func(entry map[string]any) string { return e.verifyPresence(r.Command, entry) },
	}
	if _, code := e.VerifySetEntry(req); code != "" {
		return code
	}
	return e.appendNonce("owner-command", nonce, r.Command, exp)
}
