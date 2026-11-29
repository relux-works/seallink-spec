// Package authz resolves authoritative signing policies of name-anchored issuers
// (SPEC-03 §1.2, SPEC-05 §4.1 item 4 `0x0b` compromise cutoffs, SL-WIRE-013 item 4).
package authz

import (
	"encoding/hex"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/hashes"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

// Break is one authenticated 0x0b CredentialBreak reconstructed from name history.
type Break struct {
	Role       string
	PolicyHash string
	HC         int64
	Height     int64
}

// CandidatePolicies collects every role policy preimage observable for a name: direct keys
// in any update plus presented ThresholdPolicies.
func CandidatePolicies(res *names.Resolution, presented ...map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	add := func(p map[string]any) {
		if p != nil {
			out[names.PolicyHash(p)] = p
		}
	}
	for _, u := range append(append([]*names.Update{}, res.All...), res.Mempool...) {
		for _, role := range names.Roles {
			rp := names.Role(u.Value, role)
			if rp.Key != "" {
				add(names.SingleKeyPolicy(rp.Key))
			}
		}
	}
	for _, p := range presented {
		add(p)
	}
	return out
}

// Breaks reconstructs all authenticated 0x0b breaks in res (owner-authored updates only).
func Breaks(res *names.Resolution, genesis string, cands map[string]map[string]any) []Break {
	var out []Break
	for _, u := range res.All {
		if !u.Authored || !u.Confirmed {
			continue
		}
		for _, f := range u.Frames {
			if f.Err != "" || f.F == nil || f.F.Action != 0x0b {
				continue
			}
			pi := chain.Mp(u.M, "prev_input")
			nameInput := map[string]any{"txid": chain.S(pi, "txid"), "vout": pi["vout"]}
			for _, role := range names.Roles {
				for h, pol := range cands {
					brk := map[string]any{
						"type":               "seallink-credential-break/1",
						"genesis":            genesis,
						"issuer":             map[string]any{"name": res.Name, "registration": res.Registration},
						"role":               role,
						"compromised_policy": pol,
						"name_input":         nameInput,
						"h_c":                names.JSONNum(int64(f.F.HC)),
					}
					td := hashes.Tagged("seallink-credential-break/1", jcs.MustCanonical(brk))
					if hex.EncodeToString(td) == hex.EncodeToString(f.F.TypedDigest) {
						out = append(out, Break{Role: role, PolicyHash: h, HC: int64(f.F.HC), Height: u.Height})
					}
				}
			}
		}
	}
	return out
}

// MinHC returns min(h_c) over breaks matching role and policy hash.
func MinHC(bs []Break, role, policyHash string) (int64, bool) {
	var m int64
	found := false
	for _, b := range bs {
		if b.Role == role && b.PolicyHash == policyHash {
			if !found || b.HC < m {
				m = b.HC
				found = true
			}
		}
	}
	return m, found
}

// IssuerOpts configures VerifyIssuerRole.
type IssuerOpts struct {
	MaxHistorySteps int64
	Profile         chain.Profile
	RequireWriter   bool
	ResolveAtTip    bool           // evaluate role policy at tip instead of anchor height
	Presented       map[string]any // presented role_policy (pin.role_policy)
	VerifyEnvelope  bool           // compare & verify envelope.signatures against the derived policy
}

// Result of issuer role verification.
type Result struct {
	Policy map[string]any
	Res    *names.Resolution
	Live   *names.Resolution
	Breaks []Break
}

// VerifyIssuerRole implements verify_issuer_role_at_height: resolves `pin` (NamePin) at
// anchorHeight (nil = tip), derives link.<role>, checks owner policy, signature policy
// equality + signatures over the envelope, and the 0x0b cutoff (CRED_ISSUER_CLOSED).
func VerifyIssuerRole(v *chain.View, pin map[string]any, env map[string]any, role string, anchorHeight *int64, o IssuerOpts) (*Result, string) {
	name := chain.S(pin, "name")
	op := names.Opts{ExpectedRegistration: chain.Mp(pin, "registration"), MaxHistorySteps: o.MaxHistorySteps, RequireWriter: o.RequireWriter, Profile: o.Profile, AtHeight: anchorHeight}
	if o.ResolveAtTip {
		op.AtHeight = nil
	}
	res, code := names.Resolve(v, name, op)
	if code != "" {
		return &Result{Res: res}, code
	}
	if pol := chain.Mp(pin, "owner_policy"); pol != nil && !names.SamePolicy(pol, res.OwnerPolicy) {
		return &Result{Res: res}, "NAME_OWNER_MISMATCH"
	}
	presented := o.Presented
	if presented == nil {
		presented = chain.Mp(pin, "role_policy")
	}
	pol, code := res.RolePolicy(role, presented, nil)
	if code != "" {
		return &Result{Res: res}, code
	}
	if o.VerifyEnvelope && env != nil {
		sigs := chain.Mp(env, "signatures")
		if sigs == nil || !names.SamePolicy(chain.Mp(sigs, "policy"), pol) {
			return &Result{Res: res, Policy: pol}, "WIRE_SIGNATURE"
		}
		if !wire.VerifySignatureSet(sigs, wire.Digest(chain.Mp(env, "payload")), nil, "up") {
			return &Result{Res: res, Policy: pol}, "WIRE_SIGNATURE"
		}
	}
	// 0x0b compromise cutoff over the full (live) history of this registration.
	live, lcode := names.Resolve(v, name, names.Opts{ExpectedRegistration: chain.Mp(pin, "registration"), MaxHistorySteps: o.MaxHistorySteps, Profile: o.Profile})
	if live == nil {
		live = res
	}
	_ = lcode
	bs := Breaks(live, v.Genesis(), CandidatePolicies(live, pol, presented))
	h := v.TipHeight()
	if anchorHeight != nil {
		h = *anchorHeight
	}
	if hc, ok := MinHC(bs, role, names.PolicyHash(pol)); ok && h >= hc {
		return &Result{Res: res, Live: live, Policy: pol, Breaks: bs}, "CRED_ISSUER_CLOSED"
	}
	return &Result{Res: res, Live: live, Policy: pol, Breaks: bs}, ""
}
