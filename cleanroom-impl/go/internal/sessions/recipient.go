package sessions

import (
	"encoding/json"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/names"
	"seallink-cleanroom/internal/wire"
)

func profileOf(v *chain.View) chain.Profile {
	if p, ok := chain.Profiles[v.Network()]; ok {
		return p
	}
	return chain.Profiles["main"]
}

func presenceRank(p string) int {
	switch p {
	case "none":
		return 0
	case "declared":
		return 1
	case "up":
		return 2
	case "uv":
		return 3
	}
	return -1
}

// signedBy reports that env.signatures.policy equals pol and verifies over the typed digest.
func signedBy(req *exec.Request, env, payload, pol map[string]any, presence string) bool {
	sigs := chain.Mp(env, "signatures")
	if sigs == nil || pol == nil || !names.SamePolicy(chain.Mp(sigs, "policy"), pol) {
		return false
	}
	if presence == "" {
		presence = "up"
	}
	return wire.VerifySignatureSet(sigs, wire.Digest(payload), &wire.Options{AllowedFido2Origins: req.O.AllowedFido2Origins}, presence)
}

// recipientAuth authenticates a seallink-session-open/1 against the backing (leaf) grant's
// recipient (SPEC-06 §1.2 recipient modes; named recipients via recipient_auth_proof +
// recipient_manifest, SPEC-06 §4 Step 11a).
func recipientAuth(req *exec.Request, env, payload, rec map[string]any) string {
	switch chain.S(rec, "mode") {
	case "key":
		pol := map[string]any{"m": json.Number("1"), "pks": []any{rec["key"]}}
		if a, ok := rec["alg"]; ok {
			pol["alg"] = a
		}
		if rp, ok := rec["rp_id"]; ok {
			pol["rp_id"] = rp
		}
		if !signedBy(req, env, payload, pol, chain.S(rec, "presence")) {
			return "WIRE_SIGNATURE"
		}
		return ""
	case "group":
		if !signedBy(req, env, payload, chain.Mp(rec, "threshold"), chain.S(rec, "presence")) {
			return "WIRE_SIGNATURE"
		}
		return ""
	case "name":
		return namedRecipient(req, env, payload, rec)
	}
	return "WIRE_SIGNATURE"
}

func namedRecipient(req *exec.Request, env, payload, rec map[string]any) string {
	v, b := req.V, req.Bundle
	name := chain.S(rec, "name")
	res, code := names.Resolve(v, name, names.Opts{ExpectedRegistration: chain.Mp(rec, "registration"), MaxHistorySteps: req.O.MaxHistorySteps,
		RequireWriter: true, Profile: profileOf(v), HasOriginBundle: b["origin_bundles_by_oid"] != nil})
	if code != "" {
		return code
	}
	if !names.SamePolicy(rec["owner_policy"], res.OwnerPolicy) {
		return "NAME_OWNER_MISMATCH"
	}
	if res.Has0x13 {
		oid := ""
		for _, o := range res.Origins {
			oid = o
			break
		}
		if _, ok := chain.Mp(b, "origin_bundles_by_oid")[oid]; !ok {
			return "ORIGIN_STATUS_INCOMPLETE"
		}
	}
	mans := map[string]any{}
	for k, x := range chain.Mp(b, "manifests") {
		mans[k] = x
	}
	if rm, ok := b["recipient_manifest"].(map[string]any); ok {
		mans[name] = rm
	}
	var heads []map[string]any
	if req.J != nil {
		heads = req.J.ManifestHeads
	}
	man, code := res.Manifest(v, mans, heads)
	if code != "" {
		return code
	}
	if chain.Mp(chain.Mp(man, "sets"), "auth") == nil {
		return "MANIFEST_UNAVAILABLE"
	}
	proof, ok := b["recipient_auth_proof"].(map[string]any)
	if !ok {
		return "WIRE_SIGNATURE"
	}
	entry, code := exec.VerifyAuthProofNoSeal(v, proof, man, name)
	if code != "" {
		return code
	}
	var bip []string
	if _, hasAlg := entry["alg"]; !hasAlg {
		if k := chain.S(entry, "key"); k != "" {
			bip = []string{k}
		}
	}
	if c := names.Disjoint(res.Value, res.OwnerPolicy, nil, bip); c != "" {
		return c
	}
	pol := map[string]any{"m": json.Number("1"), "pks": []any{entry["key"]}}
	if a, ok := entry["alg"]; ok {
		pol["alg"] = a
	}
	if rp, ok := entry["rp_id"]; ok {
		pol["rp_id"] = rp
	}
	ep, mp := chain.S(entry, "presence"), chain.S(rec, "min_presence")
	if presenceRank(ep) < presenceRank(mp) {
		return "WIRE_SIGNATURE"
	}
	presence := "up"
	if ep == "uv" || mp == "uv" {
		presence = "uv"
	}
	if !signedBy(req, env, payload, pol, presence) {
		return "WIRE_SIGNATURE"
	}
	return exec.AuthSealCheck(v, req.J, entry, req.O.OperatorMinDepth)
}
