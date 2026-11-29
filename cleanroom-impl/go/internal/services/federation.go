package services

import "seallink.audit/go/internal/protocol"

func (v verifier) federation() protocol.Observation {
	const bad = "FEDERATION_POLICY_DENIED"
	i := v.i
	ctx, policy := m(i["peer_ctx"]), m(i["policy"])
	if v.ch == nil || m(i["journal"]) == nil {
		return obs(bad)
	}
	j, e := v.open()
	if e != nil {
		return obs(e.Error())
	}
	st := j.Snapshot()
	grant := m(i["grant"])
	p := m(grant["payload"])
	executor := m(p["executor"])
	if executor == nil || p["executor_ref"] != nil {
		return obs(bad)
	}
	if c := v.wire(grant, "seallink-grant/1", nil); c != "" {
		return obs(c)
	}
	if c := v.window(p); c != "" {
		return obs(c)
	}
	phase := s(ctx["phase"])
	if phase != "pii_disclosure" && phase != "screening" {
		return obs(bad)
	}
	if m(p["revocation"])["mode"] != "seal" || m(p["revocation"])["kind"] == "single_use" {
		return obs(bad)
	}
	if local := m(policy["local_executor"]); local != nil && !equal(local, executor) {
		return obs("GRANT_EXECUTOR_MISMATCH")
	}
	recipient := m(p["recipient"])
	if phase == "screening" {
		peer := s(ctx["peer_id"])
		if peer == "" || !member(policy["trusted_peers"], peer) || recipient["mode"] == "name" && recipient["name"] != peer {
			return obs(bad)
		}
		if n(ctx["peer_tier"]) < n(policy["peer_min_tier"]) {
			return obs(bad)
		}
		for _, v := range a(p["capabilities"]) {
			if len(a(m(v)["quotas"])) == 0 {
				return obs(bad)
			}
		}
	} else {
		if recipient["mode"] != "name" || !member(policy["trusted_peers"], s(recipient["name"])) {
			return obs(bad)
		}
		hops := a(ctx["route_hops"])
		if len(hops) != 1 || m(hops[0])["actor"] != recipient["name"] || m(hops[0])["role"] != "counterparty" {
			return obs(bad)
		}
		cmd := m(ctx["approval_command"])
		if cmd == nil {
			return obs("DEVICE_UNAUTHORIZED")
		}
		ap := m(cmd["payload"])
		args := m(ap["arguments"])
		if ap["command"] != "approve-pii-disclosure" || n(ap["level"]) != 2 || ap["target_executor"] != executor["name"] {
			return obs("DEVICE_UNAUTHORIZED")
		}
		if ap["owner"] != m(p["issuer"])["name"] || args["recipient_name"] != recipient["name"] || args["grant_id"] != hash(p) || args["fields_sha256"] != ctx["fields_sha256"] || args["route_mode"] != "direct" {
			return obs(bad)
		}
		if x := ctx["expected_target_executor"]; x != nil && x != ap["target_executor"] {
			return obs("DEVICE_UNAUTHORIZED")
		}
	}
	if c := v.callCode("chain_obs", M{"risk_class": 2}); c != "" {
		return obs(c)
	}
	if c := v.backing(grant, ctx, st, copyM(i, ctx), false); c != "" {
		return obs(c)
	}
	if phase == "screening" {
		if credential := m(ctx["credential"]); credential != nil {
			if c := v.callCode("credential", copyM(ctx, M{"credential": credential})); c != "" {
				return obs(c)
			}
		}
		return protocol.Missing("phase-1 peer identity proof and quota-to-peer binding are unspecified (SPEC-07 §3)")
	}
	op := copyM(ctx, M{"command": ctx["approval_command"], "journal": st, "expected_target_executor": executor["name"], "is_foreign_service": false})
	result := v.call("owner_command", op)
	return result
}
