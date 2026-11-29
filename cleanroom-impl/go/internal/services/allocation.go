package services

// executor checks the concrete NamePin and receipt key, resolving replaceable providers at admission time.
func (v verifier) executor(gp, local M) string {
	const mismatch = "GRANT_EXECUTOR_MISMATCH"
	if local == nil {
		return mismatch
	}
	ref := m(gp["executor_ref"])
	if ref == nil {
		if ex := m(gp["executor"]); ex != nil && ex["name"] == local["name"] && ex["key"] == local["key"] {
			return ""
		}
		return mismatch
	}
	if gp["delegate"] != nil || m(gp["revocation"])["kind"] == "single_use" {
		return "GRANT_EXECUTOR_REF_FORBIDDEN"
	}
	for _, x := range a(gp["capabilities"]) {
		cap := m(x)
		reg := v.action(s(cap["action"]))
		if len(a(cap["quotas"])) > 0 || reg["external_mutation"] == true || reg["allows_executor_ref"] != true {
			return "GRANT_EXECUTOR_REF_FORBIDDEN"
		}
	}
	issuer := m(gp["issuer"])
	if ref["provider_of"] != issuer["name"] {
		return "GRANT_TARGET_UNAUTHORIZED"
	}
	_, holder, c := v.resolve(issuer, true, true)
	if c != "" {
		return c
	}
	var provider M
	for _, x := range a(holder["providers"]) {
		o := m(x)
		if o["label"] == ref["label"] && o["service_type"] == ref["service_type"] {
			provider = m(o["provider"])
			break
		}
	}
	if provider == nil {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	if lp := m(local["pin"]); lp == nil || !equal(provider, lp) {
		return "SERVICE_PROVIDER_UNBOUND"
	}
	_, manifest, c := v.resolve(provider, true, false)
	if c != "" {
		return c
	}
	if provider["name"] != local["name"] || m(manifest["service"])["receipt_key"] != local["key"] {
		return mismatch
	}
	return ""
}
func quotaAmount(kind, action, unit string, args M) (uint64, bool) {
	arg := func(defaultOne bool, names ...string) (uint64, bool) {
		for _, k := range names {
			if x, ok := args[k]; ok {
				u, ok := exactDecimal(x)
				if !ok {
					return 0, false
				}
				return u.Uint64(), true
			}
		}
		if defaultOne {
			return 1, true
		}
		return 0, false
	}
	switch kind {
	case "seallink/count":
		if action == "agent/session" && unit == "starts" && (args["op"] == "checkpoint" || args["op"] == "halt") {
			return 0, true
		}
		return 1, true
	case "seallink/bytes":
		return arg(true, "size_bytes", "max_output_bytes", "max_bytes")
	case "seallink/duration":
		return arg(true, "max_duration_sec", "max_wall_sec")
	case "seallink/coins":
		return arg(false, "amount")
	case "seallink/cost":
		return arg(false, "max_cost")
	case "seallink/tokens":
		return arg(false, "max_tokens")
	}
	return 0, false
}
