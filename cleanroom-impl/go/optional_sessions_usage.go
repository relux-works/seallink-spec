package main

import (
	"fmt"
	"strconv"
	"strings"
)

func sessionDebitAmount(kind, unit, action string, args obj) (uint64, bool) {
	var fields []string
	required := false
	switch kind {
	case "seallink/count":
		if action == "agent/session" && unit == "starts" && (args["op"] == "checkpoint" || args["op"] == "halt") {
			return 0, true
		}
		return 1, true
	case "seallink/bytes":
		fields = []string{"size_bytes", "max_output_bytes", "max_bytes"}
	case "seallink/duration":
		fields = []string{"max_duration_sec", "max_wall_sec"}
	case "seallink/tokens":
		fields = []string{"max_tokens"}
		required = true
	case "seallink/cost":
		fields = []string{"max_cost"}
		required = true
	case "seallink/coins":
		fields = []string{"amount"}
		required = true
	default:
		return 0, false
	}
	for _, k := range fields {
		if v, ok := args[k]; ok {
			return constraintUint(v)
		}
	}
	return 1, !required
}
func sessionBucket(w string, anchor, tip, now uint64) string {
	if w == "term" {
		return w
	}
	kind, sz, ok := strings.Cut(w, ":")
	n, e := strconv.ParseUint(sz, 10, 64)
	if !ok || e != nil || n == 0 {
		return ""
	}
	switch kind {
	case "seconds":
		return fmt.Sprintf("sec:%d", now-now%n)
	case "blocks":
		if tip >= anchor {
			return fmt.Sprintf("blk:%d", tip-(tip-anchor)%n)
		}
	}
	return ""
}
func sessionMeter(in, ss, cap, leaf, j obj) ([]any, string) {
	bal, ok := stateBalances(j)
	if !ok {
		return nil, "JOURNAL_LOST"
	}
	chain := object(in["chain"])
	now, h := num(chain["now"]), num(chain["tip_height"])
	var ds []any
	for _, cv := range list(cap["quotas"]) {
		cq := object(cv)
		var sq obj
		for _, sv := range list(ss["quotas"]) {
			s := object(sv)
			if grantQuota(cq) == grantQuota(s) {
				sq = s
				break
			}
		}
		if sq == nil {
			continue
		}
		amt, ok := sessionDebitAmount(str(cq["kind"]), str(cq["unit"]), str(cap["action"]), object(in["arguments"]))
		if !ok {
			return nil, "QUOTA_EXCEEDED"
		}
		bucket := sessionBucket(str(cq["window"]), num(leaf["not_before_height"]), h, now)
		if bucket == "" {
			return nil, "QUOTA_EXCEEDED"
		}
		for _, ac := range []string{"session", "own"} {
			grant := ss["grant_id"]
			scope := ac + ":" + str(grant)
			limit := cq["max"]
			if ac == "session" {
				scope = "session:" + str(ss["session_id"])
				limit = sq["max"]
			}
			d := obj{"account": ac, "grant_id": grant, "quota_kind": cq["kind"], "resource": cq["resource"], "unit": cq["unit"], "window": cq["window"], "bucket_id": bucket, "amount": strconv.FormatUint(amt, 10)}
			key := stateQKey(d)
			if strings.HasPrefix(bucket, "sec:") && num(object(j["quota_watermarks"])[key]) > now {
				return nil, "QUOTA_CLOCK_REGRESSION"
			}
			ceiling, ok := constraintUint(limit)
			used := bal[stateAccount{scope, key, bucket}]
			if !ok || used > ceiling || amt > ceiling-used {
				return nil, "QUOTA_EXCEEDED"
			}
			ds = append(ds, d)
		}
	}
	if ds == nil {
		ds = []any{}
	}
	return ds, ""
}
func sessionCapWhere(cap, args, meta obj) bool {
	for k, op := range object(cap["where"]) {
		if !predicateMatch(object(op), args[k]) {
			return false
		}
		if cap["action"] == "mail/read" && (k == "folder" || k == "sender_domain" || k == "max_bytes") {
			key := k
			if k == "max_bytes" {
				key = "size_bytes"
			}
			if !predicateMatch(object(op), meta[key]) {
				return false
			}
		}
	}
	return true
}
func sessionReplay(re obj, kind string, b obj) bool {
	if kind == "session-use" {
		ss := sessionByID(re, b["session_id"])
		if ss == nil || ss["closed"] == true || ss["grant_id"] != b["grant_id"] {
			return false
		}
		marks := stateField(re, "quota_watermarks")
		for _, v := range list(b["debits"]) {
			line := object(v)
			if strings.HasPrefix(str(line["window"]), "seconds:") {
				key := stateQKey(line)
				if num(marks[key]) > num(b["recorded_at"]) {
					return false
				}
				marks[key] = b["recorded_at"]
			}
		}
		return true
	}
	var ss obj
	if b["op"] == "open" {
		if sessionByID(re, b["session_id"]) != nil {
			return false
		}
		hash := str(b["token_sha256"])
		refs := stateField(re, "sessions")
		if refs[hash] != nil {
			return false
		}
		ss = obj{"token_sha256": hash}
		refs[hash] = ss
	} else {
		ss = sessionByID(re, b["session_id"])
		if ss == nil || ss["closed"] == true || ss["grant_id"] != b["grant_id"] || ss["slot_binding"] != b["slot_binding"] {
			return false
		}
		if b["op"] == "extend" && !sessionQuotasFit(list(b["quotas"]), list(ss["quotas"])) {
			return false
		}
	}
	for k, v := range b {
		ss[k] = v
	}
	ss["exp"] = b["expires_at"]
	ss["closed"] = b["op"] == "close"
	return true
}
func optBearer(in optMap) string {
	if !enabled(in)["bearer-sessions"] {
		return "ACTION_UNSUPPORTED"
	}
	j := object(in["journal"])
	chain := object(in["chain"])
	sessionToken := str(in["token"])
	request := shallow(in)
	action := str(in["action"])
	act := sessionAction(object(in["executor_cfg"]), action)
	if act != nil {
		request["risk_class"] = act["risk_class"]
	}
	if c := coreObserve(request); c != "" {
		return c
	}
	if c := continuity(j); c != "" {
		return c
	}
	ss := sessionLookup(j, sessionToken)
	if ss == nil || ss["closed"] == true || num(chain["now"]) >= num(ss["exp"]) || in["slot_binding"] != ss["slot_binding"] || act == nil || act["allows_bearer_session"] != true || str(in["target"]) == "" || object(in["arguments"]) == nil {
		return "SESSION_INVALID"
	}
	env := object(in["grant_env"])
	leaf := payload(env)
	if env == nil || digest(wireJCS(leaf)) != ss["grant_id"] {
		return "SESSION_INVALID"
	}
	if c := wireCheck(env, in, "seallink-grant/1"); c != "" {
		return c
	}
	grants := []any{env}
	root := leaf
	if leaf["parent"] != nil {
		pr := object(in["parent_grant_env"])
		if pr == nil {
			return "SESSION_INVALID"
		}
		root = payload(pr)
		grants = []any{pr, env}
		if digest(wireJCS(root)) != object(leaf["parent"])["grant_id"] {
			return "SESSION_INVALID"
		}
	}
	if !optGrantWindow(chain, root) || !optGrantWindow(chain, leaf) || invocationClosures(j, grants) != "" {
		return "SESSION_INVALID"
	}
	if c := sessionContract(in, leaf, object(in["contract_env"]), object(in["framework_contract_env"]), false, 0); c != "" {
		return c
	}
	if cfg := object(in["executor_cfg"]); cfg != nil && leaf["executor"] != nil {
		e := object(leaf["executor"])
		if cfg["name"] != e["name"] || cfg["key"] != e["key"] {
			return "GRANT_EXECUTOR_MISMATCH"
		}
	}
	args := object(in["arguments"])
	if !schemaValid(str(act["args_schema"]), args) {
		return "WIRE_MEMBER"
	}
	var matched obj
	exists := false
	for _, cv := range list(leaf["capabilities"]) {
		cap := object(cv)
		if cap["action"] != action || cap["target"] != in["target"] {
			continue
		}
		exists = true
		if sessionCapWhere(cap, args, object(in["actual_message_meta"])) {
			matched = cap
			break
		}
	}
	if !exists {
		return "SESSION_INVALID"
	}
	if matched == nil {
		return "INVOKE_CONSTRAINT_FAILED"
	}
	if !sessionRequired(matched, list(ss["quotas"]), act) {
		return "QUOTA_EXCEEDED"
	}
	if code := sessionExecutor(in, leaf, root); code != "" {
		return code
	}
	path := list(ss["proof_path"])
	if len(path) != 0 && len(path) != len(grants) || len(grants) > 1 && len(path) != 2 {
		return "SESSION_INVALID"
	}
	if rb, ok := uintVal(object(chain["blocks"])[str(root["recent_block"])]); !ok || num(ss["root_recent_height"]) != rb {
		return "SESSION_INVALID"
	}
	if code := sessionAuthority(in, grants, path); code != "" {
		if strings.HasPrefix(code, "UNIMPLEMENTED") {
			return code
		}
		return "SESSION_INVALID"
	}
	if leaf["contract_id"] != nil {
		return "UNIMPLEMENTED_CONTRACT_ADMISSION"
	}
	debits, c := sessionMeter(in, ss, matched, leaf, j)
	if c != "" {
		return c
	}
	body := obj{"action": action, "session_id": ss["session_id"], "grant_id": ss["grant_id"], "recorded_at": chain["now"], "debits": debits}
	if c := appendJournal(in, j, "session-use", body); c != "" {
		return c
	}
	for _, v := range debits {
		d := object(v)
		if strings.HasPrefix(str(d["window"]), "seconds:") {
			stateField(j, "quota_watermarks")[stateQKey(d)] = chain["now"]
		}
	}
	return "ADMIT"
}
func optLifecycle(in optMap) string {
	j := authJournal(in)
	token := ""
	firstFailure := ""
	for _, v := range list(in["steps"]) {
		step := object(v)
		a := stateMerge(in, step)
		a["journal"] = j
		if b := object(a["bundle"]); b != nil && step["manifests"] == nil && b["manifests"] != nil {
			a["manifests"] = b["manifests"]
		}
		before := num(j["pos"])
		var code, current string
		switch step["kind"] {
		case "session_open":
			code, current = sessionOpen(a)
			if current != "" {
				token = current
			}
		case "bearer_session":
			if a["token"] == "__FROM_OPEN__" {
				a["token"] = token
			}
			code = optBearer(a)
		case "replay_restart":
			fresh, e, ok := stateRestart(a, j)
			if !ok {
				code = "UNIMPLEMENTED_REPLAY"
			} else if e != "" {
				code = e
			} else {
				j = fresh
				code = "ADMIT"
			}
		default:
			code = "UNIMPLEMENTED_SESSION_STEP"
		}
		passed := stateStepMatch(code, step)
		if step["expect_zero_writes"] == true && num(j["pos"]) != before {
			passed = false
		}
		if step["expect_bearer_token"] == true && !coreHex(current, 32) {
			passed = false
		}
		if n, ok := uintVal(step["expect_debit_count"]); ok {
			e := list(j["entries"])
			if len(e) == 0 || object(e[len(e)-1])["kind"] != "session-use" || uint64(len(list(object(object(e[len(e)-1])["body"])["debits"]))) != n {
				passed = false
			}
		}
		if step["check_balances"] != nil && !stateCheckBalances(j, step["check_balances"]) {
			passed = false
		}
		if !passed && firstFailure == "" {
			firstFailure = fmt.Sprintf("SESSION_ASSERTION_FAILED[%s got %s]", str(step["label"]), code)
		}
	}
	if firstFailure != "" {
		return firstFailure
	}
	return "ADMIT"
}
