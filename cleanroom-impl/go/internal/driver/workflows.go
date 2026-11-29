package driver

import (
	"fmt"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/protocol"
	"sort"
	"strings"
)

func observationError(stage string, o protocol.Observation) protocol.Observation {
	return protocol.Missing(fmt.Sprintf("%s: observed %s/%s %s", stage, o.Verdict, o.Code, o.Incomplete))
}

// Check real reconstructed counters. The wanted amount is compared only after reading the account.
func balances(root string, state, cfg obj, checks any) string {
	j, e := journal.Open(root, state, cfg)
	if e != nil {
		return e.Error()
	}
	for _, v := range arr(checks) {
		w := m(v)
		n, ok := protocol.Uint(w["expected"])
		if !ok {
			return "non-integer balance observation"
		}
		got := j.Balance(str(w["scope"]), str(w["qkey"]), str(w["bucket_id"]))
		if got != n {
			return fmt.Sprintf("quota balance: obtained %d, expected %d", got, n)
		}
	}
	return ""
}
func sharedJournal(i obj) obj {
	if j := m(i["journal"]); j != nil {
		return overlay(j, nil)
	}
	return obj{"journal_id": i["journal_id"]}
}
func callState(root, name string, i, cfg obj, j *obj) protocol.Observation {
	req := make(obj, len(i)+1)
	for k, v := range i {
		req[k] = v
	}
	req["journal"] = *j
	obs := dispatchSingle(root, name, req, cfg)
	if live := m(obs.Effects["journal"]); live != nil {
		*j = live
	}
	return obs
}
func stepInputs(i, s obj) obj {
	arg := obj{}
	for _, k := range []string{"chain", "executor_cfg", "trusted_origin_issuer_pins", "manifests", "enabled_modules"} {
		if x, ok := i[k]; ok {
			arg[k] = x
		}
	}
	for k, v := range s {
		switch {
		case k == "label", k == "kind", strings.HasPrefix(k, "expect_"), strings.HasPrefix(k, "want_"):
			continue
		}
		arg[k] = v
	}
	return arg
}
func postOf(s obj, o protocol.Observation, j obj) string {
	var keys []string
	for k := range s {
		if strings.HasPrefix(k, "expect_") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		key := strings.TrimPrefix(k, "expect_")
		actual, ok := o.Effects[key]
		if !ok {
			switch key {
			case "head_commitment":
				actual, ok = j["commitment"]
			case "pos", "total_entries":
				actual, ok = j["pos"]
			}
		}
		if !ok {
			return "missing observed " + key
		}
		if !equal(actual, s[k]) {
			return "postcondition mismatch: " + key
		}
	}
	return ""
}

func workflow(root, runner string, i, cfg obj) (protocol.Observation, bool) {
	empty := protocol.Observation{}
	switch runner {
	case "historical_rereg":
		for _, pair := range []struct {
			op         string
			req        obj
			want, code string
		}{
			{"name_resolve", obj{"name": i["name"], "expected_owner_policy": i["new_owner_policy"], "expected_registration": i["new_registration"]}, "ADMIT", ""},
			{"name_resolve", obj{"name": i["name"], "expected_owner_policy": i["old_owner_policy"], "expected_registration": i["old_registration"]}, "REFUSE", "NAME_OWNER_MISMATCH"},
			{"credential", obj{"credential": i["old_credential"], "anchor_txid": i["old_anchor_txid"]}, "ADMIT", ""},
			{"credential", obj{"credential": i["post_expiry_credential"], "anchor_txid": i["post_expiry_anchor_txid"]}, "REFUSE", "NAME_EXPIRED"},
		} {
			pair.req["chain"] = i["chain"]
			o := dispatchSingle(root, pair.op, pair.req, cfg)
			if o.Verdict != pair.want || o.Code != pair.code || o.Incomplete != "" {
				return observationError(pair.op, o), true
			}
		}
		return protocol.Admit(), true
	case "session_lifecycle", "multi_step_journal", "restart_recovery", "sibling_rows_replay":
		j := sharedJournal(i)
		groups := []string{"steps"}
		if runner == "restart_recovery" {
			groups = []string{"pre_restart_steps", "post_restart_steps"}
		}
		token := ""
		var last protocol.Observation
		for _, group := range groups {
			if group == "post_restart_steps" {
				o := callState(root, "replay_restart", i, cfg, &j)
				if o.Verdict != "ADMIT" {
					return observationError("restart", o), true
				}
			}
			for n, step := range arr(i[group]) {
				s := m(step)
				op := str(s["kind"])
				if op == "" {
					op = "invocation"
				}
				req := stepInputs(i, s)
				cfg2 := overlay(cfg, nil)
				if v, ok := req["enabled_modules"]; ok {
					cfg2["enabled_modules"] = v
				}
				if req["token"] == "__FROM_OPEN__" {
					if token == "" {
						return protocol.Missing(fmt.Sprintf("%s[%d]: no token from a successful open", group, n)), true
					}
					req["token"] = token
				}
				last = callState(root, op, req, cfg2, &j)
				if t := str(last.Effects["token"]); t != "" {
					token = t
				}
				if last.Verdict == "ADMIT" && op == "invocation" && req["receipt_env"] != nil {
					last = callState(root, "commit_result", req, cfg2, &j)
				}
				verdict := str(s["want_verdict"])
				if verdict == "" {
					verdict = "ADMIT"
				}
				if last.Incomplete != "" || verdict != last.Verdict || str(s["want_refusal"]) != last.Code {
					return observationError(fmt.Sprintf("%s[%d] %s", group, n, op), last), true
				}
				if fail := postOf(s, last, j); fail != "" {
					return protocol.Missing(fmt.Sprintf("%s[%d] %s", group, n, fail)), true
				}
			}
		}
		if runner == "sibling_rows_replay" {
			live := j
			expected := i["check_balances"]
			o := callState(root, "replay_restart", i, cfg, &j)
			if o.Verdict != "ADMIT" {
				return observationError("replay", o), true
			}
			if e := balances(root, live, cfg, expected); e != "" {
				return protocol.Missing("live " + e), true
			}
			if e := balances(root, j, cfg, expected); e != "" {
				return protocol.Missing("replayed " + e), true
			}
		}
		out := protocol.Admit()
		out.Effects = obj{"journal": j, "head_commitment": j["commitment"]}
		return out, true
	case "single_use_anti_dos":
		j := sharedJournal(i)
		for _, p := range []string{"foreign", "good"} {
			req := overlay(i, obj{"invocation": i[p+"_invocation"], "use_txid": i[p+"_use_txid"]})
			o := callState(root, "invocation", req, cfg, &j)
			if p == "foreign" {
				if o.Verdict != "REFUSE" || o.Code != "SEAL_SPENT" || o.Effects["zero_writes"] != true {
					return observationError("foreign spend with zero writes", o), true
				}
			} else if o.Verdict != "ADMIT" {
				return observationError("actual grantee", o), true
			}
		}
		return protocol.Admit(), true
	case "commit_edge", "two_phase_commit":
		j := sharedJournal(i)
		if i["skip_phase1"] != true {
			o := callState(root, "admit_and_reserve", i, cfg, &j)
			if o.Verdict != "ADMIT" {
				return observationError("admit_and_reserve", o), true
			}
		}
		if i["retry_before_commit"] == true {
			o := callState(root, "invocation", i, cfg, &j)
			if o.Effects["zero_writes"] != true {
				return observationError("precommit retry without writes", o), true
			}
			return o, true
		}
		if i["self_contained_restart"] == true {
			o := callState(root, "replay_restart", i, cfg, &j)
			if o.Verdict != "ADMIT" {
				return observationError("before commit: replay", o), true
			}
		}
		result := callState(root, "commit_result", i, cfg, &j)
		if result.Verdict != "ADMIT" {
			return result, true
		}
		if second := i["second_receipt_env"]; second != nil {
			result = callState(root, "commit_result", overlay(i, obj{"receipt_env": second}), cfg, &j)
			if result.Verdict != "ADMIT" {
				return result, true
			}
		}
		for n, ex := range arr(i["extra_commits"]) {
			s := m(ex)
			r := callState(root, "commit_result", overlay(i, obj{"receipt_env": s["receipt_env"]}), cfg, &j)
			if r.Verdict != str(s["want_verdict"]) || r.Code != str(s["want_refusal"]) || r.Incomplete != "" || postOf(s, r, j) != "" {
				return observationError(fmt.Sprintf("extra commit %d", n), r), true
			}
			if s["check_balances"] != nil {
				if e := balances(root, j, cfg, s["check_balances"]); e != "" {
					return protocol.Missing(e), true
				}
			}
		}
		if runner == "two_phase_commit" || i["post_restart_new_invocation"] != nil || i["admit_replay_after_p2"] == true {
			if i["drop_receipt_blob_on_restart"] == true {
				j = overlay(j, nil)
				j["receipt_store"] = obj{}
			}
			r := callState(root, "replay_restart", i, cfg, &j)
			if r.Verdict != "ADMIT" {
				return r, true
			}
			req := overlay(i, nil)
			if inv := i["post_restart_new_invocation"]; inv != nil {
				req["invocation"] = inv
			}
			result = callState(root, "invocation", req, cfg, &j)
		}
		return result, true
	default:
		return empty, false
	}
}
