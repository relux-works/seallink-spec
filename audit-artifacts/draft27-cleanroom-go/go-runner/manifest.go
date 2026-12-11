package seallink

import (
	"bytes"
	"encoding/json"
	"maps"
	"strconv"
)

func journalManifestKey(name string, registration M) manifestKey {
	return manifestKey{name, Str(registration["txid"]), Int(registration["vout"])}
}
func (j *FencedJournal) ManifestHead(name string, registration M) M {
	j.mu.Lock()
	defer j.mu.Unlock()
	return journalClone(j.manifests[journalManifestKey(name, registration)])
}

// RecordManifest receives the manifest already verified against confirmed m.h
// history. priorAnchorActive refers to the stored anchor on this same ChainView.
func (j *FencedJournal) RecordManifest(scope ChainScope, head M, priorAnchorActive, recordHead bool, root string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	next := journalClone(head)
	key := journalManifestKey(Str(next["name"]), Obj(next["registration"]))
	old := j.manifests[key]
	removed := journalClone(Obj(old["removed_sets"]))
	if removed == nil {
		removed = M{}
	}
	setPins := Obj(next["sets"])
	if len(setPins) == 0 {
		delete(next, "sets")
	}
	oldSets := Obj(old["sets"])
	for k, v := range setPins {
		if watermark, exists := removed[k]; exists && Int(Obj(v)["seq"]) <= Int(watermark) {
			return "MANIFEST_ROLLBACK"
		}
	}
	if old != nil {
		if Int(old["seq"]) == Int(next["seq"]) && old["manifest_sha256"] == next["manifest_sha256"] && old["anchoring_txid"] == next["anchoring_txid"] {
			return ""
		}
		newer := Int(next["seq"]) > Int(old["seq"])
		if priorAnchorActive && !newer {
			return "MANIFEST_ROLLBACK"
		}
		for k, v := range oldSets {
			pin := Obj(v)
			q, present := setPins[k]
			if !present {
				if newer && (removed[k] == nil || Int(pin["seq"]) > Int(removed[k])) {
					removed[k] = pin["seq"]
				}
				continue
			}
			current := Obj(q)
			if priorAnchorActive && (Int(current["seq"]) < Int(pin["seq"]) || (Int(current["seq"]) == Int(pin["seq"]) && current["sha256"] != pin["sha256"])) {
				return "MANIFEST_ROLLBACK"
			}
		}

	}
	if !recordHead {
		return ""
	}
	if len(removed) > 0 {
		next["removed_sets"] = removed
	} else {
		delete(next, "removed_sets")
	}
	return j.appendLocked(scope, "manifest-head", next, root)
}

func journalClosureKey(cause string, subject M) string {
	if subject["subject_kind"] == "log_seal" {
		reg := Obj(subject["registration"])
		logID := defaultString(subject["log_id"], "*")
		key := "log_seal:" + cause + ":" + Str(subject["name"]) + ":" + Str(reg["txid"]) + ":" + strconv.FormatInt(Int(reg["vout"]), 10) + ":" + logID
		if floor, present := subject["min_log_root_height"]; present {
			key += ":mrh=" + strconv.FormatInt(Int(floor), 10)
		}
		return key
	}
	sub := journalClone(subject)
	if sub["subject_kind"] == "log" && cause == "LOG_COMPROMISED" {
		delete(sub, "role")
	}
	if sub["subject_kind"] == "guardian_slot" {
		delete(sub, "slot")
	}
	if sub["subject_kind"] == "role" {
		delete(sub, "cutoff_height")
		delete(sub, "retired_before_height")
	}
	// SPEC-06 §6 keys non-role closures by subject across all causes.
	if sub["subject_kind"] != "role" {
		cause = ""
	}
	var key bytes.Buffer
	_ = json.NewEncoder(&key).Encode([]any{cause, sub})
	return key.String()
}
func (j *FencedJournal) Closure(cause string, subject M) M {
	j.mu.Lock()
	defer j.mu.Unlock()
	body := j.closures[journalClosureKey(cause, subject)]
	if body["cause"] != cause {
		return nil
	}
	return journalClone(body)
}
func (j *FencedJournal) RecordClosure(scope ChainScope, body M, root string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	sub := Obj(body["subject"])
	cause := Str(body["cause"])
	if sub["subject_kind"] == "guardian_slot" && sub["slot"] != nil {
		body = journalClone(body)
		sub = Obj(body["subject"])
		delete(sub, "slot")
	}
	old := j.closures[journalClosureKey(cause, sub)]
	if old != nil {
		o := Obj(old["subject"])
		switch {
		case (sub["subject_kind"] == "log_seal" || sub["subject_kind"] == "role" && cause == "CRED_ISSUER_CLOSED") && o["cutoff_height"] != nil && (sub["cutoff_height"] == nil || Int(sub["cutoff_height"]) < Int(o["cutoff_height"])):
		case sub["subject_kind"] == "role" && cause == "NAME_ROLE_CHANGED" && Int(sub["retired_before_height"]) > Int(o["retired_before_height"]):
		default:
			return ""
		}
	}
	return j.appendLocked(scope, "closure", body, root)
}

// postAuthManifest resolves the same confirmed pin after verifying the caller.
// The resolver rechecks continuity and the old anchor under this ChainView.
func postAuthManifest(in M, name string, manifest M, mods []string, root string, j *FencedJournal) Result {
	if j == nil || in["record_head"] == false || name == "" {
		return ledgerVerdict("")
	}
	i := maps.Clone(in)
	i["name"] = name
	i["check_manifest"] = true
	if manifest != nil {
		i["manifests"] = M{name: manifest}
	}
	r, _ := ResolveName(i, mods, root, j)
	return r
}
