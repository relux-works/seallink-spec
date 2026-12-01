package seallink

import (
	"bytes"
	"encoding/json"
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
		if priorAnchorActive {
			if Int(next["seq"]) <= Int(old["seq"]) {
				return "MANIFEST_ROLLBACK"
			}
			for k, v := range oldSets {
				pin := Obj(v)
				p, ok := setPins[k]
				if !ok {
					if n := Int(pin["seq"]); n > Int(removed[k]) {
						removed[k] = pin["seq"]
					}
					continue
				}
				q := Obj(p)
				if Int(q["seq"]) < Int(pin["seq"]) || (Int(q["seq"]) == Int(pin["seq"]) && q["sha256"] != pin["sha256"]) {
					return "MANIFEST_ROLLBACK"
				}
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
	sub := journalClone(subject)
	if sub["subject_kind"] == "role" {
		delete(sub, "cutoff_height")
		delete(sub, "retired_before_height")
	}
	var key bytes.Buffer
	_ = json.NewEncoder(&key).Encode([]any{cause, sub})
	return key.String()
}
func (j *FencedJournal) Closure(cause string, subject M) M {
	j.mu.Lock()
	defer j.mu.Unlock()
	return journalClone(j.closures[journalClosureKey(cause, subject)])
}
func (j *FencedJournal) RecordClosure(scope ChainScope, body M, root string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if code := j.checkLocked(scope, nil); code != "" {
		return code
	}
	sub := Obj(body["subject"])
	cause := Str(body["cause"])
	old := j.closures[journalClosureKey(cause, sub)]
	if old != nil {
		o := Obj(old["subject"])
		switch {
		case sub["subject_kind"] == "role" && cause == "CRED_ISSUER_CLOSED" && Int(sub["cutoff_height"]) < Int(o["cutoff_height"]):
		case sub["subject_kind"] == "role" && cause == "NAME_ROLE_CHANGED" && Int(sub["retired_before_height"]) > Int(o["retired_before_height"]):
		default:
			return ""
		}
	}
	return j.appendLocked(scope, "closure", body, root)
}
