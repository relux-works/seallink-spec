package main

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
)

// The witness belongs to the observer. Replicas share the witness, not the local log.
type auditWitness struct {
	mu         sync.Mutex
	id, head   string
	pos, token uint64
}

func (w *auditWitness) advance(id string, token, pos uint64, from, to string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.id != id {
		return "JOURNAL_LOST"
	}
	if w.token != token || w.pos != pos || w.head != from {
		return "JOURNAL_FENCED"
	}
	w.pos++
	w.head = to
	return ""
}
func genesisCommit(id string) string {
	return hex.EncodeToString(tagged("seallink-journal/1", decodeHex(id)))
}
func nextCommit(from string, entry obj) string {
	return hex.EncodeToString(tagged("seallink-journal/1", append(decodeHex(from), wireJCS(entry)...)))
}
func jNumber(n uint64) json.Number { return json.Number(strconv.FormatUint(n, 10)) }
func jEntry(id string, pos uint64, head string, kind any, body obj) obj {
	return obj{"type": "seallink-journal-entry/1", "journal_id": id, "pos": jNumber(pos), "prev_commitment": head, "kind": kind, "body": body}
}
func continuity(j obj) string {
	id := str(j["journal_id"])
	if !coreHex(id, 32) || j["witness_readable"] == false || j["store_readable"] == false {
		return "JOURNAL_LOST"
	}
	if w, ok := j["witness_journal_id"]; ok && w != id {
		return "JOURNAL_LOST"
	}
	if j["write_token_active"] == false {
		return "JOURNAL_FENCED"
	}
	pos, wpos := num(j["pos"]), num(j["witness_pos"])
	head := str(j["commitment"])
	if pos == 0 && head == "" {
		head = genesisCommit(id)
	}
	witness := str(j["witness_commitment"])
	if wpos == 0 && witness == "" {
		witness = genesisCommit(id)
	}
	if pos == wpos && head != "" && head == witness {
		return ""
	}
	if pos == wpos+1 && j["prev_commitment"] == witness && witness != "" {
		return ""
	}
	return "JOURNAL_LOST"
}
func journalRunner(r string, in obj) (string, bool) {
	id := str(in["journal_id"])
	head := genesisCommit(id)
	switch r {
	case "continuity":
		return coreResult(continuity(object(in["journal"])))
	case "journal_entry_wire":
		entry := jEntry(id, 1, head, in["kind"], object(in["body"]))
		raw := wireJCS(entry)
		if n, ok := uintVal(in["expect_exact_bytes"]); ok && uint64(len(raw)) != n {
			return "ASSERTION_FAILED", true
		}
		if in["expect_gt_16384"] == true && len(raw) <= 16384 {
			return "ASSERTION_FAILED", true
		}
		j := obj{"journal_id": id}
		code := appendJournal(in, j, str(in["kind"]), object(in["body"]))
		if code != "" {
			if len(list(j["entries"])) != 0 {
				return "ASSERTION_FAILED", true
			}
			return code, true
		}
		return coreResult(wireCheck(object(lastJournal(j, str(in["kind"]))), in, "seallink-journal-entry/1"))
	case "journal_cas_fence":
		w := auditWitness{id: id, head: head, token: 1}
		old := w.token
		w.token++
		return coreResult(w.advance(id, old, 0, head, nextCommit(head, jEntry(id, 1, head, "recovery", obj{"fenced_at": jNumber(0), "prev_write_token": jNumber(1), "new_write_token": jNumber(2)}))))
	case "replay_journal_tamper":
		index := uint64(0)
		stateReplayed := true
		for _, v := range list(in["entries"]) {
			e := object(v)
			index++
			if e["journal_id"] != id || num(e["pos"]) != index || e["prev_commitment"] != head || wireCheck(e, in, "seallink-journal-entry/1") != "" {
				return "JOURNAL_LOST", true
			}
			head = nextCommit(head, e)
			switch e["kind"] {
			case "settlement":
				body := object(e["body"])
				stored := object(object(in["receipt_store"])[str(body["receipt_sha256"])])
				if stored == nil || digest(wireJCS(stored)) != body["receipt_sha256"] || wireCheck(stored, in, "seallink-receipt/1") != "" {
					return "JOURNAL_LOST", true
				}
				stateReplayed = false
			case "nonce", "recovery":
			default:
				stateReplayed = false
			}
		}
		if in["require_witness"] != false && (in["witness_pos"] == nil || in["witness_commitment"] == nil) {
			return "JOURNAL_LOST", true
		}
		if in["write_token_active"] == false {
			return "JOURNAL_FENCED", true
		}
		if in["witness_pos"] != nil && (index != num(in["witness_pos"]) || head != in["witness_commitment"]) {
			return "JOURNAL_LOST", true
		}
		return "ADMIT", stateReplayed
	}
	return "", false
}

// appendJournal is the in-memory ChainView runner's local append + witness CAS.
// Caller supplies its private fixture journal. Failed checks publish no new entry.
func appendJournal(in, j obj, kind string, body obj) string {
	if c := continuity(j); c != "" {
		return c
	}
	id := str(j["journal_id"])
	pos := num(j["pos"])
	head := str(j["commitment"])
	if pos == 0 && head == "" {
		head = genesisCommit(id)
	}
	token := coreInt(in["write_token"], 1)
	entry := jEntry(id, pos+1, head, kind, body)
	if c := wireCheck(entry, in, "seallink-journal-entry/1"); c != "" {
		return c
	}
	if kind == "settlement" && body["outcome"] == "uncertain" {
		for _, v := range list(body["settlements"]) {
			if object(v)["released"] != "0" {
				return "WIRE_MEMBER"
			}
		}
	}
	witness := object(in["external_witness"])
	w := auditWitness{id: id, head: head, pos: pos, token: uint64(token)}
	if witness != nil {
		w.id = str(witness["journal_id"])
		w.head = str(witness["commitment"])
		w.pos = num(witness["pos"])
		w.token = num(witness["active_write_token"])
	}
	if w.id != id {
		return "JOURNAL_LOST"
	}
	if w.token != uint64(token) {
		return "JOURNAL_FENCED"
	}
	if w.pos != pos || w.head != head {
		return "JOURNAL_LOST"
	}
	after := nextCommit(head, entry)
	if c := w.advance(id, uint64(token), pos, head, after); c != "" {
		return c
	}
	j["entries"] = append(list(j["entries"]), entry)
	j["pos"] = jNumber(w.pos)
	j["witness_pos"] = jNumber(w.pos)
	j["prev_commitment"] = head
	j["commitment"] = after
	j["witness_commitment"] = after
	if witness != nil {
		witness["pos"] = jNumber(w.pos)
		witness["commitment"] = after
	}
	return ""
}
