package seallink

import (
	"strings"
	"testing"
)

// A decoded fixture and its wire image both reach Step 4 before the type check.
func TestDraft21DecodedWire(t *testing.T) {
	for _, in := range []M{{"object": M{"a": nil}}, {"raw_bytes_utf8": `{"a":null}`}} {
		r, _ := WireRun("raw_wire", in, []string{"core"}, "../../..")
		if r.Refusal != "WIRE_VALUE" {
			t.Fatal(r)
		}
	}
	for _, raw := range []string{`{"payload":{},"type":"seallink-grant/1"}`, `{"payload":{"type":7}}`} {
		if c := ValidateWire("../../..", []byte(raw), "", []string{"core"}); c != "WIRE_TYPE" {
			t.Fatal(c)
		}
	}
}

// Only callers expecting a history page can pass the 1 MiB pre-parse guard.
// A deliberately wrong type then reaches Step 6, without needing a large valid fixture.
func TestDraft21ExpectedPageLimit(t *testing.T) {
	raw := []byte(`{"pad":"` + strings.Repeat("x", 1<<20) + `","type":"unknown"}`)
	for _, tc := range []struct{ typ, code string }{{"", "WIRE_SIZE"}, {"seallink-tier2-name-history/1", "WIRE_TYPE"}} {
		if c := ValidateWire("../../..", raw, tc.typ, nil); c != tc.code {
			t.Fatal(c)
		}
	}
}

// Replay reconstructs the retired token set. A fresh digest rotates once;
// reopening another session with that retired digest cannot advance the journal.
func TestDraft21RotatedTokenReplay(t *testing.T) {
	j, scope, root := journalTestNew(t)
	hash := func(x string) string { return strings.Repeat(x, 32) }
	b := M{"session_id": hash("11"), "request_id": hash("11"), "grant_id": hash("22"), "slot_binding": "slot:1", "op": "open", "nonce": hash("33"), "expires_at": 200, "recorded_at": 20, "token_sha256": hash("44")}
	if c := j.Append(scope, "session-state", b, root); c != "" {
		t.Fatal(c)
	}
	b["op"] = "extend"
	b["nonce"] = hash("55")
	b["token_sha256"] = hash("66")
	b["request_id"] = hash("77")
	if c := j.Append(scope, "session-state", b, root); c != "" {
		t.Fatal(c)
	}
	restored, r := journalRestart(j, root)
	if restored == nil {
		t.Fatal(r)
	}
	b["session_id"] = hash("88")
	b["request_id"] = hash("88")
	b["op"] = "open"
	b["nonce"] = hash("99")
	b["token_sha256"] = hash("44")
	before := restored.Coordinate()
	if c := restored.Append(scope, "session-state", b, root); c != "SESSION_INVALID" || restored.Coordinate() != before {
		t.Fatal(c)
	}
}

// A changed but still well-formed host payload cannot satisfy the authenticated
// tool hash. The failure must occur at some executed trace step, not in parsing.
func TestDraft21Trace03BindsHostInput(t *testing.T) {
	const suite = "trace-03-delegation-pool-single-use"
	d, e := readSuite("../../..", suite)
	if e != nil {
		t.Fatal(e)
	}
	if base := runTrace(suite, d, "../../.."); base.Verdict != "PASS" {
		t.Fatal(base)
	}
	Obj(d["child_1_trace"])["raw_input_hex"] = "00"
	rows := runTraceSteps(suite, d, "../../..")
	for _, row := range rows {
		if row.Refusal == "INVOKE_CONSTRAINT_FAILED" && row.Status == "fail" {
			return
		}
	}
	t.Fatalf("changed host bytes were not rejected for the expected reason: %+v", rows)
}

// An omitted external witness starts at the configured writer token, not at
// the numeric default 1. A distinct external token blocks that same append.
func TestDraft21FreshCASToken(t *testing.T) {
	j, scope, root := journalTestNew(t)
	in := M{"journal_id": j.head.JournalID, "write_token": 7, "append_kind": "nonce", "append_body": M{"scope": "owner-command", "nonce": strings.Repeat("12", 32), "invocation_id": strings.Repeat("34", 32), "expires_at": 100}}
	if code := journalCAS(in, scope, root); code != "" {
		t.Fatal(code)
	}
	in["external_witness"] = M{"journal_id": j.head.JournalID, "network": scope.Network, "genesis": scope.Genesis, "active_write_token": 8, "pos": 0, "commitment": j.head.Commitment}
	if code := journalCAS(in, scope, root); code != "JOURNAL_FENCED" {
		t.Fatal(code)
	}
}
