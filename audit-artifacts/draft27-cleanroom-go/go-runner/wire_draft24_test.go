package seallink

import (
	"encoding/binary"
	"testing"
)

func TestDraft24Tier2HistoricalStop(t *testing.T) {
	in := originFixture(t, "d23-fix07a-t2-single-page-custody-break-require-chain-refuse")
	page := Obj(in["page"])
	first := Obj(Arr(page["updates"])[0])
	tx := parseSPVTx(strictHex(Str(first["tx_hex"]), -1))
	owner, _, _, _ := spvWitnessPolicy(tx.in[0].stack)
	in["expected_owner_policy"], in["at_height"], in["max_history_steps"] = owner, 1, 2
	state, r := VerifyNameHistoryPage(in, []string{"artifact-notarization"}, "../../..")
	if r.Verdict != "ADMIT" || state.StoppedAtHSeg == nil || *state.StoppedAtHSeg != 2 || !sameDoc(state.FinalOwnerPolicy, owner) {
		t.Fatalf("historical stop: %+v %+v", state, r)
	}
	fixture := M{"id": "historical", "runner": "tier2_name_history", "rules": []any{"SL-ARTF-005"}, "note": "Historical query", "module": "artifact-notarization", "inputs": in, "expected_verdict": "ADMIT", "expected_refusal": nil}
	if err := ValidateRunnerCase("../../..", "security-conformance-02-logs-contracts-spv", fixture); err != nil {
		t.Fatalf("draft.25 historic query schema: %v", err)
	}
	delete(in, "at_height")
	if err := ValidateRunnerCase("../../..", "security-conformance-02-logs-contracts-spv", fixture); err != nil {
		t.Fatalf("fixture control: %v", err)
	}
}

func TestDraft24Tier2CursorAndBridges(t *testing.T) {
	const root = "../../.."
	mods := []string{"artifact-notarization"}
	in := originFixture(t, "d23-fix07a-t2-page1-custody-break-true-admit")
	got, r := VerifyNameHistoryPage(in, mods, root)
	if r.Verdict != "ADMIT" || Int(got.NextCursor["last_tx_index"]) != 1 || Int(got.NextCursor["h_seg"]) != 2 {
		t.Fatalf("computed cursor: %+v %+v", got, r)
	}
	claim := Obj(Obj(in["page"])["next_cursor"])
	for _, key := range []string{"h_seg", "last_tx_index"} {
		old := claim[key]
		claim[key] = Int(old) + 1
		if _, r := VerifyNameHistoryPage(in, mods, root); r.Refusal != badSPV {
			t.Fatalf("%s: %+v", key, r)
		}
		claim[key] = old
	}
	bridge := originFixture(t, "d18-dec5-tier2-page1-pre-registration-bridge-admit")
	page := Obj(bridge["page"])
	headers := Arr(page["headers"])
	page["headers"] = headers[:1]
	b := strictHex(Str(Obj(headers[0])["header_hex"]), 80)
	time := int64(binary.LittleEndian.Uint32(b[68:72]))
	page["next_header_checkpoint"] = M{"height": 0, "block_hash": displayHash(doubleSHA(b)), "nbits_hex": "207fffff", "epoch_start_time": time, "recent_11_times": []any{time}}
	if _, r := VerifyNameHistoryPage(bridge, mods, root); r.Refusal != badSPV {
		t.Fatalf("zero-progress bridge: %+v", r)
	}
}

func TestDraft24TransportAddresses(t *testing.T) {
	registry, err := loadWire("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		transport, address string
		want               bool
	}{
		{"https", "https://example.org/path", true}, {"https", "https://[4000::8]/", false},
		{"https", "https://a.localdomain/", false}, {"https", "https://example.org/path#bad", false},
		{"nostr", "wss://example.org/", true}, {"nostr", "wss://localhost/", false},
		{"ssh", "ssh://example.org/", true}, {"age", "ssh://example.org/", false},
		{"contact", "user@example.org", false}, {"email", "user@example.org", true},
	} {
		if got := registry.locators.transportAddress(c.transport, c.address); got != c.want {
			t.Errorf("%s %q=%t", c.transport, c.address, got)
		}
	}
	for _, u := range []string{"sftp://example.org/%2e/x", "sftp://example.org/a//b", "sftp://example.org/a/../b", "wss://[4000::8]/", "ldaps://example.org", "view-source:https://example.org"} {
		if registry.locators.validLocator(u) {
			t.Errorf("accepted %q", u)
		}
	}
}

func TestDraft24SPVCutoffPrecedence(t *testing.T) {
	doc, err := readSuite("../../..", "ledger-scripts-and-opreturn")
	if err != nil {
		t.Fatal(err)
	}
	var frame []byte
	for _, raw := range Arr(doc["opreturn_frames"]) {
		if row := Obj(raw); row["action"] == "0x0b" {
			frame = strictHex(Str(row["script_hex"]), 50)
			break
		}
	}
	if len(frame) != 50 {
		t.Fatal("missing 0x0b golden")
	}
	state := spvHistory{registrationHeight: 5, segmentHeight: 8, custodyBroken: true}
	tx := &spvTx{out: []spvOutput{{script: frame}}}
	for _, tc := range []struct {
		hc     uint64
		broken bool
		code   string
	}{
		{4, true, ""}, {4, false, badSPV}, {8, true, ""}, {11, true, badSPV}, {1 << 63, true, badSPV},
	} {
		state.custodyBroken = tc.broken
		binary.LittleEndian.PutUint64(frame[41:49], tc.hc)
		if got := state.updateFrames(tx, 10, true, false, false); got != tc.code {
			t.Errorf("hc=%d broken=%v: %q", tc.hc, tc.broken, got)
		}
	}
}
