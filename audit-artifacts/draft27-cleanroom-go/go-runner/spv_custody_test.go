package seallink

import "testing"

// Feed the independently verified cursor and checkpoint into the second page.
// Checking the two pages as isolated fixtures does not exercise this handoff.
func TestDraft23Tier2CustodyHandoff(t *testing.T) {
	const root = "../../.."
	mods := []string{"artifact-notarization"}
	first := originFixture(t, "d23-fix07a-t2-page1-custody-break-true-admit")
	page, r := VerifyNameHistoryPage(first, mods, root)
	if r.Verdict != "ADMIT" || page.NextCursor["custody_broken"] != true || page.NextCursor["tip_value_validated"] != false {
		t.Fatalf("first page state: %+v %+v", r, page.NextCursor)
	}
	second := originFixture(t, "d23-fix07a-t2-page2-propagates-custody-broken-refuse")
	second["expected_cursor"], second["trusted_checkpoint"] = page.NextCursor, page.HeaderCheckpoint
	if _, r := VerifyNameHistoryPage(second, mods, root); r.Refusal != "NAME_WRITER_UNVERIFIED" {
		t.Fatalf("terminal page with continuous custody required: %+v", r)
	}
	second["require_custody_chain"], second["require_writer"] = false, true
	state, r := VerifyNameHistoryPage(second, mods, root)
	if r.Verdict != "ADMIT" || state.NextCursor["writer_verified"] != true ||
		state.NextCursor["tip_value_validated"] != true || state.NextCursor["custody_broken"] != true {
		t.Fatalf("writer restored after custody break: %+v %+v", r, state.NextCursor)
	}
	if page.NextCursor["writer_verified"] != false || page.NextCursor["tip_value_validated"] != false {
		t.Fatal("continuation mutated verified cursor of first page")
	}
}

// A page that crosses the requested height may restore authorship at the
// present tip. A historical query still uses the captured writer at the cut.
func TestDraft25Tier2HistoricalCursorRoundTrip(t *testing.T) {
	const root = "../../.."
	mods := []string{"artifact-notarization"}
	first := originFixture(t, "d23-fix07a-t2-page1-custody-break-true-admit")
	first["at_height"] = 2
	page, r := VerifyNameHistoryPage(first, mods, root)
	if r.Verdict != "ADMIT" {
		t.Fatalf("first page: %+v", r)
	}
	snapshot := Obj(page.NextCursor["at_height_snapshot"])
	if Int(snapshot["at_height"]) != 2 || Int(snapshot["height"]) != 2 ||
		snapshot["writer_verified"] != false || snapshot["custody_broken"] != true ||
		!lEqual(snapshot["owner_policy"], page.FinalOwnerPolicy) {
		t.Fatalf("historical handoff: %+v", snapshot)
	}
	second := originFixture(t, "d23-fix07a-t2-page2-propagates-custody-broken-refuse")
	second["expected_cursor"], second["trusted_checkpoint"] = page.NextCursor, page.HeaderCheckpoint
	second["at_height"], second["require_custody_chain"], second["require_writer"] = 2, false, false
	verified, r := VerifyNameHistoryPage(second, mods, root)
	if r.Verdict != "ADMIT" || verified.WriterVerified || verified.NextCursor["writer_verified"] != true {
		t.Fatalf("historical writer after restoration: %+v %+v", verified, r)
	}
	second["require_writer"] = true
	if _, r = VerifyNameHistoryPage(second, mods, root); r.Refusal != "NAME_WRITER_UNVERIFIED" {
		t.Fatalf("required historical writer: %+v", r)
	}
}

func TestDraft26HistoricalScriptCursorHandoff(t *testing.T) {
	const root = "../../.."
	modules := []string{"artifact-notarization"}
	first := originFixture(t, "d26-fix12-p2s203-multipage-page1-unknown-spk-cursor-admit")
	page, r := VerifyNameHistoryPage(first, modules, root)
	if r.Verdict != "ADMIT" || Int(page.NextCursor["entries_seen"]) != 1 || Obj(page.NextCursor["owner_policy"])["kind"] != "unknown_unspent_spk" {
		t.Fatalf("historical cursor: %+v %+v", page.NextCursor, r)
	}
	second := originFixture(t, "d26-fix12-p2s203-multipage-page2-cursor-unknown-spk-0x0b-admit")
	second["expected_cursor"], second["trusted_checkpoint"] = page.NextCursor, page.HeaderCheckpoint
	end, r := VerifyNameHistoryPage(second, modules, root)
	if r.Verdict != "ADMIT" || len(end.SLNKFrames) != 1 || Obj(end.SLNKFrames[0])["action"] != "0x0b" || end.EntriesSeen != 1 {
		t.Fatalf("historical continuation: %+v %+v", end, r)
	}
	delete(page.NextCursor, "at_height_snapshot")
	if _, r = VerifyNameHistoryPage(second, modules, root); r.Refusal != badSPV {
		t.Fatalf("accepted unknown script without historical snapshot: %+v", r)
	}
}
