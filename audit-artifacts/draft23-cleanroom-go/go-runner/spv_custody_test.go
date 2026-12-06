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
