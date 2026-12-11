package seallink

import "testing"

func TestHistoricalNameChecksPrevoutThroughCustodyBreak(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d24-fix10-f14-at-height-before-hseg-survives-spam-admit")
	lineage := Obj(Obj(Obj(in["chain"])["names"])[Str(in["name"])])
	updates := Arr(lineage["updates"])
	// The first later transfer is at index 2. Evidence beyond that break
	// cannot invalidate the historical answer.
	delete(Obj(updates[3]), "prev_input")
	if got, _ := ResolveName(in, nil, root, nil); got.Verdict != "ADMIT" {
		t.Fatal(got)
	}
	delete(Obj(updates[2]), "prev_input")
	if got, _ := ResolveName(in, nil, root, nil); got.Refusal != "NAME_HISTORY_UNAVAILABLE" {
		t.Fatal(got)
	}
}
