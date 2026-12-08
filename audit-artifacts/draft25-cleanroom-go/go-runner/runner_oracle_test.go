package seallink

import "testing"

// Flip only comparison fields in a private, decoded copy. The primitive still
// reports its actual decision and a failed comparison under the same row ID.
func TestPrimitiveVerdictSurvivesChangedOracle(t *testing.T) {
	const root = "../../.."
	for _, tc := range []struct {
		suite, section, field, observed, refusal string
		index                                    int
		value                                    any
	}{
		{"wire-jcs-and-hashes", "ed25519_speccheck", "expected_valid", "PASS", "", 0, false},
		{"wire-jcs-and-hashes", "ed25519_speccheck", "expected_valid", "REFUSE", "WIRE_SIGNATURE", 1, true},
		{"constraints-and-schemas", "predicate_narrowing", "expected", "PASS", "", 0, false},
		{"constraints-and-schemas", "predicate_matches", "expected", "FAIL", "", 1, true},
	} {
		t.Run(tc.section+"/"+tc.observed, func(t *testing.T) {
			doc, err := readSuite(root, tc.suite)
			if err != nil {
				t.Fatal(err)
			}
			item := Obj(Arr(doc[tc.section])[tc.index])
			id := tc.section + "#" + Str(item["id"])
			item[tc.field] = tc.value
			var row CaseReport
			_, err = runSuiteDocument(root, tc.suite, doc, func(r CaseReport) error {
				if r.ID == id {
					row = r
				}
				return nil
			})
			if err != nil || row.Status != "fail" || row.Actual != tc.observed || row.Refusal != tc.refusal {
				t.Fatalf("%s: %+v, %v", id, row, err)
			}
		})
	}
}
