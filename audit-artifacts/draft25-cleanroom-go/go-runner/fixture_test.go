package seallink

import (
	"strings"
	"testing"
)

// Each mutation is applied to a private fixture copy. The published inputs
// stay intact and all verdicts come through the normal suite entry point.
func TestConformanceHarnessPlantedCorruptions(t *testing.T) {
	root := "../../.."
	for _, tc := range []struct {
		name, suite string
		change      func(M)
		actual      string
	}{
		{"wrong digest", "wire-jcs-and-hashes", func(m M) { Obj(m["clause_commitment"])["commitment_hex"] = strings.Repeat("0", 64) }, "FAIL"},
		{"wrong compiled policy", "ledger-scripts-and-opreturn", func(m M) { Obj(Arr(m["script_policies"])[0])["script_pubkey_hex"] = "00" }, "FAIL"},
		{"wrong predicate", "constraints-and-schemas", func(m M) { p := Obj(Arr(m["predicate_matches"])[0]); p["expected"] = !p["expected"].(bool) }, "PASS"},
		{"changed oracle", "security-conformance-01-wire-identity-origin", func(m M) { p := Obj(Arr(m["cases"])[0]); p["expected_refusal"] = "WIRE_TYPE" }, "REFUSE"},
		{"closed runner input", "security-conformance-01-wire-identity-origin", func(m M) { p := Obj(Arr(m["cases"])[0]); Obj(p["inputs"])["undeclared"] = true }, "INVALID_FIXTURE"},
		{"changed trace bytes", "trace-04-agent-guardian-intake", func(m M) { Obj(Obj(Arr(m["steps"])[0])["invocation"])["canonical_jcs"] = "{}" }, "REFUSE"},
		{"changed journal witness", "trace-04-agent-guardian-intake", func(m M) {
			Obj(Obj(Arr(m["steps"])[3])["settlement_journal_write"])["c_after"] = strings.Repeat("0", 64)
		}, "ADMIT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, e := readSuite(root, tc.suite)
			if e != nil {
				t.Fatal(e)
			}
			if tc.suite == "security-conformance-01-wire-identity-origin" {
				var control M
				for _, v := range Arr(doc["cases"]) {
					c := Obj(v)
					if c["id"] == "branch-wire-payload-not-dict" {
						control = c
						break
					}
				}
				if control == nil {
					t.Fatal("missing wire positive control")
				}
				doc["cases"] = []any{control}
				doc["total_cases"] = 1
			}
			if tc.suite == "ledger-scripts-and-opreturn" {
				direct, _ := LedgerDirect("script_policies", doc["script_policies"], root)
				for _, result := range direct {
					if result.Verdict != "PASS" {
						t.Fatalf("invalid policy control: %+v", result)
					}
				}
			}
			var rows []CaseReport
			run := func() Summary {
				rows = nil
				s, e := runSuiteDocument(root, tc.suite, doc, func(c CaseReport) error { rows = append(rows, c); return nil })
				if e != nil {
					t.Fatal(e)
				}
				return s
			}
			base := run()
			if tc.suite != "ledger-scripts-and-opreturn" && base.Failed+base.Incomplete != 0 {
				t.Fatalf("positive control: %+v", rows)
			}
			passed := make(map[string]bool)
			for _, row := range rows {
				passed[row.Runner+"/"+row.ID] = row.Status == "pass"
			}
			tc.change(doc)
			result := run()
			if result.Total != base.Total || result.Failed != base.Failed+1 || result.Incomplete != base.Incomplete {
				t.Fatalf("mutation escaped: %+v", result)
			}
			for _, row := range rows {
				if passed[row.Runner+"/"+row.ID] && row.Status != "pass" && row.Actual != tc.actual {
					t.Fatalf("unexpected failure: %+v", row)
				}
			}
		})
	}
}

func TestConformanceHarnessLostCase(t *testing.T) {
	const suite = "refusal-coverage-matrix"
	doc, e := readSuite("../../..", suite)
	if e != nil {
		t.Fatal(e)
	}
	doc["cases"] = Arr(doc["cases"])[1:]
	_, e = runSuiteDocument("../../..", suite, doc, func(CaseReport) error { return nil })
	if e == nil {
		t.Fatal("truncated refusal coverage accepted")
	}
}

// Historical regression sets span multiple runner domains.
func readSecurityCases(root string) (M, error) {
	var rows []any
	for _, s := range Suites {
		if !isSecuritySuite(s) {
			continue
		}
		d, err := readSuite(root, s)
		if err != nil {
			return nil, err
		}
		rows = append(rows, Arr(d["cases"])...)
	}
	return M{"cases": rows}, nil
}

// A spent seal can be recorded only after the caller's expected member pin
// matches the authenticated leaf, even if the leaf and its path are valid.
func TestMemberPinPrecedesDurableSealClosure(t *testing.T) {
	in := originFixture(t, "d15-member-entry-proof-seal-spent-refuse")
	in["journal"] = M{"journal_id": strings.Repeat("ab", 32)}
	Obj(in["member_pin"])["name"] = "id/another-member"
	in["expect_zero_writes"] = true
	in["expect_zero_closures"] = true
	r := identityRun("member_entry_proof", in, []string{"core"}, "../../..")
	if r.Verdict != "REFUSE" || r.Refusal != "MANIFEST_MISMATCH" {
		t.Fatal(r)
	}
}
