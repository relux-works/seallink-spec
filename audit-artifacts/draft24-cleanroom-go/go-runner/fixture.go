package seallink

import (
	"encoding/hex"
	"fmt"
	"strconv"
)

// Document-level integrity checks complement the two schema-defined case envelopes.
func validateInventory(root, suite string, doc M, cases []any) error {
	if len(cases) == 0 || Str(doc["description"]) == "" {
		return fmt.Errorf("%s: empty inventory or missing description", suite)
	}
	keys := []string{"suite", "version", "description", "cases"}
	matrix := suite == "refusal-coverage-matrix"
	if matrix {
		keys = append(keys, "total_registered_codes", "total_covered_codes")
	} else {
		keys = append(keys, "total_cases")
	}
	for _, k := range keys {
		if _, present := doc[k]; !present {
			return fmt.Errorf("%s: missing %s", suite, k)
		}
	}
	if len(doc) != len(keys) {
		return fmt.Errorf("%s: unexpected document property", suite)
	}
	tot := "total_cases"
	if matrix {
		tot = "total_covered_codes"
	}
	if Int(doc[tot]) != int64(len(cases)) {
		return fmt.Errorf("%s: %s differs from cases length", suite, tot)
	}
	seen := make(map[string]bool, len(cases))
	var w *wireRegistry
	if matrix {
		var err error
		w, err = loadWire(root)
		if err != nil {
			return err
		}
		if len(w.codes) != len(cases) || Int(doc["total_registered_codes"]) != int64(len(w.codes)) {
			return fmt.Errorf("%s: registry coverage differs", suite)
		}
	}
	for idx, item := range cases {
		c := Obj(item)
		id := Str(c["id"])
		if matrix {
			id = Str(c["code"])
			if !w.codes[id] || c["expected_refusal"] != id {
				return fmt.Errorf("%s: uncovered refusal at index %d", suite, idx)
			}
		}
		if id == "" || seen[id] {
			return fmt.Errorf("%s: missing or duplicate identifier at index %d", suite, idx)
		}
		seen[id] = true
	}
	return nil
}

// The serialized trace wrappers publish independent byte-level assertions.
func validateTraceObjects(value any, root, path string, observed M) Result {
	m := Obj(value)
	if _, present := m["canonical_jcs"]; present {
		doc := Obj(m["object"])
		raw, err := Canonical(doc)
		if doc == nil || err != nil || string(raw) != m["canonical_jcs"] {
			return Result{Verdict: "FAIL", Detail: path + " canonical_jcs mismatch"}
		}
		if c := ValidateSchema(root, Str(m["schema"]), doc); c != "" {
			return Result{Verdict: "FAIL", Detail: path + " schema: " + c}
		}
		p := docPayload(doc)
		fields := M{"object_id": contentID(p), "content_addr": contentID(doc)}
		observed[path] = fields
		if m["object_id"] != fields["object_id"] || m["content_addr"] != fields["content_addr"] {
			return Result{Verdict: "FAIL", Detail: path + " content hash mismatch"}
		}
		if want, ok := m["signing_digest"]; ok {
			b, e := Canonical(p)
			fields["signing_digest"] = hex.EncodeToString(taggedBytes(Str(p["type"]), b))
			if e != nil || want != fields["signing_digest"] {
				return Result{Verdict: "FAIL", Detail: path + " signing_digest mismatch"}
			}
		}
		return Result{Verdict: "PASS"}
	}
	for _, k := range orderedKeys(m) {
		if r := validateTraceObjects(m[k], root, path+"."+k, observed); r.Verdict != "PASS" {
			return r
		}
	}
	for i, v := range Arr(value) {
		if r := validateTraceObjects(v, root, path+"["+strconv.Itoa(i)+"]", observed); r.Verdict != "PASS" {
			return r
		}
	}
	return Result{Verdict: "PASS"}
}

// The three direct formats do not have per-case schemas. Their required groups
// are named in RUNNERS §5. Rejecting a missing group prevents a truncated file
// from passing with fewer assertions.
var directSections = map[string][]string{
	"wire-jcs-and-hashes":         {"claim_obj_golden", "rfc9162_consistency_proofs", "fido2_wire_checks", "jcs_html_escaping_goldens", "jcs_positive", "jcs_negative", "three_hashes_and_signatureset", "clause_commitment", "device_signature_algorithms", "ed25519_speccheck", "artifact_and_log_primitives", "journal_commit_vectors"},
	"ledger-scripts-and-opreturn": {"cast_to_bool_checks", "namecoin_prefix_scripts", "script_policies", "script_policies_negative", "bip68_csv_golden", "cpfp_anchor", "opreturn_frames", "opreturn_criticality", "opreturn_ignored", "opreturn_negative", "merkle_batch_0x02", "namecoin_consensus_retargets"},
	"constraints-and-schemas":     {"negative_chainview_schema_fixtures", "predicate_matches", "predicate_narrowing", "negative_schema_fixtures", "negative_semantic_fixtures", "negative_guardian_consistency_fixtures"},
}
