package seallink

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
)

// WriteCanonicalRow emits only the five contract fields. If the harness has no
// protocol observation (e.g. unknown verifier, invalid fixture), fail closed:
// the schema does not define a substitute verdict for that condition.
func WriteCanonicalRow(w io.Writer, c CaseReport) error {
	switch c.Actual {
	case "ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "PASS", "FAIL", "REFUSE":
	default:
		return fmt.Errorf("%s/%s: no serializable verdict: %s (%s)", c.Suite, c.ID, c.Actual, c.Detail)
	}
	if (c.Actual == "REFUSE") != (c.Refusal != "") {
		return fmt.Errorf("%s: inconsistent refusal %s/%s", c.ID, c.Actual, c.Refusal)
	}
	b, err := Canonical(canonicalFields(c))
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// WriteReleaseRow also enforces the pinned schema, suite membership and the
// refusal registry. A private implementation error cannot escape as a protocol code.
func WriteReleaseRow(w io.Writer, root string, c CaseReport) error {
	reg, err := loadWire(root)
	if err != nil {
		return err
	}
	row := canonicalFields(c)
	schema, err := reg.schema("schemas/runner-contract.schema.json#/$defs/CanonicalNdjsonRow")
	if err != nil {
		return err
	}
	if err = schema.Validate(row); err != nil {
		return fmt.Errorf("%s/%s: %w", c.Suite, c.ID, err)
	}
	if !slices.Contains(Suites, c.Suite) || c.Refusal != "" && !reg.codes[c.Refusal] {
		return fmt.Errorf("unknown suite or refusal: %s/%s", c.Suite, c.Refusal)
	}
	direct := directSections[c.Suite] != nil
	if c.Actual != "REFUSE" && direct != (c.Actual == "PASS" || c.Actual == "FAIL") {
		return fmt.Errorf("%s/%s: invalid verdict for suite", c.Suite, c.ID)
	}
	return WriteCanonicalRow(w, c)
}
func canonicalFields(c CaseReport) M {
	return M{"id": c.ID, "ok": c.Status == "pass", "refusal_code": c.Refusal, "suite": c.Suite + ".json", "verdict": c.Actual}
}

// ValidateFloor refuses to silently omit or reorder a suite at this release.
func ValidateFloor(root string) error {
	d, e := wireRead(filepath.Join(root, "conformance", "floor.json"))
	if e != nil {
		return e
	}
	suites := Arr(d["required_vector_suites"])
	if len(suites) != len(Suites) {
		return fmt.Errorf("required suite count differs: %d", len(suites))
	}
	for i, v := range suites {
		if v != Suites[i]+".json" {
			return fmt.Errorf("required suite[%d] differs: %v", i, v)
		}
	}
	return nil
}
