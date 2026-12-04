package seallink

import (
	"fmt"
	"io"
	"path/filepath"
)

// WriteCanonicalRow emits only the five contract fields. If the harness has no
// protocol observation (e.g. unknown verifier, invalid fixture), fail closed:
// the schema does not define a substitute verdict for that condition.
func WriteCanonicalRow(w io.Writer, c CaseReport) error {
	switch c.Actual {
	case "ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "PASS", "REFUSE":
	default:
		return fmt.Errorf("%s/%s: no serializable verdict: %s (%s)", c.Suite, c.ID, c.Actual, c.Detail)
	}
	if (c.Actual == "REFUSE") != (c.Refusal != "") {
		return fmt.Errorf("%s: inconsistent refusal %s/%s", c.ID, c.Actual, c.Refusal)
	}
	b, err := Canonical(M{"id": c.ID, "ok": c.Status == "pass", "refusal_code": c.Refusal, "suite": c.Suite + ".json", "verdict": c.Actual})
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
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
