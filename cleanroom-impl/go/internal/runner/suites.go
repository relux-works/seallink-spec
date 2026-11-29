package runner

// Suite describes one of the 9 conformance vector suites.
type Suite struct {
	Name   string
	Cases  string        // runner-dispatched suite file (cases[])
	Direct func() Result // direct / trace suite executor
}

// DirectSuites is populated by direct.go / traces.go.
var DirectSuites []Suite

// AllSuites lists all suites in report order.
func AllSuites() []Suite {
	out := append([]Suite{}, DirectSuites...)
	out = append(out,
		Suite{Name: "refusal-coverage-matrix.json", Cases: "vectors/refusal-coverage-matrix.json"},
		Suite{Name: "security-conformance.json", Cases: "vectors/security-conformance.json"},
	)
	return out
}
