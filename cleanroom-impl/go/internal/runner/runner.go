// Package runner implements the conformance vector runner contract
// (vectors/RUNNERS.md, schemas/runner-contract.schema.json).
package runner

import (
	"fmt"

	"runtime/debug"
	"seallink-cleanroom/internal/journal"
	"sort"
	"strings"

	"seallink-cleanroom/internal/vecutil"
)

// Case is one runner-dispatched vector case.
type Case struct {
	ID         string
	Runner     string
	Module     string
	Inputs     map[string]any
	ExpVerdict string // security suite; "REFUSE" for the matrix
	ExpRefusal string // "" when null
	Note       string
	// J is a shared journal injected by multi-step runners (nil = build from inputs).
	J *journal.Journal
}

// CaseJournal returns the shared journal or one rebuilt from the `journal` input dict.
func CaseJournal(c *Case) *journal.Journal {
	if c.J != nil {
		return c.J
	}
	return journal.FromDict(inMap(c, "journal"))
}

// Outcome is a verifier verdict.
type Outcome struct {
	Verdict string // ADMIT | ADMIT_WARD | ADMIT_AUTONOMOUS | REFUSE | UNCERTAIN
	Refusal string
	Detail  string // diagnostic only
}

func Admit() Outcome             { return Outcome{Verdict: "ADMIT"} }
func Refuse(code string) Outcome { return Outcome{Verdict: "REFUSE", Refusal: code} }
func FromCode(code string) Outcome {
	if code == "" {
		return Admit()
	}
	return Refuse(code)
}

// Func executes one case.
type Func func(c *Case) Outcome

// Registry of runner implementations.
var Registry = map[string]Func{}

// Register adds a runner.
func Register(name string, f Func) { Registry[name] = f }

// Modules computes the enabled module set per RUNNERS.md §2.1.
func Modules(c *Case) map[string]bool {
	m := map[string]bool{}
	if em, ok := c.Inputs["enabled_modules"].([]any); ok {
		for _, x := range em {
			if s, ok := x.(string); ok {
				m[s] = true
			}
		}
		return m
	}
	m["core"] = true
	if c.Module != "" && c.Module != "core" {
		m[c.Module] = true
	}
	return m
}

// Run executes c with panic isolation.
func Run(c *Case) (out Outcome) {
	f, ok := Registry[c.Runner]
	if !ok {
		return Outcome{Verdict: "NOT_IMPLEMENTED", Detail: "runner " + c.Runner}
	}
	defer func() {
		if r := recover(); r != nil {
			out = Outcome{Verdict: "PANIC", Detail: fmt.Sprintf("%v\n%s", r, firstLines(string(debug.Stack()), 12))}
		}
	}()
	return f(c)
}

func firstLines(s string, n int) string {
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, "\n")
}

// Pass reports whether out satisfies the case expectation.
func Pass(c *Case, out Outcome) bool {
	return out.Verdict == c.ExpVerdict && out.Refusal == c.ExpRefusal
}

func caseFrom(m map[string]any, matrix bool) *Case {
	c := &Case{}
	c.ID, _ = m["id"].(string)
	if c.ID == "" {
		c.ID, _ = m["code"].(string)
	}
	c.Runner, _ = m["runner"].(string)
	c.Module, _ = m["module"].(string)
	c.Inputs, _ = m["inputs"].(map[string]any)
	if c.Inputs == nil {
		c.Inputs = map[string]any{}
	}
	c.ExpRefusal, _ = m["expected_refusal"].(string)
	c.Note, _ = m["note"].(string)
	if matrix {
		c.ExpVerdict = "REFUSE"
	} else {
		c.ExpVerdict, _ = m["expected_verdict"].(string)
	}
	return c
}

// LoadSuite loads runner-dispatched cases from a suite file.
func LoadSuite(rel string) []*Case {
	d := vecutil.Load(rel).(map[string]any)
	matrix := strings.Contains(rel, "refusal-coverage-matrix")
	var out []*Case
	for _, x := range d["cases"].([]any) {
		out = append(out, caseFrom(x.(map[string]any), matrix))
	}
	return out
}

// Result summarizes one suite run.
type Result struct {
	Suite    string
	Total    int
	Passed   int
	Failures []string
	ByRunner map[string][2]int // runner -> {passed, total}
	Records  []Record          // per-case / per-check outcomes (for cross-implementation diffs)
}

// Record is one executed case or check.
type Record struct {
	Suite      string `json:"suite"`
	Group      string `json:"group"` // runner (dispatched suites) or section (direct / trace)
	ID         string `json:"id"`
	Pass       bool   `json:"pass"`
	ExpVerdict string `json:"expected_verdict,omitempty"`
	ExpRefusal string `json:"expected_refusal,omitempty"`
	Verdict    string `json:"verdict,omitempty"`
	Refusal    string `json:"refusal,omitempty"`
}

// RunSuite executes all cases of a runner-dispatched suite.
func RunSuite(rel string, filter func(*Case) bool) Result {
	res := Result{Suite: rel, ByRunner: map[string][2]int{}}
	for _, c := range LoadSuite(rel) {
		if filter != nil && !filter(c) {
			continue
		}
		out := Run(c)
		ok := Pass(c, out)
		res.Records = append(res.Records, Record{Suite: rel, Group: c.Runner, ID: c.ID, Pass: ok, ExpVerdict: c.ExpVerdict, ExpRefusal: c.ExpRefusal, Verdict: out.Verdict, Refusal: out.Refusal})
		res.Total++
		br := res.ByRunner[c.Runner]
		br[1]++
		if ok {
			res.Passed++
			br[0]++
		} else {
			res.Failures = append(res.Failures, fmt.Sprintf("%s [%s/%s] want (%s,%s) got (%s,%s) %s", c.ID, c.Runner, c.Module, c.ExpVerdict, c.ExpRefusal, out.Verdict, out.Refusal, firstLines(out.Detail, 3)))
		}
		res.ByRunner[c.Runner] = br
	}
	sort.Strings(res.Failures)
	return res
}
