// Package seallink implements independently checkable SealLink draft.19 rules.
package seallink

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type M = map[string]any

// Result contains an actual verifier decision or a direct assertion result.
// UNIMPLEMENTED is a harness status and can never authorize an operation.
type Result struct {
	ID       string
	Verdict  string
	Refusal  string
	Detail   string
	Evidence M
}
type CaseReport struct {
	Suite           string `json:"suite"`
	ID              string `json:"id"`
	Runner          string `json:"runner"`
	Expected        string `json:"expected_verdict"`
	ExpectedRefusal string `json:"expected_refusal,omitempty"`
	Actual          string `json:"actual_verdict"`
	Refusal         string `json:"actual_refusal,omitempty"`
	Status          string `json:"status"`
	Detail          string `json:"detail,omitempty"`
	Evidence        M      `json:"evidence,omitempty"`
}
type Summary struct {
	Suite      string `json:"suite"`
	Total      int    `json:"total"`
	Passed     int    `json:"passed"`
	Failed     int    `json:"failed"`
	Incomplete int    `json:"unimplemented"`
	SHA256     string `json:"fixture_sha256"`
}

func Obj(v any) M      { m, _ := v.(map[string]any); return m }
func Arr(v any) []any  { a, _ := v.([]any); return a }
func Str(v any) string { s, _ := v.(string); return s }

// Int is for fields whose numeric type and range have already been checked.
func Int(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return i
	case int64:
		return n
	case int:
		return int64(n)
	case int8:
		return int64(n)
	case int16:
		return int64(n)
	case int32:
		return int64(n)
	case uint8:
		return int64(n)
	case uint16:
		return int64(n)
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	}
	return 0
}

const mainGenesis = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"

func refused(code string) Result   { return Result{Verdict: "REFUSE", Refusal: code} }
func incomplete(why string) Result { return Result{Verdict: "UNIMPLEMENTED", Detail: why} }
func orderedKeys(m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func suiteModules(c M) []string {
	if v, present := Obj(c["inputs"])["enabled_modules"]; present {
		var mods []string
		for _, x := range Arr(v) {
			mods = append(mods, Str(x))
		}
		return mods
	}
	mods := []string{"core"}
	if s := Str(c["module"]); s != "" && s != "core" {
		mods = append(mods, s)
	}
	return mods
}

type dispatchFn func(string, M, []string, string) (Result, bool)

func dispatch(runner string, in M, modules []string, root string) Result {
	// Only verifier inputs cross this boundary. The harness retains the oracle.
	for _, run := range []dispatchFn{WireRun, LedgerRun, JournalRun, LogRun, OriginRun, SPVRun, ModuleRun, serviceRun} {
		if r, ok := run(runner, in, modules, root); ok {
			return r
		}
	}
	return incomplete("entry point " + runner)
}
func report(suite, id, runner string, r Result, want, code string) CaseReport {
	c := CaseReport{Suite: suite, ID: id, Runner: runner, Expected: want, ExpectedRefusal: code, Actual: r.Verdict, Refusal: r.Refusal, Detail: r.Detail, Evidence: r.Evidence, Status: "fail"}
	if r.Verdict == "UNIMPLEMENTED" {
		c.Status = "unimplemented"
	} else if want == r.Verdict && code == r.Refusal {
		c.Status = "pass"
	}
	return c
}

var Suites = []string{"wire-jcs-and-hashes", "ledger-scripts-and-opreturn", "constraints-and-schemas", "refusal-coverage-matrix", "security-conformance", "trace-01-mail-offline-revoke", "trace-02-guardian-succession-assent", "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake"}

func readSuite(root, suite string) (M, error) {
	doc, _, err := readSuiteBytes(root, suite)
	return doc, err
}

func readSuiteBytes(root, suite string) (M, string, error) {
	f, err := os.Open(filepath.Join(root, "vectors", suite+".json"))
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	digest := sha256.New()
	dec := json.NewDecoder(io.TeeReader(f, digest))
	dec.UseNumber()
	var doc M
	if err = dec.Decode(&doc); err != nil {
		return nil, "", err
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return nil, "", errors.New("trailing data in fixture file")
	}
	if Str(doc["suite"]) != suite || Str(doc["version"]) != "1.0.0-draft.19" {
		return nil, "", errors.New("suite name/version mismatch")
	}
	return doc, hex.EncodeToString(digest.Sum(nil)), nil
}

type directFn func(string, any, string) ([]Result, bool)

func RunSuite(root, suite string, emit func(CaseReport) error) (Summary, error) {
	sum := Summary{Suite: suite}
	exists := false
	for _, name := range Suites {
		if suite == name {
			exists = true
		}
	}
	if !exists {
		return sum, fmt.Errorf("unknown suite %q", suite)
	}
	doc, hash, err := readSuiteBytes(root, suite)
	if err != nil {
		return sum, err
	}
	sum, err = runSuiteDocument(root, suite, doc, emit)
	sum.SHA256 = hash
	return sum, err
}

func runSuiteDocument(root, suite string, doc M, emit func(CaseReport) error) (Summary, error) {
	sum := Summary{Suite: suite}
	var err error
	seen := map[string]bool{}
	record := func(c CaseReport) error {
		if c.ID == "" {
			return errors.New("empty case ID")
		}
		k := c.Runner + "/" + c.ID
		if seen[k] {
			return fmt.Errorf("duplicate report %s", k)
		}
		seen[k] = true
		sum.Total++
		switch c.Status {
		case "pass":
			sum.Passed++
		case "unimplemented":
			sum.Incomplete++
		default:
			sum.Failed++
		}
		return emit(c)
	}
	if strings.HasPrefix(suite, "trace-") {
		observations := M{}
		r := validateTraceObjects(doc, root, "$", observations)
		if r.Verdict == "PASS" {
			r = runTrace(suite, doc, root)
		}
		if r.Evidence == nil {
			r.Evidence = M{}
		}
		r.Evidence["serialized_objects"] = observations
		err = record(report(suite, suite, "trace", r, "PASS", ""))
		return sum, err
	}
	if suite == "refusal-coverage-matrix" || suite == "security-conformance" {
		cases := Arr(doc["cases"])
		if err := validateInventory(root, suite, doc, cases); err != nil {
			return sum, err
		}
		for _, raw := range cases {
			c := Obj(raw)
			id := Str(c["id"])
			want := Str(c["expected_verdict"])
			if suite == "refusal-coverage-matrix" {
				id = Str(c["code"])
				want = "REFUSE"
			}
			runner := Str(c["runner"])
			var r Result
			if err := ValidateRunnerCase(root, suite, c); err != nil {
				r = Result{Verdict: "INVALID_FIXTURE", Detail: err.Error()}
			} else {
				r = dispatch(runner, Obj(c["inputs"]), suiteModules(c), root)
			}
			err = record(report(suite, id, runner, r, want, Str(c["expected_refusal"])))
			if err != nil {
				return sum, err
			}
		}
		return sum, nil
	}
	for _, section := range directSections[suite] {
		if doc[section] == nil {
			return sum, fmt.Errorf("%s: required section %s missing", suite, section)
		}
	}
	for _, section := range orderedKeys(doc) {
		if section == "description" || section == "suite" || section == "version" {
			continue
		}
		var rs []Result
		for _, run := range []directFn{WireDirect, CryptoDirect, JournalDirect, LedgerDirect} {
			if got, ok := run(section, doc[section], root); ok {
				rs = got
				break
			}
		}
		if len(rs) == 0 {
			rs = []Result{{ID: section, Verdict: "UNIMPLEMENTED", Detail: "direct suite section"}}
		}
		for _, r := range rs {
			err = record(report(suite, r.ID, section, r, "PASS", ""))
			if err != nil {
				return sum, err
			}
		}
	}
	return sum, nil
}
