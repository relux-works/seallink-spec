// Package seallink implements independently checkable SealLink draft.20 rules.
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
	"strconv"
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
	Observed string // inner protocol verdict if a harness postcondition failed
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

// assertFailed retains the actual protocol decision if a separate assertion fails.
func assertFailed(r Result, detail string) Result {
	if r.Observed == "" {
		r.Observed = r.Verdict
	}
	r.Verdict = "FAIL"
	r.Detail = detail
	return r
}
func report(suite, id, runner string, r Result, want, code string) CaseReport {
	c := CaseReport{Suite: suite, ID: id, Runner: runner, Expected: want, ExpectedRefusal: code, Actual: r.Verdict, Refusal: r.Refusal, Detail: r.Detail, Evidence: r.Evidence, Status: "fail"}
	if r.Verdict == "UNIMPLEMENTED" {
		c.Status = "unimplemented"
	} else if want == r.Verdict && code == r.Refusal {
		c.Status = "pass"
	}
	if r.Observed != "" {
		c.Actual = r.Observed
	}
	return c
}

var Suites = []string{"constraints-and-schemas", "ledger-scripts-and-opreturn", "refusal-coverage-matrix", "security-conformance", "trace-01-mail-offline-revoke", "trace-02-guardian-succession-assent", "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake", "wire-jcs-and-hashes"}

// Separate completeness guard for the pinned artifacts: aborted traces or a
// silently shortened primitive section must not publish a partial transcript.
var pinnedRows = map[string]int{
	"constraints-and-schemas": 68, "ledger-scripts-and-opreturn": 76, "refusal-coverage-matrix": 90, "security-conformance": 2463,
	"trace-01-mail-offline-revoke": 4, "trace-02-guardian-succession-assent": 10, "trace-03-delegation-pool-single-use": 12, "trace-04-agent-guardian-intake": 4, "wire-jcs-and-hashes": 130,
}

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
	if Str(doc["suite"]) != suite || Str(doc["version"]) != "1.0.0-draft.20" {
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
	if err == nil && sum.Total != pinnedRows[suite] {
		err = fmt.Errorf("%s emitted %d rows; pinned inventory has %d", suite, sum.Total, pinnedRows[suite])
	}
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
		rows := runTraceSteps(suite, doc, root)
		if len(rows) == 0 {
			return sum, fmt.Errorf("%s emitted no steps", suite)
		}
		// Cross-check each serialized wrapper, even when execution consumed only
		// its decoded object. An invalid suite-level premise prevents a green trace.
		if r := validateTraceObjects(doc, root, "$", M{}); r.Verdict != "PASS" {
			rows[0].Status = "fail"
			rows[0].Detail = r.Detail
		}
		for _, c := range rows {
			if e := record(c); e != nil {
				return sum, e
			}
		}
		return sum, nil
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
				id = "rc-" + strings.ReplaceAll(strings.ToLower(Str(c["code"])), "_", "-")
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
		labels := primitiveLabels(doc[section])
		for idx, r := range rs {
			key := r.ID
			if !labels[key] {
				key = strconv.Itoa(idx)
			}
			// Primitive checks compare their independent observation to the golden.
			// A correctly refused negative vector is a successful check.
			row := report(suite, section+"#"+key, section, r, "PASS", r.Refusal)
			if r.Refusal != "" {
				row.Actual = "REFUSE"
			} else if r.Verdict == "FAIL" {
				row.Actual = "PASS"
			}
			err = record(row)
			if err != nil {
				return sum, err
			}
		}
	}
	return sum, nil
}

// Collect only published vector IDs (one per object, at the direct-array or
// named-group level). Singleton and unlabelled checks use their zero-based
// position within the section; execution is never selected by these labels.
func primitiveLabels(value any) map[string]bool {
	names := map[string]bool{}
	add := func(v any) {
		for _, raw := range Arr(v) {
			if id := Str(Obj(raw)["id"]); id != "" {
				names[id] = true
			}
		}
	}
	add(value)
	for _, v := range Obj(value) {
		add(v)
	}
	return names
}
