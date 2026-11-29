// Package main executes the draft.16 vector suites against independent Go implementations.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type obj = map[string]any

func object(v any) obj { a, _ := v.(map[string]any); return a }
func list(v any) []any { a, _ := v.([]any); return a }
func str(v any) string { s, _ := v.(string); return s }
func uintVal(v any) (uint64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, e := strconv.ParseUint(x.String(), 10, 64)
		return n, e == nil
	case uint64:
		return x, true
	case int:
		return uint64(x), x >= 0
	}
	return 0, false
}
func num(v any) uint64 { n, _ := uintVal(v); return n }
func shallow(o obj) obj {
	r := obj{}
	for k, v := range o {
		r[k] = v
	}
	return r
}
func payload(o obj) obj {
	if p := object(o["payload"]); p != nil {
		return p
	}
	return o
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func tagged(name string, data []byte) []byte {
	t := sha256.Sum256([]byte(name))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(data)
	return h.Sum(nil)
}
func decodeHex(v any) []byte { b, _ := hex.DecodeString(str(v)); return b }
func enabled(in obj) map[string]bool {
	m := map[string]bool{}
	for _, v := range list(in["enabled_modules"]) {
		m[str(v)] = true
	}
	return m
}
func stringList(a any) []string {
	var r []string
	for _, v := range list(a) {
		r = append(r, str(v))
	}
	return r
}
func wireCheck(o obj, in obj, expected string) string {
	raw := wireJCS(o)
	v, c := wireParse(raw)
	if c != "" {
		return c
	}
	return wireTail(v, len(raw), in, expected)
}
func wireTail(o obj, n int, in obj, expected string) string {
	if expected != "" && str(payload(o)["type"]) != expected {
		return "WIRE_TYPE"
	}
	mods := enabled(in)
	if c := wireTypeGate(o, n, mods); c != "" {
		return c
	}
	return wireValidateOrigins(o, mods, stringList(in["allowed_fido2_origins"]))
}
func rawCheck(in obj) (string, bool) {
	var raw []byte
	if o, ok := in["object"]; ok {
		raw = wireJCS(o)
	} else if t, ok := in["raw_bytes_utf8"].(string); ok {
		raw = []byte(t)
	} else {
		field := in["raw_bytes_hex"]
		if field == nil {
			field = in["raw_hex"]
		}
		h, ok := field.(string)
		if !ok {
			return "INVALID_FIXTURE", true
		}
		var e error
		raw, e = hex.DecodeString(h)
		if e != nil {
			return "INVALID_FIXTURE", true
		}
	}
	for _, k := range []string{"max_bytes", "max_bytes_override"} {
		if n, ok := uintVal(in[k]); ok && uint64(len(raw)) > n {
			return "WIRE_SIZE", true
		}
	}
	o, c := wireParse(raw)
	if c != "" {
		return c, true
	}
	c = wireTail(o, len(raw), in, str(in["expected_type"]))
	if c != "" {
		return c, true
	}
	if n, ok := uintVal(in["max_wire_bytes"]); ok && uint64(len(raw)) > n {
		return "WIRE_SIZE", true
	}
	return "ADMIT", true
}

type result struct {
	Verdict string
	Refusal any
}

func outcome(code string) result {
	switch code {
	case "ADMIT", "ADMIT_WARD", "ADMIT_AUTONOMOUS", "UNCERTAIN", "UNIMPLEMENTED", "INVALID_FIXTURE", "ASSERTION_FAILED":
		return result{code, nil}
	}
	if strings.HasPrefix(code, "UNIMPLEMENTED") {
		return result{code, nil}
	}
	schemaInit()
	if !schemaStore.refusals[code] {
		return result{code, nil}
	}
	return result{"REFUSE", code}
}
func execute(runner string, in obj) (string, bool) {
	switch runner {
	case "raw_wire", "wire_raw":
		return rawCheck(in)
	case "script_parse", "opreturn_decode":
		return runLedgerPrimitive(runner, in)
	case "continuity", "journal_entry_wire", "journal_cas_fence", "replay_journal_tamper":
		return journalRunner(runner, in)
	case "invocation":
		return invocationRun(in)
	case "auth_challenge", "auth_upgrade", "owner_command":
		return authRunner(runner, in)
	}
	if v, ok := logRunner(runner, in); ok {
		return v, true
	}
	if v, ok := contractRunner(runner, in); ok {
		return v, true
	}
	if v, ok := statefulRunner(runner, in); ok {
		return v, true
	}
	if v, ok := runOptional(runner, in); ok {
		return v, true
	}
	return runCore(runner, in)
}
func safeExecute(runner string, in obj) (v string) {
	defer func() {
		if e := recover(); e != nil {
			v = fmt.Sprintf("HARNESS_PANIC %v", e)
		}
	}()
	if v, ok := execute(runner, in); ok && v != "" {
		return v
	}
	return "UNIMPLEMENTED"
}
func runCases(s obj, record func(string, any, any)) {
	matrix := s["total_registered_codes"] != nil
	ref := "SecurityConformanceDocument"
	if matrix {
		ref = "RefusalMatrixDocument"
	}
	shape := schemaValid("schemas/runner-contract.schema.json#/$defs/"+ref, s)
	for _, item := range list(s["cases"]) {
		c := object(item)
		id := str(c["id"])
		if matrix {
			id = str(c["code"])
		}
		want := result{str(c["expected_verdict"]), c["expected_refusal"]}
		if matrix {
			want.Verdict = "REFUSE"
		}
		in := shallow(object(c["inputs"]))
		if _, ok := in["enabled_modules"]; !ok {
			mods := []any{"core"}
			if m := str(c["module"]); m != "core" {
				mods = append(mods, m)
			}
			in["enabled_modules"] = mods
		}
		j := object(in["journal"])
		entryCount := len(list(j["entries"]))
		closureCount := len(object(j["closures"]))
		v := safeExecute(str(c["runner"]), in)
		if in["expect_zero_writes"] == true && len(list(j["entries"])) != entryCount || in["expect_zero_closures"] == true && len(object(j["closures"])) != closureCount {
			v = "ASSERTION_FAILED"
		}
		got := outcome(v)
		if !shape {
			got = result{"INVALID_RUNNER_DOCUMENT", nil}
		}
		record(id+" ("+str(c["runner"])+")", got, want)
	}
}

type suiteStats struct {
	Suite          string
	Passed, Failed int
	Failures       []string
}

func summary(name string, fn func(obj, func(string, any, any))) (s suiteStats, err error) {
	s.Suite = name
	file, e := os.Open(filepath.Join("..", "..", "vectors", name+".json"))
	if e != nil {
		return s, e
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.UseNumber()
	var fixture obj
	if e = decoder.Decode(&fixture); e != nil {
		return s, e
	}
	var extra any
	if e = decoder.Decode(&extra); e != io.EOF {
		return s, fmt.Errorf("trailing suite data")
	}
	seen := map[string]bool{}
	fn(fixture, func(id string, got, want any) {
		if seen[id] {
			got = "DUPLICATE_CHECK_ID"
		}
		seen[id] = true
		if reflect.DeepEqual(got, want) {
			s.Passed++
			return
		}
		s.Failed++
		s.Failures = append(s.Failures, fmt.Sprintf("%s  got %v  want %v", id, got, want))
	})
	if len(seen) == 0 {
		return s, fmt.Errorf("empty suite")
	}
	return s, nil
}

var suites = map[string]func(obj, func(string, any, any)){
	"constraints-and-schemas":             runConstraints,
	"ledger-scripts-and-opreturn":         runLedger,
	"wire-jcs-and-hashes":                 runWire,
	"refusal-coverage-matrix":             runCases,
	"security-conformance":                runCases,
	"trace-01-mail-offline-revoke":        runTrace,
	"trace-02-guardian-succession-assent": runTrace,
	"trace-03-delegation-pool-single-use": runTrace,
	"trace-04-agent-guardian-intake":      runTrace,
}

func main() {
	verbose := flag.Bool("v", false, "print each failed assertion")
	single := flag.String("suite", "", "run one named suite")
	flag.Parse()
	var names []string
	for n := range suites {
		if *single == "" || *single == n {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		fmt.Fprintln(os.Stderr, "unknown suite", *single)
		os.Exit(2)
	}
	failed := false
	for _, n := range names {
		s, e := summary(n, suites[n])
		if e != nil {
			fmt.Fprintln(os.Stderr, n, e)
			failed = true
			continue
		}
		fmt.Printf("%s  pass=%d fail=%d\n", n, s.Passed, s.Failed)
		if *verbose {
			for _, line := range s.Failures {
				fmt.Println(" ", line)
			}
		}
		if s.Failed != 0 {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}
