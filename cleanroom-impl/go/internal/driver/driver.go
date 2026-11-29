// Package driver owns fixture selection and comparison. Verifiers receive operation
// inputs and normative configuration only, never case IDs or expected verdicts.
package driver

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"seallink.audit/go/internal/algebra"
	"seallink.audit/go/internal/domain"
	"seallink.audit/go/internal/journal"
	"seallink.audit/go/internal/ledger"
	"seallink.audit/go/internal/protocol"
	"seallink.audit/go/internal/services"
	"seallink.audit/go/internal/transparency"
	"seallink.audit/go/internal/wire"
)

var Suites = []string{"wire-jcs-and-hashes", "ledger-scripts-and-opreturn", "constraints-and-schemas",
	"refusal-coverage-matrix", "security-conformance", "trace-01-mail-offline-revoke",
	"trace-02-guardian-succession-assent", "trace-03-delegation-pool-single-use", "trace-04-agent-guardian-intake"}

type Row struct {
	ID     string `json:"id"`
	Runner string `json:"runner,omitempty"`
	Module string `json:"module,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}
type Report struct {
	Passed  int   `json:"passed"`
	Failed  int   `json:"failed"`
	Results []Row `json:"results"`
}
type Outcome map[string]*Report

func Root(path string) (string, error) {
	if path == "" {
		path = os.Getenv("SEALLINK_INPUT_ROOT")
	}
	if path != "" {
		return filepath.Abs(path)
	}
	p, e := os.Getwd()
	if e != nil {
		return "", e
	}
	for {
		if _, e := os.Stat(filepath.Join(p, "vectors", "RUNNERS.md")); e == nil {
			return p, nil
		}
		next := filepath.Dir(p)
		if next == p {
			return "", errors.New("set SEALLINK_INPUT_ROOT to the pinned normative input directory")
		}
		p = next
	}
}

func Config(module string, i map[string]any) map[string]any {
	mods := []any{"core"}
	if module != "core" {
		mods = append(mods, module)
	}
	cfg := map[string]any{"pinned_network": "main", "pinned_genesis": "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770",
		"enabled_modules": mods, "operator_min_depth": json.Number("1"), "allow_window_only": false, "trusted_origin_issuer_pins": []any{},
		"max_history_steps": json.Number("4096"), "max_automaton_steps": json.Number("1024"), "max_total_0x14_steps": json.Number("16384"),
		"require_observation_bracket": true, "allowed_fido2_origins": []any{}, "allow_reinstatement": true, "is_foreign_service": false,
		"risk_class": json.Number("1"), "require_writer": true, "require_history": true, "mode": "activate", "expected_provisional_auth_alg": "bip340",
		"minimum_chainwork": json.Number("0"), "require_witness": true, "write_token_active": true}
	for key := range cfg {
		if x, ok := i[key]; ok {
			cfg[key] = x
		}
	}
	n, _ := protocol.Uint(cfg["operator_min_depth"])
	if n < 1 {
		n = 1
	}
	cfg["required_depth"] = json.Number(fmt.Sprint(n))
	if x, ok := i["required_depth"]; ok {
		cfg["required_depth"] = x
	}
	return cfg
}

func fromError(e error) protocol.Observation {
	if e != nil {
		return protocol.Refuse(e.Error())
	}
	return protocol.Admit()
}
func dispatch(root, name string, i, cfg map[string]any) protocol.Observation {
	if o, ok := workflow(root, name, i, cfg); ok {
		return o
	}
	return dispatchSingle(root, name, i, cfg)
}
func dispatchSingle(root, name string, i, cfg map[string]any) protocol.Observation {
	switch name {
	case "wire_raw":
		translated := map[string]any{"raw_bytes_hex": i["raw_hex"]}
		if lim, ok := i["max_bytes"]; ok {
			translated["max_bytes_override"] = lim
		}
		return fromError(wire.Raw(root, translated, cfg))
	case "raw_wire":
		return fromError(wire.Raw(root, i, cfg))
	case "script_parse", "opreturn_decode":
		b, err := hex.DecodeString(protocol.String(i["script_hex"]))
		if err != nil {
			return protocol.Missing("invalid test-driver hexadecimal input")
		}
		if name == "script_parse" {
			_, err = ledger.ParseName(b)
		} else {
			_, err = ledger.Frame(b)
		}
		return fromError(err)
	case "continuity", "journal_entry_wire", "replay_journal_tamper", "journal_cas_fence", "record_closure", "replay_restart":
		return journal.Run(root, name, i, cfg)
	case "federation", "migration", "bearer_session", "session_open":
		return services.Run(root, name, i, cfg)
	case "admit_and_reserve":
		return domain.Run(root, "invocation", i, cfg)
	case "credential", "release", "notary_act":
		return transparency.Item(root, name, i, cfg)
	case "log_checkpoint", "log_fraud", "artifact_ticket":
		return transparency.Run(root, name, i, cfg)
	case "tier2_name_history":
		return ledger.Tier2(root, i, cfg)
	default:
		return domain.Run(root, name, i, cfg)
	}
}

func equal(a, b any) bool {
	x, xe := json.Marshal(a)
	y, ye := json.Marshal(b)
	return xe == nil && ye == nil && string(x) == string(y)
}
func grade(r *Row, c, i map[string]any, o protocol.Observation, registered map[string]bool, isMatrix bool) {
	want := protocol.String(c["expected_verdict"])
	if isMatrix {
		want = "REFUSE"
	}
	if o.Incomplete != "" {
		r.Status = "unresolved"
		r.Detail = o.Incomplete
		return
	}
	if o.Verdict == "" || o.Code != "" && !registered[o.Code] || o.Verdict == "REFUSE" && o.Code == "" || o.Verdict != "REFUSE" && o.Code != "" {
		r.Status = "driver_error"
		r.Detail = fmt.Sprintf("no registered decision: %q %q", o.Verdict, o.Code)
		return
	}
	if want != o.Verdict || protocol.String(c["expected_refusal"]) != o.Code {
		r.Status = "mismatch"
		r.Detail = fmt.Sprintf("wanted %s/%s, observed %s/%s", want, protocol.String(c["expected_refusal"]), o.Verdict, o.Code)
		return
	}
	var keys []string
	for k := range i {
		if strings.HasPrefix(k, "expect_") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		// Effective-binding outputs apply only when the origin was verified.
		if r.Runner == "origin_status" && o.Verdict == "REFUSE" {
			continue
		}
		key := strings.TrimPrefix(k, "expect_")
		actual, ok := o.Effects[key]
		if !ok {
			r.Status = "unresolved"
			r.Detail = "verdict matched; missing observed postcondition " + key
			return
		}
		if !equal(actual, i[k]) {
			r.Status = "mismatch"
			r.Detail = "verdict matched; postcondition differs: " + key
			return
		}
	}
	if want != "REFUSE" && i["assert_binding_id"] != nil && !equal(o.Effects["binding_id"], i["assert_binding_id"]) {
		r.Status = "unresolved"
		r.Detail = "effective binding not observed"
		return
	}
	r.Status = "pass"
}
func (r *Report) add(v Row) {
	r.Results = append(r.Results, v)
	if v.Status == "pass" {
		r.Passed++
	} else {
		r.Failed++
	}
}
func dispatched(root string, doc map[string]any, isMatrix bool) (*Report, error) {
	target := "SecurityConformanceDocument"
	if isMatrix {
		target = "RefusalMatrixDocument"
	}
	if e := wire.ValidateSchema(root, "schemas/runner-contract.schema.json#/$defs/"+target, doc); e != nil {
		return nil, fmt.Errorf("runner contract: %w", e)
	}
	reg, e := protocol.Read(filepath.Join(root, "registry", "refusal-codes.json"))
	if e != nil {
		return nil, e
	}
	codes := map[string]bool{}
	for _, c := range protocol.Array(reg["codes"]) {
		codes[protocol.String(protocol.Map(c)["code"])] = true
	}
	cases := protocol.Array(doc["cases"])
	field := "total_cases"
	if isMatrix {
		field = "total_covered_codes"
	}
	if n, ok := protocol.Uint(doc[field]); !ok || int(n) != len(cases) {
		return nil, fmt.Errorf("declared count differs from array length")
	}
	seen := map[string]bool{}
	report := new(Report)
	for _, v := range cases {
		c := protocol.Map(v)
		id := protocol.String(c["id"])
		if isMatrix {
			id = protocol.String(c["code"])
			if !codes[id] {
				return nil, fmt.Errorf("unregistered matrix code: %s", id)
			}
		}
		if id == "" || seen[id] {
			return nil, fmt.Errorf("missing/duplicate fixture ID: %q", id)
		}
		seen[id] = true
		r := Row{ID: id, Runner: protocol.String(c["runner"]), Module: protocol.String(c["module"])}
		i := protocol.Map(c["inputs"])
		observe := dispatch(root, r.Runner, i, Config(r.Module, i))
		grade(&r, c, i, observe, codes, isMatrix)
		report.add(r)
	}
	if isMatrix && len(codes) != len(seen) {
		return nil, fmt.Errorf("matrix does not cover every registered code")
	}
	return report, nil
}
func Run(root, name string) (*Report, error) {
	doc, e := protocol.Read(filepath.Join(root, "vectors", name+".json"))
	if e != nil {
		return nil, e
	}
	if name == "security-conformance" || name == "refusal-coverage-matrix" {
		return dispatched(root, doc, name == "refusal-coverage-matrix")
	}
	var cs []protocol.Check
	switch name {
	case "wire-jcs-and-hashes":
		cs = append(wire.Suite(root, doc), ledger.WireSuite(root, doc)...)
	case "ledger-scripts-and-opreturn":
		cs = ledger.Suite(root, doc)
	case "constraints-and-schemas":
		cs = algebra.Suite(root, doc)
	default:
		if !strings.HasPrefix(name, "trace-") {
			return nil, fmt.Errorf("unknown suite %s", name)
		}
		cs = Traces(root, name, doc)
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("suite returned no checks: %s", name)
	}
	rep := new(Report)
	seen := map[string]bool{}
	for _, c := range cs {
		if c.ID == "" || seen[c.ID] {
			return nil, fmt.Errorf("missing/duplicate check ID %q in %s", c.ID, name)
		}
		seen[c.ID] = true
		r := Row{ID: c.ID, Status: "pass"}
		if c.Err != nil {
			r.Status = "fail"
			r.Detail = c.Err.Error()
		}
		rep.add(r)
	}
	return rep, nil
}
