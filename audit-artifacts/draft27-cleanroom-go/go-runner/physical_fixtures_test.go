//go:build fixtureaudit

package seallink

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tag selects a release-evidence audit, independent of Go verifier decisions.
// Each issue retains one stable witness per invariant per snapshot.
type physicalFindings map[string]string

func (f physicalFindings) add(rule, detail string) {
	if old, ok := f[rule]; !ok || detail < old {
		f[rule] = detail
	}
}

func snapshotPhysical(ch, in M, positive bool) physicalFindings {
	f := physicalFindings{}
	tip, blocks, txs := Int(ch["tip_height"]), Obj(ch["blocks"]), Obj(ch["txs"])
	activeHeights := map[int64]bool{}
	for _, raw := range blocks {
		h := Int(raw)
		if h > tip || activeHeights[h] {
			f.add("active block heights", fmt.Sprintf("height %d tip %d", h, tip))
		}
		activeHeights[h] = true
	}
	if b := Obj(ch["observation_bracket"]); b != nil {
		for _, key := range []string{"start", "end"} {
			v := Obj(b[key])
			if b["consistent"] != true || v["hash"] != ch["tip_hash"] || Int(v["height"]) != tip {
				f.add("observation bracket", fmt.Sprintf("tip %s@%d %s %s@%d consistent=%v", ch["tip_hash"], tip, key, v["hash"], Int(v["height"]), b["consistent"]))
			}
		}
	}

	// All independently supplied records for a single height must identify the
	// same BIP-113 median and form one non-decreasing active-chain history.
	times := map[int64]map[int64]string{}
	recordTime := func(h, mtp int64, source string) {
		if times[h] == nil {
			times[h] = map[int64]string{}
		}
		if old, found := times[h][mtp]; !found || source < old {
			times[h][mtp] = source
		}
	}
	for hs, v := range Obj(ch["block_times"]) {
		h, err := strconv.ParseInt(hs, 10, 64)
		if err == nil {
			recordTime(h, Int(v), "block_times")
		}
	}
	active := func(record M, where string) {
		if record["confirmed_height"] == nil {
			return
		}
		h := Int(record["confirmed_height"])
		bh := Str(record["block_hash"])
		hb, ok := blocks[bh]
		if !ok || Int(hb) != h || h > tip {
			f.add("confirmed record outside active chain", fmt.Sprintf("%s %s@%d", where, bh, h))
			return
		}
		if recTime := record["block_time"]; recTime != nil {
			recordTime(h, Int(recTime), where)
		}
	}

	type coin struct {
		txid string
		vout int64
	}
	spenders := map[coin][]string{}
	inputs := map[string]map[coin]bool{}
	for id, raw := range txs {
		tx := Obj(raw)
		active(tx, "txs/"+id)
		inputs[id] = map[coin]bool{}
		for _, item := range Arr(tx["inputs"]) {
			i := Obj(item)
			coin := coin{Str(i["prev_txid"]), Int(i["prev_vout"])}
			inputs[id][coin] = true
			parent := Obj(txs[coin.txid])
			if tx["confirmed_height"] == nil {
				continue
			}
			spenders[coin] = append(spenders[coin], id)
			if parent != nil && (parent["in_mempool"] == true || (parent["confirmed_height"] != nil && Int(parent["confirmed_height"]) > Int(tx["confirmed_height"]))) {
				f.add("funding parent later than confirmed spend", fmt.Sprintf("%s@%v -> %s@%v", coin.txid, parent["confirmed_height"], id, tx["confirmed_height"]))
			}
			if other := Str(lOut(parent, coin.vout)["spent_by_txid"]); other != "" && other != id {
				f.add("confirmed input contradicts declared spender",
					fmt.Sprintf("%s:%d -> %s, declared %q", coin.txid, coin.vout, id, other))
			}
		}
		if legacy := Str(tx["opreturn_hex"]); positive && legacy != "" {
			var materialized bool
			for _, obj := range Obj(tx["outputs"]) {
				out := Obj(obj)
				if out["script_pubkey_hex"] == legacy && out["value_sat"] != nil && Int(out["value_sat"]) == 0 {
					materialized = true
				}
			}
			if !materialized {
				f.add("positive bare opreturn_hex", id)
			}
		}
	}
	for point, ids := range spenders {
		if len(ids) > 1 {
			slices.Sort(ids)
			f.add("competing confirmed spends", fmt.Sprintf("%s:%d %s", point.txid, point.vout, strings.Join(ids, ",")))
		}
	}
	for id, raw := range txs {
		for index, item := range Obj(Obj(raw)["outputs"]) {
			out := Obj(item)
			s := Str(out["spent_by_txid"])
			if s == "" {
				continue
			}
			// ChainViewTx.inputs and ChainViewOutput.spent_by_txid are
			// optional. An omitted cross-reference cannot contradict a spend.
			if txs[s] == nil && ch["txindex"] == true && slices.Contains(Arr(ch["absent_txids"]), any(s)) {
				f.add("declared spender is positively absent", fmt.Sprintf("%s:%s -> %s", id, index, s))
				continue
			}
			v, err := strconv.ParseInt(index, 10, 64)
			if err == nil && Obj(txs[s])["inputs"] != nil && !inputs[s][coin{id, v}] {
				f.add("spent_by_txid conflicts with indexed inputs", fmt.Sprintf("%s:%s -> %s", id, index, s))
			}
		}
	}

	lineage := func(name string, r M) {
		lastHeight := int64(-1)
		for _, item := range Arr(r["updates"]) {
			u := Obj(item)
			height := Int(u["confirmed_height"])
			if height < lastHeight {
				f.add("lineage height decreases", fmt.Sprintf("%s %d -> %d", name, lastHeight, height))
			}
			lastHeight = height
			id := Str(u["txid"])
			tx := Obj(txs[id])
			v := Int(u["vout"])
			active(u, fmt.Sprintf("%s/%s:%d", name, id, v))
			actual := Str(lOut(tx, v)["script_pubkey_hex"])
			if strings.HasPrefix(actual, "6a") {
				f.add("name and OP_RETURN at same vout", fmt.Sprintf("%s %s:%d", name, id, v))
			}
			if actual != "" && actual != Str(u["output_script_hex"]) {
				f.add("name history vs indexed output", fmt.Sprintf("%s %s:%d", name, id, v))
			}
			if tx != nil && (tx["block_hash"] != u["block_hash"] || Int(tx["confirmed_height"]) != Int(u["confirmed_height"])) {
				f.add("name history vs transaction height/hash", fmt.Sprintf("%s %s:%d", name, id, v))
			}
			if u["op"] != "NAME_FIRSTUPDATE" || u["firstupdate_self_funded"] != true {
				continue
			}
			rawScript, _ := hex.DecodeString(Str(u["output_script_hex"]))
			first, _ := parseConsensusName(rawScript)
			// RUNNERS §2.3 allows a projected name-history record without the
			// transaction. Only an explicit vin list with known prevout scripts
			// can contradict the asserted funding path.
			vin := Arr(tx["inputs"])
			if vin == nil {
				continue
			}
			allKnown, commitmentSeen := true, false
			var prevScripts []string
			for _, item := range vin {
				i := Obj(item)
				pid := Str(i["prev_txid"])
				spk := Str(lOut(Obj(txs[pid]), i["prev_vout"])["script_pubkey_hex"])
				if spk == "" {
					spk = Str(i["prevout_script_pubkey_hex"])
				}
				if spk == "" {
					allKnown = false
					continue
				}
				prevScripts = append(prevScripts, fmt.Sprintf("%s:%d=%s", pid, Int(i["prev_vout"]), spk))
				rawScript, _ := hex.DecodeString(spk)
				parent, _ := parseConsensusName(rawScript)
				if parent["op"] == "NAME_NEW" {
					commitmentSeen = true
				}
				if parent["op"] == "NAME_NEW" && first["trailing_script_pubkey"] != parent["trailing_script_pubkey"] {
					f.add("self-funded name trailing scripts", fmt.Sprintf("%s parent %s reveal %s", name, pid, id))
				}
			}
			if allKnown && !commitmentSeen {
				f.add("self-funded reveal lacks NAME_NEW input", fmt.Sprintf("%s %s inputs=[%s]", name, id, strings.Join(prevScripts, ",")))
			}
		}
	}
	for name, raw := range Obj(ch["names"]) {
		lineage(name, Obj(raw))
	}
	for name, raw := range Obj(ch["name_registrations"]) {
		for _, r := range Arr(raw) {
			lineage(name, Obj(r))
		}
	}

	var prevHeight, prevMax int64
	for index, h := range slices.Sorted(maps.Keys(times)) {
		vs := slices.Sorted(maps.Keys(times[h]))
		lo, hi := vs[0], vs[len(vs)-1]
		if lo != hi {
			f.add("conflicting MTP at one height", fmt.Sprintf("%d: %d (%s), %d (%s)", h, lo, times[h][lo], hi, times[h][hi]))
		}
		if index > 0 && prevMax > lo {
			f.add("MTP decreases", fmt.Sprintf("%d=%d -> %d=%d", prevHeight, prevMax, h, lo))
		}
		if mtp := ch["tip_median_time_past"]; mtp != nil && h <= tip && hi > Int(mtp) {
			f.add("MTP above tip median", fmt.Sprintf("%d=%d tip %d=%d", h, hi, tip, Int(mtp)))
		}
		prevHeight, prevMax = h, hi
	}
	checkContract := func(contract M, assents []any) {
		seal := Obj(docPayload(contract)["seal"])
		id := Str(seal["txid"])
		tx := Obj(txs[id])
		if tx["confirmed_height"] == nil || tx["block_time"] == nil {
			return
		}
		for _, raw := range assents {
			a := docPayload(Obj(raw))
			// A negative test can supply an unrelated contract/party. Only an
			// assent on this particular contract establishes this time constraint.
			if a["target_id"] != contentID(docPayload(contract)) {
				continue
			}
			if a["issued_at"] != nil && Int(a["issued_at"]) < Int(tx["block_time"]) {
				f.add("seal MTP after assent issue", fmt.Sprintf("seal %s MTP %d assent %s issued %d", id, Int(tx["block_time"]), a["party_id"], Int(a["issued_at"])))
			}
		}
	}
	for _, objs := range []M{in, Obj(in["bundle"])} {
		for _, prefix := range []string{"", "framework_"} {
			assents := Arr(objs[prefix+"contract_assents"])
			if prefix == "framework_" && assents == nil {
				assents = Arr(objs["framework_assents"])
			}
			if assents == nil {
				assents = Arr(objs["assents"])
			}
			contract := Obj(objs[prefix+"contract"])
			if contract == nil {
				contract = Obj(objs[prefix+"contract_env"])
			}
			checkContract(contract, assents)
		}
	}
	return f
}

// The evidence records point to the line with the case identifier in the
// pinned source file. Matrix cases span multiple lines; security cases occupy
// one line each. Preserve input order when locating identifiers.
func physicalCaseLines(root, suite string, cases []any) (map[string]int, error) {
	if len(cases) == 0 {
		return nil, nil
	}
	key := "id"
	if suite == "refusal-coverage-matrix" {
		key = "code"
	}
	f, err := os.Open(filepath.Join(root, "vectors", suite+".json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	result := map[string]int{}
	next := 0
	for line := 1; next < len(cases); line++ {
		raw, e := reader.ReadBytes('\n')
		id := Str(Obj(cases[next])[key])
		quoted, _ := json.Marshal(id)
		if bytes.Contains(raw, append([]byte("\""+key+"\":"), quoted...)) || bytes.Contains(raw, append([]byte("\""+key+"\": "), quoted...)) {
			result[id] = line
			next++
		}
		if e != nil && next < len(cases) {
			return nil, fmt.Errorf("%s: locating %s: %w", suite, id, e)
		}
	}
	return result, nil
}

type physicalRule struct{ Required, Repair string }

var physicalRules = map[string]physicalRule{
	"lineage height decreases":                     {"Confirmed lineage records appear in active-chain order.", "Order updates by their sequence on chain, or flag the intended out-of-order negative fixture."},
	"self-funded reveal lacks NAME_NEW input":      {"A self-funded FIRSTUPDATE spends an actual NAME_NEW with the same trailing script.", "Index the matching NAME_NEW output and spend it in the reveal, preserving other fee inputs and the intended test."},
	"active block heights":                         {"Active heights are unique and do not exceed the tip.", "Align the block index with the active tip."},
	"observation bracket":                          {"Opening and closing observations agree with the snapshot tip.", "Align the bracket or mark an intentional negative bracket fault allow_malformed_chain."},
	"confirmed record outside active chain":        {"A confirmed record has blocks[block_hash]=confirmed_height <= tip_height.", "Restore active-block evidence or mark an intentional negative membership fault allow_malformed_chain."},
	"funding parent later than confirmed spend":    {"The confirmed parent height is at most the confirmed spender height.", "Give the fixture a causal funding history or mark an intentional negative chain fault allow_malformed_chain."},
	"confirmed input contradicts declared spender": {"Confirmed inputs and declared spenders agree.", "Align the output spender with its confirmed input or mark an intentional negative chain fault allow_malformed_chain."},
	"spent_by_txid conflicts with indexed inputs":  {"The named spender includes a reciprocal input.", "Correct the spender ID or its indexed inputs, or mark an intentional negative chain fault allow_malformed_chain."},
	"declared spender is positively absent":        {"A named spender cannot be positively known absent.", "Reconcile absent_txids with the named spender."},
	"positive bare opreturn_hex":                   {"Each positive SLNK transaction materializes an indexed zero-value script.", "Populate the indexed output with its real zero value and script."},
	"competing confirmed spends":                   {"A confirmed outpoint has at most one confirmed spender.", "Construct a single confirmed spend or mark an intentional negative topology fault allow_malformed_chain."},
	"name and OP_RETURN at same vout":              {"The name output and OP_RETURN output use distinct indices.", "Give each script a separate index."},
	"name history vs indexed output":               {"The same name outpoint carries the same bytes in both indexes.", "Reconcile the name-history script and indexed output."},
	"name history vs transaction height/hash":      {"The same transaction has a single active block coordinate.", "Repair the conflicting record or mark an intentional negative anchor fault allow_malformed_chain."},
	"self-funded name trailing scripts":            {"A self-funded FIRSTUPDATE and its NAME_NEW have identical trailing scripts.", "Align the two scripts or clear the self-funded flag."},
	"conflicting MTP at one height":                {"Each active height has one verified BIP-113 MTP across every observation.", "Reuse the active block's MTP in all transaction, history and height records."},
	"MTP decreases":                                {"BIP-113 MTP is nondecreasing as active heights increase.", "Order the fixture block medians consistently and propagate them into all records."},
	"MTP above tip median":                         {"MTP(h) <= tip_median_time_past for h <= tip_height.", "Correct the snapshot tip median or the referenced block time."},
	"seal MTP after assent issue":                  {"The contract seal funding MTP does not exceed its assent issued_at.", "Align funding height/MTP and the associated signed assent timestamp."},
	"positive fixture opts out":                    {"Only negative defense-in-depth cases may opt out.", "Remove allow_malformed_chain from the positive case and repair any physical prerequisites."},
}

func TestPhysicalFixtures(t *testing.T) {
	root := journalTestRoot(t)
	if err := ValidateFloor(root); err != nil {
		t.Fatal(err)
	}
	var snapshots, issues, exempt int
	counts := map[string]int{}
	var output *json.Encoder
	if path := os.Getenv("SEALLINK_PHYSICAL_FINDINGS"); path != "" {
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := file.Close(); err != nil {
				t.Error(err)
			}
		}()
		output = json.NewEncoder(file)
		output.SetEscapeHTML(false)
	}
	var lines map[string]int
	var expected M
	find := func(suite, id, path, rule, detail string) {
		issues++
		counts[rule]++
		r, ok := physicalRules[rule]
		if !ok {
			t.Fatalf("unclassified rule %q", rule)
		}
		kind := "fixture contradiction"
		if output != nil {
			verdict := Str(expected["expected_verdict"])
			if verdict == "" {
				verdict = "REFUSE"
			}
			row := M{"suite": suite + ".json", "line": lines[id], "case": id, "snapshot": path, "kind": kind, "rule": rule, "actual": detail, "required": r.Required, "repair": r.Repair, "expected_case_verdict": verdict, "expected_case_refusal": Str(expected["expected_refusal"])}
			if err := output.Encode(row); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("finding\t%s\t%s\t%s\t%s\t%s", suite, id, path, rule, detail)
	}
	observe := func(suite, id, path string, ch, in M, positive bool) {
		if ch == nil {
			return
		}
		snapshots++
		found := snapshotPhysical(ch, in, positive)
		for _, rule := range slices.Sorted(maps.Keys(found)) {
			find(suite, id, path, rule, found[rule])
		}
	}
	for _, suite := range Suites {
		doc, err := readSuite(root, suite)
		if err != nil {
			t.Fatal(err)
		}
		if _, direct := directSections[suite]; direct {
			// Primitive groups and deliberately invalid schema examples do not
			// supply operational ChainView snapshots (RUNNERS §2.3, §5).
			t.Logf("%s: no operational ChainView", suite)
			continue
		}
		lines, err = physicalCaseLines(root, suite, Arr(doc["cases"]))
		if err != nil {
			t.Fatal(err)
		}
		expected = nil
		if strings.HasPrefix(suite, "trace-") {
			id := strings.Join(strings.Split(suite, "-")[:2], "-")
			ch := Obj(doc["initial_chain_state"])
			if ch == nil {
				ch = Obj(doc["chain_state"])
			}
			observe(suite, id, "initial", ch, doc, true)
			for i, step := range Arr(doc["steps"]) {
				p := Obj(step)["chain_patch"]
				if p != nil {
					ch = Obj(mergePatch(ch, p))
					observe(suite, id, fmt.Sprintf("step-%d", i+1), ch, Obj(step), true)
				}
			}
			for _, k := range orderedKeys(Obj(doc["name_recovery_positive_traces"])) {
				b := Obj(Obj(doc["name_recovery_positive_traces"])[k])
				observe(suite, id, k, Obj(b["chain_state"]), b, true)
			}
			if p := doc["confirm_use_tx_patch"]; p != nil {
				ch = Obj(mergePatch(ch, p))
				observe(suite, id, "step-2", ch, doc, true)
				if p := Obj(Obj(doc["child_1_trace"])["step_f_new_nonce_replay"])["chain_patch"]; p != nil {
					observe(suite, id, "step-6", Obj(mergePatch(ch, p)), doc, true)
				}
			}
			continue
		}
		for _, item := range Arr(doc["cases"]) {
			c := Obj(item)
			expected = c
			id := Str(c["id"])
			if id == "" {
				id = Str(c["code"])
			}
			positive := c["expected_verdict"] != nil && c["expected_verdict"] != "REFUSE"
			if c["allow_malformed_chain"] == true {
				if !positive {
					exempt++
					continue
				}
				find(suite, id, "case", "positive fixture opts out", "allow_malformed_chain=true with "+Str(c["expected_verdict"]))
			}
			in := Obj(c["inputs"])
			observe(suite, id, "inputs", Obj(in["chain"]), in, positive)
			for _, group := range []string{"steps", "pre_restart_steps", "post_restart_steps"} {
				for i, raw := range Arr(in[group]) {
					s := Obj(raw)
					pos := positive
					if v := Str(s["want_verdict"]); v != "" {
						pos = v != "REFUSE"
					}
					observe(suite, id, fmt.Sprintf("%s[%d]", group, i), Obj(s["chain"]), s, pos)
				}
			}
		}
	}
	for _, rule := range slices.Sorted(maps.Keys(counts)) {
		t.Logf("summary\t%s\t%d", rule, counts[rule])
	}
	t.Logf("suites=%d snapshots=%d exempt_negative_cases=%d findings=%d", len(Suites), snapshots, exempt, issues)
	if issues > 0 {
		t.Fail()
	}
}
