package ledger

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"seallink-cleanroom/internal/jcs"
)

// ---------- vector loading ----------

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "vectors", "RUNNERS.md")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repo root (vectors/RUNNERS.md) not found")
		}
		dir = parent
	}
}

var vecCache = map[string]map[string]any{}

func loadVec(t *testing.T, name string) map[string]any {
	t.Helper()
	if v, ok := vecCache[name]; ok {
		return v
	}
	f, err := os.Open(filepath.Join(repoRoot(t), "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	vecCache[name] = v
	return v
}

func obj(v any) map[string]any { return v.(map[string]any) }
func arr(v any) []any          { return v.([]any) }
func str(v any) string         { return v.(string) }

func num(t *testing.T, v any) int64 {
	t.Helper()
	n, ok := intOf(v)
	if !ok {
		t.Fatalf("not an integer: %v", v)
	}
	return n
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func jcsEqual(t *testing.T, got, want any) bool {
	t.Helper()
	g, err := jcs.Canonical(got)
	if err != nil {
		t.Fatalf("jcs(got): %v", err)
	}
	w, err := jcs.Canonical(want)
	if err != nil {
		t.Fatalf("jcs(want): %v", err)
	}
	if !bytes.Equal(g, w) {
		t.Errorf("JSON mismatch:\n got  %s\n want %s", g, w)
		return false
	}
	return true
}

type counter struct {
	name        string
	pass, total int
}

func (c *counter) ok(b bool) {
	c.total++
	if b {
		c.pass++
	}
}

func (c *counter) report(t *testing.T) {
	t.Logf("%-55s %d/%d", c.name, c.pass, c.total)
	if c.pass != c.total || c.total == 0 {
		t.Errorf("%s: %d/%d passed", c.name, c.pass, c.total)
	}
}

// ---------- ledger-scripts-and-opreturn.json ----------

func TestNamecoinPrefixScripts(t *testing.T) {
	v := obj(loadVec(t, "ledger-scripts-and-opreturn.json")["namecoin_prefix_scripts"])
	pos := &counter{name: "namecoin_prefix_scripts.positive"}
	for _, e := range arr(v["positive"]) {
		c := obj(e)
		script := unhex(t, str(c["script_hex"]))
		ns, err := ParseNameOutput(script)
		if err != nil {
			t.Errorf("%s: unexpected error %v", c["id"], err)
			pos.ok(false)
			continue
		}
		good := jcsEqual(t, ns.ToMap(), c["parsed"]) && bytes.Equal(ns.Build(), script)
		if !bytes.Equal(ns.Build(), script) {
			t.Errorf("%s: Build() round-trip mismatch", c["id"])
		}
		pos.ok(good)
	}
	pos.report(t)
	neg := &counter{name: "namecoin_prefix_scripts.negative"}
	for _, e := range arr(v["negative"]) {
		c := obj(e)
		_, err := ParseNameOutput(unhex(t, str(c["script_hex"])))
		good := err != nil && err.Error() == str(c["expected_refusal"]) && !errors.Is(err, ErrNotNameOutput)
		if !good {
			t.Errorf("%s: got %v want %s", c["id"], err, c["expected_refusal"])
		}
		neg.ok(good)
	}
	neg.report(t)
}

func TestScriptPolicies(t *testing.T) {
	cnt := &counter{name: "script_policies[]"}
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["script_policies"]) {
		c := obj(e)
		pol := obj(c["policy"])
		if err := ValidatePolicySemantics(pol); err != nil {
			t.Errorf("%s: semantics: %v", c["id"], err)
			cnt.ok(false)
			continue
		}
		spk, ws, err := CompilePolicy(pol)
		if err != nil {
			t.Errorf("%s: compile: %v", c["id"], err)
			cnt.ok(false)
			continue
		}
		good := hex.EncodeToString(spk) == str(c["script_pubkey_hex"]) &&
			hex.EncodeToString(ws) == str(c["witness_script_hex"]) &&
			int64(len(spk)) == num(t, c["script_pubkey_bytes"])
		if str(c["witness_script_hex"]) == "" && ws != nil {
			good = false
		}
		if !good {
			t.Errorf("%s: spk=%x ws=%x", c["id"], spk, ws)
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func TestBIP68CSVGolden(t *testing.T) {
	cnt := &counter{name: "bip68_csv_golden[]"}
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["bip68_csv_golden"]) {
		c := obj(e)
		d := num(t, c["delay_blocks"])
		good := hex.EncodeToString(ScriptNum(d)) == str(c["script_int_hex"])
		pol := obj(c["policy"])
		good = good && num(t, pol["delay_blocks"]) == d
		spk, ws, err := CompilePolicy(pol)
		good = good && err == nil && hex.EncodeToString(spk) == str(c["script_pubkey_hex"]) &&
			hex.EncodeToString(ws) == str(c["witness_script_hex"])
		if !good {
			t.Errorf("%s: scriptnum=%x spk=%x ws=%x err=%v", c["id"], ScriptNum(d), spk, ws, err)
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func TestCPFPAnchor(t *testing.T) {
	c := obj(loadVec(t, "ledger-scripts-and-opreturn.json")["cpfp_anchor"])
	cnt := &counter{name: "cpfp_anchor"}
	p2a := unhex(t, str(c["p2a_script_pubkey_hex"]))
	cnt.ok(bytes.Equal(p2a, P2AScriptPubKey) && IsP2A(p2a))
	cnt.ok(int64(len(p2a)) == num(t, c["p2a_bytes"]))
	cnt.ok(num(t, c["p2a_dust_floor_base_units"]) == P2ADustFloor)
	cnt.ok(num(t, c["truc_version"]) == TRUCVersion)
	cnt.ok(IsStandardWitnessProgram(p2a))
	bare := unhex(t, str(c["forbidden_bare_op_true_hex"]))
	cnt.ok(!IsP2A(bare) && !IsStandardWitnessProgram(bare))
	// P2A shares 0x51 with OP_NAME_NEW: must be excluded, never a malformed name.
	_, err := ParseNameOutput(p2a)
	cnt.ok(errors.Is(err, ErrNotNameOutput) && err.Error() == "CHAIN_SCRIPT_UNSUPPORTED")
	cnt.report(t)
}

func checkFrame(t *testing.T, id string, script []byte, want map[string]any) bool {
	f, err := DecodeOpReturn(script)
	if err != nil || f == nil {
		t.Errorf("%s: decode error %v (frame %v)", id, err, f)
		return false
	}
	return jcsEqual(t, f.ToMap(), want)
}

func TestOpReturnFrames(t *testing.T) {
	cnt := &counter{name: "opreturn_frames[]"}
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["opreturn_frames"]) {
		c := obj(e)
		script := unhex(t, str(c["script_hex"]))
		good := IsSLNK(script) && int64(len(script)) == num(t, c["script_bytes"]) &&
			checkFrame(t, str(c["id"]), script, obj(c["decoded"]))
		if good {
			f, _ := DecodeOpReturn(script)
			good = hexByte(f.Action) == str(c["action"]) && f.CriticalScope == ScopeKnown
			// rebuild
			var rebuilt []byte
			if f.Action == ActionKeyCompromiseBreak {
				rebuilt = BuildBreakFrame(f.TypedDigest, f.HC)
				good = good && f.ValidateAt(f.HC) == nil && f.ValidateAt(f.HC-1) == ErrFrameInvalid
			} else {
				rebuilt = BuildStandardFrame(f.Action, f.Commitment, f.LocType, f.Pointer)
			}
			good = good && bytes.Equal(rebuilt, script)
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func TestOpReturnCriticality(t *testing.T) {
	cnt := &counter{name: "opreturn_criticality[]"}
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["opreturn_criticality"]) {
		c := obj(e)
		script := unhex(t, str(c["script_hex"]))
		good := checkFrame(t, str(c["id"]), script, obj(c["decoded"]))
		if good {
			f, _ := DecodeOpReturn(script)
			at0, at10 := uint64(99), uint64(100)
			switch f.CriticalScope {
			case ScopeForwardOnly:
				good = f.EvaluateCriticality(100, nil) == ErrOriginIncomplete &&
					f.EvaluateCriticality(100, &at10) == ErrOriginIncomplete &&
					f.EvaluateCriticality(100, &at0) == nil
			case ScopeAdvisoryOnly:
				good = f.EvaluateCriticality(100, nil) == nil
			default:
				good = false
			}
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func TestOpReturnIgnored(t *testing.T) {
	cnt := &counter{name: "opreturn_ignored[]"}
	frames := arr(loadVec(t, "ledger-scripts-and-opreturn.json")["opreturn_frames"])
	slnk := unhex(t, str(obj(frames[0])["script_hex"]))
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["opreturn_ignored"]) {
		c := obj(e)
		script := unhex(t, str(c["script_hex"]))
		f, err := DecodeOpReturn(script)
		good := IsSLSC(script) && !IsSLNK(script) && f == nil && err == nil
		// Not counted as a duplicate SLNK frame and never CHAIN_FRAME_INVALID.
		ff, idx, err2 := ExtractSLNK([]TxOutput{{0, script}, {0, slnk}})
		good = good && err2 == nil && idx == 1 && ff != nil
		ff, idx, err2 = ExtractSLNK([]TxOutput{{0, script}})
		good = good && err2 == nil && idx == -1 && ff == nil
		cnt.ok(good)
	}
	cnt.report(t)
	// Duplicate SLNK and non-zero value refuse CHAIN_FRAME_INVALID.
	if _, _, err := ExtractSLNK([]TxOutput{{0, slnk}, {0, slnk}}); err != ErrFrameInvalid {
		t.Errorf("duplicate SLNK: %v", err)
	}
	if _, _, err := ExtractSLNK([]TxOutput{{1, slnk}}); err != ErrFrameInvalid {
		t.Errorf("non-zero value SLNK: %v", err)
	}
}

func TestOpReturnNegative(t *testing.T) {
	cnt := &counter{name: "opreturn_negative[]"}
	for _, e := range arr(loadVec(t, "ledger-scripts-and-opreturn.json")["opreturn_negative"]) {
		c := obj(e)
		f, err := DecodeOpReturn(unhex(t, str(c["script_hex"])))
		good := f == nil && err != nil && err.Error() == str(c["expected_refusal"])
		if !good {
			t.Errorf("%s: got %v / %v want %s", c["id"], f, err, c["expected_refusal"])
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func stepsOf(t *testing.T, v any) []MerkleStep {
	var out []MerkleStep
	for _, s := range arr(v) {
		m := obj(s)
		out = append(out, MerkleStep{Side: str(m["side"]), Hash: unhex(t, str(m["hash"]))})
	}
	return out
}

func TestMerkleBatch0x02(t *testing.T) {
	v := obj(loadVec(t, "ledger-scripts-and-opreturn.json")["merkle_batch_0x02"])
	cnt := &counter{name: "merkle_batch_0x02"}
	root := unhex(t, str(v["merkle_root"]))
	var unsorted [][]byte
	for _, d := range arr(v["unsorted_input_digests"]) {
		unsorted = append(unsorted, unhex(t, str(d)))
	}
	got, err := MerkleBatchRoot(unsorted)
	cnt.ok(err == nil && bytes.Equal(got, root))
	// duplicates are removed
	got2, err := MerkleBatchRoot(append(append([][]byte{}, unsorted...), unsorted[0], unsorted[3]))
	cnt.ok(err == nil && bytes.Equal(got2, root))
	sorted, _ := SortedUniqueDigests(unsorted)
	var want [][]byte
	for _, d := range arr(v["sorted_digests"]) {
		want = append(want, unhex(t, str(d)))
	}
	same := len(sorted) == len(want)
	for i := range want {
		same = same && bytes.Equal(sorted[i], want[i])
	}
	cnt.ok(same)
	for _, pe := range arr(v["proofs"]) {
		p := obj(pe)
		leaf := unhex(t, str(p["leaf_digest"]))
		steps := stepsOf(t, p["steps"])
		ok := VerifyMerkleProof(leaf, steps, unhex(t, str(p["root"]))) && bytes.Equal(unhex(t, str(p["root"])), root)
		gen, err := MerkleBatchProof(unsorted, leaf)
		ok = ok && err == nil && len(gen) == len(steps)
		for i := range gen {
			ok = ok && i < len(steps) && gen[i].Side == steps[i].Side && bytes.Equal(gen[i].Hash, steps[i].Hash)
		}
		if !ok {
			t.Errorf("proof for %x failed", leaf)
		}
		cnt.ok(ok)
	}
	np := obj(v["negative_tampered_proof"])
	cnt.ok(!VerifyMerkleProof(unhex(t, str(np["leaf_digest"])), stepsOf(t, np["steps"]), unhex(t, str(np["root"]))))
	f, err := DecodeOpReturn(unhex(t, str(v["opreturn_hex"])))
	cnt.ok(err == nil && f != nil && f.Action == ActionBatchAnchor && bytes.Equal(f.Commitment, root))
	p0 := obj(arr(v["proofs"])[0])
	cnt.ok(VerifyBatchInclusion(unhex(t, str(p0["leaf_digest"])), stepsOf(t, p0["steps"]), root, f) == nil)
	cnt.ok(VerifyBatchInclusion(unhex(t, str(np["leaf_digest"])), stepsOf(t, np["steps"]), root, f) == ErrFrameInvalid)
	// N == 1: root = L_0
	r1, _ := MerkleBatchRoot([][]byte{unsorted[0]})
	cnt.ok(bytes.Equal(r1, MerkleLeaf(unsorted[0])))
	cnt.report(t)
}

func TestNamecoinArchivalRetargets(t *testing.T) {
	v := obj(loadVec(t, "ledger-scripts-and-opreturn.json")["namecoin_consensus_retargets"])
	cnt := &counter{name: "namecoin_consensus_retargets.mainnet_archival[]"}
	p := MainnetParams()
	for _, e := range arr(v["mainnet_archival"]) {
		c := obj(e)
		h := num(t, c["height"])
		prevBits := uint32(new(big.Int).SetBytes(unhex(t, str(c["prev_bits_hex"]))).Uint64())
		want := str(c["expected_next_bits_hex"])
		got := NextWorkRequired(p, h, prevBits, num(t, c["prev_block_time"]), num(t, c["epoch_start_time"]))
		good := p.IsRetargetHeight(h) && p.RetargetFirstHeight(h) == num(t, c["ancestor_height"]) &&
			fmt.Sprintf("%08x", got) == want
		// non-retarget height keeps prev bits; regtest never retargets
		good = good && NextWorkRequired(p, h+1, got, 0, 0) == got &&
			NextWorkRequired(RegtestParams(), h, prevBits, num(t, c["prev_block_time"]), num(t, c["epoch_start_time"])) == prevBits
		if !good {
			t.Errorf("height %d: got %08x want %s (ancestor %d)", h, got, want, p.RetargetFirstHeight(h))
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

// ---------- wire-jcs-and-hashes.json ----------

func TestLocTypeFrames(t *testing.T) {
	a := obj(loadVec(t, "wire-jcs-and-hashes.json")["artifact_and_log_primitives"])
	cnt := &counter{name: "artifact_and_log_primitives.loc_type_frames[]"}
	for _, e := range arr(a["loc_type_frames"]) {
		c := obj(e)
		script := unhex(t, str(c["script_pubkey_hex"]))
		f, err := DecodeOpReturn(script)
		good := err == nil && f != nil && hexByte(f.Action) == str(c["action"]) &&
			hex.EncodeToString(f.Commitment) == str(c["commitment"]) &&
			int64(f.LocType) == num(t, c["loc_type_byte"]) &&
			hex.EncodeToString(f.Pointer) == str(c["locator_hex"]) &&
			ActionAllowsLocator(f.Action, f.LocType)
		if good && str(c["locator_hex"]) == "" {
			good = f.Pointer == nil
		}
		good = good && bytes.Equal(BuildStandardFrame(f.Action, f.Commitment, f.LocType, f.Pointer), script)
		if !good {
			t.Errorf("%s: %v %+v", c["id"], err, f)
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

func TestAuxPowParentIsAuxpowReject(t *testing.T) {
	a := obj(obj(loadVec(t, "wire-jcs-and-hashes.json")["artifact_and_log_primitives"])["auxpow_parent_is_auxpow_reject"])
	cnt := &counter{name: "artifact_and_log_primitives.auxpow_parent_is_auxpow_reject"}
	p, ok := ParamsForNetwork(str(a["network"]))
	if !ok {
		t.Fatalf("network %v", a["network"])
	}
	hp, err := HeaderProofFromMap(map[string]any{"height": a["height"], "header_hex": a["header_hex"], "auxpow": a["auxpow"]})
	if err != nil {
		t.Fatal(err)
	}
	cnt.ok(hp.Header.IsAuxpow() && hp.Header.ChainID() == NamecoinChainID && hp.AuxPow.ParentHeader.IsAuxpow())
	err = CheckHeaderProofOfWork(hp.Header, hp.AuxPow, p)
	cnt.ok(errors.Is(err, ErrAuxPowParentIsAuxpow) && errors.Is(err, ErrTicketProof))
	err = CheckAuxPow(hp.AuxPow, hp.Header.Hash(), hp.Header.ChainID(), p.StrictChainID)
	cnt.ok(errors.Is(err, ErrAuxPowParentIsAuxpow))
	chain := NewHeaderChain(p, nil)
	cnt.ok(errors.Is(chain.StartUntrusted(hp), ErrAuxPowParentIsAuxpow))
	// The rejection is for the IsAuxpow reason specifically: with only the
	// parent's VERSION_AUXPOW bit cleared, every other CAuxPow::check rule
	// (coinbase merkle root, chain root, size, nonce/index) passes.
	clone := *hp.AuxPow
	raw := append([]byte{}, hp.AuxPow.ParentHeader.Raw...)
	raw[1] &^= 0x01 // nVersion bit 8
	ph, _ := ParseHeader80(raw)
	clone.ParentHeader = ph
	clone.CoinbaseTx = nil
	cnt.ok(!ph.IsAuxpow() && CheckAuxPow(&clone, hp.Header.Hash(), hp.Header.ChainID(), p.StrictChainID) == nil)
	cnt.report(t)
}

// ---------- refusal-coverage-matrix.json ----------

func TestRefusalMatrixScriptRunners(t *testing.T) {
	cnt := &counter{name: "refusal-coverage-matrix script_parse/opreturn_decode"}
	for _, e := range arr(loadVec(t, "refusal-coverage-matrix.json")["cases"]) {
		c := obj(e)
		runner := str(c["runner"])
		if runner != "script_parse" && runner != "opreturn_decode" {
			continue
		}
		script := unhex(t, str(obj(c["inputs"])["script_hex"]))
		var err error
		if runner == "script_parse" {
			_, err = ParseNameOutput(script)
		} else {
			var f *Frame
			f, err = DecodeOpReturn(script)
			if err == nil && f == nil {
				err = errors.New("ignored")
			}
		}
		good := err != nil && err.Error() == str(c["expected_refusal"])
		if !good {
			t.Errorf("%s: got %v want %s", runner, err, c["expected_refusal"])
		}
		cnt.ok(good)
	}
	cnt.report(t)
}

// ---------- synthetic negatives ----------

func TestNameScriptStrictness(t *testing.T) {
	spk := unhex(t, "0014b01b238efd0b3b79fd665908c3d602da3e644dc6")
	base := &NameScript{Op: NameUpdate, Name: []byte("id/alice"), Value: []byte("{}"), Trailing: spk}
	good := base.Build()
	if _, err := ParseNameOutput(good); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"value 1 byte as OP_1":      append(append([]byte{OP_NAME_UPDATE}, PushData([]byte("id/alice"))...), append([]byte{OP_1, OP_2DROP, OP_DROP}, spk...)...),
		"empty value via PUSHDATA1": append(append([]byte{OP_NAME_UPDATE}, PushData([]byte("id/alice"))...), append([]byte{OP_PUSHDATA1, 0x00, OP_2DROP, OP_DROP}, spk...)...),
		"short push via PUSHDATA1":  append(append([]byte{OP_NAME_UPDATE, OP_PUSHDATA1, 8}, []byte("id/alice")...), append([]byte{0x02, '{', '}', OP_2DROP, OP_DROP}, spk...)...),
		"1NEGATE value":             append(append([]byte{OP_NAME_UPDATE}, PushData([]byte("id/alice"))...), append([]byte{OP_1NEGATE, OP_2DROP, OP_DROP}, spk...)...),
		"trailing junk":             append(append([]byte{}, good...), 0x00),
		"p2wpkh truncated":          good[:len(good)-1],
		"name_new 19B hash":         append(append([]byte{OP_NAME_NEW, 19}, make([]byte, 19)...), append([]byte{OP_2DROP}, spk...)...),
		"firstupdate wrong cleanup": append((&NameScript{Op: NameFirstUpdate, Name: []byte("d/x"), Rand: []byte{1, 2}, Value: []byte("{}"), Trailing: spk}).Build()[:3+1+2+1+2+1+2], append([]byte{OP_2DROP, OP_DROP}, spk...)...),
	}
	for name, s := range cases {
		_, err := ParseNameOutput(s)
		if err != ErrScriptUnsupported {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// 1-byte values are pushed directly (0x01 <b>) and accepted.
	one := &NameScript{Op: NameUpdate, Name: []byte("d/x"), Value: []byte{0x05}, Trailing: spk}
	if ns, err := ParseNameOutput(one.Build()); err != nil || !bytes.Equal(ns.Value, []byte{5}) {
		t.Errorf("1-byte direct push: %v", err)
	}
	// 520-byte value uses OP_PUSHDATA2; 76..255 uses OP_PUSHDATA1.
	for _, n := range []int{75, 76, 255, 256, 520} {
		ns := &NameScript{Op: NameUpdate, Name: []byte("d/x"), Value: bytes.Repeat([]byte{'a'}, n), Trailing: spk}
		if _, err := ParseNameOutput(ns.Build()); err != nil {
			t.Errorf("value len %d: %v", n, err)
		}
	}
	// Witness programs sharing 0x51..0x53 are excluded (not malformed names).
	for _, s := range []string{"51024e73", "5120" + hex.EncodeToString(make([]byte, 32)), "5202aabb", "5310" + hex.EncodeToString(make([]byte, 16))} {
		_, err := ParseNameOutput(unhex(t, s))
		if !errors.Is(err, ErrNotNameOutput) {
			t.Errorf("%s: want ErrNotNameOutput, got %v", s, err)
		}
	}
	// A 0x51 script that is NOT a witness program is a malformed NAME_NEW.
	if _, err := ParseNameOutput(unhex(t, "5104aabbcc")); err != ErrScriptUnsupported || errors.Is(err, ErrNotNameOutput) {
		t.Errorf("malformed name_new: %v", err)
	}
	if !bytes.Equal(NameNewCommitment([]byte{1}, []byte("d/x")), Hash160([]byte{1, 'd', '/', 'x'})) {
		t.Error("NameNewCommitment")
	}
}

const (
	pkA = "0369e5deb1493971e5a903489ace178570c135b0c2099e70659654915f5ada1a82"
	pkB = "03b6fb5e620f4be7987ea6b240b5f731d5814691dd57429b68eb522a6bc0080b3b"
	pkC = "03ea62569de04b55f92d5b24d083d3af186a77cebfcbed75e5530182a36c114546"
	pkD = "023b7210e879ce4783889c2a97e0affd7dfd8bc98081e27572181df4fb5e0f4882"
	pkE = "03adf396bd8ca79d71046b8f7c7fa70b0b001644b6120fa5ef1782c860b387db2a"
	pkF = "0317cd08ee1ddf64a42d571d0cc99442f29d550c8b686a22590a637a282c85700f"
	pkG = "02513c0df2541b9bcd92e786b23e515ed45926ebab0641caa38965f1e5ae757076"
)

// offCurveKey returns a well-formed 03-prefixed key whose x has no curve
// point, sorting just above pkA's "0369" prefix range is irrelevant.
func offCurveKey(t *testing.T) string {
	for i := 1; i < 1000; i++ {
		k := fmt.Sprintf("036a%062x", i)
		b, _ := hex.DecodeString(k)
		if !IsValidCompressedPubkey(b) {
			return k
		}
	}
	t.Fatal("no off-curve key found")
	return ""
}

func negPk(s string) string {
	if s[:2] == "02" {
		return "03" + s[2:]
	}
	return "02" + s[2:]
}

func mustJSON(t *testing.T, s string) map[string]any {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPolicySemanticNegatives(t *testing.T) {
	offCurve := offCurveKey(t)
	q := func(s string) string { return `"` + s + `"` }
	cases := []struct {
		name, js string
		want     error
	}{
		{"m > n", `{"kind":"multisig","m":3,"pks":[` + q(pkA) + `,` + q(pkB) + `]}`, ErrScriptUnsupported},
		{"m = 0", `{"kind":"multisig","m":0,"pks":[` + q(pkA) + `]}`, ErrScriptUnsupported},
		{"unsorted pks", `{"kind":"multisig","m":1,"pks":[` + q(pkB) + `,` + q(pkA) + `]}`, ErrScriptUnsupported},
		{"duplicate pks", `{"kind":"multisig","m":1,"pks":[` + q(pkA) + `,` + q(pkA) + `]}`, ErrScriptUnsupported},
		{"negated x-coordinate pair", `{"kind":"multisig","m":1,"pks":[` + q(negPk(pkA)) + `,` + q(pkA) + `]}`, ErrScriptUnsupported},
		{"either a > b", `{"kind":"branch","template":"either_of_2","keys":{"a":` + q(pkB) + `,"b":` + q(pkA) + `}}`, ErrScriptUnsupported},
		{"both a == b", `{"kind":"branch","template":"both_of_2","keys":{"a":` + q(pkA) + `,"b":` + q(pkA) + `}}`, ErrScriptUnsupported},
		{"object a before string b", `{"kind":"branch","template":"either_of_2","keys":{"a":{"m":1,"pks":[` + q(pkD) + `,` + q(pkC) + `]},"b":` + q(pkA) + `}}`, ErrScriptUnsupported},
		{"object a > object b (JCS)", `{"kind":"branch","template":"both_of_2","keys":{"a":{"m":2,"pks":[` + q(pkF) + `,` + q(pkE) + `]},"b":{"m":1,"pks":[` + q(pkA) + `,` + q(pkB) + `]}}}`, ErrScriptUnsupported},
		{"object a < object b (JCS) ok", `{"kind":"branch","template":"both_of_2","keys":{"a":{"m":1,"pks":[` + q(pkA) + `,` + q(pkB) + `]},"b":{"m":2,"pks":[` + q(pkF) + `,` + q(pkE) + `]}}}`, nil},
		{"1-of-1 BranchKeySpec object", `{"kind":"branch","template":"either_of_2","keys":{"a":` + q(pkA) + `,"b":{"m":1,"pks":[` + q(pkB) + `]}}}`, ErrScriptUnsupported},
		{"BranchKeySpec n = 6", `{"kind":"branch","template":"either_of_2","keys":{"a":` + q(pkG) + `,"b":{"m":1,"pks":[` + q(negPk(pkF)) + `,` + q(pkD) + `,` + q(pkA) + `,` + q(pkE) + `,` + q(pkB) + `,` + q(pkC) + `]}}}`, ErrScriptUnsupported},
		{"BranchKeySpec n = 5 ok", `{"kind":"branch","template":"either_of_2","keys":{"a":` + q(pkG) + `,"b":{"m":5,"pks":[` + q(negPk(pkF)) + `,` + q(pkD) + `,` + q(pkA) + `,` + q(pkE) + `,` + q(pkB) + `]}}}`, nil},
		{"shared x across roles", `{"kind":"branch","template":"arbiter_or_both","keys":{"a":` + q(pkA) + `,"b":` + q(pkB) + `,"arbiter":` + q(negPk(pkA)) + `}}`, ErrScriptUnsupported},
		{"arbiter_or_both object a", `{"kind":"branch","template":"arbiter_or_both","keys":{"a":{"m":1,"pks":[` + q(pkD) + `,` + q(pkC) + `]},"b":` + q(pkB) + `,"arbiter":` + q(pkE) + `}}`, ErrScriptUnsupported},
		{"single_use same x", `{"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":` + q(pkA) + `,"grantee":` + q(negPk(pkA)) + `}}`, ErrScriptUnsupported},
		{"guardian delay 0", `{"kind":"branch","template":"guardian_slot_pending","delay_blocks":0,"keys":{"disposer":` + q(pkB) + `,"challenger":` + q(pkF) + `,"guardian":` + q(pkA) + `}}`, ErrScriptUnsupported},
		{"guardian delay 65536", `{"kind":"branch","template":"guardian_slot_pending","delay_blocks":65536,"keys":{"disposer":` + q(pkB) + `,"challenger":` + q(pkF) + `,"guardian":` + q(pkA) + `}}`, ErrScriptUnsupported},
		{"guardian object guardian", `{"kind":"branch","template":"guardian_slot_pending","delay_blocks":5,"keys":{"disposer":` + q(pkB) + `,"challenger":` + q(pkF) + `,"guardian":{"m":1,"pks":[` + q(pkD) + `,` + q(pkA) + `]}}}`, ErrScriptUnsupported},
		{"unknown template", `{"kind":"branch","template":"two_of_3","keys":{"a":` + q(pkA) + `,"b":` + q(pkB) + `}}`, ErrScriptUnsupported},
		{"unknown kind", `{"kind":"taproot","pk":` + q(pkA) + `}`, ErrScriptUnsupported},
		{"multisig 1-of-1 (schema-permitted)", `{"kind":"multisig","m":1,"pks":[` + q(pkA) + `]}`, nil},
		{"off-curve key", `{"kind":"key","pk":` + q(offCurve) + `}`, ErrWireKey},
		{"off-curve key beats unsorted", `{"kind":"multisig","m":3,"pks":[` + q(pkB) + `,` + q(offCurve) + `]}`, ErrWireKey},
		{"off-curve inside BranchKeySpec", `{"kind":"branch","template":"either_of_2","keys":{"a":` + q(pkA) + `,"b":{"m":1,"pks":[` + q(offCurve) + `,` + q(pkB) + `]}}}`, ErrWireKey},
		{"x >= p", `{"kind":"key","pk":"02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30"}`, ErrWireKey},
		{"uppercase hex", `{"kind":"key","pk":"03B6FB5E620F4BE7987EA6B240B5F731D5814691DD57429B68EB522A6BC0080B3B"}`, ErrWireKey},
	}
	for _, c := range cases {
		err := ValidatePolicySemantics(mustJSON(t, c.js))
		if err != c.want {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
	// 15-key multisig is the ceiling; 16 keys refuse.
	keys := []string{}
	for i := 1; len(keys) < 16; i++ {
		// derive valid keys by scanning x-coordinates
		x := fmt.Sprintf("%064x", i)
		k := "02" + x
		b, _ := hex.DecodeString(k)
		if IsValidCompressedPubkey(b) {
			keys = append(keys, k)
		}
	}
	mk := func(n int) map[string]any {
		pks := make([]any, n)
		for i := 0; i < n; i++ {
			pks[i] = keys[i]
		}
		return map[string]any{"kind": "multisig", "m": json.Number("1"), "pks": pks}
	}
	if err := ValidatePolicySemantics(mk(15)); err != nil {
		t.Errorf("15-of-n: %v", err)
	}
	if err := ValidatePolicySemantics(mk(16)); err != ErrScriptUnsupported {
		t.Errorf("16 keys: %v", err)
	}
	// Owner restriction.
	su := mustJSON(t, `{"kind":"branch","template":"single_use_1_of_2","keys":{"issuer":`+q(pkB)+`,"grantee":`+q(pkA)+`}}`)
	if ValidatePolicySemantics(su) != nil || ValidateOwnerPolicySemantics(su) != ErrScriptUnsupported {
		t.Error("owner restriction")
	}
	// PolicyMatchesScript against a name output.
	sp := obj(arr(loadVec(t, "ledger-scripts-and-opreturn.json")["script_policies"])[3]) // both_of_2
	nameUpd := unhex(t, str(obj(arr(obj(loadVec(t, "ledger-scripts-and-opreturn.json")["namecoin_prefix_scripts"])["positive"])[2])["script_hex"]))
	if err := PolicyMatchesScript(obj(sp["policy"]), nameUpd); err != nil {
		t.Errorf("PolicyMatchesScript: %v", err)
	}
	if err := PolicyMatchesScript(mustJSON(t, `{"kind":"key","pk":`+q(pkA)+`}`), nameUpd); err != ErrScriptUnsupported {
		t.Errorf("PolicyMatchesScript mismatch: %v", err)
	}
}

func TestSecurityRawWirePolicyFixtures(t *testing.T) {
	// d7-wire-branch-key-spec-invalid-m-refuse carries multisig m=3 over 2 keys.
	var found bool
	for _, e := range arr(loadVec(t, "security-conformance.json")["cases"]) {
		c := obj(e)
		if str(c["id"]) != "d7-wire-branch-key-spec-invalid-m-refuse" {
			continue
		}
		var pols []map[string]any
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				if k, ok := x["kind"].(string); ok && (k == "multisig" || k == "key" || k == "branch") {
					pols = append(pols, x)
					return
				}
				for _, vv := range x {
					walk(vv)
				}
			case []any:
				for _, vv := range x {
					walk(vv)
				}
			}
		}
		walk(c["inputs"])
		var refused bool
		for _, p := range pols {
			if err := ValidatePolicySemantics(p); err == ErrScriptUnsupported {
				refused = true
			} else if err != nil {
				t.Errorf("unexpected %v", err)
			}
		}
		found = refused
	}
	if !found {
		t.Error("d7-wire-branch-key-spec-invalid-m-refuse not refused")
	}
}

// ---------- PoW / compact ----------

func TestCompactRoundTrip(t *testing.T) {
	for _, bits := range []uint32{0x1d00ffff, 0x1b00b269, 0x1a6b32b1, 0x17058e00, 0x207fffff, 0x1a29f6ae, 0x03123456, 0x05009234} {
		if got := BigToCompact(CompactToBig(bits)); got != bits {
			t.Errorf("%08x -> %08x", bits, got)
		}
	}
	if _, neg, _ := CompactToBigFlags(0x04923456); !neg {
		t.Error("negative flag")
	}
	if _, _, ovf := CompactToBigFlags(0xff123456); !ovf {
		t.Error("overflow flag")
	}
	// Namecoin mainnet genesis: PoW and GetBlockProof (2199090366464).
	g := unhex(t, "0100000000000000000000000000000000000000000000000000000000000000000000000dcbd3e6f061215bf3b3383c8ce2ec201bc65acde32595449ac86890bd2dc641c133aa4dff7f001c92a11ea2")
	h, _ := ParseHeader80(g)
	p := MainnetParams()
	if h.HashHex() != p.GenesisHashDisplayHex || !CheckPoW(h.Hash(), h.Bits, p.PowLimit) {
		t.Errorf("genesis hash %s", h.HashHex())
	}
	if BlockProof(h.Bits).String() != "2199090366464" {
		t.Errorf("genesis work %s", BlockProof(h.Bits))
	}
}

// ---------- Tier-2 header-chain cases (security-conformance.json) ----------

// runHeaderPage drives HeaderChain over page.headers with the anchoring and
// mainnet requirements of PROFILE-artifact-v1 §3/§3.1 (header part only).
func runHeaderPage(t *testing.T, in map[string]any) (*HeaderChain, error) {
	page := obj(in["page"])
	network := str(page["network"])
	p, ok := ParamsForNetwork(network)
	if !ok {
		return nil, errors.New("CHAIN_MISMATCH")
	}
	var cur *int64
	if v, ok := in["current_time"]; ok {
		n := num(t, v)
		cur = &n
	}
	pinned := "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
	if v, ok := in["pinned_genesis"]; ok {
		pinned = str(v)
	}
	minWork := new(big.Int)
	if v, ok := in["minimum_chainwork"]; ok {
		minWork.SetString(string(v.(json.Number)), 10)
	}
	var cp *TrustedCheckpoint
	if v, ok := in["trusted_checkpoint"]; ok {
		var err error
		if cp, err = CheckpointFromMap(obj(v)); err != nil {
			return nil, err
		}
	}
	if !p.IsRegtest {
		if cur == nil {
			return nil, errors.New("current_time required on main")
		}
		if cp == nil && minWork.Sign() == 0 {
			return nil, errors.New("trusted_checkpoint or minimum_chainwork required on main")
		}
	}
	var hps []*HeaderProof
	for _, h := range arr(page["headers"]) {
		hp, err := HeaderProofFromMap(obj(h))
		if err != nil {
			return nil, err
		}
		hps = append(hps, hp)
	}
	c := NewHeaderChain(p, cur)
	var err error
	switch {
	case cp != nil:
		err = c.StartAtCheckpoint(cp, hps[0])
	case hps[0].Height == 0:
		g, _ := hex.DecodeString(pinned)
		err = c.StartAtGenesis(hps[0], ReverseBytes(g))
	default:
		if !p.IsRegtest {
			return nil, errors.New("untrusted start on main")
		}
		err = c.StartUntrusted(hps[0])
	}
	if err != nil {
		return nil, err
	}
	for _, hp := range hps[1:] {
		if err := c.Connect(hp); err != nil {
			return nil, err
		}
	}
	if c.ChainWork().Cmp(minWork) < 0 {
		return nil, errors.New("insufficient chainwork")
	}
	if v, ok := page["next_header_checkpoint"]; ok {
		got, err := c.Checkpoint()
		if err != nil {
			return nil, err
		}
		want := obj(v)
		gm := got.ToMap()
		for k, wv := range want {
			if k == "recent_11_times" {
				continue // compared only via expect_next_header_checkpoint
			}
			a, _ := jcs.Canonical(gm[k])
			b, _ := jcs.Canonical(wv)
			if !bytes.Equal(a, b) {
				return nil, fmt.Errorf("next_header_checkpoint.%s mismatch: %s vs %s", k, a, b)
			}
		}
		if exp, ok := in["expect_next_header_checkpoint"]; ok {
			a, _ := jcs.Canonical(gm)
			b, _ := jcs.Canonical(exp)
			if !bytes.Equal(a, b) {
				return nil, fmt.Errorf("expect_next_header_checkpoint mismatch: %s vs %s", a, b)
			}
		}
	}
	return c, nil
}

func TestTier2HeaderChainCases(t *testing.T) {
	ids := map[string]bool{
		"d11-tier2-auxpow-and-retarget-2016-admit":                      true,
		"d11-tier2-retarget-2016-bad-bits-refuse":                       true,
		"d11-mut-tier2-auxpow-invalid-refuse":                           true,
		"d11-mut-tier2-non-auxpow-bad-pow-refuse":                       true,
		"d11-mut-tier2-header-prevhash-mismatch-refuse":                 true,
		"d12-b3-non-contiguous-headers-refuse":                          true,
		"d12-b3-non-retarget-nbits-drift-refuse":                        true,
		"d12-b3-auxpow-parent-bip9-bit8-admit":                          true,
		"d12-b3-auxpow-parent-chain-id-1-refuse":                        true,
		"d12-b3-non-auxpow-missing-chain-id-refuse":                     true,
		"d12-mut-tier2-bad-trusted-checkpoint-refuse":                   true,
		"d13-blk8-tier2-header-mtp11-violation-refuse":                  true,
		"d13-blk8-tier2-header-future-2h-plus1-refuse":                  true,
		"d13-blk8-tier2-header-future-2h-exact-admit":                   true,
		"d13-blk8-cauxpow-msz16-bip9-nonempty-vout-admit":               true,
		"d13-blk8-cauxpow-empty-vin-refuse":                             true,
		"d13-mk-tier2-bad-trusted-checkpoint-schema-refuse":             true,
		"d14-b08-tier2-main-without-trusted-checkpoint-refuse":          true,
		"d14-b08-tier2-height0-wrong-pinned-genesis-refuse":             true,
		"d14-b08-tier2-height0-matching-pinned-genesis-admit":           true,
		"d14-b08-tier2-tc-recent-11-times-last-mismatch-refuse":         true,
		"d14-b08-tier2-tc-recent-11-times-mtp11-enforced-on-header1":    true,
		"d14-b08-tier2-bridging-next-header-checkpoint-admit":           true,
		"d14-b08-tier2-bridging-next-header-checkpoint-tampered-refuse": true,
		"d16-b09-tier2-mainnet-height0-exact-work-admit":                true,
		"d16-b09-tier2-mainnet-height0-no-checkpoint-or-work-refuse":    true,
		"d16-b09-tier2-mainnet-height0-insufficient-work-refuse":        true,
		"d16-b09-tier2-mainnet-missing-current-time-refuse":             true,
	}
	cnt := &counter{name: "security tier2_name_history header-only cases"}
	for _, e := range arr(loadVec(t, "security-conformance.json")["cases"]) {
		c := obj(e)
		id := str(c["id"])
		if !ids[id] {
			continue
		}
		delete(ids, id)
		_, err := runHeaderPage(t, obj(c["inputs"]))
		wantAdmit := str(c["expected_verdict"]) == "ADMIT"
		good := (err == nil) == wantAdmit
		if !good {
			t.Errorf("%s: verdict %s, got err=%v", id, c["expected_verdict"], err)
		} else {
			t.Logf("%s: %s (%v)", id, c["expected_verdict"], err)
		}
		cnt.ok(good)
	}
	for id := range ids {
		t.Errorf("case %s not found", id)
	}
	cnt.report(t)
}

// ---------- transactions & BIP-143 ----------

func TestBIP143NativeP2WPKHExample(t *testing.T) {
	// BIP-143 "Native P2WPKH" example (input 1).
	raw := unhex(t, "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")
	tx, err := ParseTx(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tx.Serialize(), raw) {
		t.Fatal("round trip")
	}
	sc := P2WPKHScriptCode(unhex(t, "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1"))
	h, err := SigHashBIP143(tx, 1, sc, 600000000, SigHashAll)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(h) != "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670" {
		t.Errorf("sighash %x", h)
	}
}

func TestParseTxStrictness(t *testing.T) {
	// non-canonical CompactSize (fd 01 00) for vin count
	bad := unhex(t, "01000000fd0100"+hex.EncodeToString(make([]byte, 36))+"00ffffffff0000000000")
	if _, err := ParseTx(bad); err == nil {
		t.Error("non-canonical compact size accepted")
	}
	// trailing byte
	ok := unhex(t, "0100000001"+hex.EncodeToString(make([]byte, 36))+"00ffffffff0000000000")
	if _, err := ParseTx(ok); err != nil {
		t.Errorf("valid tx: %v", err)
	}
	if _, err := ParseTx(append(ok, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	// strict DER
	der := unhex(t, "3044022057292e2d4dfe775becdd0a9e6547997c728cdf35390f6a017da56d654d374e4902206b643be2fc53763b4e284845bfea2c597d2dc7759941dce937636c9d341b71ed01")
	if !IsValidSignatureEncoding(der) {
		t.Error("valid DER rejected")
	}
	badDer := append([]byte{}, der...)
	badDer[4] = 0x80 // negative R
	if IsValidSignatureEncoding(badDer) {
		t.Error("negative R accepted")
	}
}

// TestTier2TxRoundTrip parses every tx in the Tier-2 SegWitNameUpdateProof
// vectors and checks serialization round trips and txid/merkle linkage of
// the coinbase (branch entries are display-order Hex64).
func TestTier2TxRoundTrip(t *testing.T) {
	n := 0
	for _, e := range arr(loadVec(t, "security-conformance.json")["cases"]) {
		c := obj(e)
		if str(c["runner"]) != "tier2_name_history" {
			continue
		}
		page, ok := obj(c["inputs"])["page"].(map[string]any)
		if !ok {
			continue
		}
		ups, _ := page["updates"].([]any)
		for _, u := range ups {
			um := obj(u)
			for _, k := range []string{"tx_hex", "prevout_tx_hex", "coinbase_tx_hex"} {
				raw := unhex(t, str(um[k]))
				tx, err := ParseTx(raw)
				if err != nil {
					t.Errorf("%s %s: %v", c["id"], k, err)
					continue
				}
				if !bytes.Equal(tx.Serialize(), raw) {
					t.Errorf("%s %s: round trip", c["id"], k)
				}
				n++
			}
			hdr := unhex(t, str(um["block_header_hex"]))
			cb, _ := ParseTx(unhex(t, str(um["coinbase_tx_hex"])))
			var br [][]byte
			for _, b := range arr(um["coinbase_merkle_branch"]) {
				x, _ := hex64DisplayToInternal(b)
				br = append(br, x)
			}
			if cb != nil && str(c["expected_verdict"]) == "ADMIT" && !bytes.Equal(FoldMerkleBranch(cb.TxID(), br, 0), hdr[36:68]) {
				t.Errorf("%s: coinbase branch does not fold to merkle root", c["id"])
			}
		}
	}
	t.Logf("parsed %d Tier-2 transactions", n)
}
