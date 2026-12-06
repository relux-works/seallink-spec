package seallink

import (
	"bytes"
	"testing"
)

// Consensus extraction preserves arbitrary value bytes and accepts PUSHDATA4
// without making that encoding valid for an owner-authored SealLink update.
func TestDraft21BinaryName(t *testing.T) {
	tail := append([]byte{0, 20}, make([]byte, 20)...)
	standard := append([]byte{0x53, 1, 'n', 1, 0xfe, 0x6d, 0x75}, tail...)
	varied := append([]byte{0x53, 1, 'n', 0x4e, 1, 0, 0, 0, 0xfe, 0x61, 0x6d, 0x75}, tail...)
	for i, raw := range [][]byte{standard, varied} {
		m, strict := parseConsensusName(raw)
		if m["value"] != string([]byte{0xfe}) || m["trailing_script_pubkey"] != lHex(tail) || strict != (i == 0) {
			t.Fatalf("case %d: consensus=%v strict=%t", i, m, strict)
		}
	}
	// A drop run may terminate the script. Its empty tail is observable
	// and unsupported by SealLink's native-SegWit writer profile.
	if m, strict := parseConsensusName(varied[:11]); m == nil || strict || m["trailing_script_pubkey"] != "" {
		t.Fatalf("empty-tail consensus classification: %v, %t", m, strict)
	}
	alternativeDrops := append([]byte{0x53, 1, 'n', 0, 0x61, 0x75}, tail...)
	if _, valid := parseConsensusName(alternativeDrops); !valid {
		t.Fatal("valid observed self-update with minimal pushes and an alternative drop run")
	}
	for _, raw := range [][]byte{{0x53, 1, 'n', 0x4e, 0xff, 0xff, 0xff, 0xff}, varied[:10], {0x51, 2, 0x4e, 0x73}} {
		if p, _ := parseConsensusName(raw); p != nil {
			t.Fatalf("malformed prefix recognized: %x", raw)
		}
	}
}

// Hash all 1024 coinbase siblings; an invalid sibling must not become an
// ignored suffix simply because the index reached zero.
func TestDraft21LongCoinbasePath(t *testing.T) {
	leaf := make([]byte, 32)
	branch := make([]any, 1024)
	expected := leaf
	for i := range branch {
		branch[i] = lHex(leaf)
		expected = doubleSHA(append(append([]byte{}, expected...), leaf...))
	}
	if got := spvBranch(leaf, branch, 0); !bytes.Equal(got, expected) {
		t.Fatal("valid 1024-node path")
	}
	branch[1000] = lHex(bytes.Repeat([]byte{1}, 32))
	if bytes.Equal(spvBranch(leaf, branch, 0), expected) {
		t.Fatal("late sibling did not affect root")
	}
}

// The terminal binding rule is enforced on carried state even without an update.
func TestDraft21EmptyTerminalTipValidation(t *testing.T) {
	p := M{"kind": "key", "pk": "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}
	spk, c := spvOwner(p)
	if c != "" {
		t.Fatal(c)
	}
	for _, ok := range []bool{false, true} {
		s := spvHistory{cursor: M{"height": 3}, height: 3, spk: spk, owner: p, writer: true, tipValidated: ok}
		got := s.finish(M{"has_more": false}, M{"expected_owner_policy": p}, spvHeaders{tip: 3}, 30)
		if ok && got != "" || !ok && got != badSPV {
			t.Fatalf("carried bit %t: %q", ok, got)
		}
	}
}

// An explicit frame index cannot authenticate missing, differently positioned,
// or nonzero outputs. The correct indexed zero-value output is sufficient.
func TestDraft21FrameInventoryRequiresIndexedOutput(t *testing.T) {
	script := "6a05534c4e4b152201" + lHex(make([]byte, 33))
	row := M{"vout": 0, "script_pubkey_hex": script, "value_sat": 0}
	for _, outputs := range []M{{}, {"1": row}, {"0": M{"script_pubkey_hex": script, "value_sat": 1}}} {
		if _, c := txFrame(M{"opreturns": []any{row}, "outputs": outputs}); c != badFrame {
			t.Fatalf("unproven inventory: %v", outputs)
		}
	}
	if f, c := txFrame(M{"opreturns": []any{row}, "outputs": M{"0": row}}); c != "" || f == nil {
		t.Fatalf("valid inventory: %v %s", f, c)
	}
}

// A bare spender hint is not a witnessed spend; an explicit observation
// that the same confirmed output is absent from the UTXO set is sufficient.
func TestDraft21NonClosingHint(t *testing.T) {
	root := journalTestRoot(t)
	d, e := readSuite(root, "refusal-coverage-matrix")
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range Arr(d["cases"]) {
		v := Obj(item)
		if v["code"] != "SEAL_SPENT" {
			continue
		}
		in := Obj(v["inputs"])
		p := docPayload(Obj(Arr(Obj(in["bundle"])["grants"])[0]))
		in["seal"] = Obj(p["revocation"])["seal"]
		seal := Obj(in["seal"])
		ch := Obj(in["chain"])
		out := lOut(Obj(Obj(ch["txs"])[Str(seal["txid"])]), seal["vout"])
		spendID := Str(out["spent_by_txid"])
		if spendID == "" || sealCode(in, false) != "SEAL_SPENT" {
			t.Fatal("confirmed observed spender must close the seal")
		}
		delete(Obj(ch["txs"]), spendID)
		if got := sealCode(in, false); got != "SEAL_UNAVAILABLE" {
			t.Fatalf("unwitnessed spender: got %s", got)
		}
		out["absent_from_utxo"] = true
		if c := sealCode(in, false); c != "SEAL_SPENT" {
			t.Fatal("missing UTXO must close ordinary seal", c)
		}
		return
	}
	t.Fatal("missing SEAL_SPENT case")
}
