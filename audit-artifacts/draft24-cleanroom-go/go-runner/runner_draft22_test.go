package seallink

import (
	"reflect"
	"strings"
	"testing"
)

// A presented zero-sized prefix is invalid, even with the correct empty root
// and an empty path. Equal positive sizes require identical roots and no path.
func TestDraft22ConsistencyBoundaries(t *testing.T) {
	empty := lHex(CheckpointRoot(nil))
	different := strings.Repeat("42", 32)
	for _, test := range []struct {
		first, second int64
		path          []any
		old, next     string
		valid         bool
	}{
		{0, 0, []any{}, empty, empty, false},
		{0, 1, []any{}, empty, different, false},
		{1, 1, []any{}, different, different, true},
		{1, 1, []any{empty}, different, different, false},
		{1, 1, []any{}, empty, different, false},
	} {
		if VerifyCheckpointConsistency(test.first, test.second, test.path, test.old, test.next) != test.valid {
			t.Fatalf("unexpected verification for %+v", test)
		}
	}
}

func TestDraft22MergePatchNestedNullAndArray(t *testing.T) {
	target := M{"scalar": 2, "keep": M{"a": 1, "b": 2}, "outputs": []any{1, 2}}
	patch := M{
		"new":     M{"deleted": nil},
		"scalar":  M{"deleted": nil, "n": 3},
		"keep":    M{"a": nil},
		"outputs": []any{M{"a": nil}, 3},
	}
	want := M{"new": M{}, "scalar": M{"n": 3}, "keep": M{"b": 2}, "outputs": []any{M{"a": nil}, 3}}
	got := Obj(mergePatch(target, patch))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("merged value %+v", got)
	}
	Obj(Arr(patch["outputs"])[0])["a"] = 4
	if !reflect.DeepEqual(got, want) || Obj(target["keep"])["a"] != 1 {
		t.Fatal("merged result shares edited data with the patch or modified the source")
	}
}

func TestDraft22LocalAnchorAndLogCtxSchema(t *testing.T) {
	const root = "../../.."
	const schema = "schemas/runner-contract.schema.json#/$defs/"
	id := strings.Repeat("42", 32)
	point := M{"txid": id, "vout": 1}
	anchor := M{"log_id": id, "root_log_id": id, "seq": 1, "terminal": true,
		"issuer_name": "d/issuer", "issuer_registration": point, "genesis_seal_outpoint": point,
		"checkpoint_state_id": id, "checkpoint_txid": id, "denials_root": id,
		"checkpoints_root": lHex(CheckpointRoot(nil)), "log_root_height": 1}
	for _, tc := range []struct {
		def  string
		obj  M
		good bool
	}{
		{"ExecutorCfg", M{"trusted_epoch_anchor": anchor}, true},
		{"ExecutorCfg", M{"trusted_epoch_anchor": M{}}, false},
		{"LogCtx", M{"trusted_epoch_anchor": anchor}, false},
		{"LogCtx", M{"head_consistency_proof": M{"first": 2, "second": 2, "hashes": []any{}}}, true},
		{"LogCtx", M{"reorg_prev_consistency_proof": M{"first": 2, "second": 2, "hashes": []any{}}}, false},
		{"LogCtx", M{"reorg_prev_checkpoint_txid": id}, false},
	} {
		if code := ValidateSchema(root, schema+tc.def, tc.obj); (code == "") != tc.good {
			t.Fatalf("%s %+v: %s", tc.def, tc.obj, code)
		}
	}
}

// A deliberately schema-invalid member distinguishes reaching Step 8 at the
// exact cap from the size refusal one byte beyond it.
func TestDraft22FraudAndTicketWireBudgets(t *testing.T) {
	modules := []string{"core", "artifact-notarization"}
	for _, typ := range []string{"seallink-log-fraud/1", "seallink-ticket/1"} {
		prefix, suffix := `{"pad":"`, `","type":"`+typ+`"}`
		for _, boundary := range []struct {
			n    int
			code string
		}{{1 << 20, "WIRE_MEMBER"}, {1<<20 + 1, "WIRE_SIZE"}} {
			raw := []byte(prefix + strings.Repeat("x", boundary.n-len(prefix)-len(suffix)) + suffix)
			if got := ValidateWire("../../..", raw, typ, modules); got != boundary.code {
				t.Fatalf("%s: %d bytes yielded %s, expected %s", typ, len(raw), got, boundary.code)
			}
		}
	}
}
