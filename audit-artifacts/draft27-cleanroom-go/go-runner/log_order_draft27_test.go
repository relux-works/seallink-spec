package seallink

import (
	"strings"
	"testing"
)

// Combine faults from independent stages. A single-fault vector cannot
// establish the first refusal or the absence of writes on the losing branch.
func TestCheckpointStageOrder(t *testing.T) {
	const root = "../../.."
	for _, tc := range []struct {
		name    string
		fixture string
		edit    func(M, M, M)
		want    string
	}{
		{"network before sequence and observation", "d19-dec1a-log-seq-4097-refuse", func(_ M, chain, _ M) {
			chain["network"] = "regtest"
			chain["node_reachable"] = false
		}, "CHAIN_MISMATCH"},
		{"sequence before observation", "d19-dec1a-log-seq-4097-refuse", func(_ M, chain, _ M) {
			chain["node_reachable"] = false
		}, logBadFrame},
		{"epoch policy before missing anchor block", "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit", func(in, chain, _ M) {
			in["trusted_epoch_anchor"] = M{}
			delete(Obj(Obj(chain["txs"])[Str(in["checkpoint_txid"])]), "block_hash")
		}, logBadFrame},
		{"output layout before depth", "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit", func(in, chain, _ M) {
			tx := Obj(Obj(chain["txs"])[Str(in["checkpoint_txid"])])
			delete(Obj(tx["outputs"]), "1")
			in["required_depth"] = Int(chain["tip_height"]) - Int(tx["confirmed_height"]) + 2
		}, logBadFrame},
		{"issuer before lineage pin", "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit", func(in, chain, payload M) {
			issuer := Str(Obj(payload["issuer"])["name"])
			delete(Obj(chain["names"]), issuer)
			delete(Obj(chain["name_registrations"]), issuer)
			in["expected_log_id"] = strings.Repeat("0", 64)
		}, "NAME_NOT_FOUND"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := originFixture(t, tc.fixture)
			j, code := JournalFromSeed(Obj(in["journal"]), journalRunnerScope(in), root)
			if code != "" {
				t.Fatal(code)
			}
			tc.edit(in, Obj(in["chain"]), docPayload(Obj(in["checkpoint"])))
			before := j.Coordinate()
			if r, _ := VerifyLogCheckpoint(in, []string{"core"}, root, j); r.Refusal != tc.want || j.Coordinate() != before {
				t.Fatalf("received %+v (expected %s), journal before %+v after %+v", r, tc.want, before, j.Coordinate())
			}
		})
	}
}

func TestCheckpointObservationBeforeJournalSeedFailure(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit")
	Obj(in["chain"])["node_reachable"] = false
	Obj(in["journal"])["chain_bound"] = false
	if got, _ := LogRun("log_checkpoint", in, []string{"core"}, root); got.Refusal != "CHAIN_UNHEALTHY" {
		t.Fatalf("expected observation refusal before journal continuity, got %+v", got)
	}
}

func TestCheckpointDepthBeforeHandover(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d14-b07-predecessor-insufficient-depth-refuse")
	check := func(verdict, refusal string) {
		t.Helper()
		got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, nil)
		if got.Verdict != verdict || got.Refusal != refusal {
			t.Fatalf("operator_min_depth=%v, required_depth=%v: %+v", in["operator_min_depth"], in["required_depth"], got)
		}
	}
	// The presented checkpoint is one confirmation deep. The immediate
	// predecessor has three, and the older terminal has seventeen.
	check("REFUSE", logBadFrame) // explicit head depth 1; predecessor below 6
	delete(in, "required_depth")
	check("REFUSE", "CHAIN_DEPTH_INSUFFICIENT") // head defaults to 6
	in["required_depth"] = 1
	in["operator_min_depth"] = 3
	check("ADMIT", "") // predecessor exactly meets its independent default
	in["operator_min_depth"] = 4
	check("REFUSE", logBadFrame)
	in["required_depth"] = 2
	check("REFUSE", "CHAIN_DEPTH_INSUFFICIENT")
}

func TestStandaloneCheckpointDepthOverride(t *testing.T) {
	const root = "../../.."
	in := originFixture(t, "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit")
	chain := Obj(in["chain"])
	tx := Obj(Obj(chain["txs"])[Str(in["checkpoint_txid"])])
	depth := Int(chain["tip_height"]) - Int(tx["confirmed_height"]) + 1
	in["operator_min_depth"] = depth + 1
	if got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, nil); got.Refusal != "CHAIN_DEPTH_INSUFFICIENT" {
		t.Fatalf("implicit operator depth: %+v", got)
	}
	in["required_depth"] = depth
	if got, _ := VerifyLogCheckpoint(in, []string{"core"}, root, nil); got.Verdict != "ADMIT" {
		t.Fatalf("explicit required depth at boundary: %+v", got)
	}
}
