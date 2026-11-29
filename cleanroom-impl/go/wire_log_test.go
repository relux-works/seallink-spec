package main

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// The published fixtures also exercise strict rejection of incomplete ChainView
// evidence. These independent positive controls supply the missing observation
// fields in memory. They are excluded from the published-suite pass counts.
func TestCompleteLogObservation(t *testing.T) {
	f, err := os.Open("../../vectors/security-conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.UseNumber()
	var suite obj
	if err = d.Decode(&suite); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"d11-release-eternal-0x09-admit": true, "d11-0x14-checkpoint-seq1-and-journal-log-head-replay-admit": true, "d11-release-log-tracked-admit": true,
		"d11-fraud-mode2-revocation-omission-same-seq-admit": true,
		"d11-fraud-mode3a-illegal-deletion-to-empty-admit":   true,
		"d11-fraud-mode4-seq4-peaks-bad-append-admit":        true,
	}
	for _, item := range list(suite["cases"]) {
		c := object(item)
		id := str(c["id"])
		if !want[id] {
			continue
		}
		delete(want, id)
		t.Run(id, func(t *testing.T) {
			in := object(c["inputs"])
			in["enabled_modules"] = []any{"core"}
			chain := object(in["chain"])
			blocks := object(chain["blocks"])
			// Populate a consistent block identity per height in the synthetic observer.
			heights := map[uint64]string{}
			for hash, height := range blocks {
				if heights[num(height)] != "" {
					t.Fatal("multiple active blocks at same height")
				}
				heights[num(height)] = hash
			}
			for _, v := range object(chain["txs"]) {
				tx := object(v)
				h, ok := uintVal(tx["confirmed_height"])
				if !ok {
					continue
				}
				hash := heights[h]
				if hash == "" {
					hash = coreAddr(fmt.Sprintf("positive-control-height-%d", h))
					heights[h] = hash
				}
				tx["block_hash"] = hash
				blocks[hash] = jNumber(h)
				if frame, ok := tx["opreturn_hex"].(string); ok {
					tx["opreturns"] = []any{obj{"vout": jNumber(0), "value_sat": jNumber(0), "script_pubkey_hex": frame}}
				}
			}
			status, ok := logRunner(str(c["runner"]), in)
			if !ok || status != "ADMIT" {
				t.Errorf("completed observation returned %s", status)
			}
		})
	}
	if len(want) != 0 {
		t.Fatal("missing positive control source")
	}
}
