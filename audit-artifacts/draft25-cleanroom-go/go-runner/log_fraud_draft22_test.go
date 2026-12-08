package seallink

import "testing"

// The published omitted-inclusion case puts the break after cp_b. Move its
// confirmation to cp_b, still after the first eligible policy at cp_a. That
// earlier candidate must independently remain eligible for the queued record.
func TestFraudCandidateTimeWithoutInclusion(t *testing.T) {
	const root = "../../.."
	doc, err := readSuite(root, "security-conformance-02-logs-contracts-spv")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range Arr(doc["cases"]) {
		c := Obj(raw)
		if c["id"] != "d22-fix01-mode3-omitted-rec-b-incl-post-hb-0x0b-non-convicting-refuse" {
			continue
		}
		in := Obj(c["inputs"])
		ch, f := Obj(in["chain"]), Obj(in["fraud"])
		txs := Obj(ch["txs"])
		cpB := Obj(txs[Str(f["cp_b_txid"])])
		issuer := Obj(Obj(Obj(f["cp_b"])["payload"])["issuer"])
		updates := Arr(Obj(Obj(ch["names"])[Str(issuer["name"])])["updates"])
		change := Obj(updates[len(updates)-1])
		for _, field := range []string{"block_hash", "confirmed_height", "block_time"} {
			change[field] = cpB[field]
			Obj(txs[Str(change["txid"])])[field] = cpB[field]
		}
		r := logVerifyFraud(in, []string{"core"}, root)
		if r.Verdict != "REFUSE" || r.Refusal != logBadFrame || r.Detail != "" {
			t.Fatalf("back-dated break at cp_b without rec_b_inclusion: %+v", r)
		}
		return
	}
	t.Fatal("missing omitted-inclusion input")
}

// A structured genesis proof establishes the output mismatch through the
// anchored transaction. The same proof with the policy-matching output fails.
func TestMode4StructuredGenesisOutput(t *testing.T) {
	branch := logTestBranch(t, "structured mode 4 genesis")[:1]
	ch, path := logTestObservedPath(t, branch)
	p := branch[0].payload
	f := M{"type": "seallink-log-fraud/1", "network": p["network"], "genesis": p["genesis"], "role": p["role"], "log_id": p["log_id"],
		"genesis_seal_outpoint": p["genesis_seal_outpoint"], "fraud_mode": "invalid_checkpoint_chain", "cp_next": path[0].Envelope, "cp_next_txid": path[0].TxID}
	in := M{"chain": ch, "fraud": f}
	verify := func() Result { return logVerifyFraud(in, []string{"core"}, "../../..") }
	if r := verify(); r.Refusal != logBadFrame {
		t.Fatalf("lawful checkpoint: %+v", r)
	}
	tx := Obj(Obj(ch["txs"])[path[0].TxID])
	Obj(Obj(tx["outputs"])["1"])["script_pubkey_hex"] = "51024e73"
	if r := verify(); r.Verdict != "ADMIT" {
		t.Fatalf("P2A in nonterminal continuation output: %+v", r)
	}
}
