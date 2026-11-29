package runner

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"seallink-cleanroom/internal/chain"
	"seallink-cleanroom/internal/constraints"
	"seallink-cleanroom/internal/exec"
	"seallink-cleanroom/internal/jcs"
	"seallink-cleanroom/internal/ledger"
	"seallink-cleanroom/internal/merkle"
	"seallink-cleanroom/internal/origin"
	"seallink-cleanroom/internal/slcrypto"
	"seallink-cleanroom/internal/vecutil"
	"seallink-cleanroom/internal/wire"
)

type tally struct {
	res Result
}

func (t *tally) check(group, id string, ok bool, detail string) {
	t.res.Records = append(t.res.Records, Record{Suite: t.res.Suite, Group: group, ID: id, Pass: ok})
	t.res.Total++
	br := t.res.ByRunner[group]
	br[1]++
	if ok {
		t.res.Passed++
		br[0]++
	} else {
		t.res.Failures = append(t.res.Failures, fmt.Sprintf("%s [%s] %s", id, group, detail))
	}
	t.res.ByRunner[group] = br
}

func newTally(name string) *tally {
	return &tally{res: Result{Suite: name, ByRunner: map[string][2]int{}}}
}

func lexical(b []byte) string {
	v, code := jcs.ParseLexical(b)
	if code != "" {
		return code
	}
	if !jcs.ScanStrings(v, jcs.DefaultLFAllow) {
		return "WIRE_STRING"
	}
	c, err := jcs.Canonical(v)
	if err != nil || !bytes.Equal(c, b) {
		return "WIRE_NOT_CANONICAL"
	}
	return ""
}

func mp(v any) map[string]any  { m, _ := v.(map[string]any); return m }
func hx(s any) []byte          { b, _ := hex.DecodeString(fmt.Sprint(s)); return b }
func eqh(b []byte, s any) bool { return hex.EncodeToString(b) == fmt.Sprint(s) }

var allModules = map[string]bool{"core": true, "webauthn-fido2": true, "bearer-sessions": true, "service-migration": true, "federated-screening": true, "artifact-notarization": true}

func directWire() Result {
	t := newTally("wire-jcs-and-hashes.json")
	d := vecutil.Load("vectors/wire-jcs-and-hashes.json").(map[string]any)
	for _, x := range arrOf(d["jcs_positive"]) {
		m := mp(x)
		got := lexical([]byte(chain.S(m, "input_utf8")))
		t.check("jcs_positive", chain.S(m, "id"), got == "", got)
	}
	for _, x := range arrOf(d["jcs_negative"]) {
		m := mp(x)
		got := lexical(hx(m["input_hex"]))
		t.check("jcs_negative", chain.S(m, "id"), got == chain.S(m, "expected_refusal"), got)
	}
	th := mp(d["three_hashes_and_signatureset"])
	for _, k := range []string{"envelope_2of3_subset_ab", "envelope_2of3_subset_ac"} {
		e := mp(th[k])
		obj := mp(e["object"])
		r := wire.VerifyObject(obj, &wire.Options{})
		ok := r.Code == "" && eqh(wire.ObjectID(obj), e["object_id"]) && eqh(wire.Digest(mp(obj["payload"])), e["signing_digest"]) &&
			eqh(wire.ContentAddr(obj), e["content_addr"]) && string(jcs.MustCanonical(obj)) == chain.S(e, "canonical_jcs")
		t.check("three_hashes_and_signatureset", k, ok, r.Code)
	}
	for _, x := range arrOf(th["negative_signaturesets"]) {
		m := mp(x)
		r := wire.VerifyObject(mp(m["object"]), &wire.Options{})
		t.check("negative_signaturesets", chain.S(m, "id"), r.Code == chain.S(m, "expected_refusal"), r.Code)
	}
	cc := mp(d["clause_commitment"])
	cm, _ := merkle.ClauseCommit(hx(cc["salt_hex"]), cc["clause_obj"])
	t.check("clause_commitment", "clause_commitment", eqh(cm, cc["commitment_hex"]) && eqh(jcs.MustCanonical(cc["clause_obj"]), cc["clause_jcs_hex"]), "")
	for k, x := range mp(d["device_signature_algorithms"]) {
		e := mp(x)
		if e == nil {
			continue
		}
		obj := mp(e["object"])
		r := wire.VerifyObject(obj, &wire.Options{Modules: allModules})
		ok := r.Code == "" && eqh(wire.ObjectID(obj), e["object_id"]) && eqh(wire.Digest(mp(obj["payload"])), e["signing_digest"]) && eqh(wire.ContentAddr(obj), e["content_addr"])
		t.check("device_signature_algorithms", k, ok, r.Code)
	}
	for _, x := range arrOf(d["ed25519_speccheck"]) {
		m := mp(x)
		got := slcrypto.VerifyEd25519Strict(hx(m["pubkey_hex"]), hx(m["msg_hex"]), hx(m["sig_hex"]))
		want, _ := m["expected_valid"].(bool)
		t.check("ed25519_speccheck", chain.S(m, "id"), got == want, "")
	}
	jc := mp(d["journal_commit_vectors"])
	c0, _ := merkle.JournalC0(hx(jc["journal_id"]))
	t.check("journal_commit_vectors", "c0", eqh(c0, jc["c0"]), "")
	prev := c0
	for _, x := range arrOf(jc["steps"]) {
		m := mp(x)
		n, _ := merkle.JournalNext(prev, mp(m["entry"]))
		t.check("journal_commit_vectors", chain.S(m, "id"), eqh(n, m["c_after"]), "")
		prev = n
	}
	ap := mp(d["artifact_and_log_primitives"])
	for _, x := range arrOf(ap["artifact_target_ids"]) {
		m := mp(x)
		id, err := merkle.ArtifactTargetID(mp(m["artifact_identity"]))
		t.check("artifact_target_ids", chain.S(m, "id"), err == nil && eqh(id, m["target_id"]), "")
	}
	mo := mp(ap["ed25519_mixed_order_R_reject"])
	t.check("ed25519_mixed_order_R_reject", "mixed-order-R", !slcrypto.VerifyEd25519Strict(hx(mo["pk_hex"]), hx(mo["msg_hex"]), hx(mo["sig_hex"])), "")
	for _, x := range arrOf(ap["fsverity_sha256_linux"]) {
		m := mp(x)
		data := fsData(m)
		t.check("fsverity_sha256_linux", chain.S(m, "id"), data != nil && eqh(merkle.FsVeritySHA256(data), m["digest"]), "")
	}
	for _, x := range arrOf(ap["loc_type_frames"]) {
		m := mp(x)
		f, err := ledger.DecodeOpReturn(hx(m["script_pubkey_hex"]))
		ok := err == nil && f != nil && eqh(f.Commitment, m["commitment"])
		t.check("loc_type_frames", chain.S(m, "id"), ok, "")
	}
	led := mp(ap["log_entry_digests"])
	in := hx(led["input_content_addr"])
	for i, k := range []string{"entry_0x01", "entry_0x02", "entry_0x03"} {
		dg, err := merkle.LogEntryDigest(byte(i+1), in)
		t.check("log_entry_digests", k, err == nil && eqh(dg, led[k]), "")
	}
	for _, k := range []string{"log_id_golden", "log_id_with_predecessor"} {
		m := mp(ap[k])
		reg, _ := merkle.ParseOutpoint(mp(m["registration"]))
		gso, _ := merkle.ParseOutpoint(mp(m["genesis_seal_outpoint"]))
		li := merkle.LogIDInput{Genesis: chain.S(m, "genesis"), IssuerName: chain.S(m, "name"), IssuerRegistration: reg, Network: chain.S(m, "network"), Role: chain.S(m, "role"), GenesisSealOutpoint: gso}
		if p := chain.S(m, "predecessor_log_id"); p != "" {
			li.PredecessorLogID = p
			li.PredecessorTerminalDenialsRoot = chain.S(m, "predecessor_terminal_denials_root")
		}
		id, err := merkle.ComputeLogID(li)
		t.check("log_ids", k, err == nil && eqh(id, m["log_id"]), fmt.Sprint(err))
	}
	rt := mp(ap["rfc9162_checkpoints_tree"])
	var oids [][]byte
	for _, a := range arrOf(rt["checkpoint_content_addrs"]) {
		oids = append(oids, hx(a))
	}
	leaves, _ := merkle.CheckpointLeaves(oids)
	for _, n := range []int{3, 4, 5} {
		t.check("rfc9162_checkpoints_tree", "mth_"+strconv.Itoa(n), len(leaves) >= n && eqh(merkle.MTH(leaves[:n]), rt["mth_"+strconv.Itoa(n)]), "")
	}
	t.check("rfc9162_checkpoints_tree", "empty_root", eqh(merkle.CkptEmptyRoot(), rt["empty_root"]), "")
	for _, x := range arrOf(ap["salted_set_merkle_construction"]) {
		m := mp(x)
		depth, _ := chain.I(m, "depth")
		var es []map[string]any
		for _, e := range arrOf(m["entries"]) {
			es = append(es, mp(e))
		}
		root, err := merkle.SetRoot(int(depth), hx(m["mask_seed_hex"]), es...)
		ok := err == nil && eqh(root, m["root"])
		for _, p := range arrOf(m["proofs"]) {
			r, _, err := merkle.VerifySetProofJSON(int(depth), mp(p))
			ok = ok && err == nil && eqh(r, m["root"])
		}
		t.check("salted_set_merkle_construction", chain.S(m, "id"), ok, "")
	}
	for _, k := range []string{"smt256_fixed_depth", "smt256_multi_leaf"} {
		m := mp(ap[k])
		kv := map[string][]byte{}
		for kk, vv := range mp(m["kv"]) {
			kv[kk] = hx(vv)
		}
		root, err := merkle.SmtRoot(kv)
		ok := err == nil && eqh(root, m["root"])
		var proofs []any
		if k == "smt256_fixed_depth" {
			ok = ok && eqh(merkle.SmtEmptyRoot(), m["D256_empty_root"])
			proofs = []any{m["inclusion_proof"], m["absence_proof"]}
		} else {
			proofs = arrOf(m["proofs"])
		}
		for _, p := range proofs {
			_, r, err := merkle.VerifySmtProofJSON(mp(p))
			pr := chain.S(mp(p), "root")
			if pr == "" {
				pr = chain.S(m, "root")
			}
			ok = ok && err == nil && eqh(r, pr)
		}
		t.check(k, k, ok, "")
	}
	ss := mp(ap["sshsig_real_keygen"])
	sig, err := slcrypto.ParseArmoredSSHSig(chain.S(ss, "armored_sig"))
	ok := err == nil && eqh(slcrypto.SSHSIGPreimage(hx(ss["digest_hex"])), ss["preimage_hex"]) && eqh(sig.PublicKey, ss["pubkey_hex"]) && eqh(sig.Signature, ss["sig_hex"]) &&
		slcrypto.VerifySSHEd25519(hx(ss["pubkey_hex"]), hx(ss["digest_hex"]), hx(ss["sig_hex"]))
	t.check("sshsig_real_keygen", "sshsig", ok, "")
	for i, x := range arrOf(ap["x25519_low_order_rejects"]) {
		t.check("x25519_low_order_rejects", strconv.Itoa(i), !slcrypto.ValidX25519(hx(x)), "")
	}
	ax := mp(ap["auxpow_parent_is_auxpow_reject"])
	aux, err1 := ledger.AuxPowFromMap(mp(ax["auxpow"]))
	hdr, err2 := ledger.ParseHeader80(hx(ax["header_hex"]))
	rej := false
	if err1 != nil || err2 != nil {
		rej = true
	} else {
		rej = ledger.CheckAuxPow(aux, hdr.Hash(), 1, true) != nil
	}
	t.check("auxpow_parent_is_auxpow_reject", "auxpow", rej, "")
	return t.res
}

func fsData(m map[string]any) []byte {
	if h, ok := m["data_hex"].(string); ok {
		b, _ := hex.DecodeString(h)
		return b
	}
	if dp := mp(m["data_pattern"]); dp != nil {
		b, _ := chain.I(dp, "byte")
		n, _ := chain.I(dp, "length")
		return bytes.Repeat([]byte{byte(b)}, int(n))
	}
	if p, ok := m["pattern"].(string); ok {
		var out []byte
		for _, part := range strings.Split(p, "||") {
			part = strings.TrimSpace(part)
			i := strings.Index(part, "*0x")
			if i < 0 {
				return nil
			}
			n, _ := strconv.Atoi(part[:i])
			b, _ := strconv.ParseUint(part[i+3:], 16, 8)
			out = append(out, bytes.Repeat([]byte{byte(b)}, n)...)
		}
		return out
	}
	return nil
}

func directLedger() Result {
	t := newTally("ledger-scripts-and-opreturn.json")
	d := vecutil.Load("vectors/ledger-scripts-and-opreturn.json").(map[string]any)
	np := mp(d["namecoin_prefix_scripts"])
	for _, x := range arrOf(np["positive"]) {
		m := mp(x)
		ns, err := ledger.ParseNameOutput(hx(m["script_hex"]))
		ok := err == nil && string(jcs.MustCanonical(ns.ToMap())) == string(jcs.MustCanonical(m["parsed"]))
		t.check("namecoin_prefix_scripts.positive", chain.S(m, "id"), ok, fmt.Sprint(err))
	}
	for _, x := range arrOf(np["negative"]) {
		m := mp(x)
		_, err := ledger.ParseNameOutput(hx(m["script_hex"]))
		t.check("namecoin_prefix_scripts.negative", chain.S(m, "id"), err != nil && err.Error() == chain.S(m, "expected_refusal"), fmt.Sprint(err))
	}
	for _, x := range arrOf(d["script_policies"]) {
		m := mp(x)
		spk, ws, err := ledger.CompilePolicy(mp(m["policy"]))
		n, _ := chain.I(m, "script_pubkey_bytes")
		ok := err == nil && eqh(spk, m["script_pubkey_hex"]) && eqh(ws, m["witness_script_hex"]) && int64(len(spk)) == n
		t.check("script_policies", chain.S(m, "id"), ok, fmt.Sprint(err))
	}
	for _, x := range arrOf(d["bip68_csv_golden"]) {
		m := mp(x)
		db, _ := chain.I(m, "delay_blocks")
		spk, ws, err := ledger.CompilePolicy(mp(m["policy"]))
		ok := err == nil && eqh(ledger.ScriptNum(db), m["script_int_hex"]) && eqh(spk, m["script_pubkey_hex"]) && eqh(ws, m["witness_script_hex"])
		t.check("bip68_csv_golden", chain.S(m, "id"), ok, "")
	}
	ca := mp(d["cpfp_anchor"])
	t.check("cpfp_anchor", "p2a", ledger.IsP2A(hx(ca["p2a_script_pubkey_hex"])) && !ledger.IsP2A(hx(ca["forbidden_bare_op_true_hex"])), "")
	for _, x := range arrOf(d["opreturn_frames"]) {
		m := mp(x)
		f, err := ledger.DecodeOpReturn(hx(m["script_hex"]))
		ok := err == nil && f != nil && string(jcs.MustCanonical(f.ToMap())) == string(jcs.MustCanonical(m["decoded"]))
		t.check("opreturn_frames", chain.S(m, "id"), ok, fmt.Sprint(err))
	}
	for _, x := range arrOf(d["opreturn_criticality"]) {
		m := mp(x)
		f, err := ledger.DecodeOpReturn(hx(m["script_hex"]))
		ok := err == nil && f != nil
		if ok {
			dm := f.ToMap()
			for k, v := range mp(m["decoded"]) {
				if fmt.Sprint(dm[k]) != fmt.Sprint(v) {
					ok = false
				}
			}
		}
		t.check("opreturn_criticality", chain.S(m, "id"), ok, fmt.Sprint(err))
	}
	for _, x := range arrOf(d["opreturn_ignored"]) {
		m := mp(x)
		s := hx(m["script_hex"])
		f, err := ledger.DecodeOpReturn(s)
		t.check("opreturn_ignored", chain.S(m, "id"), err == nil && f == nil && !ledger.IsSLNK(s), "")
	}
	for _, x := range arrOf(d["opreturn_negative"]) {
		m := mp(x)
		_, err := ledger.DecodeOpReturn(hx(m["script_hex"]))
		t.check("opreturn_negative", chain.S(m, "id"), err != nil && err.Error() == chain.S(m, "expected_refusal"), fmt.Sprint(err))
	}
	mb := mp(d["merkle_batch_0x02"])
	var ds [][]byte
	for _, x := range arrOf(mb["unsorted_input_digests"]) {
		ds = append(ds, hx(x))
	}
	root, err := ledger.MerkleBatchRoot(ds)
	ok := err == nil && eqh(root, mb["merkle_root"])
	for _, p := range arrOf(mb["proofs"]) {
		pm, _ := merkle.ParseMerkleProof(mp(p))
		r, err := merkle.VerifyBatchProof(pm)
		ok = ok && err == nil && eqh(r, mb["merkle_root"])
	}
	neg, _ := merkle.ParseMerkleProof(mp(mb["negative_tampered_proof"]))
	if r, err := merkle.VerifyBatchProof(neg); err == nil && eqh(r, mb["merkle_root"]) {
		ok = false
	}
	f, err := ledger.DecodeOpReturn(hx(mb["opreturn_hex"]))
	ok = ok && err == nil && f != nil && eqh(f.Commitment, mb["merkle_root"])
	t.check("merkle_batch_0x02", "merkle_batch_0x02", ok, "")
	p := ledger.MainnetParams()
	for _, x := range arrOf(mp(d["namecoin_consensus_retargets"])["mainnet_archival"]) {
		m := mp(x)
		h, _ := chain.I(m, "height")
		pb, _ := strconv.ParseUint(chain.S(m, "prev_bits_hex"), 16, 32)
		pt, _ := chain.I(m, "prev_block_time")
		ft, _ := chain.I(m, "epoch_start_time")
		anc, _ := chain.I(m, "ancestor_height")
		nb := ledger.NextWorkRequired(p, h, uint32(pb), pt, ft)
		ok := fmt.Sprintf("%08x", nb) == chain.S(m, "expected_next_bits_hex") && p.RetargetFirstHeight(h) == anc
		t.check("namecoin_consensus_retargets", strconv.FormatInt(h, 10), ok, "")
	}
	return t.res
}

func directConstraints() Result {
	t := newTally("constraints-and-schemas.json")
	d := vecutil.Load("vectors/constraints-and-schemas.json").(map[string]any)
	for _, x := range arrOf(d["predicate_matches"]) {
		m := mp(x)
		want, _ := m["expected"].(bool)
		t.check("predicate_matches", chain.S(m, "id"), constraints.Match(mp(m["pred"]), m["arg"], true) == want, "")
	}
	for _, x := range arrOf(d["predicate_narrowing"]) {
		m := mp(x)
		want, _ := m["expected"].(bool)
		t.check("predicate_narrowing", chain.S(m, "id"), constraints.Narrows(mp(m["child"]), mp(m["parent"])) == want, "")
	}
	for _, k := range []string{"negative_schema_fixtures", "negative_semantic_fixtures"} {
		for _, x := range arrOf(d[k]) {
			m := mp(x)
			r := wire.VerifyObject(m["object"], &wire.Options{})
			got := r.Code
			if got == "" {
				got = exec.MechanicalTextBan(r.Payload)
			}
			t.check(k, chain.S(m, "id"), got == chain.S(m, "expected_refusal"), got)
		}
	}
	for _, x := range arrOf(d["negative_guardian_consistency_fixtures"]) {
		m := mp(x)
		got := origin.GuardianPolicyConsistency(mp(m["guardian_policy"]), mp(m["prev_roster"]))
		t.check("negative_guardian_consistency_fixtures", chain.S(m, "id"), got == chain.S(m, "expected_refusal"), got)
	}
	return t.res
}

func init() {
	DirectSuites = append(DirectSuites,
		Suite{Name: "wire-jcs-and-hashes.json", Direct: directWire},
		Suite{Name: "ledger-scripts-and-opreturn.json", Direct: directLedger},
		Suite{Name: "constraints-and-schemas.json", Direct: directConstraints},
	)
}
