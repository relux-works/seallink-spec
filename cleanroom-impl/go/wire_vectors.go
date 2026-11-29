package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
)

func wireInt(v any) int {
	n, err := strconv.Atoi(fmt.Sprint(v))
	if err != nil {
		panic(err)
	}
	return n
}
func wireCheckEnvelope(doc map[string]any, modules map[string]bool) string {
	raw := wireJCS(doc)
	obj, code := wireParse(raw)
	if code != "" {
		return code
	}
	if code = wireTypeGate(obj, len(raw), modules); code != "" {
		return code
	}
	return wireValidate(obj, modules)
}
func wireArmoredSSH(v any) (pk, sig []byte) {
	s, ok := v.(string)
	if !ok {
		return nil, nil
	}
	frame, rest := pem.Decode([]byte(s))
	if frame == nil || frame.Type != "SSH SIGNATURE" || len(rest) > 0 || len(frame.Bytes) < 10 || string(frame.Bytes[:6]) != "SSHSIG" || binary.BigEndian.Uint32(frame.Bytes[6:10]) != 1 {
		return nil, nil
	}
	read := func(b *[]byte) []byte {
		if len(*b) < 4 {
			return nil
		}
		n := binary.BigEndian.Uint32((*b)[:4])
		if uint64(n) > uint64(len(*b)-4) {
			return nil
		}
		data := (*b)[4 : 4+int(n)]
		*b = (*b)[4+int(n):]
		return data
	}
	body := frame.Bytes[10:]
	key := read(&body)
	ns := read(&body)
	reserved := read(&body)
	hash := read(&body)
	signature := read(&body)
	if len(body) != 0 || string(ns) != "seallink-v1" || reserved == nil || len(reserved) != 0 || string(hash) != "sha512" {
		return nil, nil
	}
	if string(read(&key)) != "ssh-ed25519" || string(read(&signature)) != "ssh-ed25519" {
		return nil, nil
	}
	pk = read(&key)
	sig = read(&signature)
	if len(key) != 0 || len(signature) != 0 || len(pk) != 32 || len(sig) != 64 {
		return nil, nil
	}
	return
}

// Each record represents one fixture or named golden output. Expected values
// are compared at the runner boundary and never passed into the verifier.
func runWire(suite map[string]any, record func(string, any, any)) {
	for _, v := range suite["jcs_positive"].([]any) {
		c := v.(map[string]any)
		_, got := wireParse([]byte(c["input_utf8"].(string)))
		if got == "" {
			got = "VALID"
		}
		record(c["id"].(string), got, c["expected"])
	}
	for _, v := range suite["jcs_negative"].([]any) {
		c := v.(map[string]any)
		_, got := wireParse(wireHex(c["input_hex"]))
		record(c["id"].(string), got, c["expected_refusal"])
	}
	c := suite["clause_commitment"].(map[string]any)
	clause := wireJCS(c["clause_obj"])
	_, code := wireParseWithContext(clause, true)
	record("clause_commitment", []any{hex.EncodeToString(clause), hex.EncodeToString(wireTag("seallink-clause/1", wireHex(c["salt_hex"]), clause)), code}, []any{c["clause_jcs_hex"], c["commitment_hex"], ""})
	mods := map[string]bool{"core": true, "webauthn-fido2": true}
	sigs := suite["three_hashes_and_signatureset"].(map[string]any)
	envelope := func(id string, c map[string]any) {
		doc := c["object"].(map[string]any)
		p := wirePayload(doc)
		payload := wireJCS(p)
		raw := wireJCS(doc)
		record(id, []any{string(raw), hex.EncodeToString(wireSHA(raw)), hex.EncodeToString(wireSHA(payload)), hex.EncodeToString(wireTag(p["type"].(string), payload)), wireCheckEnvelope(doc, mods)}, []any{c["canonical_jcs"], c["content_addr"], c["object_id"], c["signing_digest"], ""})
	}
	for _, key := range []string{"envelope_2of3_subset_ab", "envelope_2of3_subset_ac"} {
		envelope(key, sigs[key].(map[string]any))
	}
	for _, v := range sigs["negative_signaturesets"].([]any) {
		c := v.(map[string]any)
		record(c["id"].(string), wireCheckEnvelope(c["object"].(map[string]any), mods), c["expected_refusal"])
	}
	for id, v := range suite["device_signature_algorithms"].(map[string]any) {
		if id != "rule" {
			envelope(id, v.(map[string]any))
		}
	}
	for _, v := range suite["ed25519_speccheck"].([]any) {
		c := v.(map[string]any)
		record(c["id"].(string), cryptoStrictEd(wireHex(c["pubkey_hex"]), wireHex(c["msg_hex"]), wireHex(c["sig_hex"])), c["expected_valid"])
	}
	journal := suite["journal_commit_vectors"].(map[string]any)
	commit := wireTag("seallink-journal/1", wireHex(journal["journal_id"]))
	record("journal/c0", hex.EncodeToString(commit), journal["c0"])
	for _, v := range journal["steps"].([]any) {
		c := v.(map[string]any)
		commit = wireTag("seallink-journal/1", commit, wireJCS(c["entry"]))
		record(c["id"].(string), hex.EncodeToString(commit), c["c_after"])
	}
	runWireArtifacts(suite["artifact_and_log_primitives"].(map[string]any), record)
}

// The fs-verity fixture describes large inputs using byte runs.
func wireVectorBytes(c map[string]any) []byte {
	if s, ok := c["data_hex"].(string); ok {
		return wireHex(s)
	}
	var b []byte
	add := func(n int, value uint64) {
		if n < 0 || n > (1<<20)-len(b) || value > 255 {
			panic("invalid vector byte run")
		}
		b = append(b, bytes.Repeat([]byte{byte(value)}, n)...)
	}
	if p, ok := c["data_pattern"].(map[string]any); ok {
		add(wireInt(p["length"]), uint64(wireInt(p["byte"])))
		return b
	}
	for _, part := range strings.Split(c["pattern"].(string), "||") {
		nstr, vstr, ok := strings.Cut(strings.TrimSpace(part), "*")
		n, e := strconv.Atoi(nstr)
		value, e2 := strconv.ParseUint(vstr, 0, 8)
		if !ok || e != nil || e2 != nil {
			panic("malformed byte-run pattern")
		}
		add(n, value)
	}
	return b
}
func runWireArtifacts(g map[string]any, record func(string, any, any)) {
	for _, v := range g["fsverity_sha256_linux"].([]any) {
		c := v.(map[string]any)
		data := wireVectorBytes(c)
		record(c["id"].(string), []any{hex.EncodeToString(wireFsverity(data)), json.Number(strconv.Itoa(len(data)))}, []any{c["digest"], c["data_len"]})
	}
	for _, v := range g["artifact_target_ids"].([]any) {
		c := v.(map[string]any)
		record(c["id"].(string), hex.EncodeToString(wireArtifactID(c["artifact_identity"].(map[string]any))), c["target_id"])
	}
	for _, id := range []string{"log_id_golden", "log_id_with_predecessor"} {
		c := g[id].(map[string]any)
		material := map[string]any{"issuer_name": c["name"], "issuer_registration": c["registration"]}
		for _, key := range []string{"genesis", "genesis_seal_outpoint", "network", "role", "predecessor_log_id", "predecessor_terminal_denials_root"} {
			if x, ok := c[key]; ok {
				material[key] = x
			}
		}
		record(id, hex.EncodeToString(wireTag("seallink-log-id/1", wireJCS(material))), c["log_id"])
	}
	log := g["log_entry_digests"].(map[string]any)
	for i := 1; i <= 3; i++ {
		id := fmt.Sprintf("entry_0x%02x", i)
		record(id, hex.EncodeToString(wireTag("seallink-log-entry/1", []byte{byte(i)}, wireHex(log["input_content_addr"]))), log[id])
	}
	for _, v := range g["loc_type_frames"].([]any) {
		c := v.(map[string]any)
		action, err := strconv.ParseUint(c["action"].(string), 0, 8)
		if err != nil {
			panic(err)
		}
		digest := wireHex(c["commitment"])
		loc := wireHex(c["locator_hex"])
		payload := append([]byte{1}, digest...)
		payload = append(payload, byte(wireInt(c["loc_type_byte"])))
		payload = append(payload, loc...)
		frame := append([]byte{0x6a, 5, 'S', 'L', 'N', 'K', byte(action), byte(len(payload))}, payload...)
		record(c["id"].(string), hex.EncodeToString(frame), c["script_pubkey_hex"])
	}
	cp := g["rfc9162_checkpoints_tree"].(map[string]any)
	leaves := [][]byte{}
	for i, h := range cp["checkpoint_content_addrs"].([]any) {
		leaves = append(leaves, wireTag("seallink-log-ckpt-leaf/1", wireUint64(uint64(i+1)), wireHex(h)))
	}
	record("checkpoints/empty_root", hex.EncodeToString(wireMTH(nil)), cp["empty_root"])
	for _, n := range []int{3, 4, 5} {
		k := fmt.Sprintf("mth_%d", n)
		record("checkpoints/"+k, hex.EncodeToString(wireMTH(leaves[:n])), cp[k])
	}
	record("checkpoints/peaks_3", wirePeaks(leaves[:3]), cp["peaks_3"])
	proof := cp["inclusion_idx2_in_5"].(map[string]any)
	record("checkpoints/inclusion_idx2_in_5", wireMTHPath(leaves[:wireInt(proof["tree_size"])], wireInt(proof["leaf_index"])), proof["hashes"])
	for _, v := range g["salted_set_merkle_construction"].([]any) {
		c := v.(map[string]any)
		depth := wireInt(c["depth"])
		root, proofs := wireMaskedSet(depth, wireHex(c["mask_seed_hex"]), c["entries"].([]any))
		valid := true
		for _, item := range c["proofs"].([]any) {
			p := item.(map[string]any)
			valid = valid && bytes.Equal(root, wireSetProofRoot(wireHex(p["leaf_digest"]), p["steps"].([]any), depth))
		}
		record(c["id"].(string), []any{hex.EncodeToString(root), proofs, valid}, []any{c["root"], c["proofs"], true})
	}
	for _, id := range []string{"smt256_fixed_depth", "smt256_multi_leaf"} {
		c := g[id].(map[string]any)
		t := wireBuildSMT(c["kv"].(map[string]any))
		record(id+"/root", hex.EncodeToString(t.get("")), c["root"])
		if id == "smt256_fixed_depth" {
			for k, h := range map[string]int{"D0": 0, "D1": 1, "D256_empty_root": 256} {
				record(id+"/"+k, hex.EncodeToString(t.defaults[h]), c[k])
			}
		}
		check := func(k string, p map[string]any) {
			key := p["key_str"].(string)
			record(id+"/"+k, []any{t.proof(key), hex.EncodeToString(wireSMTRoot(p))}, []any{p, c["root"]})
		}
		if ps, ok := c["proofs"].([]any); ok {
			for i, item := range ps {
				check(strconv.Itoa(i), item.(map[string]any))
			}
		} else {
			for _, k := range []string{"absence_proof", "inclusion_proof"} {
				check(k, c[k].(map[string]any))
			}
		}
	}
	ssh := g["sshsig_real_keygen"].(map[string]any)
	pre := cryptoSSHPreimage(wireHex(ssh["digest_hex"]))
	pk, sig := wireArmoredSSH(ssh["armored_sig"])
	record("sshsig_real_keygen", []any{hex.EncodeToString(pk), hex.EncodeToString(sig), hex.EncodeToString(pre), cryptoStrictEd(pk, pre, sig)}, []any{ssh["pubkey_hex"], ssh["sig_hex"], ssh["preimage_hex"], true})
	ed := g["ed25519_mixed_order_R_reject"].(map[string]any)
	record("ed25519_mixed_order_R_reject", cryptoStrictEd(wireHex(ed["pk_hex"]), wireHex(ed["msg_hex"]), wireHex(ed["sig_hex"])), false)
	for i, v := range g["x25519_low_order_rejects"].([]any) {
		record(fmt.Sprintf("x25519_low_order_rejects/%d", i), cryptoKeyValid("x25519", v.(string)), false)
	}
	aux := g["auxpow_parent_is_auxpow_reject"].(map[string]any)
	record("auxpow_parent_is_auxpow_reject", ledgerAuxpow(aux["header_hex"].(string), aux["auxpow"].(map[string]any), uint64(wireInt(aux["height"])), aux["network"].(string)), false)
}
