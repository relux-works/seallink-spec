package seallink

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func cryptResult(id string, ok bool, detail string) Result {
	if ok {
		return Result{ID: id, Verdict: "PASS"}
	}
	return Result{ID: id, Verdict: "FAIL", Detail: detail}
}
func cryptEq(b []byte, v any) bool { return b != nil && hex.EncodeToString(b) == Str(v) }
func cryptEnvelopeVector(id string, v M) Result {
	env := Obj(v["object"])
	p := Obj(env["payload"])
	pw, pe := Canonical(p)
	sw, se := Canonical(env)
	c := CryptoEnvelope(env, CryptoOptions{FIDO: v["module"] == "webauthn-fido2"})
	if pe != nil || se != nil {
		return cryptResult(id, false, "cannot encode envelope or payload")
	}
	hashes := M{
		"object_id":      hex.EncodeToString(compactHash(pw)),
		"signing_digest": hex.EncodeToString(taggedBytes(Str(p["type"]), pw)),
		"content_addr":   hex.EncodeToString(compactHash(sw)),
	}
	ok := c == "" && string(sw) == Str(v["canonical_jcs"])
	for name, actual := range hashes {
		ok = ok && actual == v[name]
	}
	r := cryptResult(id, ok, "envelope hash, canonical bytes or signature mismatch ("+c+")")
	r.observePrimitive(c)
	r.Evidence = hashes
	return r
}
func cryptSSHVector(v M) bool {
	a := Str(v["armored_sig"])
	r, ok := strings.CutPrefix(strings.TrimSpace(a), "-----BEGIN SSH SIGNATURE-----")
	if !ok {
		return false
	}
	r, ok = strings.CutSuffix(r, "-----END SSH SIGNATURE-----")
	if !ok {
		return false
	}
	b, e := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(r), ""))
	if e != nil || len(b) < 10 || string(b[:6]) != "SSHSIG" || binary.BigEndian.Uint32(b[6:]) != 1 {
		return false
	}
	get := func(buf *[]byte) []byte {
		b := *buf
		if len(b) < 4 {
			return nil
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if n > uint64(len(b)-4) {
			return nil
		}
		*buf = b[4+n:]
		return b[4 : 4+n]
	}
	b = b[10:]
	pub, ns, res, hash, ss := get(&b), get(&b), get(&b), get(&b), get(&b)
	if len(b) != 0 || string(ns) != "seallink-v1" || res == nil || len(res) != 0 || string(hash) != "sha512" || string(get(&pub)) != "ssh-ed25519" || string(get(&ss)) != "ssh-ed25519" {
		return false
	}
	pk, sig := get(&pub), get(&ss)
	msg := sshMessage(strictHex(Str(v["digest_hex"]), 32))
	return len(pub) == 0 && len(ss) == 0 && cryptEq(pk, v["pubkey_hex"]) && cryptEq(sig, v["sig_hex"]) && cryptEq(msg, v["preimage_hex"]) && verifyEd(pk, msg, sig)
}
func cryptLogID(v M) bool {
	obj := M{}
	for _, k := range []string{"genesis", "genesis_seal_outpoint", "issuer_name", "issuer_registration", "network", "role", "predecessor_log_id", "predecessor_terminal_denials_root"} {
		if val, ok := v[k]; ok {
			obj[k] = val
		}
	}
	b, e := Canonical(obj)
	return e == nil && cryptEq(taggedBytes("seallink-log-id/1", b), v["log_id"])
}
func cryptFs(v M) bool {
	var data []byte
	if b, ok := v["data_hex"]; ok {
		data = strictHex(Str(b), -1)
		if data == nil {
			return false
		}
	} else {
		segments := Arr(v["data_segments"])
		if pattern, ok := v["data_pattern"]; ok {
			segments = []any{pattern}
		}
		for _, seg := range segments {
			s := Obj(seg)
			n, b := Int(s["length"]), Int(s["byte"])
			if n < 0 || n > 1<<27 || n+int64(len(data)) > 1<<27 || b < 0 || b > 255 {
				return false
			}
			data = append(data, bytes.Repeat([]byte{byte(b)}, int(n))...)
		}
	}
	return int64(len(data)) == Int(v["data_len"]) && cryptEq(FsverityDigest(data), v["digest"])
}
func cryptCheckpoints(v M) bool {
	var ids [][]byte
	for _, id := range Arr(v["checkpoint_state_ids"]) {
		b := strictHex(Str(id), 32)
		if b == nil {
			return false
		}
		ids = append(ids, b)
	}
	if !cryptEq(CheckpointRoot(nil), v["empty_root"]) || len(ids) != 5 {
		return false
	}
	for _, n := range []int{3, 4, 5} {
		if !cryptEq(CheckpointRoot(ids[:n]), v[fmt.Sprintf("mth_%d", n)]) {
			return false
		}
	}
	peaks := checkpointPeaks(ids[:3])
	expected := Arr(v["peaks_3"])
	if len(expected) != len(peaks) {
		return false
	}
	for i, p := range peaks {
		if !cryptEq(p, expected[i]) {
			return false
		}
	}
	inc := Obj(v["inclusion_idx2_in_5"])
	idx, size := Int(inc["leaf_index"]), Int(inc["tree_size"])
	if idx < 0 || idx >= size || size != int64(len(ids)) {
		return false
	}
	var siblings [][]byte
	for _, s := range Arr(inc["hashes"]) {
		siblings = append(siblings, strictHex(Str(s), 32))
	}
	return VerifyCheckpointInclusion(ids[idx], uint64(idx), uint64(size), siblings, CheckpointRoot(ids))
}
func cryptSMT(v M) bool {
	root, ok := SmtRoot(Obj(v["kv"]))
	if !ok || !cryptEq(root, v["root"]) {
		return false
	}
	proofs := Arr(v["proofs"])
	if p, ok := v["inclusion_proof"]; ok {
		if !cryptEq(smtDefaults[0], v["D0"]) || !cryptEq(smtDefaults[1], v["D1"]) || !cryptEq(smtDefaults[256], v["D256_empty_root"]) {
			return false
		}
		proofs = []any{p, v["absence_proof"]}
	}
	for _, p := range proofs {
		if !cryptEq(root, Obj(p)["root"]) || !VerifySmtProof(Obj(p), root) {
			return false
		}
	}
	return len(proofs) > 0
}
func cryptSet(v M) bool {
	depth := int(Int(v["depth"]))
	s, e := makeMaskedSet(strictHex(Str(v["mask_seed_hex"]), 32), depth, Arr(v["entries"]))
	if e != nil {
		return false
	}
	root := s.at(depth, 0)
	if !cryptEq(root, v["root"]) {
		return false
	}
	proofs := Arr(v["proofs"])
	if len(proofs) != len(s.slots) {
		return false
	}
	seen := map[string]bool{}
	for _, x := range proofs {
		p := Obj(x)
		leaf := Str(p["leaf_digest"])
		slot, exists := s.slots[leaf]
		if !exists || seen[leaf] {
			return false
		}
		seen[leaf] = true
		if want, ok := v["slot_index"]; ok && slot != uint64(Int(want)) {
			return false
		}
		steps := Arr(p["steps"])
		if !cryptEq(root, p["root"]) || !VerifySetInclusion(strictHex(leaf, 32), steps, depth, root) {
			return false
		}
		for h, x := range steps {
			step := Obj(x)
			side := "R"
			if slot&1 != 0 {
				side = "L"
			}
			if step["side"] != side || !cryptEq(s.at(h, slot^1), step["hash"]) {
				return false
			}
			slot >>= 1
		}
	}
	return true
}
func cryptLocator(v M) bool {
	action, e := strconv.ParseUint(Str(v["action"]), 0, 8)
	if e != nil {
		return false
	}
	commit := strictHex(Str(v["commitment"]), 32)
	loc := Int(v["loc_type_byte"])
	n := 0
	if loc != 0 {
		n = 32
	}
	pointer := strictHex(Str(v["locator_hex"]), n)
	if loc < 0 || loc > 5 || commit == nil || pointer == nil {
		return false
	}
	frame := []byte{0x6a, 5, 'S', 'L', 'N', 'K', byte(action), byte(34 + n), 1}
	frame = append(frame, commit...)
	frame = append(frame, byte(loc))
	frame = append(frame, pointer...)
	return cryptEq(frame, v["script_pubkey_hex"])
}
func cryptArtifactSuite(a M) []Result {
	var r []Result
	each := func(section string, f func(M) bool) {
		for _, x := range Arr(a[section]) {
			v := Obj(x)
			r = append(r, cryptResult("artifact_and_log_primitives."+section+"#"+Str(v["id"]), f(v), section+" mismatch"))
		}
	}
	var names []string
	for name := range a {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := Obj(a[name])
		var ok bool
		switch name {
		case "artifact_target_ids":
			each("artifact_target_ids", func(v M) bool {
				a := Obj(v["artifact_identity"])
				b, e := Canonical(M{"scheme": a["scheme"], "digest": a["digest"]})
				return e == nil && cryptEq(taggedBytes("seallink-artifact-id/1", b), v["target_id"])
			})
			continue
		case "fsverity_sha256_linux":
			each("fsverity_sha256_linux", cryptFs)
			continue
		case "loc_type_frames":
			each("loc_type_frames", cryptLocator)
			continue
		case "salted_set_merkle_construction":
			each("salted_set_merkle_construction", cryptSet)
			continue
		case "auxpow_expected_index_goldens":
			each("auxpow_expected_index_goldens", func(v M) bool {
				size, nonce, chainID := Int(v["merkle_size"]), Int(v["nonce"]), Int(v["chain_id"])
				return size > 0 && size <= 1<<30 && size&(size-1) == 0 &&
					nonce >= 0 && nonce <= 0xffffffff && chainID >= 0 && chainID <= 0xffffffff &&
					int64(auxpowIndex(uint32(nonce), uint32(chainID), uint32(size))) == Int(v["expected_index"])
			})
			continue
		case "x25519_low_order_rejects":
			for i, k := range Arr(a["x25519_low_order_rejects"]) {
				valid := CryptoKeyValid("x25519", Str(k))
				obs := cryptResult(fmt.Sprintf("artifact_and_log_primitives.%s#%d", name, i), !valid, "accepted noncanonical/low-order u-coordinate")
				code := ""
				if !valid {
					code = "WIRE_KEY"
				}
				obs.observePrimitive(code)
				r = append(r, obs)
			}
			continue
		case "rules":
			continue
		case "pii_disclosure_golden":
			digest := piiFieldsDigest(Obj(v["fields"]), Str(v["holder"]), Str(v["recipient"]), Str(v["vault"]))
			ok = digest != "" && digest == v["expected_fields_sha256"]
		case "ed25519_mixed_order_R_reject":
			ok = !verifyEd(strictHex(Str(v["pk_hex"]), 32), strictHex(Str(v["msg_hex"]), -1), strictHex(Str(v["sig_hex"]), 64))
		case "sshsig_real_keygen":
			ok = cryptSSHVector(v)
		case "log_id_golden", "log_id_with_predecessor":
			ok = cryptLogID(v)
		case "log_entry_digests":
			address := strictHex(Str(v["input_content_addr"]), 32)
			for _, key := range orderedKeys(v) {
				suffix, entry := strings.CutPrefix(key, "entry_")
				if !entry {
					continue
				}
				kind, err := strconv.ParseUint(suffix, 0, 8)
				ok = err == nil && address != nil && cryptEq(taggedBytes("seallink-log-entry/1", []byte{byte(kind)}, address), v[key])
				r = append(r, cryptResult("artifact_and_log_primitives."+name+"#"+key, ok, "log entry digest mismatch"))
			}
			continue
		case "rfc9162_checkpoints_tree":
			ok = cryptCheckpoints(v)
		case "smt256_fixed_depth", "smt256_multi_leaf":
			ok = cryptSMT(v)
		case "auxpow_parent_is_auxpow_reject":
			proof := Obj(v["auxpow"])
			parent := strictHex(Str(proof["parent_header_hex"]), 80)
			header := strictHex(Str(v["header_hex"]), 80)
			if header != nil && parent != nil && binary.LittleEndian.Uint32(parent)&(1<<8) != 0 {
				target := spvTarget(binary.LittleEndian.Uint32(header[72:76]), v["network"] == "main")
				ok = target != nil && !spvAux(header, proof, target)
			}
		default:
			r = append(r, Result{ID: name, Verdict: "UNIMPLEMENTED", Detail: "unknown primitive fixture"})
			continue
		}
		obs := cryptResult("artifact_and_log_primitives."+name+"#0", ok, "primitive assertion failed")
		if ok && name == "ed25519_mixed_order_R_reject" {
			obs.Refusal = "WIRE_SIGNATURE"
		}
		if ok && name == "auxpow_parent_is_auxpow_reject" {
			obs.Refusal = "TICKET_PROOF_INVALID"
		}
		r = append(r, obs)
	}
	return r
}
func CryptoDirect(section string, value any, root string) ([]Result, bool) {
	v := Obj(value)
	var r []Result
	switch section {
	case "rfc9162_consistency_proofs":
		for _, raw := range Arr(value) {
			item := Obj(raw)
			valid := VerifyCheckpointConsistency(Int(item["first"]), Int(item["second"]), Arr(item["hashes"]), Str(item["first_root"]), Str(item["second_root"]))
			code := ""
			if !valid {
				code = "CHAIN_FRAME_INVALID"
			}
			obs := cryptResult(Str(item["id"]), valid == item["expected_valid"] && code == Str(item["expected_refusal"]), fmt.Sprintf("computed validity %t", valid))
			obs.observePrimitive(code)
			r = append(r, obs)
		}
	case "claim_obj_golden":
		b, err := Canonical(v["claim_obj"])
		r = append(r, cryptResult(section, err == nil && string(b) == v["canonical_jcs"] && cryptEq(compactHash(b), v["object_id"]), "claim JCS or object_id mismatch"))
	case "jcs_html_escaping_goldens":
		for _, u := range Arr(value) {
			g := Obj(u)
			b, e := Canonical(g["object"])
			r = append(r, cryptResult(Str(g["id"]), e == nil && string(b) == g["canonical_jcs"] && cryptEq(compactHash(b), g["object_id"]) && cryptEq(compactHash(b), g["content_addr"]), "JCS or digest mismatch"))
		}
	case "fido2_wire_checks":
		for _, u := range Arr(value) {
			g := Obj(u)
			ent := M{"pk": g["pubkey_hex"], "sig": g["sig_hex"], "authenticator_data_hex": g["authenticator_data_hex"], "client_data_hex": g["client_data_hex"]}
			set := M{"policy": M{"alg": g["alg"], "rp_id": g["rp_id"], "m": 1, "pks": []any{g["pubkey_hex"]}}, "sigs": []any{ent}}
			enabled := g["module"] == "webauthn-fido2"
			if mods, supplied := g["enabled_modules"]; supplied {
				enabled = containsString(Arr(mods), "webauthn-fido2")
			}
			code := VerifyPrimitiveSet("seallink-owner-command/1", strictHex(Str(g["digest_hex"]), 32), set, CryptoOptions{AllowHTTPLocalhost: g["allow_localhost_fido2"] == true, FIDO: enabled, ExpectedHosts: stringsIn(g["expected_hosts"]), AllowedOrigins: stringsIn(g["allowed_origins"])})
			valid := (code == "") == g["expected_valid"]
			if expected, supplied := g["expected_refusal"]; supplied {
				valid = valid && code == Str(expected)
			}
			obs := cryptResult(Str(g["id"]), valid, "FIDO signature check observed "+code)
			obs.observePrimitive(code)
			r = append(r, obs)
		}
	case "three_hashes_and_signatureset":
		for _, name := range []string{"envelope_2of3_subset_ab", "envelope_2of3_subset_ac"} {
			r = append(r, cryptEnvelopeVector("three_hashes_and_signatureset#2of3_"+name[len(name)-2:], Obj(v[name])))
		}
		for _, x := range Arr(v["negative_signaturesets"]) {
			n := Obj(x)
			code := CryptoEnvelope(Obj(n["object"]), CryptoOptions{FIDO: n["module"] == "webauthn-fido2"})
			obs := cryptResult("negative_signaturesets#"+Str(n["id"]), code == Str(n["expected_refusal"]), "computed "+code)
			obs.observePrimitive(code)
			r = append(r, obs)
		}
	case "clause_commitment":
		b, e := Canonical(v["clause_obj"])
		ok := e == nil && cryptEq(b, v["clause_jcs_hex"]) && cryptEq(taggedBytes("seallink-clause/1", strictHex(Str(v["salt_hex"]), 32), b), v["commitment_hex"])
		r = append(r, cryptResult(section, ok, "clause commitment mismatch"))
	case "device_signature_algorithms":
		var keys []string
		for name := range v {
			if name != "rule" {
				keys = append(keys, name)
			}
		}
		sort.Strings(keys)
		for _, name := range keys {
			r = append(r, cryptEnvelopeVector(name, Obj(v[name])))
		}
	case "ed25519_speccheck":
		for _, x := range Arr(value) {
			v := Obj(x)
			valid := verifyEd(strictHex(Str(v["pubkey_hex"]), 32), strictHex(Str(v["msg_hex"]), -1), strictHex(Str(v["sig_hex"]), 64))
			obs := cryptResult(Str(v["id"]), valid == v["expected_valid"], fmt.Sprintf("computed validity %t", valid))
			code := ""
			if !valid {
				code = "WIRE_SIGNATURE"
			}
			obs.observePrimitive(code)
			r = append(r, obs)
		}
	case "artifact_and_log_primitives":
		r = cryptArtifactSuite(v)
	default:
		return nil, false
	}
	return r, true
}
