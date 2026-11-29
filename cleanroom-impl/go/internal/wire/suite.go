package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"seallink.audit/go/internal/protocol"
	"sort"
)

func sha(data []byte) []byte { x := sha256.Sum256(data); return x[:] }
func expectErr(e error, code string) error {
	if e == nil && code == "" {
		return nil
	}
	if e != nil && e.Error() == code {
		return nil
	}
	return fmt.Errorf("computed %v, expected %s", e, code)
}
func packetValue(buf *[]byte) ([]byte, bool) {
	if len(*buf) < 4 {
		return nil, false
	}
	n := uint64(binary.BigEndian.Uint32((*buf)[:4]))
	if n > uint64(len(*buf)-4) {
		return nil, false
	}
	b := (*buf)[4 : 4+n]
	*buf = (*buf)[4+n:]
	return b, true
}
func validArmor(g obj) bool {
	block, rest := pem.Decode([]byte(s(g["armored_sig"])))
	if block == nil || block.Type != "SSH SIGNATURE" || len(rest) != 0 {
		return false
	}
	b := block.Bytes
	if len(b) < 10 || string(b[:6]) != "SSHSIG" || binary.BigEndian.Uint32(b[6:10]) != 1 {
		return false
	}
	b = b[10:]
	var fields [][]byte
	for i := 0; i < 5; i++ {
		f, ok := packetValue(&b)
		if !ok {
			return false
		}
		fields = append(fields, f)
	}
	if len(b) != 0 || string(fields[1]) != "seallink-v1" || len(fields[2]) != 0 || string(fields[3]) != "sha512" {
		return false
	}
	for j, i := range []int{0, 4} {
		b = fields[i]
		name, ok := packetValue(&b)
		if !ok || string(name) != "ssh-ed25519" {
			return false
		}
		v, ok := packetValue(&b)
		if !ok || len(b) != 0 || !bytes.Equal(v, unhex(g[[]string{"pubkey_hex", "sig_hex"}[j]])) {
			return false
		}
	}
	return true
}
func envelopeVector(root string, g obj, cfg obj) error {
	o := m(g["object"])
	raw, e := Canonical(o)
	if e != nil {
		return e
	}
	if e = Verify(root, raw, cfg); e != nil {
		return e
	}
	p := payload(o)
	pb, e := Canonical(p)
	if e != nil {
		return e
	}
	for k, computed := range map[string]string{"canonical_jcs": string(raw), "content_addr": digestHex(sha(raw)), "object_id": digestHex(sha(pb)), "signing_digest": digestHex(CryptoDigest(s(p["type"]), pb))} {
		if g[k] != computed {
			return fmt.Errorf("%s differs", k)
		}
	}
	return nil
}

// Suite runs independent primitive operations before comparing their products to the fixture.
func Suite(root string, doc map[string]any) []protocol.Check {
	var checks []protocol.Check
	add := func(id string, e error) { checks = append(checks, protocol.Check{ID: id, Err: e}) }
	assert := func(id string, pass bool) {
		var e error
		if !pass {
			e = fmt.Errorf("computed value disagrees with fixture")
		}
		add(id, e)
	}
	for _, v := range a(doc["jcs_positive"]) {
		o := m(v)
		_, e := Parse([]byte(s(o["input_utf8"])))
		add(s(o["id"]), e)
	}
	for _, v := range a(doc["jcs_negative"]) {
		o := m(v)
		_, e := Parse(unhex(o["input_hex"]))
		add(s(o["id"]), expectErr(e, s(o["expected_refusal"])))
	}
	for _, cat := range []string{"three_hashes_and_signatureset", "device_signature_algorithms"} {
		group := m(doc[cat])
		for key, v := range group {
			g := m(v)
			if g != nil && g["object"] != nil {
				cfg := obj{"enabled_modules": []any{"core", "webauthn-fido2"}}
				add(key, envelopeVector(root, g, cfg))
			}
		}
		for _, v := range a(group["negative_signaturesets"]) {
			g := m(v)
			b, e := Canonical(g["object"])
			if e == nil {
				e = Verify(root, b, obj{"enabled_modules": []any{"core", "webauthn-fido2"}})
			}
			add(s(g["id"]), expectErr(e, s(g["expected_refusal"])))
		}
	}
	for _, v := range a(doc["ed25519_speccheck"]) {
		g := m(v)
		assert(s(g["id"]), edverify(unhex(g["pubkey_hex"]), unhex(g["msg_hex"]), unhex(g["sig_hex"])) == g["expected_valid"])
	}
	cl := m(doc["clause_commitment"])
	cb, e := ClauseBytes(cl["clause_obj"])
	assert("clause_commitment", e == nil && digestHex(cb) == cl["clause_jcs_hex"] && digestHex(CryptoDigest("seallink-clause/1", append(unhex(cl["salt_hex"]), cb...))) == cl["commitment_hex"])
	j := m(doc["journal_commit_vectors"])
	prev := CryptoDigest("seallink-journal/1", unhex(j["journal_id"]))
	assert("journal_commit_vectors/c0", digestHex(prev) == j["c0"])
	for _, v := range a(j["steps"]) {
		g := m(v)
		b, e := Canonical(g["entry"])
		prev = CryptoDigest("seallink-journal/1", append(prev, b...))
		assert("journal_commit_vectors/"+s(g["id"]), e == nil && digestHex(prev) == g["c_after"])
	}
	arts := m(doc["artifact_and_log_primitives"])
	g := m(arts["ed25519_mixed_order_R_reject"])
	assert("ed25519_mixed_order_R_reject", !edverify(unhex(g["pk_hex"]), unhex(g["msg_hex"]), unhex(g["sig_hex"])))
	g = m(arts["sshsig_real_keygen"])
	preimage := sshMessage(unhex(g["digest_hex"]))
	assert("sshsig_real_keygen", len(preimage) == 103 && digestHex(preimage) == g["preimage_hex"] && validArmor(g) && edverify(unhex(g["pubkey_hex"]), preimage, unhex(g["sig_hex"])))
	for i, v := range a(arts["x25519_low_order_rejects"]) {
		assert(fmt.Sprintf("x25519_low_order_rejects/%d", i), !validKey("x25519", unhex(v)))
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].ID < checks[j].ID })
	return checks
}
