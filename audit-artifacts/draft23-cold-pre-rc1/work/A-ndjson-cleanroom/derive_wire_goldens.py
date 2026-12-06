#!/usr/bin/env python3
"""Task 2 (wire suite): re-derive every wire-jcs-and-hashes.json row outcome from SPEC/registry text, NOT from the
vector's expected fields, then compare with the vector-declared outcome (the canonical NDJSON verdict/code).

Each row: derived (verdict, code) from executing the SPEC rule on the vector INPUTS (goldens such as object_id / root /
digest are recomputed and compared; expected_valid / expected_refusal are only read for the final comparison).
Writes derive_wire_goldens.json; prints a table and a summary; exit 0 if every row reproduces, 1 otherwise.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ec as EC  # noqa: E402
import cl23_fido as FIDO  # noqa: E402
import cl23_merkle as MK  # noqa: E402
import cl23_pipeline as PL  # noqa: E402
import cl23_wire as W  # noqa: E402
import rfc9162_lib as R  # noqa: E402

ROWS = []


def row(rid, derived, expected, basis, note=""):
    ROWS.append({"id": rid, "derived": list(derived), "expected": list(expected), "match": tuple(derived) == tuple(expected),
                 "basis": basis, "note": note})


def PASS():
    return ("PASS", "")


def REF(c):
    return ("REFUSE", c)


def envelope_golden(e, enabled=("core",)):
    """canonical_jcs / object_id / signing_digest / content_addr (SL-WIRE-011) + full wire pipeline."""
    obj = e["object"]
    oid, dig, ca = W.three_hashes(obj)
    probs = []
    if W.jcs(obj) != e["canonical_jcs"]:
        probs.append("canonical_jcs")
    if oid != e["object_id"]:
        probs.append("object_id")
    if "signing_digest" in e and dig != e["signing_digest"]:
        probs.append("signing_digest")
    if ca != e["content_addr"]:
        probs.append("content_addr")
    tr = []
    code = PL.wire_pipeline(obj, enabled_modules=enabled, schema_pointer=e.get("schema"), trace=tr)
    if code:
        probs.append("pipeline %s (%s)" % (code, tr))
    return probs


def main():
    d = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    # ---- jcs_positive / jcs_negative: SPEC-01 §7 Steps 1-5 (SL-WIRE-001..006)
    for it in d["jcs_positive"]:
        try:
            W.parse_strict(it["input_utf8"].encode("utf-8"))
            der = PASS()
        except W.Refuse as r:
            der = REF(r.code)
        row("jcs_positive#" + it["id"], der, PASS(), "SPEC-01 §7 Steps 1-5 strict parse")
    for it in d["jcs_negative"]:
        try:
            W.parse_strict(bytes.fromhex(it["input_hex"]))
            der = PASS()
        except W.Refuse as r:
            der = REF(r.code)
        row("jcs_negative#" + it["id"], der, REF(it["expected_refusal"]), "SPEC-01 §7 Steps 1-5 strict parse")
    for it in d["jcs_html_escaping_goldens"]:
        probs = []
        cj = W.jcs(it["object"])
        if cj != it["canonical_jcs"]:
            probs.append("canonical_jcs")
        if W.sha256(cj.encode()).hex() != it["object_id"] or W.sha256(cj.encode()).hex() != it["content_addr"]:
            probs.append("hash")
        try:
            W.parse_strict(cj.encode())
        except W.Refuse as r:
            probs.append("strict parse " + r.code)
        row("jcs_html_escaping_goldens#" + it["id"], PASS() if not probs else ("FAIL-DERIVE", ",".join(probs)), PASS(),
            "SL-WIRE-006 (literal & < >), SL-WIRE-011 unsigned object_id == content_addr")
    cc = d["clause_commitment"]
    cj = W.jcs_bytes(cc["clause_obj"])
    ok = cj.hex() == cc["clause_jcs_hex"] and W.htag("seallink-clause/1", bytes.fromhex(cc["salt_hex"]) + cj).hex() == cc["commitment_hex"]
    row("clause_commitment#0", PASS() if ok else ("FAIL-DERIVE", "commit"), PASS(), "SPEC-01:141 commit(salt, obj)")
    co = d["claim_obj_golden"]
    ok = W.jcs(co["claim_obj"]) == co["canonical_jcs"] and W.sha256(co["canonical_jcs"].encode()).hex() == co["object_id"]
    ok &= set(co["claim_obj"]) == {"key", "value"}
    row("claim_obj_golden#0", PASS() if ok else ("FAIL-DERIVE", "claim"), PASS(), "SPEC-01:148 ClaimObject + SL-WIRE-011")
    # ---- RFC 9162 consistency (SPEC-05:195 literal)
    for it in d["rfc9162_consistency_proofs"]:
        v = R.verify_consistency_spec05_literal(it["first"], it["second"], bytes.fromhex(it["first_root"]),
                                                bytes.fromhex(it["second_root"]), [bytes.fromhex(h) for h in it["hashes"]])
        row("rfc9162_consistency_proofs#" + it["id"], PASS() if v else REF("CHAIN_FRAME_INVALID"),
            PASS() if it["expected_valid"] else REF("CHAIN_FRAME_INVALID"), "SPEC-05:195 rules (i)-(v) literal")
    # ---- three hashes + SignatureSet
    th = d["three_hashes_and_signatureset"]
    for key, rid in (("envelope_2of3_subset_ab", "2of3_ab"), ("envelope_2of3_subset_ac", "2of3_ac")):
        probs = envelope_golden(th[key])
        row("three_hashes_and_signatureset#" + rid, PASS() if not probs else ("FAIL-DERIVE", ";".join(probs)), PASS(),
            "SL-WIRE-011 three hashes + SPEC-01 §7 pipeline (BIP-340 2-of-3)")
    a, b = th["envelope_2of3_subset_ab"], th["envelope_2of3_subset_ac"]
    inv = a["object_id"] == b["object_id"] and a["signing_digest"] == b["signing_digest"] and a["content_addr"] != b["content_addr"]
    for it in th["negative_signaturesets"]:
        enabled = ("core", it["module"]) if it.get("module") else ("core",)
        tr = []
        code = PL.wire_pipeline(it["object"], enabled_modules=enabled, trace=tr)
        row("negative_signaturesets#" + it["id"], REF(code) if code else PASS(), REF(it["expected_refusal"]),
            "SPEC-01 §7 Steps 1-9b (module %s)" % (it.get("module") or "core"), "; ".join(x for x in tr if x))
    # ---- device signature algorithms (owner-command envelopes under each alg)
    dsa = d["device_signature_algorithms"]
    for k in sorted(x for x in dsa if x != "rule"):
        e = dsa[k]
        enabled = ("core", e["module"]) if e.get("module") else ("core",)
        probs = envelope_golden(e, enabled)
        row("device_signature_algorithms#" + k, PASS() if not probs else ("FAIL-DERIVE", ";".join(probs)), PASS(),
            "SL-WIRE-011/012/013 + SPEC-01 §7 (alg %s)" % e["object"]["signatures"]["policy"].get("alg", "bip340"))
    # ---- ed25519_speccheck (raw strict cofactorless verify; RUNNERS:278 -> WIRE_SIGNATURE on any failure)
    for it in d["ed25519_speccheck"]:
        why = []
        ok = EC.ed25519_verify(it["pubkey_hex"], bytes.fromhex(it["msg_hex"]), it["sig_hex"], why)
        row("ed25519_speccheck#" + it["id"], PASS() if ok else REF("WIRE_SIGNATURE"),
            PASS() if it["expected_valid"] else REF("WIRE_SIGNATURE"), "SPEC-01:63 strict cofactorless + RUNNERS:278 code",
            ",".join(why))
    # ---- fido2_wire_checks (SPEC-01 §4.1 rules 1-3 + signature)
    for it in d["fido2_wire_checks"]:
        ok, why = FIDO.fido2_verify(it["alg"], it["pubkey_hex"], it["rp_id"], bytes.fromhex(it["digest_hex"]),
                                    it["authenticator_data_hex"], it["client_data_hex"], it["sig_hex"],
                                    expected_hosts=it.get("expected_hosts"))
        row("fido2_wire_checks#" + it["id"], PASS() if ok else REF("WIRE_SIGNATURE"),
            PASS() if it["expected_valid"] else REF("WIRE_SIGNATURE"), "SPEC-01 §4.1 webauthn-fido2 rules 1-3", why)
    # ---- journal commit (RUNNERS §2.2 / SPEC-06 §6)
    jv = d["journal_commit_vectors"]
    c = W.htag("seallink-journal-init/1", W.jcs_bytes({"genesis": jv["genesis"], "journal_id": jv["journal_id"], "network": jv["network"]}))
    row("journal_commit_vectors#init", PASS() if c.hex() == jv["c0"] else ("FAIL-DERIVE", "c0"), PASS(), "RUNNERS:91 c(0)")
    for st in jv["steps"]:
        c = W.htag("seallink-journal-step/1", c + W.jcs_bytes(st["entry"]))
        tr = []
        code = PL.wire_pipeline(st["entry"], trace=tr)
        ok = c.hex() == st["c_after"] and code is None
        row("journal_commit_vectors#" + st["id"], PASS() if ok else ("FAIL-DERIVE", "c(n)=%s wire=%s" % (c.hex() == st["c_after"], code)),
            PASS(), "RUNNERS:91 c(n) + entry wire validity", "; ".join(tr))
    # ---- artifact_and_log_primitives
    alp = d["artifact_and_log_primitives"]
    P = "artifact_and_log_primitives."
    for it in alp["artifact_target_ids"]:
        ai = it["artifact_identity"]
        t = W.htag("seallink-artifact-id/1", W.jcs_bytes({"digest": ai["digest"], "scheme": ai["scheme"]})).hex()
        row(P + "artifact_target_ids#" + it["id"], PASS() if t == it["target_id"] else ("FAIL-DERIVE", "target_id"), PASS(),
            "SPEC-05:234 / PROFILE-artifact SL-ARTF-002")
    for it in alp["auxpow_expected_index_goldens"]:
        r = it["nonce"] & 0xFFFFFFFF
        r = (r * 1103515245 + 12345) & 0xFFFFFFFF
        r = (r + it["chain_id"]) & 0xFFFFFFFF
        r = (r * 1103515245 + 12345) & 0xFFFFFFFF
        row(P + "auxpow_expected_index_goldens#" + it["id"], PASS() if r % it["merkle_size"] == it["expected_index"] else ("FAIL-DERIVE", "idx"),
            PASS(), "PROFILE-artifact §3.2 item 3 LCG")
    der, why = MK.auxpow_parent_check(alp["auxpow_parent_is_auxpow_reject"])
    row(P + "auxpow_parent_is_auxpow_reject#0", der, REF("TICKET_PROOF_INVALID"), "PROFILE-artifact §3.1 AuxPoW parent rule", why)
    x = alp["ed25519_mixed_order_R_reject"]
    why = []
    ok = EC.ed25519_verify(x["pk_hex"], bytes.fromhex(x["msg_hex"]), x["sig_hex"], why)
    R_ = EC.ed_decode(bytes.fromhex(x["sig_hex"])[:32])
    mixed = R_ is not None and not EC.ed_small_order(R_) and not EC._ed_eq(EC._ed_mul(EC.ED_L, R_), EC.ED_ID)
    row(P + "ed25519_mixed_order_R_reject#0", PASS() if ok else REF("WIRE_SIGNATURE"), REF("WIRE_SIGNATURE"),
        "SPEC-01:63 strict cofactorless equation", "R mixed-order=%s; %s" % (mixed, ",".join(why)))
    for it in alp["fsverity_sha256_linux"]:
        data = MK.fsverity_data(it)
        dg = MK.fsverity_digest(data).hex()
        row(P + "fsverity_sha256_linux#" + it["id"], PASS() if dg == it["digest"] and len(data) == it["data_len"] else ("FAIL-DERIVE", dg[:16]),
            PASS(), "PROFILE-artifact SL-ARTF-002 / SPEC-05:234 fsverity descriptor")
    for it in alp["loc_type_frames"]:
        import cl23_ledger as LG
        try:
            fr = LG.decode_opreturn(bytes.fromhex(it["script_pubkey_hex"]))
            ok = (fr["action"] == int(it["action"], 16) and fr["commitment"] == it["commitment"] and fr["loc_type"] == it["loc_type_byte"]
                  and fr.get("pointer", "") == it["locator_hex"])
            der = PASS() if ok else ("FAIL-DERIVE", "fields")
        except LG.FrameErr as e:
            der = REF("CHAIN_FRAME_INVALID")
        row(P + "loc_type_frames#" + it["id"], der, PASS(), "SPEC-02 §5.2 framing + registry allowed_locators")
    led = alp["log_entry_digests"]
    ca = bytes.fromhex(led["input_content_addr"])
    for k in sorted(x for x in led if x.startswith("entry_")):
        ok = W.htag("seallink-log-entry/1", bytes([int(k.split("_0x")[1], 16)]) + ca).hex() == led[k]
        row(P + "log_entry_digests#" + k, PASS() if ok else ("FAIL-DERIVE", "d_i"), PASS(), "SPEC-05:179 d_i")
    for key in ("log_id_golden", "log_id_with_predecessor"):
        g = dict(alp[key])
        want = g.pop("log_id")
        ok = W.htag("seallink-log-id/1", W.jcs_bytes(g)).hex() == want
        row(P + key + "#0", PASS() if ok else ("FAIL-DERIVE", "log_id"), PASS(), "SPEC-05:153 log_id")
    pg = alp["pii_disclosure_golden"]
    ok = W.htag("seallink-pii-disclosure/1", W.jcs_bytes({k: pg[k] for k in ("fields", "holder", "recipient", "vault")})).hex() == pg["expected_fields_sha256"]
    row(P + "pii_disclosure_golden#0", PASS() if ok else ("FAIL-DERIVE", "fields_sha256"), PASS(), "SPEC-07 §3 fields_sha256")
    t = alp["rfc9162_checkpoints_tree"]
    leaves = [R.leaf(i, bytes.fromhex(h)) for i, h in enumerate(t["checkpoint_state_ids"])]
    probs = []
    for n in (3, 4, 5):
        if R.mth(leaves[:n]).hex() != t["mth_%d" % n]:
            probs.append("mth_%d" % n)
    if R.EMPTY_ROOT.hex() != t["empty_root"]:
        probs.append("empty")
    inc = t["inclusion_idx2_in_5"]
    if not R.verify_inclusion(inc["leaf_index"], inc["tree_size"], leaves[inc["leaf_index"]], bytes.fromhex(t["mth_5"]),
                              [bytes.fromhex(h) for h in inc["hashes"]]):
        probs.append("inclusion")
    if [R.mth(leaves[:2]).hex(), leaves[2].hex()] != t["peaks_3"]:
        probs.append("peaks_3")
    cp = t["consistency_3_in_5"]
    if not R.verify_consistency_spec05_literal(cp["first"], cp["second"], bytes.fromhex(t["mth_3"]), bytes.fromhex(t["mth_5"]),
                                               [bytes.fromhex(h) for h in cp["hashes"]]):
        probs.append("consistency")
    row(P + "rfc9162_checkpoints_tree#0", PASS() if not probs else ("FAIL-DERIVE", ",".join(probs)), PASS(),
        "SPEC-05:185 C_i/M/empty + RFC 9162 MTH/inclusion/consistency")
    for it in alp["salted_set_merkle_construction"]:
        ok, why = MK.check_sparse_set(it)
        row(P + "salted_set_merkle_construction#" + it["id"], PASS() if ok else ("FAIL-DERIVE", why), PASS(),
            "SPEC-03 §3.1 sparse masked salted Merkle", why)
    for key in ("smt256_fixed_depth", "smt256_multi_leaf"):
        ok, why = MK.check_smt256(alp[key])
        row(P + key + "#0", PASS() if ok else ("FAIL-DERIVE", why), PASS(), "SPEC-05:201-202 SMT256", why)
    s = alp["sshsig_real_keygen"]
    parsed = EC.parse_sshsig_armor(s["armored_sig"])
    pre = EC.sshsig_preimage(bytes.fromhex(s["digest_hex"]))
    ok = (pre.hex() == s["preimage_hex"] and len(pre) == 103 and parsed["magic"] == b"SSHSIG" and parsed["namespace"] == b"seallink-v1"
          and parsed["hash_alg"] == b"sha512" and parsed["pubkey"].hex() == s["pubkey_hex"] and parsed["sig"].hex() == s["sig_hex"]
          and parsed["keytype"] == b"ssh-ed25519" and EC.ssh_ed25519_verify(s["pubkey_hex"], bytes.fromhex(s["digest_hex"]), s["sig_hex"]))
    row(P + "sshsig_real_keygen#0", PASS() if ok else ("FAIL-DERIVE", "sshsig"), PASS(), "SPEC-01:64 103-byte SSHSIG preimage + armor")
    p = 2 ** 255 - 19
    low = {0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
           39382357235489614581723060781553021112529911719440698176882885853963445705823, 2 ** 255 - 20}
    for i, h in enumerate(alp["x25519_low_order_rejects"]):
        raw = bytes.fromhex(h)
        u = int.from_bytes(raw, "little")
        bad = (raw[31] & 0x80) != 0 or u >= p or u in low
        row(P + "x25519_low_order_rejects#%d" % i, REF("WIRE_KEY") if bad else PASS(), REF("WIRE_KEY"), "SPEC-01:68 x25519 canonical/low-order")
    # ---- report
    out = os.path.join(HERE, "derive_wire_goldens.json")
    json.dump({"rows": ROWS, "two_subset_invariance_note_holds": inv}, open(out, "w"), indent=1)
    bad = [r for r in ROWS if not r["match"]]
    for r in ROWS:
        print("%-4s %-82s derived=%-30s expected=%-30s %s" % ("OK" if r["match"] else "DIFF", r["id"][:82], "/".join(r["derived"]),
                                                             "/".join(r["expected"]), (r["note"] or "")[:150]))
    print("\nwire suite: %d/%d rows reproduced from SPEC/registry text (2-of-3 invariance note holds: %s)" % (len(ROWS) - len(bad), len(ROWS), inv))
    for r in bad:
        print("  NOT REPRODUCED: %s derived %s expected %s basis=%s note=%s" % (r["id"], r["derived"], r["expected"], r["basis"], r["note"]))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
