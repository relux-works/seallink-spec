#!/usr/bin/env python3
"""Spot-check that PASS/REFUSE rows of the direct suites are reproducible from SPEC text (pure Python, hashlib only).

Covers (cheap, hash-only): every embedded golden envelope {canonical_jcs, object, object_id, signing_digest?, content_addr}
in all 7 small vector files (SPEC-01 SL-WIRE-006/011), clause_commitment (SPEC-01 §4 commit), claim_obj_golden,
journal_commit_vectors (SPEC-06 §6 c(0)/c(n)), merkle_batch_0x02 (SPEC-02 §5.3), rfc9162_consistency_proofs
(SPEC-05 §6 'Verbatim RFC 9162 §2.1.4.2 edge semantics' — both the SPEC paraphrase read literally and RFC 9162 itself),
cast_to_bool_checks (consensus CastToBool), bip68_csv_golden (CScriptNum), x25519_low_order_rejects (SPEC-01:68).
Usage (repo root): PY spot_check_goldens.py
"""
import hashlib
import json
import sys


# ---- full RFC 8785 serializer for SealLink values (no floats, no null) ----------------------------
def js(s):
    o = ['"']
    for ch in s:
        c = ord(ch)
        if ch == '"':
            o.append('\\"')
        elif ch == "\\":
            o.append("\\\\")
        elif c < 0x20:
            o.append({8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}.get(c, "\\u%04x" % c))
        else:
            o.append(ch)
    o.append('"')
    return "".join(o)


def jcs(v):
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        raise ValueError("null")
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return js(v)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(js(k) + ":" + jcs(v[k]) for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise TypeError(type(v))


def sha(b):
    return hashlib.sha256(b).digest()


def htag(tag, msg):
    t = sha(tag.encode())
    return sha(t + t + msg)


def load(n):
    return json.load(open("vectors/" + n, encoding="utf-8"))


RES = []


def rec(name, ok, detail=""):
    RES.append((name, ok, detail))


def envelopes(o, path, acc):
    if isinstance(o, dict):
        if {"canonical_jcs", "object", "object_id", "content_addr"} <= set(o):
            acc.append((path, o))
        for k, v in o.items():
            envelopes(v, path + "." + k, acc)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            envelopes(v, path + "[%d]" % i, acc)


def check_envelopes():
    files = ["wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json",
             "trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
             "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json"]
    n = bad = 0
    fails = []
    for f in files:
        acc = []
        envelopes(load(f), f, acc)
        for path, e in acc:
            n += 1
            obj = e["object"]
            cj = jcs(obj)
            signed = "payload" in obj and ("signatures" in obj or "guardian_approvals" in obj)
            payload = obj["payload"] if signed else obj
            pb = jcs(payload).encode()
            ok = cj == e["canonical_jcs"]
            ok &= sha(pb).hex() == e["object_id"]
            ok &= sha(cj.encode()).hex() == e["content_addr"]
            if "signing_digest" in e:
                ok &= htag(payload["type"], pb).hex() == e["signing_digest"]
            if not ok:
                bad += 1
                fails.append(path)
    rec("embedded golden envelopes: JCS + object_id + signing_digest + content_addr (SPEC-01 SL-WIRE-006/011)", bad == 0,
        "%d/%d ok%s" % (n - bad, n, "" if not fails else " FAIL: %s" % fails[:5]))


def check_wire():
    d = load("wire-jcs-and-hashes.json")
    cc = d["clause_commitment"]
    cj = jcs(cc["clause_obj"]).encode()
    rec("clause_commitment#0 (SPEC-01:141 commit)", cj.hex() == cc["clause_jcs_hex"] and
        htag("seallink-clause/1", bytes.fromhex(cc["salt_hex"]) + cj).hex() == cc["commitment_hex"])
    co = d["claim_obj_golden"]
    rec("claim_obj_golden#0 (JCS + SHA256)", jcs(co["claim_obj"]) == co["canonical_jcs"] and sha(co["canonical_jcs"].encode()).hex() == co["object_id"])
    jv = d["journal_commit_vectors"]
    c = htag("seallink-journal-init/1", jcs({"genesis": jv["genesis"], "journal_id": jv["journal_id"], "network": jv["network"]}).encode())
    ok = c.hex() == jv["c0"]
    for st in jv["steps"]:
        c = htag("seallink-journal-step/1", c + jcs(st["entry"]).encode())
        ok &= c.hex() == st["c_after"]
    rec("journal_commit_vectors#init + steps (SPEC-06 §6 / RUNNERS §2.2)", ok)
    # x25519 (SPEC-01:68): bit-255 clear, u < p, not one of 5 low-order u
    p = 2 ** 255 - 19
    low = {0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
           39382357235489614581723060781553021112529911719440698176882885853963445705823, 2 ** 255 - 20}
    res = []
    for h in d["artifact_and_log_primitives"]["x25519_low_order_rejects"]:
        raw = bytes.fromhex(h)
        u = int.from_bytes(raw, "little")
        res.append((raw[31] & 0x80) != 0 or u >= p or u in low)
    rec("x25519_low_order_rejects (SPEC-01:68 -> all 9 refuse WIRE_KEY)", all(res), "%d/%d rejected" % (sum(res), len(res)))
    alp = d["artifact_and_log_primitives"]
    # SPEC-05:179 d_i = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B), kinds 0x01/0x02/0x03
    led = alp["log_entry_digests"]
    ca = bytes.fromhex(led["input_content_addr"])
    ok = all(htag("seallink-log-entry/1", bytes([int(k.split("_0x")[1], 16)]) + ca).hex() == v for k, v in led.items() if k.startswith("entry_"))
    rec("log_entry_digests#entry_0x01..03 (SPEC-05:179)", ok)
    # SPEC-05:153 log_id = H_tag("seallink-log-id/1", JCS({genesis, genesis_seal_outpoint, issuer_name, issuer_registration, network, role, [predecessor_*]}))
    for key in ("log_id_golden", "log_id_with_predecessor"):
        g = dict(alp[key])
        want = g.pop("log_id")
        rec("%s#0 (SPEC-05:153 compute_log_id)" % key, htag("seallink-log-id/1", jcs(g).encode()).hex() == want)
    # SPEC-05:234 / PROFILE-artifact:17 target_id = H_tag("seallink-artifact-id/1", JCS({digest, scheme})) excluding params
    ok = all(htag("seallink-artifact-id/1", jcs({"digest": it["artifact_identity"]["digest"], "scheme": it["artifact_identity"]["scheme"]}).encode()).hex()
             == it["target_id"] for it in alp["artifact_target_ids"])
    rec("artifact_target_ids[] (SPEC-05:234, params excluded)", ok, "%d items" % len(alp["artifact_target_ids"]))
    # SPEC-07:57-65 fields_sha256 = H_tag("seallink-pii-disclosure/1", JCS({fields, holder, recipient, vault}))
    pg = alp["pii_disclosure_golden"]
    rec("pii_disclosure_golden#0 (SPEC-07:57)", htag("seallink-pii-disclosure/1", jcs({k: pg[k] for k in ("fields", "holder", "recipient", "vault")}).encode()).hex()
        == pg["expected_fields_sha256"])
    # PROFILE-artifact-v1 §3.2 item 3 GetExpectedIndex LCG
    def gei(nonce, chain_id, msz):
        r = nonce & 0xffffffff
        r = (r * 1103515245 + 12345) & 0xffffffff
        r = (r + chain_id) & 0xffffffff
        r = (r * 1103515245 + 12345) & 0xffffffff
        return r % msz
    g = alp["auxpow_expected_index_goldens"]
    ok = [gei(it["nonce"], it["chain_id"], it["merkle_size"]) == it["expected_index"] for it in g]
    rec("auxpow_expected_index_goldens[] (PROFILE-artifact §3.2 LCG)", all(ok), "%d/%d" % (sum(ok), len(ok)))
    return d


def rfc9162_verify(m, n, first_root, second_root, proof, node, mode):
    """mode='rfc' = RFC 9162 §2.1.4.2; mode='spec_literal' = SPEC-05 paraphrase read literally
    ('initializing fr = sr = proof[0] if m is a power of two else first_root, folding remaining proof[i]')."""
    if m == 0 or m > n or len(proof) > 64:
        return False
    if m == n:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    pow2 = (m & (m - 1)) == 0
    if mode == "rfc":
        path = ([first_root] if pow2 else []) + list(proof)
        fr = sr = path[0]
        rest = path[1:]
    else:
        fr = sr = (proof[0] if pow2 else first_root)
        rest = list(proof[1:])
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for c in rest:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


def check_rfc9162(d):
    node = lambda L, R: htag("seallink-log-ckpt-node/1", L + R)  # noqa: E731
    for mode in ("rfc", "spec_literal"):
        good = []
        for it in d["rfc9162_consistency_proofs"]:
            got = rfc9162_verify(it["first"], it["second"], bytes.fromhex(it["first_root"]), bytes.fromhex(it["second_root"]),
                                 [bytes.fromhex(h) for h in it["hashes"]], node, mode)
            good.append((it["id"], got == it["expected_valid"], it["expected_valid"], got))
        nok = sum(1 for g in good if g[1])
        rec("rfc9162_consistency_proofs[] via %s (%d vectors)" % (mode, len(good)), nok == len(good),
            "%d/%d match expected_valid; mismatches=%s" % (nok, len(good), [(g[0], "exp", g[2], "got", g[3]) for g in good if not g[1]]))
    t = d["artifact_and_log_primitives"]["rfc9162_checkpoints_tree"]
    # SPEC-05:185 C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i+1) || checkpoint_state_id_32B); empty = H_tag("seallink-log-ckpt-empty/1", b"")
    leaves = [htag("seallink-log-ckpt-leaf/1", (i + 1).to_bytes(8, "big") + bytes.fromhex(h)) for i, h in enumerate(t["checkpoint_state_ids"])]

    def mth(ls):
        if len(ls) == 1:
            return ls[0]
        k = 1
        while k * 2 < len(ls):
            k *= 2
        return node(mth(ls[:k]), mth(ls[k:]))
    ok_mth = all(mth(leaves[:n]).hex() == t["mth_%d" % n] for n in (3, 4, 5))
    ok_empty = htag("seallink-log-ckpt-empty/1", b"").hex() == t["empty_root"]
    inc = t["inclusion_idx2_in_5"]
    # RFC 9162 §2.1.3.2 inclusion verification
    fn, sn, r = inc["leaf_index"], inc["tree_size"] - 1, leaves[inc["leaf_index"]]
    ok_inc = True
    for p in (bytes.fromhex(h) for h in inc["hashes"]):
        if sn == 0:
            ok_inc = False
            break
        if (fn & 1) or fn == sn:
            r = node(p, r)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    ok_inc = ok_inc and sn == 0 and r.hex() == t["mth_5"]
    ok_peaks = [mth(leaves[0:2]).hex(), leaves[2].hex()] == t["peaks_3"]
    rec("rfc9162_checkpoints_tree#0: MTH(3/4/5), empty_root, inclusion idx2-in-5, peaks_3 (SPEC-05:185)", ok_mth and ok_empty and ok_inc and ok_peaks,
        "mth=%s empty=%s inclusion=%s peaks=%s" % (ok_mth, ok_empty, ok_inc, ok_peaks))
    cp = t["consistency_3_in_5"]
    for mode in ("rfc", "spec_literal"):
        got = rfc9162_verify(cp["first"], cp["second"], bytes.fromhex(t["mth_3"]), bytes.fromhex(t["mth_5"]),
                             [bytes.fromhex(h) for h in cp["hashes"]], node, mode)
        rec("rfc9162_checkpoints_tree.consistency_3_in_5 (mth_3 -> mth_5) via %s" % mode, got, "verified=%s" % got)


def check_ledger():
    d = load("ledger-scripts-and-opreturn.json")
    mb = d["merkle_batch_0x02"]
    ds = sorted(set(bytes.fromhex(x) for x in mb["unsorted_input_digests"]))
    lvl = [htag("seallink-merkle-leaf/1", x) for x in ds]
    while len(lvl) > 1:
        nxt = [htag("seallink-merkle-node/1", lvl[i] + lvl[i + 1]) for i in range(0, len(lvl) - 1, 2)]
        if len(lvl) % 2:
            nxt.append(lvl[-1])
        lvl = nxt
    ok_root = lvl[0].hex() == mb["merkle_root"] and [x.hex() for x in ds] == mb["sorted_digests"] and mb["merkle_root"] in mb["opreturn_hex"]

    def verify(pr):
        cur = htag("seallink-merkle-leaf/1", bytes.fromhex(pr["leaf_digest"]))
        for st in pr["steps"]:
            h = bytes.fromhex(st["hash"])
            cur = htag("seallink-merkle-node/1", h + cur) if st["side"] == "L" else htag("seallink-merkle-node/1", cur + h)
        return cur.hex() == pr["root"] and pr["root"] == mb["merkle_root"]
    proofs_ok = all(verify(p) for p in mb["proofs"])
    neg_rejected = not verify(mb["negative_tampered_proof"])
    rec("merkle_batch_0x02 root/proof-0..4/negative (SPEC-02 §5.3)", ok_root and proofs_ok and neg_rejected,
        "root=%s proofs=%s negative_rejected=%s" % (ok_root, proofs_ok, neg_rejected))

    def cast_to_bool(b):
        for i, x in enumerate(b):
            if x != 0:
                return not (i == len(b) - 1 and x == 0x80)
        return False
    ctb = [cast_to_bool(bytes.fromhex(it["item_hex"])) == it["expected_bool"] for it in d["cast_to_bool_checks"]]
    rec("cast_to_bool_checks (consensus CastToBool)", all(ctb), "%d/%d" % (sum(ctb), len(ctb)))

    def scriptnum(n):
        out = bytearray()
        while n:
            out.append(n & 0xFF)
            n >>= 8
        if out and out[-1] & 0x80:
            out.append(0)
        return bytes(out)
    def push_d(n):  # SPEC-02:86: 1..16 -> OP_1..OP_16 (0x51..0x60); D >= 17 -> minimal LE signed push (len || bytes)
        if 1 <= n <= 16:
            return bytes([0x50 + n])
        b = scriptnum(n)
        return bytes([len(b)]) + b
    csv = [push_d(it["delay_blocks"]).hex() == it["script_int_hex"] and it["script_int_hex"] in it["witness_script_hex"]
           for it in d["bip68_csv_golden"]]
    rec("bip68_csv_golden CScriptNum push (SPEC-02:86) and presence in witnessScript", all(csv), "%d/%d" % (sum(csv), len(csv)))


def main():
    check_envelopes()
    d = check_wire()
    check_rfc9162(d)
    check_ledger()
    for name, ok, det in RES:
        print("%-6s %s %s" % ("OK" if ok else "FAIL", name, ("-- " + det) if det else ""))


if __name__ == "__main__":
    main()
