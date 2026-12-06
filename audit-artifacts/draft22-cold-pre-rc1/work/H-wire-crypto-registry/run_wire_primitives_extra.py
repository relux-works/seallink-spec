#!/usr/bin/env python3
"""Clean-room derivation (slice H, task 2, extra): artifact_and_log_primitives sub-sections of
vectors/wire-jcs-and-hashes.json derivable from the formulas quoted in SPEC-02 §5.2, SPEC-05 §6/§7, SPEC-07 §3,
PROFILE-artifact-v1 §3.2 and registry/artifact-schemes.json + registry/opreturn-actions.json:
artifact_target_ids, fsverity_sha256_linux, loc_type_frames, log_entry_digests, log_id_golden,
log_id_with_predecessor, pii_disclosure_golden, rfc9162_checkpoints_tree, auxpow_expected_index_goldens.
Prints per-row PASS/FAIL against the vector; exit 0 always (harness)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import load_json, jcs_bytes, h_tag, sha256, write_json, LOGDIR

A = load_json("vectors/wire-jcs-and-hashes.json")["artifact_and_log_primitives"]
rows = []


def add(rid, ok, detail=""):
    rows.append((rid, ok, detail))


# artifact target ids: H_tag("seallink-artifact-id/1", JCS({"digest","scheme"})) excluding params
for x in A["artifact_target_ids"]:
    ai = x["artifact_identity"]
    t = h_tag("seallink-artifact-id/1", jcs_bytes({"digest": ai["digest"], "scheme": ai["scheme"]})).hex()
    add("artifact_target_ids#" + x["id"], t == x["target_id"])


# fsverity-sha256 (registry/artifact-schemes.json description + Linux fs-verity Merkle tree semantics)
def fsverity(data, bs=4096):
    if len(data) == 0:
        root = bytes(32)
    else:
        level = [hashlib.sha256(data[i:i + bs].ljust(bs, b"\0")).digest() for i in range(0, len(data), bs)]
        # Linux fs-verity: a file of exactly one block has no tree level; root = hash of the padded data block
        while len(level) > 1:
            blob = b"".join(level)
            blocks = [blob[i:i + bs].ljust(bs, b"\0") for i in range(0, len(blob), bs)]
            level = [hashlib.sha256(b).digest() for b in blocks]
        root = level[0]
    desc = bytes([1, 1, 12, 0]) + bytes(4) + len(data).to_bytes(8, "little") + root + bytes(256 - 16 - 32)
    assert len(desc) == 256
    return hashlib.sha256(desc).hexdigest()


def fs_data(x):
    if "data_hex" in x:
        return bytes.fromhex(x["data_hex"])
    if "data_segments" in x:
        return b"".join(bytes([s["byte"]]) * s["length"] for s in x["data_segments"])
    p = x["data_pattern"]
    return bytes([p["byte"]]) * p["length"]


for x in A["fsverity_sha256_linux"]:
    d = fs_data(x)
    add("fsverity_sha256_linux#" + x["id"], len(d) == x["data_len"] and fsverity(d) == x["digest"])

# loc_type frames (SPEC-02 §5.2)
for x in A["loc_type_frames"]:
    body = b"\x01" + bytes.fromhex(x["commitment"]) + bytes([x["loc_type_byte"]]) + bytes.fromhex(x["locator_hex"])
    spk = b"\x6a\x05SLNK" + bytes([int(x["action"], 16), len(body)]) + body
    add("loc_type_frames#" + x["id"], spk.hex() == x["script_pubkey_hex"])

# log entry digests (SPEC-05 §6: d_i = H_tag("seallink-log-entry/1", kind_byte || content_addr_32B))
L = A["log_entry_digests"]
ca = bytes.fromhex(L["input_content_addr"])
for k in sorted(k for k in L if k.startswith("entry_")):
    kb = int(k.split("_")[1], 16)
    add("log_entry_digests#" + k, h_tag("seallink-log-entry/1", bytes([kb]) + ca).hex() == L[k])


# log ids (SPEC-05 §6 item 1)
def log_id(x):
    o = {k: x[k] for k in ("genesis", "genesis_seal_outpoint", "issuer_name", "issuer_registration", "network", "role")}
    if "predecessor_log_id" in x:
        o["predecessor_log_id"] = x["predecessor_log_id"]
        o["predecessor_terminal_denials_root"] = x["predecessor_terminal_denials_root"]
    return h_tag("seallink-log-id/1", jcs_bytes(o)).hex()


add("log_id_golden#0", log_id(A["log_id_golden"]) == A["log_id_golden"]["log_id"])
add("log_id_with_predecessor#0", log_id(A["log_id_with_predecessor"]) == A["log_id_with_predecessor"]["log_id"])
# pii disclosure (SPEC-07 §3)
P = A["pii_disclosure_golden"]
f = h_tag("seallink-pii-disclosure/1", jcs_bytes({"fields": P["fields"], "holder": P["holder"], "recipient": P["recipient"],
                                                  "vault": P["vault"]})).hex()
add("pii_disclosure_golden#0", f == P["expected_fields_sha256"])
# rfc9162 checkpoints tree (SPEC-05 §6: C_i = H_tag(leaf, uint64_be(i+1) || state_id); M = H_tag(node, L||R))
R = A["rfc9162_checkpoints_tree"]


def leaf(i, sid):
    return h_tag("seallink-log-ckpt-leaf/1", (i + 1).to_bytes(8, "big") + bytes.fromhex(sid))


def M(l, r):
    return h_tag("seallink-log-ckpt-node/1", l + r)


def mth(ls):
    if not ls:
        return h_tag("seallink-log-ckpt-empty/1", b"")
    if len(ls) == 1:
        return ls[0]
    k = 1
    while k * 2 < len(ls):
        k *= 2
    return M(mth(ls[:k]), mth(ls[k:]))


leaves = [leaf(i, s) for i, s in enumerate(R["checkpoint_state_ids"])]
checks = {"empty_root": mth([]).hex() == R["empty_root"]}
for k in R:
    if k.startswith("mth_"):
        n = int(k.split("_")[1])
        checks[k] = mth(leaves[:n]).hex() == R[k]
add("rfc9162_checkpoints_tree#0", all(checks.values()), str(checks))
# auxpow expected index (PROFILE-artifact-v1 §3.2 item 3)
for x in A["auxpow_expected_index_goldens"]:
    r = x["nonce"] & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFF
    r = (r + x["chain_id"]) & 0xFFFFFFFF
    r = (r * 1103515245 + 12345) & 0xFFFFFFFF
    add("auxpow_expected_index_goldens#" + x["id"], r % x["merkle_size"] == x["expected_index"])
for rid, ok, det in rows:
    print(("PASS " if ok else "FAIL ") + "artifact_and_log_primitives." + rid + ((" " + det) if not ok else ""))
print(f"{sum(ok for _, ok, _ in rows)}/{len(rows)} derived rows match the vectors")
write_json(os.path.join(LOGDIR, "wire_primitives_extra.json"), [{"id": r, "ok": o, "detail": d} for r, o, d in rows])
