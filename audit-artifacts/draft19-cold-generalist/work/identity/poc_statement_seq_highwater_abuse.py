#!/usr/bin/env python3
"""
IDENTITY-04 — the per-scope statement `seq` high-water is shared by all signer classes, has no reset,
and is stateful-only:
  (a) the lowest-privilege own-host signer (unattended L1 device, `presence = "none"`, `ceiling = 1`) can burn a
      scope forever with one `seq = 2^53-1` statement — the owner's own `link.grant` statements for that scope
      are then refused `MANIFEST_ROLLBACK`, and revoking the device does not heal it;
  (b) a cold verifier (no journal) accepts a superseded statement that a stateful verifier refuses
      (cold-vs-stateful split; rotated transport keys stay acceptable to cold verifiers);
  (c) GUIDE-01's "overlapping grace validity during key rollover" cannot work for stateful verifiers;
  (d) GUIDE-01's "rotation without frequent OP_NAME_UPDATE ... in the provider's certs set" is impossible: every
      statement added to `sets.certs` changes the set head, the manifest hash and therefore the on-chain `m.h`.

Citations
---------
  * spec/SPEC-03-identity-and-custody.md:93 — `seq` scoped per `(issuer.name, issuer.registration,
    statement_kind, subject_scope_key)`; "rotating a key or updating a section strictly shares the same
    monotonic `seq` scope".
  * spec/SPEC-03-identity-and-custody.md:102 — lower `seq`, or equal `seq` with different content -> `MANIFEST_ROLLBACK`
    (only "When a `FencedJournal` is supplied").
  * spec/SPEC-03-identity-and-custody.md:113 — `profile-section`: `link.grant` OR `sets.devices` (local), `ceiling >= 1`.
  * spec/SPEC-03-identity-and-custody.md:204 — "Key compromise blast radius: Separating `auth`, `grant`, ... `device` ...".
  * guides/GUIDE-01-custody-and-signers.md:99 — transport-binding rotation "with overlapping grace validity during
    key rollover".
  * tools/seallink_verifier.py:11966-11974 (scope key has no signer class; no upper bound / reset on `seq`).
  * schemas/common.schema.json `PositiveUint53` (max 9007199254740991).

All statements below are built on published fixtures (`d14-b06-statement-profile-l1-exact-ceiling-admit`,
`d7-obj-statement-transport-binding-admit`) with their deterministic fixture keys.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

MAX53 = 9007199254740991


def _vr(r) -> tuple:
    return (r.verdict, r.refusal_code)


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    print("== (a) L1 unattended device burns a profile-section scope at an own host ==")
    inp = copy.deepcopy(cases["d14-b06-statement-profile-l1-exact-ceiling-admit"]["inputs"])
    d_l1 = sl.deterministic_privkey("d14-s2-dev-l1")
    alice_gr = sl.deterministic_privkey("matrix:alice-grant")
    sp = inp["statement"]["payload"]
    assert inp["statement"]["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(d_l1)], "fixture key drifted"
    ent = inp["device_proof"]["entry"]
    print(f"   device entry: ceiling={ent['ceiling']} presence={ent['presence']} label={ent['label']}; scope section_kind={sp['subject']['section_kind']}")
    cv = sv.ChainView(inp["chain"])
    j = sv.FencedJournal.from_dict({"journal_id": rm._h32("poc-seq-j1")}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
    poison = sl.sign_envelope({**sp, "seq": MAX53, "body_sha256": rm._h32("poc-attacker-body")}, [d_l1])
    r1 = _vr(v.verify_statement(poison, cv, device_proof=inp["device_proof"], owner_manifest=inp["owner_manifest"], journal=j))
    print(f"   1. device-signed profile-section seq=2^53-1 -> {r1}; journal high-water = {[h['seq'] for h in j.statement_heads.values()]}")
    owner2 = sl.sign_envelope({**sp, "seq": 2, "body_sha256": rm._h32("poc-owner-body")}, [alice_gr])
    owner_max = sl.sign_envelope({**sp, "seq": MAX53, "body_sha256": rm._h32("poc-owner-body")}, [alice_gr])
    r2 = _vr(v.verify_statement(owner2, cv, journal=j))
    r3 = _vr(v.verify_statement(owner_max, cv, journal=j))
    print(f"   2. owner link.grant-signed seq=2        -> {r2}")
    print(f"   3. owner link.grant-signed seq=2^53-1   -> {r3}  (no higher seq exists)")
    seal = ent["seal"]
    j.record_closure({"outpoint": {"txid": seal["txid"], "vout": seal["vout"]}, "subject_kind": "seal"}, "SEAL_SPENT",
                     observed_at=cv.now, observed_height=cv.tip_height, spend_txid=rm._h32("poc-revoke-tx"))
    r4 = _vr(v.verify_statement(poison, cv, device_proof=inp["device_proof"], owner_manifest=inp["owner_manifest"], journal=j))
    r5 = _vr(v.verify_statement(owner2, cv, journal=j))
    print(f"   4. after the device seal is revoked: device statement -> {r4}; owner seq=2 -> {r5}")
    r6 = _vr(v.verify_statement(owner2, cv))
    print(f"   5. fresh/cold verifier, owner seq=2 -> {r6}")
    ok &= (r1 == ("ADMIT", None) and r2 == ("REFUSE", "MANIFEST_ROLLBACK") and r3 == ("REFUSE", "MANIFEST_ROLLBACK")
           and r4 == ("REFUSE", "SEAL_SPENT") and r5 == ("REFUSE", "MANIFEST_ROLLBACK") and r6 == ("ADMIT", None))

    print("== (b)+(c) transport-binding rollover: stateful vs cold verifier ==")
    inp2 = copy.deepcopy(cases["d7-obj-statement-transport-binding-admit"]["inputs"])
    tp = inp2["statement"]["payload"]
    assert inp2["statement"]["signatures"]["policy"]["pks"] == [sl.xonly_pubkey(alice_gr)], "fixture key drifted"
    cv2 = sv.ChainView(inp2["chain"])
    old = sl.sign_envelope({**tp, "seq": 1}, [alice_gr])
    new = sl.sign_envelope({**tp, "seq": 2, "subject": {**tp["subject"], "key_hex": "ab" * 32}}, [alice_gr])
    print(f"   scope: {tp['subject']['transport']} @ {tp['subject']['endpoint']}; both statements valid in "
          f"[{tp['not_before']}, {tp['not_after']}), now={cv2.now}")
    j2 = sv.FencedJournal.from_dict({"journal_id": rm._h32("poc-seq-j2")}, default_chain_scope=(v.pinned_network, v.pinned_genesis))
    s_new = _vr(v.verify_statement(new, cv2, journal=j2))
    s_old = _vr(v.verify_statement(old, cv2, journal=j2))
    c_old = _vr(v.verify_statement(old, cv2))
    print(f"   stateful verifier: new key (seq 2) -> {s_new}; old key (seq 1, still inside its validity window) -> {s_old}")
    print(f"   cold verifier    : superseded old key (seq 1) -> {c_old}")
    ok &= s_new == ("ADMIT", None) and s_old == ("REFUSE", "MANIFEST_ROLLBACK") and c_old == ("ADMIT", None)

    print("== (d) GUIDE-01:99 'rotation without frequent OP_NAME_UPDATE ... in the provider's certs set' ==")
    head1, _ = rm.make_salted_cert_set("id/alice", [old])
    head2, _ = rm.make_salted_cert_set("id/alice", [old, new])
    h1, h2 = sl.content_addr(head1), sl.content_addr(head2)
    man1 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"certs": {"seq": 1, "sha256": h1}}, "type": "seallink-manifest/1"}
    man2 = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"certs": {"seq": 1, "sha256": h2}}, "type": "seallink-manifest/1"}
    print(f"   certs head with [seq1] = {h1[:16]}.. ; with [seq1, seq2] = {h2[:16]}.. ; manifest hash {sl.content_addr(man1)[:16]}.. -> "
          f"{sl.content_addr(man2)[:16]}.. (the on-chain m.h pin must change, i.e. one OP_NAME_UPDATE per added statement)")
    ok &= h1 != h2 and sl.content_addr(man1) != sl.content_addr(man2)

    if ok:
        print("CONFIRMED: one seq=2^53-1 statement from an L1 unattended device permanently blocks the owner's link.grant "
              "statements for that scope at a stateful verifier (not healed by revocation), while cold verifiers accept "
              "superseded statements that stateful verifiers refuse")
        return 0
    print("NOT REPRODUCED: reference behaviour changed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
