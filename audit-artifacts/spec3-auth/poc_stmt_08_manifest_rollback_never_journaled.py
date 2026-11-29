#!/usr/bin/env python3
"""
PoC STMT-08 (LOW) — `SL-IDEN-008` manifest / per-set monotonicity is never armed by the entry points
that consume manifests. `verify_owner_command`, `verify_auth_challenge`, `verify_auth_upgrade`,
`verify_statement` and `verify_set_entry` (default) call `resolve_manifest(..., record_head=False)`,
so the `FencedJournal` never learns the observed `(seq, manifest_sha256, anchoring_txid)` and
`MANIFEST_ROLLBACK` can only fire if the integrator separately calls `resolve_manifest(record_head=True)`
(as only the `multi_step_journal` test step does).

Normative text
  * SPEC-03 §3.2 `SL-IDEN-008` (spec/SPEC-03-identity-and-custody.md:134-136): "Verifiers journal
    `(seq, manifest_sha256, anchoring_txid)` for the manifest and `(seq, sha256)` plus removal marks
    for each set, keyed by `(name, registration)`: On confirmed updates while `anchoring_txid` remains
    on the active chain: `manifest.seq` MUST strictly increase (`new > old`), and every retained set's
    `seq` MUST NOT decrease ...".
  * SPEC-03 §3.1 (:83): every set-entry proof is verified via "`resolve_name` -> `resolve_manifest`
    enforcing `SL-IDEN-008`"; §5 item 2: "verifies `manifest/1` (`SL-IDEN-008`)"; §7: "No silent
    downgrade of manifest".

Verifier (tools/seallink_verifier.py): `resolve_manifest` l.2931 `if record_head and journal is not None:`
— `record_head` defaults to False (l.2879) and is passed as True nowhere in the verifier
(`verify_set_entry(record_manifest_head=False)` l.2784; l.3057, l.3207, l.3317, l.8593 use the default).

Scenario (same journal throughout, the seq-2 anchoring tx stays on the active chain)
  1. Manifest seq 2 pins `sets.devices` seq 2 = {NEW device}; an owner command by NEW admits.
  2. A later confirmed name update re-pins the OLDER manifest seq 1 (`sets.devices` seq 1 = {OLD
     device, removed in seq 2 without spending its seal}). An owner command by OLD is ADMITTED;
     spec: `MANIFEST_ROLLBACK`.
Control: after one explicit `resolve_manifest(record_head=True)` at step 1, step 2 refuses
`MANIFEST_ROLLBACK` — i.e. the check exists but nothing in the normal flows arms it.

Exit status: 0 iff step 2 is admitted with an empty `journal.manifest_heads` and the control refuses.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN
EXECUTOR = "id/station-a"


def _h(label: str) -> str:
    return rm._h32("stmt08:" + label)


def main() -> int:
    fx = rm._base_invocation_fixture()
    now = fx["chain"]["now"]
    seal_pol = {"kind": "key", "pk": rm._kp("stmt08:seal")["comp"]}
    seal_tx = _h("seal-tx")
    fx["chain"]["txs"][seal_tx] = {"confirmed_height": 749900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(seal_pol)}}}
    seal = {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}
    k_old, k_new = rm._kp("stmt08:old-device"), rm._kp("stmt08:new-device")

    def dev_set(key: dict[str, Any], label: str, seq: int) -> tuple[dict[str, Any], dict[str, Any]]:
        head, proofs = rm.make_salted_device_set(
            "id/alice", [{"alg": "bip340", "ceiling": 2, "key": key["xonly"], "label": label, "presence": True, "seal": seal}],
            seq=seq, salt_prefix=f"stmt08-{label}",
        )
        return head, proofs[0]

    head1, proof_old = dev_set(k_old, "old", 1)
    head2, proof_new = dev_set(k_new, "new", 2)

    def manifest(seq: int, head: dict[str, Any]) -> dict[str, Any]:
        return {"network": "main", "owner": "id/alice", "seq": seq,
                "sets": {"devices": {"seq": head["seq"], "sha256": sl.content_addr(head)}}, "type": "seallink-manifest/1"}

    m1, m2 = manifest(1, head1), manifest(2, head2)
    h1, h2 = sl.content_addr(m1), sl.content_addr(m2)
    link = {"grant": fx["_keys"]["alice_gr"]["xonly"]}

    def chain_with(pins: list[tuple[str, int]]) -> dict[str, Any]:
        ch = copy.deepcopy(fx["chain"])
        ch["names"]["id/alice"] = sv.make_name_history(
            "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": link, "m": {"h": pins[0][0], "s": pins[0][1]}},
            first_height=748000, update_height=749001,
            extra_updates=[{"confirmed_height": 749002 + i, "txid": _h(f"name-update-{i}"), "value": {"link": link, "m": {"h": hh, "s": ss}}}
                           for i, (hh, ss) in enumerate(pins[1:])],
        )
        ch["manifests"] = {h1: m1, h2: m2}
        return ch

    chain_seq2 = chain_with([(h1, 1), (h2, 2)])               # tip pins manifest seq 2
    chain_rolled = chain_with([(h1, 1), (h2, 2), (h1, 1)])     # later update re-pins manifest seq 1

    def command(sk: bytes, nonce: str) -> dict[str, Any]:
        return sl.sign_envelope({
            "arguments": {"scope": "all"}, "command": "keyholder-halt", "exp": now + 300, "genesis": GEN, "iat": now, "level": 2,
            "network": "main", "nonce": _h(nonce), "owner": "id/alice", "target_executor": EXECUTOR, "type": "seallink-owner-command/1",
        }, [sk])

    def verifier() -> sv.Tier1Verifier:
        return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)

    def run(cmd: dict[str, Any], proof: dict[str, Any], chain: dict[str, Any], journal: sv.FencedJournal) -> str:
        res = verifier().verify_owner_command(cmd, proof, False, sv.ChainView(copy.deepcopy(chain)), journal=journal, expected_target_executor=EXECUTOR)
        return res.refusal_code or res.verdict

    # ---- normal flow: one journal, two owner commands
    journal = sv.FencedJournal.from_dict({"journal_id": _h("journal")})
    step1 = run(command(k_new["sk"], "c1"), proof_new, chain_seq2, journal)
    heads_after_step1 = len(journal.manifest_heads)
    step2 = run(command(k_old["sk"], "c2"), proof_old, chain_rolled, journal)

    # ---- control: arm the journal explicitly once, then the same step 2
    journal_c = sv.FencedJournal.from_dict({"journal_id": _h("journal-control")})
    v = verifier()
    cv = sv.ChainView(copy.deepcopy(chain_seq2))
    nrec, nerr = v.resolve_name("id/alice", cv)
    assert nerr is None and nrec is not None
    _, rec_err = v.resolve_manifest("id/alice", nrec, {}, cv, journal_c, record_head=True)
    control = run(command(k_old["sk"], "c3"), proof_old, chain_rolled, journal_c)

    print(f"step 1  NEW device under manifest seq 2                     : {step1}   journal.manifest_heads entries = {heads_after_step1}")
    print(f"step 2  OLD device after re-pin of manifest seq 1 (rollback) : {step2}   (spec: MANIFEST_ROLLBACK)")
    print(f"CONTROL explicit resolve_manifest(record_head=True) first    : record_err={rec_err}  then step 2 -> {control}")

    ok = step1 == "ADMIT" and heads_after_step1 == 0 and step2 == "ADMIT" and rec_err is None and control == "MANIFEST_ROLLBACK"
    print("RESULT:", "REPRODUCED — manifest rollback is not detected by the manifest-consuming entry points" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
