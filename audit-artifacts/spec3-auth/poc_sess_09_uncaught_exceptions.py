#!/usr/bin/env python3
"""
SESS-09 (LOW) - optional-module entry points raise instead of refusing. Part 1: `verify_migration` raises an uncaught `ValueError` (no VerifierResult, no refusal
code) for a schema-valid export bundle whose inventory strings contain a C0/C1 control character.

Spec: SPEC-07 §2.2 step 1/4 - a malformed or non-matching inventory must fail closed with
`SERVICE_MIGRATION_INVALID`; CONFORMANCE.md §2.1/§2.2 - deterministic refusal, fail-closed handling.

Code (tools/seallink_verifier.py, verify_migration, proof a3):
    inv_ok = (isinstance(inv_obj, dict) and inv_err is None and not has_forbidden_item and ...
              and sl.sha256(sl.jcs_encode(inv_dict)).hex() == mp["inventory_sha256"])
`MigrationInventory.items[].path` / `.media_type` (schemas/invocation.schema.json) only forbid ".."
segments and LF, so e.g. "mail/a\\u0001b.eml" is schema-valid. `sl.jcs_encode` (restricted JCS)
raises `ValueError("WIRE_STRING")` for any code point < 0x20 or 0x7F..0x9F, and nothing catches it.
The export bundle is an untyped carrier (not a wire object), so it never passes `jcs_validate`
first. Any party able to replay a genuine source-signed `seallink-migration/1` can make the
destination's verifier throw instead of returning a refusal (stage AND activate).

Controls: benign path -> ADMIT; benign-but-different path (hash mismatch) -> SERVICE_MIGRATION_INVALID.
Attack  : path / media_type with U+0001 or U+0085 -> uncaught exception.

Part 2 (same class, verify_federation_disclosure): `peer_ctx` is never shape-checked, so a presented
`peer_ctx.manifests` that is not an object, or an unhashable `route_hops[0].role`, raises
AttributeError / TypeError instead of FEDERATION_POLICY_DENIED (spec SPEC-07 §3: fail closed).

Exit 0 iff the uncaught exceptions reproduce.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32


def main() -> int:
    fx = brm._base_invocation_fixture()
    K = fx["_keys"]
    d_pin = {"name": "id/mail-host-b", "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-09-dest-owner")["comp"]},
             "registration": {"txid": H("poc-sess-09-dest-reg"), "vout": 0}}
    mid = H("poc-sess-09-migration-id")
    good_item = {"media_type": "message/rfc822", "path": "mail/a-b.eml", "sha256": H("poc-sess-09-blob"), "size_bytes": "512"}
    inv = {"holder_name": "id/alice", "items": [good_item], "migration_id": mid, "service_type": "mail"}
    jc = H("poc-sess-09-jc")
    m_p = {
        "dest_executor": d_pin, "genesis": brm.GENESIS_MAIN,
        "holder": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]},
        "inventory_sha256": sl.sha256(sl.jcs_encode(inv)).hex(), "issued_at": fx["chain"]["now"], "journal_commitment": jc, "journal_pos": 1,
        "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
        "source_executor": {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]},
        "type": "seallink-migration/1",
    }
    genuine_env = sl.sign_envelope(m_p, [K["host_rcpt"]["sk"]])  # genuine source-signed migration (replayable by anyone)

    def run(item_over: dict, mode: str) -> str:
        bundle_inv = copy.deepcopy(inv)
        bundle_inv["items"][0].update(item_over)
        eb = {"inventory": bundle_inv, "source_journal_commitment": jc, "source_journal_pos": 1}
        schema_err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/MigrationExportBundle", eb)
        v = sv.Tier1Verifier(enabled_modules=["core", "service-migration"])
        j = sv.FencedJournal.from_dict({"journal_id": H("poc-sess-09-journal")})
        try:
            r = v.verify_migration(genuine_env, eb, j, sv.ChainView(copy.deepcopy(fx["chain"])), fx["bundle"]["manifests"],
                                   local_executor_pin=d_pin, mode=mode)
            out = f"{r.verdict} {r.refusal_code}"
        except Exception as exc:  # noqa: BLE001 - the point of the PoC
            out = f"UNCAUGHT {type(exc).__name__}({exc})"
        return f"{out}   [closed-schema verdict on bundle: {'valid' if schema_err is None else schema_err}]"

    pos = run({}, "stage")
    neg = run({"path": "mail/other.eml"}, "stage")
    print(f"[positive control] path 'mail/a-b.eml' (stage)                 : {pos}")
    print(f"[negative control] path 'mail/other.eml' (hash mismatch, stage): {neg}")
    attacks = [
        ("path 'mail/a\\u0001b.eml' (stage)", {"path": "mail/a\u0001b.eml"}, "stage"),
        ("path 'mail/a\\u0085b.eml' (activate)", {"path": "mail/a\u0085b.eml"}, "activate"),
        ("media_type 'text/plain\\u0001' (stage)", {"media_type": "text/plain\u0001"}, "stage"),
    ]
    crashed = 0
    for label, over, mode in attacks:
        res = run(over, mode)
        crashed += res.startswith("UNCAUGHT")
        print(f"[ATTACK] {label:40}: {res}")
    print("         spec-expected: REFUSE SERVICE_MIGRATION_INVALID (deterministic fail-closed refusal)")

    # ---------------------------------------------------------------- part 2: federation peer_ctx shapes
    fb = brm._base_invocation_fixture()
    gp = copy.deepcopy(fb["bundle"]["grants"][0]["payload"])
    gp["capabilities"][0]["quotas"] = [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]
    gp["recipient"] = {"mode": "name", "name": "id/peer-b", "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-09-peer")["comp"]},
                       "registration": {"txid": H("poc-sess-09-peer-reg"), "vout": 0}}
    brm._reanchor_grant(fb, gp)
    itx = fb["invocation"]["payload"]["proof_path"][0]["issuance_txid"]

    def fed(ctx: dict) -> str:
        vf = sv.Tier1Verifier(enabled_modules=["core", "federated-screening"])
        try:
            r = vf.verify_federation_disclosure(
                {"trusted_peers": ["id/peer-b"]}, {"issuance_txid": itx, **ctx}, fb["bundle"]["grants"][0],
                chain=sv.ChainView(copy.deepcopy(fb["chain"])), journal=sv.FencedJournal.from_dict({"journal_id": H("poc-sess-09-fed")}))
            return f"{r.verdict} {r.refusal_code}"
        except Exception as exc:  # noqa: BLE001
            return f"UNCAUGHT {type(exc).__name__}({exc})"

    f_pos = fed({"phase": "screening", "peer_id": "id/peer-b"})
    f_neg = fed({"phase": "screening", "peer_id": "id/somebody-else"})
    print(f"[positive control] federation screening, peer_id 'id/peer-b'    : {f_pos}")
    print(f"[negative control] federation screening, untrusted peer_id      : {f_neg}")
    pii = {"phase": "pii_disclosure", "fields_sha256": H("poc-sess-09-fields"), "approval_command": {"payload": {}}}
    fed_attacks = [
        ("pii, route_hops[0].role = ['relay']", {**pii, "route_hops": [{"actor": "id/peer-b", "role": ["relay"]}]}),
        ("pii, manifests = ['x'] (not an object)", {**pii, "route_hops": [{"actor": "id/peer-b", "role": "counterparty"}], "manifests": ["x"]}),
    ]
    f_crashed = 0
    for label, ctx in fed_attacks:
        res = fed(ctx)
        f_crashed += res.startswith("UNCAUGHT")
        print(f"[ATTACK] {label:40}: {res}")
    print("         spec-expected: REFUSE FEDERATION_POLICY_DENIED (fail closed)")

    if not (pos.startswith("ADMIT") and neg.startswith("REFUSE SERVICE_MIGRATION_INVALID")
            and f_pos.startswith("ADMIT") and f_neg.startswith("REFUSE FEDERATION_POLICY_DENIED")):
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    if crashed == len(attacks) and f_crashed == len(fed_attacks):
        print("RESULT: REPRODUCED - verify_migration / verify_federation_disclosure raised instead of returning a refusal")
        return 0
    print("RESULT: not (fully) reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
