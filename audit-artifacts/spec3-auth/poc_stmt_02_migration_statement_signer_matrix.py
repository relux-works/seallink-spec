#!/usr/bin/env python3
"""
PoC STMT-02 (MEDIUM) — The normative `statement_kind` signer matrix (SPEC-03 §3.1) is not what the
verifier enforces for the two privileged migration kinds; the same signed statement gets OPPOSITE
verdicts depending on which reference entry point looks at it.

Normative text (spec/SPEC-03-identity-and-custody.md:103-104, "statement_kind normative signer,
ceiling, presence & foreign-verifier matrix"):
    | "migration-accept" | `link.grant` (`bip340` `SignatureSet`) ONLY — NEVER device key | ...
    | "migration-fence"  | Outgoing source `service.receipt_key` (`bip340` `SignatureSet`) ONLY | ...
  SPEC-07 §2 step 4(d) only says "dest_executor-signed"; registry/key-roles.json gives the hot
  `receipt` role `seallink-statement/1` without restricting the kind.

Verifier (tools/seallink_verifier.py):
  * `verify_statement` (l.8530-8638) has no per-kind signer rule: with `expected_policy=None` EVERY
    non-device statement is checked against the issuer's `link.grant`; the service receipt key is
    only reachable through the caller-supplied `expected_policy`.
      -> standalone (`statement` runner, RUNNERS.md §4.2): `migration-fence` signed by `link.grant`
         is ADMITTED, the spec-conformant receipt-key-signed one is REFUSED `WIRE_SIGNATURE`.
  * `verify_migration` proof (d) (l.11402-11404):
        d_rkey = d_man["service"]["receipt_key"]
        self.verify_statement(d_stmt, chain, expected_policy={"m": 1, "pks": [d_rkey]} if d_rkey else None)
      -> `migration-accept` MUST be signed by the destination's hot `service.receipt_key`; the
         `link.grant`-signed statement that SPEC-03 prescribes is REFUSED
         `SERVICE_MIGRATION_INVALID`, and the receipt-key-signed one that SPEC-03 forbids
         ("link.grant ONLY") activates the migration.
    (vectors: `d7-obj-migration-4step-cutover-admit` signs `migration-accept` with the receipt key.)

Why it matters: `migration-accept` is the destination's consent to take over a holder's service
state; SPEC-03 reserves it for the isolated `grant` role (custody tier
`isolated_signer_with_presence`), the reference lets the `hot_service` receipt key do it — and an
independent implementation following the SPEC-03 table cannot interoperate (opposite accept/refuse
on identical bytes).

Controls
  * POSITIVE: the reference 4-step cut-over (receipt-key fence + receipt-key accept) admits.
  * NEGATIVE: an accept statement signed by an unrelated key is refused; a `migration-fence` signed
    by `link.grant` is refused inside `verify_migration`.

Exit status: 0 iff both contradictions reproduce (accept: spec signer refused / forbidden signer
admitted; fence: forbidden signer admitted / spec signer refused standalone).
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _h(label: str) -> str:
    return rm._h32("stmt02:" + label)


def _kp(label: str) -> dict[str, Any]:
    return rm._kp("stmt02:" + label)


def main() -> int:
    fx = rm._base_invocation_fixture()
    chain = fx["chain"]
    now = chain["now"]
    k = fx["_keys"]

    # destination service id/mail-host-b: on-chain link.grant + manifest service.receipt_key
    dest_own, dest_rcpt, dest_grant = _kp("dest-own"), _kp("dest-receipt"), _kp("dest-grant")
    dest_opol = {"kind": "key", "pk": dest_own["comp"]}
    dest_reg = {"txid": _h("dest-reg"), "vout": 0}
    dest_pin = {"name": "id/mail-host-b", "owner_policy": dest_opol, "registration": dest_reg}
    dest_man = {
        "network": "main", "owner": "id/mail-host-b", "seq": 1,
        "service": {"actions": ["mail/read", "mail/send"], "endpoint": "https://mail-b.example.org", "receipt_key": dest_rcpt["xonly"], "service_type": "mail"},
        "type": "seallink-manifest/1",
    }
    dmh = sl.content_addr(dest_man)
    manifests = dict(fx["bundle"]["manifests"])
    manifests[dmh] = dest_man
    chain["manifests"][dmh] = dest_man
    chain["names"]["id/mail-host-b"] = sv.make_name_history(
        "id/mail-host-b", dest_reg, dest_opol, {"link": {"grant": dest_grant["xonly"]}, "m": {"h": dmh, "s": 1}},
        first_height=748000, update_height=749000,
    )
    # source service id/mail-host-a: keep its manifest (receipt key = host_rcpt) and add link.grant
    src_grant = _kp("src-grant")
    src_pin = {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]}
    src_val = json.loads(sl.parse_name_output(bytes.fromhex(chain["names"]["id/mail-host-a"]["updates"][-1]["output_script_hex"]))["value"])
    src_val["link"] = {"grant": src_grant["xonly"]}
    chain["names"]["id/mail-host-a"] = sv.make_name_history("id/mail-host-a", fx["_host_reg"], fx["_host_owner_pol"], src_val, first_height=748000, update_height=749000)
    # holder id/alice pins the destination provider
    holder = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    al_man = {"network": "main", "owner": "id/alice", "providers": [{"label": "work", "provider": dest_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    amh = sl.content_addr(al_man)
    manifests[amh] = al_man
    chain["manifests"][amh] = al_man
    chain["names"]["id/alice"] = sv.make_name_history(
        "id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": k["alice_gr"]["xonly"]}, "m": {"h": amh, "s": 2}},
    )

    mig_id = _h("migration-id")
    inv = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/2026/msg1.eml", "sha256": _h("eml1"), "size_bytes": "512"}],
           "migration_id": mig_id, "service_type": "mail"}
    inv_sha = sl.sha256(sl.jcs_encode(inv)).hex()
    mig_p = {
        "dest_executor": dest_pin, "genesis": GEN, "holder": holder, "inventory_sha256": inv_sha, "issued_at": now,
        "journal_commitment": _h("jc"), "journal_pos": 42, "migration_id": mig_id, "network": "main", "outstanding_exposure": [],
        "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1",
    }
    mig = sl.sign_envelope(mig_p, [k["host_rcpt"]["sk"]])
    holder_assent = sl.sign_envelope({
        "expires_at": now + 3600, "genesis": GEN, "issued_at": now - 10, "network": "main", "nonce": _h("ha"),
        "party_id": "holder", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mig_p),
        "target_type": "seallink-migration/1", "type": "seallink-assent/1",
    }, [k["alice_gr"]["sk"]])
    accept_p = {
        "genesis": GEN, "issuer": dest_pin, "network": "main", "not_after": now + 3600, "not_before": now - 10, "seq": 1,
        "statement_kind": "migration-accept",
        "subject": {"holder": holder, "inventory_sha256": inv_sha, "migration_id": mig_id, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }
    fence_p = {
        "genesis": GEN, "issuer": src_pin, "network": "main", "not_after": now + 3600, "not_before": now - 10, "seq": 1,
        "statement_kind": "migration-fence",
        "subject": {"dest_executor": dest_pin, "holder": holder, "inventory_sha256": inv_sha, "migration_id": mig_id,
                    "predecessor_grant_seals": [], "source_journal_commitment": _h("jc"), "source_journal_pos": 42},
        "type": "seallink-statement/1",
    }
    accept_by_receipt = sl.sign_envelope(accept_p, [dest_rcpt["sk"]])
    accept_by_grant = sl.sign_envelope(accept_p, [dest_grant["sk"]])
    accept_by_stranger = sl.sign_envelope(accept_p, [_kp("stranger")["sk"]])
    fence_by_receipt = sl.sign_envelope(fence_p, [k["host_rcpt"]["sk"]])
    fence_by_grant = sl.sign_envelope(fence_p, [src_grant["sk"]])

    def verifier() -> sv.Tier1Verifier:
        return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
                                require_jsonschema=True, enabled_modules=["core", "service-migration"])

    def migrate(accept: dict[str, Any], fence: dict[str, Any], tag: str) -> str:
        eb = {"fencing_statement": fence, "inventory": inv, "source_journal_commitment": _h("jc"), "source_journal_pos": 42}
        res = verifier().verify_migration(
            mig, eb, sv.FencedJournal.from_dict({"journal_id": _h("j-" + tag)}), sv.ChainView(copy.deepcopy(chain)), manifests,
            holder_assent=holder_assent, dest_accept_stmt=accept, local_executor_pin=dest_pin, mode="activate",
        )
        return res.refusal_code or res.verdict

    def statement(env: dict[str, Any]) -> str:
        res = verifier().verify_statement(env, sv.ChainView(copy.deepcopy(chain)))
        return res.refusal_code or res.verdict

    pos = migrate(accept_by_receipt, fence_by_receipt, "pos")
    acc_grant = migrate(accept_by_grant, fence_by_receipt, "acc-grant")
    neg_stranger = migrate(accept_by_stranger, fence_by_receipt, "acc-stranger")
    neg_fence_grant = migrate(accept_by_receipt, fence_by_grant, "fence-grant")
    st_fence_grant = statement(fence_by_grant)
    st_fence_receipt = statement(fence_by_receipt)
    st_accept_grant = statement(accept_by_grant)
    st_accept_receipt = statement(accept_by_receipt)

    print("--- verify_migration (SPEC-07 §2 activate) ---")
    print(f"POSITIVE  accept signed by dest service.receipt_key : {pos:<26} (SPEC-03 table: REFUSE, 'link.grant ONLY')")
    print(f"CONTRA    accept signed by dest link.grant          : {acc_grant:<26} (SPEC-03 table: ADMIT)")
    print(f"NEGATIVE  accept signed by unrelated key            : {neg_stranger:<26} (REFUSE)")
    print(f"NEGATIVE  fence  signed by source link.grant        : {neg_fence_grant:<26} (REFUSE)")
    print("--- verify_statement standalone (`statement` runner, no expected_policy) ---")
    print(f"CONTRA    migration-fence  signed by link.grant     : {st_fence_grant:<26} (SPEC-03 table: REFUSE, 'service.receipt_key ONLY')")
    print(f"CONTRA    migration-fence  signed by receipt_key    : {st_fence_receipt:<26} (SPEC-03 table: ADMIT)")
    print(f"          migration-accept signed by link.grant     : {st_accept_grant:<26} (opposite of verify_migration above)")
    print(f"          migration-accept signed by receipt_key    : {st_accept_receipt:<26} (opposite of verify_migration above)")

    ok = (
        pos == "ADMIT" and acc_grant == "SERVICE_MIGRATION_INVALID"
        and neg_stranger == "SERVICE_MIGRATION_INVALID" and neg_fence_grant == "SERVICE_MIGRATION_INVALID"
        and st_fence_grant == "ADMIT" and st_fence_receipt == "WIRE_SIGNATURE"
        and st_accept_grant == "ADMIT" and st_accept_receipt == "WIRE_SIGNATURE"
    )
    print("RESULT:", "CONTRADICTION REPRODUCED — signer matrix for migration-accept / migration-fence not enforced as specified" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
