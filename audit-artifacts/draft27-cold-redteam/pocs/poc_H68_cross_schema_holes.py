#!/usr/bin/env python3
"""
PoC for H-68 (Class I — Confirmed Spec/Schema + Impl Exploit, MEDIUM):
Cross-schema pattern, range, broken citation, and constraint holes across 5 schema families:
  1. `MigrationExportBundle.predecessor_seal_spend_hints` (`schemas/invocation.schema.json`):
     - Accepts trailing LF (`"<64hex>:0\n"`) in Python Draft 2020-12 jsonschema (cross-language
       divergence vs ECMA-262 / Go RE2 / Rust regex!) due to missing `"not": {"pattern": "\n"}`.
     - Accepts `vout = 4294967296` and `vout = 9999999999` exceeding `uint32` max `4294967295`.
     - `SPEC-01 §7` Step 9b.4 L246 cites non-existent `schemas/migration.schema.json#/$defs/MigrationExportBundle`.
  2. `JournalEntry(log-head)` (`schemas/invocation.schema.json`) & `LogHeadSeed` (`schemas/runner-contract.schema.json`):
     - Both schema AND `FencedJournal.append("log-head", ...)` admit `next_log_outpoint.vout = 0`
       (always OP_RETURN!), `handover_next_outpoint.vout = 0`, and `handover_next_outpoint.vout = 999999`
       (contradicting `LogCheckpoint.{next_log_vout, handover_next_vout}: {"const": 1}` & SPEC-05 §6(2)).
     - `LogHeadSeed` admits `confirmed_height = 0` (vs `JournalEntry(log-head)` `PositiveUint53`).
  3. `schemas/manifest.schema.json` & `GatekeeperPolicy.release_floor` (`schemas/profile-artifact.schema.json`):
     - `manifest.schema.json` AND `Tier1Verifier.verify_wire_bytes` admit `release.allowed_product_prefixes = ["../", "a/../b/"]`.
     - `GatekeeperPolicy.release_floor` admits single-segment keys (`{"onlyoneseg": 1}`) that can never
       match `ReleaseRecord.product_id` (`>= 2` segments).
  4. `OwnerCommand(keyholder-halt)` (`schemas/invocation.schema.json` + `Tier1Verifier.verify_wire_bytes`):
     - Admits `scope = "run"` / `scope = "device"` without `target_id`, and `scope = "all"` WITH `target_id`.
  5. `SshArmoredSig` (`conformance/schemas/independent-verification.schema.json`):
     - Accepts trailing double-LF `\n\n` in Python `jsonschema` while ECMA-262 / Go RE2 / Rust reject `\n\n`.

Every sub-check includes an explicit negative control verified under strict Draft 2020-12 jsonschema.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be available"

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
ROOT = Path(__file__).resolve().parents[3]


def _build_full_registry() -> tuple[Registry, dict[str, str]]:
    resources = []
    id_by_name: dict[str, str] = {}
    for folder in (ROOT / "schemas", ROOT / "conformance" / "schemas"):
        for p in sorted(folder.glob("*.schema.json")):
            doc = json.loads(p.read_text(encoding="utf-8"))
            uri = doc["$id"]
            id_by_name[p.name] = uri
            resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    return Registry().with_resources(resources), id_by_name


def main() -> int:
    reg, id_by_name = _build_full_registry()

    def _validate(sref: str, inst: object) -> str | None:
        if "#" in sref:
            sp, ptr = sref.split("#", 1)
            sub = {"$ref": f"{id_by_name[Path(sp).name]}#{ptr}"}
        else:
            sub = {"$ref": id_by_name[Path(sref).name]}
        v = Draft202012Validator(sub, registry=reg)
        err = next(v.iter_errors(inst), None)
        return None if err is None else err.message

    t1v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # --- 1. MigrationExportBundle: trailing \n + vout > uint32 + broken SPEC-01 schema citation ---
    valid_inv = {"migration_id": "c" * 64, "holder_name": "d/alice", "service_type": "mail", "label": "primary", "items": []}
    for bad_key in ("a" * 64 + ":0\n", "a" * 64 + ":4294967296", "a" * 64 + ":9999999999"):
        eb = {"inventory": valid_inv, "source_journal_pos": 0, "source_journal_commitment": "e" * 64, "predecessor_seal_spend_hints": {bad_key: "d" * 64}}
        assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/MigrationExportBundle", eb, require_jsonschema=True) is None, bad_key
    spec01_txt = (ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
    assert "schemas/migration.schema.json#/$defs/MigrationExportBundle" in spec01_txt
    assert not (ROOT / "schemas" / "migration.schema.json").exists()
    # Negative control (1): 11-digit vout (10000000000) is rejected
    eb_nc = {"inventory": valid_inv, "source_journal_pos": 0, "source_journal_commitment": "e" * 64, "predecessor_seal_spend_hints": {"a" * 64 + ":10000000000": "d" * 64}}
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/MigrationExportBundle", eb_nc, require_jsonschema=True) == "WIRE_MEMBER"

    # --- 2. JournalEntry(log-head) vout=0 / handover vout=999999 + LogHeadSeed.confirmed_height=0 ---
    sk = sl.deterministic_privkey("poc-h68")
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    jid = "f" * 64
    base_lh = {
        "log_id": "1" * 64,
        "role": "release",
        "issuer_name": "d/alice",
        "issuer_registration": {"txid": "2" * 64, "vout": 0},
        "max_seq": 1,
        "checkpoint_id": "3" * 64,
        "checkpoint_object_id": "4" * 64,
        "checkpoint_state_id": "5" * 64,
        "checkpoint_txid": "6" * 64,
        "block_hash": "7" * 64,
        "confirmed_height": 100,
        "log_root_height": 100,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "checkpoints_peaks": [],
        "cumulative_entries_count": 0,
        "terminal": False,
    }
    for extra in (
        {"next_log_outpoint": {"txid": "a" * 64, "vout": 0}, "next_log_policy": pol},
        {"terminal": True, "handover_next_outpoint": {"txid": "a" * 64, "vout": 0}, "handover_next_policy": pol},
        {"terminal": True, "handover_next_outpoint": {"txid": "a" * 64, "vout": 999999}, "handover_next_policy": pol},
    ):
        fj = sv.FencedJournal(jid, chain_scope=("main", GENESIS_MAIN), enabled_modules=sv.ALL_OPTIONAL_MODULES)
        fj.append("log-head", {**base_lh, **extra})
        assert fj.pos == 1
    assert sv.validate_against_schema("schemas/runner-contract.schema.json#/$defs/LogHeadSeed", {**base_lh, "confirmed_height": 0}, require_jsonschema=True) is None
    # Negative control (2): next_log_outpoint.vout=2 rejected by JournalEntry(log-head) & FencedJournal.append
    fj_nc = sv.FencedJournal(jid, chain_scope=("main", GENESIS_MAIN), enabled_modules=sv.ALL_OPTIONAL_MODULES)
    rej_v2 = False
    try:
        fj_nc.append("log-head", {**base_lh, "next_log_outpoint": {"txid": "a" * 64, "vout": 2}, "next_log_policy": pol})
    except ValueError as exc:
        rej_v2 = str(exc) == "WIRE_MEMBER"
    assert rej_v2 is True

    # --- 3. manifest.schema.json dot-segment prefix + GatekeeperPolicy.release_floor 1-segment key ---
    man_dotdot = {"type": "seallink-manifest/1", "network": "main", "owner": "d/alice", "seq": 1, "release": {"allowed_product_prefixes": ["../", "a/../b/"]}}
    assert sv.validate_against_schema("schemas/manifest.schema.json", man_dotdot, require_jsonschema=True) is None
    assert t1v.verify_wire_bytes(sl.jcs_encode(man_dotdot))[0] is True
    gp_1seg = {
        "mode": "standard",
        "trusted_notaries": [{"notary_pin": {"name": "d/notary", "registration": {"txid": "a" * 64, "vout": 0}}}],
        "quorum_m": 1,
        "required_claims": ["seallink/clean-scan"],
        "allow_reinstatement": False,
        "require_release": True,
        "trusted_release_issuers": [{"issuer_pin": {"name": "d/pub", "registration": {"txid": "b" * 64, "vout": 0}}, "allowed_product_prefixes": ["org/"]}],
        "release_floor": {"onlyoneseg": 1},
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", gp_1seg, require_jsonschema=True) is None
    # Negative control (3): GatekeeperPolicy DOES reject "../" on trusted_release_issuers[].allowed_product_prefixes
    gp_nc = {**gp_1seg, "trusted_release_issuers": [{"issuer_pin": {"name": "d/pub", "registration": {"txid": "b" * 64, "vout": 0}}, "allowed_product_prefixes": ["../"]}]}
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", gp_nc, require_jsonschema=True) == "WIRE_MEMBER"

    # --- 4. OwnerCommand(keyholder-halt) missing/contradictory target_id ---
    for bad_args in ({"scope": "run"}, {"scope": "device"}, {"scope": "all", "target_id": "a" * 64}):
        oc_p = {
            "type": "seallink-owner-command/1",
            "network": "main",
            "genesis": GENESIS_MAIN,
            "owner": "d/alice",
            "target_executor": "d/exec",
            "command": "keyholder-halt",
            "level": 2,
            "arguments": bad_args,
            "iat": 1770000000,
            "exp": 1770003600,
            "nonce": "1" * 64,
        }
        oc_env = sl.sign_envelope(oc_p, [sk])
        assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/OwnerCommand", oc_env, require_jsonschema=True) is None
        assert t1v.verify_wire_bytes(sl.jcs_encode(oc_env))[0] is True
    # Negative control (4): invalid scope value is rejected
    oc_nc = sl.sign_envelope(
        {"type": "seallink-owner-command/1", "network": "main", "genesis": GENESIS_MAIN, "owner": "d/alice", "target_executor": "d/exec", "command": "keyholder-halt", "level": 2, "arguments": {"scope": "invalid"}, "iat": 1770000000, "exp": 1770003600, "nonce": "1" * 64},
        [sk],
    )
    assert sv.validate_against_schema("schemas/invocation.schema.json#/$defs/OwnerCommand", oc_nc, require_jsonschema=True) == "WIRE_MEMBER"

    # --- 5. SshArmoredSig double trailing LF (\n\n) ---
    ssh_double_lf = "-----BEGIN SSH SIGNATURE-----\n" + "A" * 20 + "\n-----END SSH SIGNATURE-----\n\n"
    ssh_triple_lf = ssh_double_lf + "\n"
    assert _validate("conformance/schemas/independent-verification.schema.json#/$defs/SshArmoredSig", ssh_double_lf) is None
    # Negative control (5): triple trailing LF is rejected
    assert _validate("conformance/schemas/independent-verification.schema.json#/$defs/SshArmoredSig", ssh_triple_lf) is not None

    print(
        "[PASS] POSITIVE EXPLOIT (H-68): All 5 cross-schema holes confirmed under strict Draft 2020-12: "
        "(1) MigrationExportBundle trailing \\n + vout>uint32 + broken SPEC-01 schema path; "
        "(2) JournalEntry(log-head) & FencedJournal.append vout=0/999999 + LogHeadSeed confirmed_height=0; "
        "(3) Manifest allowed_product_prefixes=['../'] + GatekeeperPolicy 1-seg release_floor; "
        "(4) OwnerCommand(keyholder-halt) run/device missing target_id & all with target_id; "
        "(5) SshArmoredSig double-LF \\n\\n."
    )
    print("[PASS] NEGATIVE CONTROL (H-68): All 5 paired negative controls rejected cleanly by Draft 2020-12 schemas.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
