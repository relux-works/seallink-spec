#!/usr/bin/env python3
"""PoC for H-XM-15 (Class I, MEDIUM):
Global Draft 2020-12 JSON Schema & `FencedJournal` Runtime Enforcement Gaps.

Empirically confirms BOTH Draft 2020-12 schema acceptance AND live runtime
`FencedJournal.append` acceptance of malformed/contradictory objects across
8 cross-module schema gaps:
  1. `BucketIdStr` accepts leading-zero `"blk:000100"` and 100-digit `"blk:9..."`,
     and `FencedJournal.append("reservation", ...)` indexes `quotas_used` by raw
     string `bucket_id` — creating DISTINCT buckets for `"blk:100"` vs `"blk:000100"`
     (quota split / double-spend across string-keyed vs int-keyed verifiers!).
  2. `JournalEntry(kind="log-head")` accepts:
       (a) `max_seq == 4096` with `terminal == False` (violating SPEC-05 §4.1),
       (b) `max_seq == 4096` with EMPTY `checkpoints_peaks == []` and garbage
           `checkpoints_root` (bypassing `_validate_log_head_peaks` L1027!),
       (c) `next_log_outpoint.vout == 2` (spec requires `vout == 1`),
       (d) `predecessor_log_id` without `root_log_id`.
  3. `JournalEntry(kind="session-state").opener_auth_seal` accepts a
     `single_use_1_of_2` `Seal` (passing BOTH Draft 2020-12 schema AND
     `FencedJournal.append`), whereas `RevocableSeal` / sibling
     `session-state.member_entry_seal` rejects the identical seal (`WIRE_MEMBER`).
  4. `SingleLine` lacks `maxLength` in `ConstraintPredicate.in`/`not_in` (5000-char
     string passes `common.schema.json#/$defs/ConstraintPredicate`).
  5. Adult `person` `seallink-origin/1` without `guardian_policy` accepts
     `claims.majority_commitment` (`origin.schema.json`).
  6. `GatekeeperPolicy` accepts path-traversal `"../escape/"` in
     `allowed_product_prefixes` and arbitrary `"../bad\nproduct"` keys in
     `release_floor` (`profile-artifact.schema.json#/$defs/GatekeeperPolicy`).
  7. `conformance/schemas/chainview.schema.json` accepts mutually contradictory
     states (`in_mempool: true` + `confirmed_height: 100`, AND `spent_by_txid` +
     `absent_from_utxo: true`).
  8. `conformance/schemas/independent-verification.schema.json` accepts unanchored
     `SshArmoredSig` garbage prefix/suffix AND non-semver `SemverTagStr` `"v1..2"`
     / `"v1.0.0-draft.25..bad"`.

Negative controls verify that genuinely malformed control inputs ARE rejected.

Runs strictly against unmodified `schemas/*.json`, `conformance/schemas/*.json`,
and `tools/seallink_verifier.py` with Draft 2020-12 JSON Schema validation enabled.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
CHAIN_SCOPE = ("main", GENESIS)
NOW = 1770000000


def _h32(label: str) -> str:
    return sl.sha256(f"poc-xm-15:{label}".encode("utf-8")).hex()


def _load_conformance_validator(schema_filename: str, def_name: str | None = None) -> Draft202012Validator:
    resources = []
    target_uri = ""
    for d in (ROOT / "schemas", ROOT / "conformance" / "schemas"):
        for sp in sorted(d.glob("*.schema.json")):
            doc = json.loads(sp.read_text(encoding="utf-8"))
            uri = doc.get("$id", f"https://seallink.org/{d.relative_to(ROOT)}/{sp.name}")
            if sp.name == schema_filename:
                target_uri = uri
            resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    ref = f"{target_uri}#/$defs/{def_name}" if def_name else target_uri
    return Draft202012Validator({"$ref": ref}, registry=reg)


def main() -> None:
    assert sv.jsonschema_available() is True, "Draft 2020-12 jsonschema MUST be enabled"

    # =========================================================================
    # 1. BucketIdStr leading zeros + unbounded digits -> FencedJournal bucket split!
    # =========================================================================
    j1 = sv.FencedJournal(_h32("j-bkt"), chain_scope=CHAIN_SCOPE)
    gid1 = _h32("g1")
    for idx, bkt in enumerate(("blk:100", "blk:000100", "blk:" + "9" * 100)):
        res = j1.append(
            "reservation",
            {
                "action": "mail/read",
                "expires_at": NOW + 300,
                "grant_id": gid1,
                "invocation_id": _h32(f"inv-{idx}"),
                "nonce": _h32(f"nonce-{idx}"),
                "recorded_at": NOW,
                "reservations": [
                    {
                        "account": "own",
                        "amount": "1",
                        "bucket_id": bkt,
                        "grant_id": gid1,
                        "quota_kind": "seallink/count",
                        "resource": "mailbox:id/a:work",
                        "unit": "calls",
                        "window": "blocks:10",
                    }
                ],
            },
        )
        assert res is not None
    qkey = ("seallink/count", "mailbox:id/a:work", "calls", "blocks:10")
    assert j1.quotas_used[(f"own:{gid1}", qkey, "blk:100")] == 1
    assert j1.quotas_used[(f"own:{gid1}", qkey, "blk:000100")] == 1
    assert j1.quotas_used[(f"own:{gid1}", qkey, "blk:" + "9" * 100)] == 1
    assert len(j1.quotas_used) == 3

    # Negative control 1: non-matching bucket_id `"blk:abc"` rejected
    try:
        j1.append(
            "reservation",
            {
                "action": "mail/read",
                "expires_at": NOW + 300,
                "grant_id": gid1,
                "invocation_id": _h32("inv-bad"),
                "nonce": _h32("nonce-bad"),
                "recorded_at": NOW,
                "reservations": [
                    {
                        "account": "own",
                        "amount": "1",
                        "bucket_id": "blk:abc",
                        "grant_id": gid1,
                        "quota_kind": "seallink/count",
                        "resource": "mailbox:id/a:work",
                        "unit": "calls",
                        "window": "blocks:10",
                    }
                ],
            },
        )
        raise AssertionError("Expected ValueError for invalid bucket_id 'blk:abc'")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER", exc

    # =========================================================================
    # 2. JournalEntry(kind="log-head") schema + `_validate_log_head_peaks` bypass
    # =========================================================================
    sk = sl.deterministic_privkey("poc-xm-15:pk")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    op_pol = {"kind": "key", "pk": pk33}
    j2 = sv.FencedJournal(_h32("j-lh"), chain_scope=CHAIN_SCOPE)
    bad_lh_body = {
        "block_hash": _h32("bh"),
        "checkpoint_id": _h32("cpid"),
        "checkpoint_object_id": _h32("cpoid"),
        "checkpoint_state_id": _h32("cpsid"),
        "checkpoint_txid": _h32("cptx"),
        "checkpoints_peaks": [],
        "checkpoints_root": _h32("garbage-unbagged-root"),
        "confirmed_height": 749000,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "issuer_name": "id/issuer",
        "issuer_registration": {"txid": _h32("ireg"), "vout": 0},
        "log_id": _h32("lid"),
        "log_root_height": 748000,
        "max_seq": 4096,
        "next_log_outpoint": {"txid": _h32("cptx"), "vout": 2},
        "next_log_policy": op_pol,
        "predecessor_log_id": _h32("pred-lid"),
        "role": "notary",
        "terminal": False,
    }
    lh_res = j2.append("log-head", bad_lh_body)
    assert lh_res is not None and j2.pos == 1

    # Negative control 2: max_seq == 4097 rejected by schema; non-empty wrong checkpoints_peaks rejected by _validate_log_head_peaks
    for mut, exp_err in (({"max_seq": 4097}, "WIRE_MEMBER"), ({"checkpoints_peaks": [_h32("wrong-peak")]}, "WIRE_MEMBER")):
        try:
            j2.append("log-head", {**bad_lh_body, **mut})
            raise AssertionError(f"Expected ValueError for {mut}")
        except ValueError as exc:
            assert str(exc) == exp_err, exc

    # =========================================================================
    # 3. session-state.opener_auth_seal accepts `single_use_1_of_2` Seal instead of RevocableSeal
    # =========================================================================
    pk33_2 = sl.compressed_pubkey(sl.deterministic_privkey("poc-xm-15:pk2"))
    su_seal = {
        "script_policy": {
            "kind": "branch",
            "template": "single_use_1_of_2",
            "keys": {"issuer": pk33, "grantee": pk33_2},
        },
        "txid": _h32("aseal-tx"),
        "vout": 0,
    }
    j3 = sv.FencedJournal(_h32("j-ss"), chain_scope=CHAIN_SCOPE)
    ss_base = {
        "expires_at": NOW + 300,
        "grant_id": _h32("sgid"),
        "nonce": _h32("snonce"),
        "op": "open",
        "opener_auth_seal": su_seal,
        "recorded_at": NOW,
        "request_id": _h32("sreq"),
        "session_id": _h32("sid"),
        "slot_binding": _h32("sslot"),
        "token_sha256": _h32("stok"),
    }
    ss_res = j3.append("session-state", ss_base)
    assert ss_res is not None and j3.pos == 1

    # Negative control 3: identical `single_use_1_of_2` seal MUST be rejected by RevocableSeal
    # and by sibling `session-state.member_entry_seal` (which properly references RevocableSeal)!
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/RevocableSeal", su_seal, require_jsonschema=True) == "WIRE_MEMBER"
    try:
        j3.append("session-state", {**ss_base, "nonce": _h32("snonce-ctrl"), "session_id": _h32("sid-ctrl"), "member_entry_seal": su_seal})
        raise AssertionError("Expected ValueError(WIRE_MEMBER) when placing single_use_1_of_2 in member_entry_seal")
    except ValueError as exc:
        assert str(exc) == "WIRE_MEMBER", exc

    # =========================================================================
    # 4. Unbounded SingleLine (5000 chars) in ConstraintPredicate.in
    # =========================================================================
    pred_5000 = {"in": ["A" * 5000]}
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/ConstraintPredicate", pred_5000, require_jsonschema=True) is None
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/ConstraintPredicate", {"in": ["line1\nline2"]}, require_jsonschema=True) == "WIRE_MEMBER"

    # =========================================================================
    # 5. Adult `person` seallink-origin/1 (no guardian_policy) accepts claims.majority_commitment
    # =========================================================================
    adult_origin = sl.sign_envelope(
        {
            "binding_seal": {"script_policy": op_pol, "txid": _h32("obstx"), "vout": 0},
            "claims": {
                "intended_name": "id/adult",
                "intended_owner_policy": op_pol,
                "majority_commitment": _h32("unused-adult-maj"),
            },
            "genesis": GENESIS,
            "issuer": {"name": "id/orgi", "owner_policy": op_pol, "registration": {"txid": _h32("oreg"), "vout": 0}, "role_policy": {"m": 1, "pks": [xonly]}},
            "name_recovery": {"mode": "none"},
            "network": "main",
            "origin_class": "person",
            "request_sha256": _h32("oreq"),
            "status_seal": {"script_policy": op_pol, "txid": _h32("osstx"), "vout": 0},
            "subject_initial_key": xonly,
            "type": "seallink-origin/1",
        },
        [sk],
    )
    assert sv.validate_against_schema("schemas/origin.schema.json", adult_origin, require_jsonschema=True) is None
    # Control: `agent` origin carrying majority_commitment IS rejected by origin.schema.json!
    agent_origin_bad = sl.sign_envelope({**adult_origin["payload"], "origin_class": "agent"}, [sk])
    assert sv.validate_against_schema("schemas/origin.schema.json", agent_origin_bad, require_jsonschema=True) == "WIRE_MEMBER"

    # =========================================================================
    # 6. GatekeeperPolicy accepts "../escape/" prefix & "../bad\nproduct" release_floor keys
    # =========================================================================
    gk_pol = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 0,
        "release_floor": {"../bad\nproduct": 1},
        "require_release": True,
        "required_claims": [],
        "trusted_notaries": [],
        "trusted_release_issuers": [
            {
                "allowed_product_prefixes": ["../escape/"],
                "issuer_pin": {"name": "id/pub", "registration": {"txid": _h32("preg"), "vout": 0}},
            }
        ],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", gk_pol, require_jsonschema=True) is None

    # =========================================================================
    # 7. conformance/schemas/chainview.schema.json accepts contradictory states
    # =========================================================================
    cv_val = _load_conformance_validator("chainview.schema.json")
    contradictory_cv = {
        "best_header_height": 100,
        "blocks": {_h32("b100"): 100},
        "clock_watermark": NOW - 100,
        "comparison_peers": [],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": NOW,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": _h32("b100"), "height": 100},
            "start": {"hash": _h32("b100"), "height": 100},
        },
        "tip_first_sight": NOW - 30,
        "tip_hash": _h32("b100"),
        "tip_header_time": NOW - 60,
        "tip_height": 100,
        "txindex": True,
        "txs": {
            _h32("tx1"): {
                "block_hash": _h32("b100"),
                "confirmed_height": 100,
                "in_mempool": True,
                "outputs": {
                    "0": {
                        "absent_from_utxo": True,
                        "script_pubkey_hex": "0014" + "11" * 20,
                        "spent_by_txid": _h32("sp1"),
                    }
                },
            }
        },
    }
    assert list(cv_val.iter_errors(contradictory_cv)) == []
    assert list(cv_val.iter_errors({**contradictory_cv, "tip_hash": "not-hex"})) != []

    # =========================================================================
    # 8. conformance/schemas/independent-verification.schema.json unanchored SshArmoredSig & lax SemverTagStr
    # =========================================================================
    ssh_val = _load_conformance_validator("independent-verification.schema.json", "SshArmoredSig")
    tag_val = _load_conformance_validator("independent-verification.schema.json", "SemverTagStr")
    # SshArmoredSig only anchors start (`^-----BEGIN SSH SIGNATURE-----`) with NO end marker or base64 check!
    assert list(ssh_val.iter_errors("-----BEGIN SSH SIGNATURE-----\n" + "NOT_EVEN_BASE64_NO_END_MARKER!" * 3)) == []
    # SemverTagStr permits leading-zero numeric components and empty dot-separated prerelease identifiers (`..`)!
    assert list(tag_val.iter_errors("v01.00.00-..bad..")) == []
    assert list(tag_val.iter_errors("v1.0.0-draft.25..bad")) == []
    assert list(ssh_val.iter_errors("no-ssh-block-here")) != []
    assert list(tag_val.iter_errors("1.0.0")) != []

    print("[PASS] H-XM-15 (Class I, MEDIUM) verified across all 8 schema + FencedJournal enforcement gaps:")
    print("  1. BucketIdStr: 'blk:100', 'blk:000100', 'blk:'+'9'*100 -> 3 distinct FencedJournal quota buckets!")
    print("  2. log-head: max_seq=4096/terminal=False + empty checkpoints_peaks=[] (L1027 bypass!) + vout=2 + missing root_log_id -> ACCEPTED!")
    print("  3. session-state.opener_auth_seal: single_use_1_of_2 Seal -> ACCEPTED by schema & FencedJournal (vs RevocableSeal/member_entry_seal WIRE_MEMBER control)!")
    print("  4. SingleLine(5000), 5. Adult Origin majority_commitment, 6. GatekeeperPolicy '../', 7. chainview contradictions, 8. SshArmoredSig/SemverTagStr -> ALL ACCEPTED!")


if __name__ == "__main__":
    main()
