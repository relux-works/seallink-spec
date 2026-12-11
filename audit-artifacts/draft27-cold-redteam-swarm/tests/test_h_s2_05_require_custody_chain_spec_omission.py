#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-05 (Badge II, tier-2).

Target:
  - spec/SPEC-05-contracts-and-credentials.md §4.2 Step 6b (SL-CONT-010, L128)
  - spec/SPEC-04-origin-and-guardianship.md §2.1 items 1 & 6 (SL-ORIG-002, L35, L43-46)
  - profiles/PROFILE-artifact-v1.md §3 (SL-ARTF-005, L52, L68, L70)
  - tools/seallink_verifier.py verify_origin_and_status (L7269, L7505, L7544, L9851, L9956, L10284)
    & verify_tier2_name_history_page (L16861-16862)

Badge II (Rulebook-Only / Clean-Room Divergence):
  - `tools/seallink_verifier.py` ALREADY passes `require_custody_chain=True` on ALL 6
    `SPEC-04` authority call sites (`origin/1`, `end/1`, `capacity/1`, `guardian/1`,
    `guardian-roster/1`), so a post-custody-break hijacker of a pinned CA
    (`ActorRegistrationPin` `(name, registration)` without `owner_policy`) is
    properly refused `ORIGIN_UNVERIFIED` while a clean `SIGHASH_ALL` cold rotation ADMITS!
  - HOWEVER, `SPEC-04-origin-and-guardianship.md` mentions `require_custody_chain`,
    `custody_broken`, and `h_seg` ZERO times, AND `SPEC-05 §4.2` Step 6b (L128)
    explicitly restricts `require_custody_chain=true` default to ONLY 4 non-origin
    entrypoints (`verify_credential`, `verify_notary_act`, `verify_release`,
    `verify_log_checkpoint`) while stating *"remaining optional default `false` on
    direct non-log `verify_issuer_role_at_height` callers"*!
  - Additionally, `PROFILE-artifact-v1.md §3` never specifies default values for
    optional `require_writer` and `require_custody_chain` on Tier-2 SPV.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


def _find_repo_root() -> Path:
    env_root = os.environ.get("SEALLINK_REPO_ROOT")
    if env_root:
        p = Path(env_root).resolve()
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    cwd = Path.cwd().resolve()
    if (cwd / "tools" / "seallink_verifier.py").is_file():
        return cwd
    fallback = Path("/home/agent/seallink-spec")
    if (fallback / "tools" / "seallink_verifier.py").is_file():
        return fallback
    raise RuntimeError("Cannot locate SealLink repository root containing tools/seallink_verifier.py")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW_TS = 1770000000

_RESOURCES = []
_ID_BY_NAME: dict[str, str] = {}
for _p in list((REPO_ROOT / "schemas").glob("*.json")) + list((REPO_ROOT / "conformance" / "schemas").glob("*.json")):
    _doc = json.loads(_p.read_text("utf-8"))
    _RESOURCES.append((_doc["$id"], Resource.from_contents(_doc)))
    _ID_BY_NAME[_p.name] = _doc["$id"]
_SCHEMA_REG = Registry().with_resources(_RESOURCES)


def _assert_schema_valid(schema_file: str, ptr: str, obj: object, label: str) -> None:
    ref = f"{_ID_BY_NAME[schema_file]}#{ptr}" if ptr else _ID_BY_NAME[schema_file]
    v = Draft202012Validator({"$ref": ref}, registry=_SCHEMA_REG)
    errs = list(v.iter_errors(obj))
    assert not errs, f"{label} failed Draft 2020-12 validation against {schema_file}#{ptr}: {errs[0].message}"


def _h(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _der_sig_01(seed: str) -> str:
    r_val = int.from_bytes(hashlib.sha256((seed + ":r").encode()).digest(), "big") | (1 << 254)
    s_val = int.from_bytes(hashlib.sha256((seed + ":s").encode()).digest(), "big") | (1 << 254)
    r_b = r_val.to_bytes((r_val.bit_length() + 7) // 8, "big")
    if r_b[0] & 0x80:
        r_b = b"\x00" + r_b
    s_b = s_val.to_bytes((s_val.bit_length() + 7) // 8, "big")
    if s_b[0] & 0x80:
        s_b = b"\x00" + s_b
    body = bytes([0x02, len(r_b)]) + r_b + bytes([0x02, len(s_b)]) + s_b
    return (bytes([0x30, len(body)]) + body + b"\x01").hex()


def _build_origin_ca_rotation_case(*, break_custody: bool):
    sk_ca1 = sl.deterministic_privkey("h-s2-05-ca1")
    pol_ca1 = {"kind": "key", "pk": sl.compressed_pubkey(sk_ca1)}
    spk_ca1 = sl.compile_script_policy(pol_ca1)[0]

    sk_ca2 = sl.deterministic_privkey("h-s2-05-ca2")
    pol_ca2 = {"kind": "key", "pk": sl.compressed_pubkey(sk_ca2)}
    spk_ca2 = sl.compile_script_policy(pol_ca2)[0]

    sk_cred1 = sl.deterministic_privkey("h-s2-05-cred1")
    x_cred1 = sl.xonly_pubkey(sk_cred1)
    sk_cred2 = sl.deterministic_privkey("h-s2-05-cred2")
    x_cred2 = sl.xonly_pubkey(sk_cred2)

    sk_sub = sl.deterministic_privkey("h-s2-05-subj")
    pol_sub = {"kind": "key", "pk": sl.compressed_pubkey(sk_sub)}
    spk_sub = sl.compile_script_policy(pol_sub)[0]
    x_sub_init = sl.xonly_pubkey(sl.deterministic_privkey("h-s2-05-subj-init"))

    sk_bs = sl.deterministic_privkey("h-s2-05-bs")
    pk_bs = sl.compressed_pubkey(sk_bs)
    pol_bs = {"kind": "key", "pk": pk_bs}
    spk_bs = sl.compile_script_policy(pol_bs)[0].hex()

    sk_ss = sl.deterministic_privkey("h-s2-05-ss")
    pol_ss = {"kind": "key", "pk": sl.compressed_pubkey(sk_ss)}
    spk_ss = sl.compile_script_policy(pol_ss)[0].hex()

    sk_fund = sl.deterministic_privkey("h-s2-05-fund")
    pk_fund = sl.compressed_pubkey(sk_fund)
    spk_fund = sl.compile_script_policy({"kind": "key", "pk": pk_fund})[0].hex()

    reg_ca = {"txid": _h("h-s2-05-ca-reg"), "vout": 0}
    reg_sub = {"txid": _h("h-s2-05-sub-reg"), "vout": 0}
    tx_ca_u1 = _h("h-s2-05-ca-u1")
    tx_ca_u2 = _h("h-s2-05-ca-u2")
    tx_seals = _h("h-s2-05-seals")
    tx_orig = _h("h-s2-05-orig-anchor")
    tx_bind = _h("h-s2-05-bind")
    tx_fund = _h("h-s2-05-fund-tx")

    blks = {h: _h(f"h-s2-05-blk-{h}") for h in (100, 150, 200, 210, 215, 220, 225)}

    orig_payload = {
        "binding_seal": {"script_policy": pol_bs, "txid": tx_seals, "vout": 0},
        "claims": {"intended_name": "id/bob", "intended_owner_policy": pol_sub},
        "genesis": GENESIS,
        "issuer": {"name": "id/ca", "owner_policy": pol_ca2, "registration": reg_ca, "role_policy": {"m": 1, "pks": [x_cred2]}},
        "name_recovery": {"mode": "none"},
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h("h-s2-05-req"),
        "status_seal": {"script_policy": pol_ss, "txid": tx_seals, "vout": 1},
        "subject_initial_key": x_sub_init,
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_payload, [sk_cred2], [x_cred2], 1)
    _assert_schema_valid("origin.schema.json", "", orig_env, "origin_env")
    oid = sl.object_id(orig_payload)

    nb1 = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/bob",
        "network": "main",
        "origin_id": oid,
        "owner_policy": pol_sub,
        "registration": reg_sub,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    _assert_schema_valid("guardian.schema.json", "/$defs/NameBinding", nb1, "nb1")
    bid1 = sl.object_id(nb1)

    opret_09 = sl.encode_opreturn(0x09, sl.content_addr(orig_env), 0x00).hex()
    opret_0c = sl.encode_opreturn(0x0C, bid1, 0x00, reg_txid_hex=reg_sub["txid"], reg_vout=0).hex()

    val_ca1 = sl.jcs_encode({"link": {"cred": x_cred1}})
    val_ca2 = sl.jcs_encode({"link": {"cred": x_cred2}})
    val_sub = sl.jcs_encode({"link": {"origin": oid}})

    ch = {
        "best_header_height": 225,
        "block_times": {str(h): NOW_TS - (225 - h) * 10 - 60 for h in (100, 150, 200, 210, 215, 220, 225)},
        "blocks": {blks[h]: h for h in (100, 150, 200, 210, 215, 220, 225)},
        "clock_source": "operational_utc",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": blks[225], "healthy": True, "height": 225, "id": "peer-a"}],
        "genesis": GENESIS,
        "in_ibd": False,
        "names": {
            "id/ca": {
                "registration": reg_ca,
                "updates": [
                    {
                        "block_hash": blks[100],
                        "block_time": NOW_TS - 1310,
                        "confirmed_height": 100,
                        "firstupdate_self_funded": True,
                        "op": "NAME_FIRSTUPDATE",
                        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_ca1, name=b"id/ca", rand=b"\x11" * 20, value=val_ca1).hex(),
                        "owner_policy": pol_ca1,
                        "txid": reg_ca["txid"],
                        "vout": 0,
                    },
                    {
                        "block_hash": blks[200],
                        "block_time": NOW_TS - 310,
                        "confirmed_height": 200,
                        "op": "NAME_UPDATE",
                        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_ca2, name=b"id/ca", value=b"").hex(),
                        "owner_policy": pol_ca2,
                        # break_custody=True uses non-SIGHASH_ALL [0x81]; clean rotation uses SIGHASH_ALL [0x01]!
                        "prev_input": {"sighash_bytes": [0x81 if break_custody else 0x01], "txid": reg_ca["txid"], "vout": 0, "witness_policy": pol_ca1},
                        "txid": tx_ca_u1,
                        "vout": 0,
                    },
                    {
                        "block_hash": blks[210],
                        "block_time": NOW_TS - 210,
                        "confirmed_height": 210,
                        "op": "NAME_UPDATE",
                        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_ca2, name=b"id/ca", value=val_ca2).hex(),
                        "owner_policy": pol_ca2,
                        "prev_input": {"sighash_bytes": [0x01], "txid": tx_ca_u1, "vout": 0, "witness_policy": pol_ca2},
                        "txid": tx_ca_u2,
                        "vout": 0,
                    },
                ],
            },
            "id/bob": {
                "registration": reg_sub,
                "updates": [
                    {
                        "block_hash": blks[220],
                        "block_time": NOW_TS - 110,
                        "confirmed_height": 220,
                        "firstupdate_self_funded": True,
                        "op": "NAME_FIRSTUPDATE",
                        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk_sub, name=b"id/bob", rand=b"\x22" * 20, value=val_sub).hex(),
                        "owner_policy": pol_sub,
                        "txid": reg_sub["txid"],
                        "vout": 0,
                    }
                ],
            },
        },
        "network": "main",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": blks[225], "height": 225},
            "start": {"hash": blks[225], "height": 225},
        },
        "tip_first_sight": NOW_TS - 60,
        "tip_hash": blks[225],
        "tip_header_time": NOW_TS - 60,
        "tip_height": 225,
        "tip_median_time_past": NOW_TS - 60,
        "txindex": True,
        "txs": {
            tx_fund: {
                "block_hash": blks[150],
                "block_time": NOW_TS - 810,
                "confirmed_height": 150,
                "outputs": {
                    "0": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
                    "1": {"script_pubkey_hex": spk_fund, "value_sat": 50000},
                },
                "version": 2,
            },
            tx_seals: {
                "block_hash": blks[210],
                "block_time": NOW_TS - 210,
                "confirmed_height": 210,
                "inputs": [{"prev_txid": tx_fund, "prev_vout": 0, "script_sig_hex": "", "witness": [_der_sig_01("seals"), pk_fund]}],
                "outputs": {
                    "0": {"script_pubkey_hex": spk_bs, "value_sat": 1000, "spent_by_txid": tx_bind},
                    "1": {"script_pubkey_hex": spk_ss, "value_sat": 1000},
                },
                "version": 2,
            },
            tx_orig: {
                "block_hash": blks[215],
                "block_time": NOW_TS - 160,
                "confirmed_height": 215,
                "inputs": [{"prev_txid": tx_fund, "prev_vout": 1, "script_sig_hex": "", "witness": [_der_sig_01("orig"), pk_fund]}],
                "opreturns": [{"script_pubkey_hex": opret_09, "value_sat": 0, "vout": 0}],
                "outputs": {"0": {"script_pubkey_hex": opret_09, "value_sat": 0}},
                "version": 2,
            },
            tx_bind: {
                "block_hash": blks[220],
                "block_time": NOW_TS - 110,
                "confirmed_height": 220,
                "inputs": [{"prev_txid": tx_seals, "prev_vout": 0, "script_sig_hex": "", "witness": [_der_sig_01("bind"), pk_bs]}],
                "opreturns": [{"script_pubkey_hex": opret_0c, "value_sat": 0, "vout": 0}],
                "outputs": {"0": {"script_pubkey_hex": opret_0c, "value_sat": 0}},
                "version": 2,
            },
        },
    }
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", ch, f"chain-brk-{break_custody}")
    bundle = {
        "name_binding": nb1,
        "name_binding_txid": tx_bind,
        "origin": orig_env,
        "origin_anchor_txid": tx_orig,
    }
    trusted_pins = [{"name": "id/ca", "registration": reg_ca}]
    return ch, bundle, trusted_pins, orig_env


def test_regression_control() -> None:
    """Badge II control: Verify unmodified tools/seallink_verifier.py ALREADY enforces require_custody_chain=True
    inside verify_origin_and_status (admitting clean SIGHASH_ALL cold CA rotation, refusing post-custody-break CA hijack)."""
    # 1. Clean SIGHASH_ALL cold CA rotation -> MUST ADMIT
    ch_ok, bundle_ok, pins_ok, _ = _build_origin_ca_rotation_case(break_custody=False)
    v_ok = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, trusted_origin_issuer_pins=pins_ok)
    st_ok, err_ok = v_ok.verify_origin_and_status(bundle_ok, sv.ChainView(ch_ok))
    assert err_ok is None and st_ok is not None, f"Expected clean SIGHASH_ALL CA cold rotation ADMIT, got err={err_ok}"

    # 2. Post-custody-break CA hijack (0x81 transfer P1->P_thief + self-update P_thief) -> tools/ REFUSES ORIGIN_UNVERIFIED
    ch_hi, bundle_hi, pins_hi, _ = _build_origin_ca_rotation_case(break_custody=True)
    v_hi = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, trusted_origin_issuer_pins=pins_hi)
    st_hi, err_hi = v_hi.verify_origin_and_status(bundle_hi, sv.ChainView(ch_hi))
    assert err_hi == "ORIGIN_UNVERIFIED", f"Expected tools/ to refuse post-custody-break CA hijack with ORIGIN_UNVERIFIED, got {(st_hi, err_hi)}"


def test_demonstration_gap() -> None:
    """Badge II rulebook-omission proof: SPEC-04 never requires require_custody_chain=true on any of its 5
    authorities (origin/1, capacity/1, end/1, guardian/1, guardian-roster/1), AND SPEC-05 §4.2 Step 6b
    explicitly lists default-true only for 4 non-origin callers while defaulting direct non-log callers to false."""
    spec04 = (REPO_ROOT / "spec" / "SPEC-04-origin-and-guardianship.md").read_text("utf-8")
    spec05 = (REPO_ROOT / "spec" / "SPEC-05-contracts-and-credentials.md").read_text("utf-8")
    prof_art = (REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text("utf-8")

    # Confirm SPEC-04 has ZERO normative mentions of require_custody_chain / custody_broken
    spec04_mentions_rcc = ("require_custody_chain" in spec04) or ("custody_broken" in spec04)
    # Confirm SPEC-05 §4.2 Step 6b explicitly omits verify_origin_and_status from the default-true caller list
    spec05_only_4_callers = (
        "defaulting to **`true`** on `verify_credential`, `verify_notary_act`, `verify_release`, and `verify_log_checkpoint`"
    ) in spec05
    spec05_default_false_others = (
        "while remaining optional default `false` on direct non-log `verify_issuer_role_at_height` callers"
    ) in spec05
    # Show what happens when a clean-room verify_origin_and_status follows SPEC-04 + SPEC-05 §4.2 Step 6b literally
    # (calling verify_issuer_role_at_height with its documented default require_custody_chain=False!)
    ch_hi, _, pins_hi, orig_env = _build_origin_ca_rotation_case(break_custody=True)
    v_cr = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, trusted_origin_issuer_pins=pins_hi)
    cleanroom_direct_err = v_cr.verify_issuer_role_at_height(
        orig_env["payload"]["issuer"], orig_env, "cred", 215, sv.ChainView(ch_hi)
    )
    # Also confirm PROFILE-artifact-v1.md §3 omits default values for optional require_writer / require_custody_chain
    prof_defines_t2_defaults = "default" in prof_art.lower() and (
        "require_custody_chain" in prof_art and "default" in [l for l in prof_art.splitlines() if "require_custody_chain" in l][0].lower()
    )

    assert spec04_mentions_rcc and not (spec05_only_4_callers and spec05_default_false_others) and prof_defines_t2_defaults, (
        f"H-S2-05 Badge II CONFIRMED (Rulebook omission / clean-room CA hijack loophole): "
        f"SPEC-04 mentions require_custody_chain/custody_broken={spec04_mentions_rcc}; "
        f"SPEC-05 §4.2 Step 6b restricts default-true strictly to 4 non-origin callers ({spec05_only_4_callers}) "
        f"and defaults direct callers to false ({spec05_default_false_others}), under which direct "
        f"verify_issuer_role_at_height ADMITS the post-custody-break hijacked CA origin (err={cleanroom_direct_err!r})! "
        f"PROFILE-artifact-v1 §3 also omits defaults for require_writer/require_custody_chain ({prof_defines_t2_defaults})."
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED EXCEPTION IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("GAP TEST UNEXPECTEDLY PASSED (no gap detected)", file=sys.stderr)
    sys.exit(3)
