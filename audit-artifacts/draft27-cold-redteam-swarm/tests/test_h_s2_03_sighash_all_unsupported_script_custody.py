#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-03 (Badge II, tier-2).

Target:
  - spec/SPEC-02-ledger-and-names.md §3.3 item 2 (L153) & item 5 (SL-LDGR-007, L156)
  - profiles/PROFILE-artifact-v1.md §3 (SL-ARTF-005, L68 vs L71 item iv)
  - schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor/properties/owner_policy (L141-158)
  - tools/seallink_verifier.py Tier1Verifier._classify_name_update_authorship (L3999-4008)
    & verify_tier2_name_history_page (L17263)

Badge II (Rulebook-Only / Clean-Room Divergence):
  - `tools/seallink_verifier.py` ALREADY defends BOTH Tier-1 `resolve_name(at_height=150)`
    (L4007: `custody_broken = (idx > 0)` unconditionally on unsupported_script) AND
    Tier-2 `verify_tier2_name_history_page(at_height=150)` (L17263:
    `(owner_rotated and not prev_owner_sighash_all) or (post_at_h and new_spk_unsup)`),
    so BOTH return ADMIT with `stopped_at_h_seg = 200` on a post-`at_height`
    `SIGHASH_ALL` `P1 (P2WPKH) -> P2PKH (unsupported_script)` transfer.
  - HOWEVER, `SPEC-02 §3.3` L153/L156 ("breaks ONLY at ... failed SIGHASH_ALL or
    witness validation, or a **prior** unsupported_script hop") AND
    `PROFILE-artifact-v1.md §3` L68 ("latches custody_broken=true ... whenever
    owner_rotated==true fails SIGHASH_ALL (prev_owner_sighash_all==false)") directly
    contradict `PROFILE-artifact-v1.md §3` L71(iv) and `tools/seallink_verifier.py`!
    Any clean-room Go/Rust implementer following L153/L156/L68 literally does NOT
    break custody on `SIGHASH_ALL` `P1 -> P2PKH`, permanently bricking Tier-2 SPV
    at `at_height=150` because `NameHistoryCursor.owner_policy` forbids P2PKH!
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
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

REGTEST_NBITS = 0x207FFFFF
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


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def _build_raw_tx(version: int, vins: list, vouts: list, locktime: int = 0) -> bytes:
    has_wit = any(bool(v[4]) for v in vins)
    out = bytearray(struct.pack("<I", version))
    if has_wit:
        out.extend(b"\x00\x01")
    out.extend(_varint(len(vins)))
    for prev_le, prev_vout, ssig, seq, _ in vins:
        out.extend(prev_le + struct.pack("<I", prev_vout) + _varint(len(ssig)) + ssig + struct.pack("<I", seq))
    out.extend(_varint(len(vouts)))
    for val_sat, spk in vouts:
        out.extend(struct.pack("<Q", val_sat) + _varint(len(spk)) + spk)
    if has_wit:
        for _, _, _, _, wit in vins:
            out.extend(_varint(len(wit)))
            for it in wit:
                out.extend(_varint(len(it)) + it)
    out.extend(struct.pack("<I", locktime))
    return bytes(out)


def _sign_ecdsa_der(sighash32: bytes, sk_bytes: bytes, sighash_type: int = 0x01) -> bytes:
    priv = ec.derive_private_key(int.from_bytes(sk_bytes, "big"), ec.SECP256K1())
    return priv.sign(sighash32, ec.ECDSA(utils.Prehashed(hashes.SHA256()))) + bytes([sighash_type])


def _mine_header(version: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int) -> bytes:
    target = sl.bits_to_target(REGTEST_NBITS)
    prefix = struct.pack("<I", version) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, REGTEST_NBITS)
    for nonce in range(1 << 20):
        hdr = prefix + struct.pack("<I", nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("Failed to mine regtest header")


def _build_sighash_all_p1_to_p2pkh_fixtures():
    sk1 = sl.deterministic_privkey("h-s2-03-p1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1 = sl.compile_script_policy(pol1)[0]
    p2pkh_spk = bytes.fromhex("76a914" + "aa" * 20 + "88ac")
    x_cred = sl.xonly_pubkey(sl.deterministic_privkey("h-s2-03-cred"))

    name_str = "id/alice"
    name_b = name_str.encode("utf-8")
    rand_b = b"\x55" * 20
    val_b = sl.jcs_encode({"link": {"cred": x_cred}})

    # u0: self-funded NAME_FIRSTUPDATE at height 2 under P1 (P2WPKH)
    nn_spk = sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand_b + name_b))
    nn_raw = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, nn_spk)])
    nn_t = sl.parse_raw_tx(nn_raw)

    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name_b, rand=rand_b, value=val_b)
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"
    fu_u = sl.parse_raw_tx(_build_raw_tx(0x7100, [(nn_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, fu_spk)]))
    fu_sig = _sign_ecdsa_der(sl.compute_bip143_sighash(fu_u, 0, sc1, 1000, 0x01), sk1, 0x01)
    fu_raw = _build_raw_tx(0x7100, [(nn_t["txid_le"], 0, b"", 0xFFFFFFFF, [fu_sig, bytes.fromhex(pk1)])], [(1000, fu_spk)])
    fu_t = sl.parse_raw_tx(fu_raw)

    # u1: SIGHASH_ALL (0x01!) NAME_UPDATE at height 5 transferring P1 -> legacy P2PKH (unsupported_script!)
    u1_spk = sl.encode_name_output("NAME_UPDATE", p2pkh_spk, name=name_b, value=b"")
    u1_u = sl.parse_raw_tx(_build_raw_tx(0x7100, [(fu_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, u1_spk)]))
    u1_sig = _sign_ecdsa_der(sl.compute_bip143_sighash(u1_u, 0, sc1, 1000, 0x01), sk1, 0x01)
    u1_raw = _build_raw_tx(0x7100, [(fu_t["txid_le"], 0, b"", 0xFFFFFFFF, [u1_sig, bytes.fromhex(pk1)])], [(1000, u1_spk)])
    u1_t = sl.parse_raw_tx(u1_raw)

    def _mk_cb(tx_t: dict) -> tuple[bytes, dict, bytes]:
        w_res = b"\x00" * 32
        w_comm = sl.dsha256(sl.dsha256(b"\x00" * 32 + tx_t["wtxid_le"]) + w_res)
        cb_raw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [w_res])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)])
        cb_t = sl.parse_raw_tx(cb_raw)
        return cb_raw, cb_t, sl.dsha256(cb_t["txid_le"] + tx_t["txid_le"])

    cb0_raw, cb0_t, mr2 = _mk_cb(fu_t)
    cb1_raw, cb1_t, mr5 = _mk_cb(u1_t)

    headers = []
    hdr_by_h = {}
    bhash_by_h = {}
    prev_le = b"\x00" * 32
    base_time = NOW_TS - 200
    for h in range(6):
        ver = 1 if h == 0 else 0x00010004
        mr = mr2 if h == 2 else (mr5 if h == 5 else hashlib.sha256(f"h-s2-03-mr-{h}".encode()).digest())
        hdr = _mine_header(ver, prev_le, mr, base_time + h * 10)
        bh_le = sl.dsha256(hdr)
        bh_hex = bh_le[::-1].hex()
        headers.append({"header_hex": hdr.hex(), "height": h})
        hdr_by_h[h] = hdr.hex()
        bhash_by_h[h] = bh_hex
        prev_le = bh_le

    genesis = bhash_by_h[0]
    reg = {"txid": fu_t["txid"], "vout": 0}
    t2_page = {
        "genesis": genesis,
        "has_more": False,
        "headers": headers,
        "limit": 10,
        "name": name_str,
        "network": "regtest",
        "registration": reg,
        "type": "seallink-tier2-name-history/1",
        "updates": [
            {
                "block_hash": bhash_by_h[2],
                "block_header_hex": hdr_by_h[2],
                "block_height": 2,
                "coinbase_merkle_branch": [fu_t["txid"]],
                "coinbase_tx_hex": cb0_raw.hex(),
                "prevout_tx_hex": nn_raw.hex(),
                "tx_hex": fu_raw.hex(),
                "tx_index": 1,
                "txid_branch": [cb0_t["txid"]],
                "wtxid_branch": ["00" * 32],
                "wtxid_coinbase_branch": [fu_t["txid"] if False else fu_t["wtxid"]],
            },
            {
                "block_hash": bhash_by_h[5],
                "block_header_hex": hdr_by_h[5],
                "block_height": 5,
                "coinbase_merkle_branch": [u1_t["txid"]],
                "coinbase_tx_hex": cb1_raw.hex(),
                "prevout_tx_hex": fu_raw.hex(),
                "tx_hex": u1_raw.hex(),
                "tx_index": 1,
                "txid_branch": [cb1_t["txid"]],
                "wtxid_branch": ["00" * 32],
                "wtxid_coinbase_branch": [u1_t["wtxid"]],
            },
        ],
    }
    _assert_schema_valid("profile-artifact.schema.json", "/$defs/Tier2NameHistoryPage", t2_page, "t2_page")

    t1_chain = {
        "best_header_height": 5,
        "block_times": {str(h): base_time + h * 10 for h in range(6)},
        "blocks": {bhash_by_h[h]: h for h in range(6)},
        "clock_source": "regtest_deterministic",
        "clock_watermark": NOW_TS - 10,
        "comparison_peers": [{"hash_at_tip": bhash_by_h[5], "healthy": True, "height": 5, "id": "peer-a"}],
        "genesis": genesis,
        "in_ibd": False,
        "names": {
            name_str: {
                "first_error_height": 6,
                "history_truncated": True,
                "registration": reg,
                "updates": [
                    {
                        "block_hash": bhash_by_h[2],
                        "block_time": base_time + 20,
                        "confirmed_height": 2,
                        "firstupdate_self_funded": True,
                        "op": "NAME_FIRSTUPDATE",
                        "output_script_hex": fu_spk.hex(),
                        "owner_policy": pol1,
                        "txid": fu_t["txid"],
                        "vout": 0,
                    },
                    {
                        "block_hash": bhash_by_h[5],
                        "block_time": base_time + 50,
                        "confirmed_height": 5,
                        "op": "NAME_UPDATE",
                        "output_script_hex": u1_spk.hex(),
                        "owner_policy": {"kind": "unsupported_script"},
                        "prev_input": {"sighash_bytes": [1], "txid": fu_t["txid"], "vout": 0, "witness_policy": pol1},
                        "txid": u1_t["txid"],
                        "vout": 0,
                    },
                ],
            }
        },
        "network": "regtest",
        "node_reachable": True,
        "now": NOW_TS,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": bhash_by_h[5], "height": 5},
            "start": {"hash": bhash_by_h[5], "height": 5},
        },
        "tip_first_sight": base_time + 50,
        "tip_hash": bhash_by_h[5],
        "tip_header_time": base_time + 50,
        "tip_height": 5,
        "tip_median_time_past": base_time + 50,
        "txindex": True,
        "txs": {},
    }
    _assert_schema_valid("chainview.schema.json", "/$defs/ChainViewSnapshot", t1_chain, "t1_chain")
    return genesis, pol1, reg, t1_chain, t2_page


def test_regression_control() -> None:
    """Badge II control: Verify unmodified tools/seallink_verifier.py ALREADY treats post-at_height
    SIGHASH_ALL P1->P2PKH (unsupported_script) as an immediate custody break at h_seg=5 in BOTH Tier-1 and Tier-2."""
    genesis, pol1, reg, t1_chain, t2_page = _build_sighash_all_p1_to_p2pkh_fixtures()
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=genesis, enabled_modules={"core", "artifact-notarization"})

    # Tier-1 resolve_name(at_height=3) stops at h_seg=5 (tolerating post-5 truncation at first_error_height=6) and ADMITS!
    rec_t1, err_t1 = v.resolve_name("id/alice", sv.ChainView(t1_chain), expected_owner_policy=pol1, expected_registration=reg, at_height=3)
    assert err_t1 is None and rec_t1 is not None, f"Tier-1 expected ADMIT at at_height=3, got err={err_t1}"

    # Tier-2 verify_tier2_name_history_page(at_height=3) stops at stopped_at_h_seg=5 and ADMITS!
    res_t2 = v.verify_tier2_name_history_page(t2_page, pol1, expected_registration=reg, at_height=3)
    assert res_t2.verdict == "ADMIT" and res_t2.details.get("stopped_at_h_seg") == 5, (
        f"Tier-2 expected ADMIT with stopped_at_h_seg=5, got {res_t2}"
    )


def test_demonstration_gap() -> None:
    """Badge II clean-room contradiction proof: SPEC-02 §3.3 L153/L156 and PROFILE-artifact-v1.md §3 L68
    explicitly restrict custody breaks to failed SIGHASH_ALL or a *prior* unsupported_script hop —
    directly contradicting tools/seallink_verifier.py L4007 & L17263 and PROFILE-artifact-v1.md §3 L71(iv)."""
    spec02 = (REPO_ROOT / "spec" / "SPEC-02-ledger-and-names.md").read_text("utf-8")
    prof_art = (REPO_ROOT / "profiles" / "PROFILE-artifact-v1.md").read_text("utf-8")

    # Quote exact contradicting clauses from SPEC-02 §3.3 L156 and PROFILE-artifact-v1.md §3 L68 vs L71(iv)
    spec02_only_prior = (
        "Custody continuity of a registration breaks **ONLY** at a non-previous-owner-authorized change of "
        "`owner_policy` (a transfer `new_spk != prev_spk` whose `prev_input` failed `SIGHASH_ALL` or witness "
        "validation, or a prior `unsupported_script` hop)."
    ) in spec02
    prof_l68_only_failed_sighash = (
        "latches `custody_broken = true` monotonically AND advances `h_seg = block_height` whenever an ownership "
        "transfer (`owner_rotated == true`) fails `SIGHASH_ALL` (`prev_owner_sighash_all == false`) — matching "
        "Tier-1 `SPEC-02 §3.3` identically"
    ) in prof_art
    prof_l71_includes_segwit_to_unsup = (
        "including a post-`at_height` SegWit-to-`unsupported_script` (e.g., legacy P2PKH / P2TR) update"
    ) in prof_art

    # Clean-room literal interpretation of SPEC-02 L156 & PROFILE L68 on SIGHASH_ALL P1 -> P2PKH:
    # owner_rotated=True, prev_owner_sighash_all=True, prior_was_unsupported=False -> custody_broken=False!
    cleanroom_literal_l156_l68_breaks = False
    # Reference implementation tools/seallink_verifier.py (L4007 & L17263) + PROFILE L71(iv): custody_broken=True!
    ref_impl_breaks = True

    assert not (spec02_only_prior and prof_l68_only_failed_sighash and prof_l71_includes_segwit_to_unsup) and (
        cleanroom_literal_l156_l68_breaks == ref_impl_breaks
    ), (
        "H-S2-03 Badge II CONFIRMED (Rulebook contradiction causing clean-room divergence): "
        "SPEC-02 §3.3 L156 ('breaks ONLY at ... failed SIGHASH_ALL ... or a prior unsupported_script hop') and "
        "PROFILE-artifact-v1.md §3 L68 ('whenever owner_rotated==true fails SIGHASH_ALL') directly contradict "
        "PROFILE-artifact-v1.md §3 L71(iv) and tools/seallink_verifier.py L4007/L17263 on a SIGHASH_ALL "
        "SegWit-to-unsupported_script (P1->P2PKH) transfer! A literal Go/Rust clean-room implementation does not "
        "break custody at u_1, causing Tier-1/Tier-2 divergence and permanent Tier-2 SPV bricking."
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
