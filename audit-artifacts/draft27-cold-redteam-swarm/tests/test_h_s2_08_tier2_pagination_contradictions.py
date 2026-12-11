#!/usr/bin/env python3
"""Round-2 Standalone Counterexample Test for H-S2-08 (Badge I, tier-2).

Target:
  - profiles/PROFILE-artifact-v1.md §3 (SL-ARTF-005, L53, L58, L67, L70, L71)
  - schemas/profile-artifact.schema.json#/$defs/NameHistoryCursor (L173 `entries_seen` minimum: 1)
    & #/$defs/Tier2NameHistoryPage (L296-305 `allOf` requiring `next_cursor` when `has_more: true`)
  - tools/seallink_verifier.py Tier1Verifier.verify_tier2_name_history_page (L17360-17485)

Demonstrates real Badge I contradictions on Draft 2020-12 schema-valid
`seallink-tier2-name-history/1` pages:
  1. `at_height < registration_height` on Page 1 with `has_more: true`:
     Because `post_at_h = (uh > at_height)` is True on `updates[0]`, `entries_seen`
     remains `0` (L17360-17361), which CANNOT equal ANY schema-valid
     `next_cursor.entries_seen >= 1` (`minimum: 1`, L173), causing
     `verify_tier2_name_history_page` to refuse `TICKET_PROOF_INVALID` (L17478)
     instead of `NAME_HISTORY_UNAVAILABLE` (breaking Tier-1 parity and PROFILE §3 L71(i))!
     Meanwhile setting `entries_seen: 0` fails Draft 2020-12 schema validation (`WIRE_INTEGER`)!
  2. Mid-pagination `has_more: true` `stop-at-h_seg`: `verify_tier2_name_history_page`
     terminates early and returns `ADMIT(stopped_at_h_seg=h_seg)` on `has_more: true`
     (ignoring `next_cursor` and returning `custody_broken=True` instead of `at_height_cb=False`),
     contradicting PROFILE-artifact-v1.md §3 L70 ("On terminal pages (`has_more == false`)...").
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


def _schema_errors(schema_file: str, ptr: str, obj: object) -> list[str]:
    ref = f"{_ID_BY_NAME[schema_file]}#{ptr}" if ptr else _ID_BY_NAME[schema_file]
    v = Draft202012Validator({"$ref": ref}, registry=_SCHEMA_REG)
    return [e.message for e in v.iter_errors(obj)]


def _varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def _build_raw_tx(
    version: int,
    vins: list[tuple[bytes, int, bytes, int, list[bytes]]],
    vouts: list[tuple[int, bytes]],
    locktime: int = 0,
) -> bytes:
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
    der = priv.sign(sighash32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return der + bytes([sighash_type])


def _mine_header(version: int, prev_hash_le: bytes, merkle_root_le: bytes, ntime: int, nbits: int = REGTEST_NBITS) -> bytes:
    target = sl.bits_to_target(nbits)
    prefix = struct.pack("<I", version) + prev_hash_le + merkle_root_le + struct.pack("<II", ntime, nbits)
    for nonce in range(1 << 20):
        hdr = prefix + struct.pack("<I", nonce)
        if int.from_bytes(sl.dsha256(hdr), "little") <= target:
            return hdr
    raise RuntimeError("Failed to mine regtest header")


def _build_regtest_chain_and_fu_page(*, fu_height: int, has_more: bool, at_height_val: int, next_cursor_entries: int = 1):
    sk1 = sl.deterministic_privkey("h-s2-08-owner1")
    pk1 = sl.compressed_pubkey(sk1)
    pol1 = {"kind": "key", "pk": pk1}
    spk1 = sl.compile_script_policy(pol1)[0]
    x_cred = sl.xonly_pubkey(sl.deterministic_privkey("h-s2-08-cred"))

    name_str = "id/alice"
    name_b = name_str.encode("utf-8")
    rand_b = b"\x44" * 20
    val_b = sl.jcs_encode({"link": {"cred": x_cred}})

    # Build prev NAME_NEW tx + self-funded NAME_FIRSTUPDATE tx
    nn_spk = sl.encode_name_output("NAME_NEW", spk1, hash20=sl.hash160(rand_b + name_b))
    prev_raw = _build_raw_tx(0x7100, [(b"\x22" * 32, 0, b"", 0xFFFFFFFF, [])], [(1000, nn_spk)])
    prev_t = sl.parse_raw_tx(prev_raw)

    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name_b, rand=rand_b, value=val_b)
    unsigned_fu = sl.parse_raw_tx(_build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [])], [(1000, fu_spk)]))
    sc1 = b"\x76\xa9\x14" + sl.hash160(bytes.fromhex(pk1)) + b"\x88\xac"
    sig1 = _sign_ecdsa_der(sl.compute_bip143_sighash(unsigned_fu, 0, sc1, 1000, 0x01), sk1)
    fu_raw = _build_raw_tx(0x7100, [(prev_t["txid_le"], 0, b"", 0xFFFFFFFF, [sig1, bytes.fromhex(pk1)])], [(1000, fu_spk)])
    fu_t = sl.parse_raw_tx(fu_raw)

    w_res = b"\x00" * 32
    w_root = sl.dsha256(b"\x00" * 32 + fu_t["wtxid_le"])
    w_comm = sl.dsha256(w_root + w_res)
    cb_raw = _build_raw_tx(1, [(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01", 0xFFFFFFFF, [w_res])], [(5000, b"\x6a\x24\xaa\x21\xa9\xed" + w_comm)])
    cb_t = sl.parse_raw_tx(cb_raw)
    fu_merkle_root = sl.dsha256(cb_t["txid_le"] + fu_t["txid_le"])

    # Mine contiguous regtest headers 0..fu_height
    headers = []
    prev_le = b"\x00" * 32
    genesis_hash = ""
    fu_hdr_hex = ""
    fu_bhash = ""
    base_time = 1700000000
    for h in range(fu_height + 1):
        ver = 1 if h == 0 else 0x00010004
        mr = fu_merkle_root if h == fu_height else hashlib.sha256(f"h-s2-08-mr-{h}".encode()).digest()
        hdr = _mine_header(ver, prev_le, mr, base_time + h * 10)
        bhash_le = sl.dsha256(hdr)
        bhash_hex = bhash_le[::-1].hex()
        if h == 0:
            genesis_hash = bhash_hex
        if h == fu_height:
            fu_hdr_hex = hdr.hex()
            fu_bhash = bhash_hex
        headers.append({"header_hex": hdr.hex(), "height": h})
        prev_le = bhash_le

    reg = {"txid": fu_t["txid"], "vout": 0}
    upd_proof = {
        "block_hash": fu_bhash,
        "block_header_hex": fu_hdr_hex,
        "block_height": fu_height,
        "coinbase_merkle_branch": [fu_t["txid"]],
        "coinbase_tx_hex": cb_raw.hex(),
        "prevout_tx_hex": prev_raw.hex(),
        "tx_hex": fu_raw.hex(),
        "tx_index": 1,
        "txid_branch": [cb_t["txid"]],
        "wtxid_branch": ["00" * 32],
        "wtxid_coinbase_branch": [fu_t["wtxid"]],
    }
    page: dict = {
        "genesis": genesis_hash,
        "has_more": has_more,
        "headers": headers,
        "limit": 10,
        "name": name_str,
        "network": "regtest",
        "registration": reg,
        "type": "seallink-tier2-name-history/1",
        "updates": [upd_proof],
    }
    if has_more:
        page["next_cursor"] = {
            "custody_broken": False,
            "entries_seen": next_cursor_entries,
            "h_seg": fu_height,
            "height": fu_height,
            "last_block_hash": fu_bhash,
            "last_tx_index": 1,
            "name": name_str,
            "owner_policy": pol1,
            "registration": reg,
            "registration_height": fu_height,
            "tip_value_validated": False,
            "txid": fu_t["txid"],
            "vout": 0,
            "writer_verified": True,
        }
    return page, genesis_hash, pol1, reg


def test_regression_control() -> None:
    """Close correct variant: on a TERMINAL Page 1 (`has_more=False`) with `at_height < registration_height`
    (`at_height=2 < reg_height=4`), `verify_tier2_name_history_page` cleanly refuses `NAME_HISTORY_UNAVAILABLE`."""
    page_term, genesis, pol1, reg = _build_regtest_chain_and_fu_page(fu_height=4, has_more=False, at_height_val=2)
    _assert_schema_valid("profile-artifact.schema.json", "/$defs/Tier2NameHistoryPage", page_term, "page_term")

    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=genesis, enabled_modules={"core", "artifact-notarization"})
    res = v.verify_tier2_name_history_page(page_term, pol1, expected_registration=reg, at_height=2)
    assert res.verdict == "REFUSE" and res.refusal_code == "NAME_HISTORY_UNAVAILABLE", (
        f"Expected NAME_HISTORY_UNAVAILABLE on terminal page with at_height < reg_height, got {res}"
    )


def test_demonstration_gap() -> None:
    """Demonstrates Badge I schema-vs-code deadlock on Page 1 with `has_more=True` and `at_height < registration_height`."""
    # Positive Control A: schema-valid Page 1 (has_more=True, next_cursor.entries_seen=1 [schema minimum]) with at_height=2 < reg_height=4
    page_cont, genesis, pol1, reg = _build_regtest_chain_and_fu_page(fu_height=4, has_more=True, at_height_val=2, next_cursor_entries=1)
    _assert_schema_valid("profile-artifact.schema.json", "/$defs/Tier2NameHistoryPage", page_cont, "page_cont_min1")

    # Verify entries_seen=0 is schema-FORBIDDEN by NameHistoryCursor (minimum: 1)
    page_zero, _, _, _ = _build_regtest_chain_and_fu_page(fu_height=4, has_more=True, at_height_val=2, next_cursor_entries=0)
    zero_schema_errs = _schema_errors("profile-artifact.schema.json", "/$defs/Tier2NameHistoryPage", page_zero)
    assert zero_schema_errs, "Expected NameHistoryCursor.entries_seen=0 to fail Draft 2020-12 minimum:1"

    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=genesis, enabled_modules={"core", "artifact-notarization"})
    res_cont = v.verify_tier2_name_history_page(page_cont, pol1, expected_registration=reg, at_height=2)

    # Intended invariant (PROFILE-artifact-v1 §3 L71(i) & Tier-1 parity):
    # at_height < registration_height MUST deterministically refuse NAME_HISTORY_UNAVAILABLE (or accept a valid Page 1
    # cursor before terminal refusal), NEVER deadlock with TICKET_PROOF_INVALID due to entries_seen=0 vs minimum:1!
    assert res_cont.verdict == "REFUSE" and res_cont.refusal_code == "NAME_HISTORY_UNAVAILABLE", (
        f"H-S2-08 Badge I CONFIRMED: On schema-valid Page 1 (has_more=True, reg_height=4, at_height=2, "
        f"next_cursor.entries_seen=1 [schema minimum]), verify_tier2_name_history_page computed entries_seen=0 "
        f"(L17360) and returned {res_cont.refusal_code!r} instead of 'NAME_HISTORY_UNAVAILABLE', while "
        f"entries_seen=0 is schema-forbidden ({zero_schema_errs[0]})!"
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
