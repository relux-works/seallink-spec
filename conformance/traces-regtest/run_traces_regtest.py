#!/usr/bin/env python3
"""
Live Two-Node Namecoin Core nc28.0 Regtest Conformance Harness for SealLink v1.0.0.

Executes eleven end-to-end SealLink protocol traces on two fresh loopback-only
Namecoin Core 28 regtest nodes under strict standard policy (`-acceptnonstdtxn=0`,
`-txindex=1`, `-namehistory=1`), extracting live ChainViews via a stateless cold
`ColdNamecoinObserver` (`tools/nc_rpc_adapter.py`) talking strictly to the independent
read-only peer node B (`-disablewallet=1`, dedicated 9-method `rpcwhitelist` credential
with `-rpcwhitelistdefault=0`) with ZERO writer-side state, and verifying
every step with `tools/seallink_verifier.py`
(`Tier1Verifier(pinned_network="regtest", require_jsonschema=True)`).

Exercises on real nc28.0 regtest:
  - Trace 01: Full `PROFILE-mail-v1` `mail/read` with `executor_ref` provider discovery
              (`id/t1-alice` manifest -> `id/t1-mail-host`), `mailbox_bindings` (`D17-H07`),
              named recipient (`recipient.mode="name"`, `id/t1-bob` authenticated via Q5
              depth-16 `manifest.sets.auth` `AuthEntryProof` — zero `link.nostr` authority),
              `actual_message_meta` MIME/folder check, live `ADMIT`, negative constraint
              check, and real mempool P2WPKH revocation observed on peer B BEFORE mining
              -> `SEAL_SPENT` (durable `subject_kind="seal"` closure per `D24-FIX-12`/`F-28`) -> `SEAL_SPENT` (`0` writes).
  - Trace 02: Live `0x09` origin anchor + `0x0c` name binding; real `P2WSH` 2-of-3
              multisig ward name ownership updated via `createpsbt` + `namepsbt` +
              BIP-143 P2WSH multisig witness; `0x12` initial activation (`both_of_2`),
              active `either_of_2` halt spend, `0x0d` `guardian_slot_pending` CSV
              branch proving BOTH premature `non-BIP68-final` rejection AND post-CSV
              `0x0e` activation, `0x0f` roster transition, `0x10` RECOVERY_CANCEL,
              and live `Tier1Verifier.verify_assent` verdicts (with domain-separated
              `seallink-guardian-approval/1` digests).
  - Trace 03: Real depth-2 delegation with parent `seconds:3600` pool, `mailbox_bindings`,
              2 live on-chain row coins (`row_ordinal` 1 and 2) and sibling child grants,
              crash-before-settlement `UNCERTAIN`, serialized chain-bound `FencedJournal`
              (`chain_scope=("regtest", genesis)`) + `receipt_store` restart replay
              proving preserved `seconds:*` clock watermarks (`QUOTA_CLOCK_REGRESSION`)
              and cached receipt retries (0 writes); PLUS `single_use_1_of_2` P2WSH
              (`0x11` branch-0 grantee consumption vs branch-1 issuer revoke) AND TRUC v3
              zero-fee `P2A` (`0x51024e73`) CPFP revocation package propagated via
              `submitpackage` from node A to peer node B before mining.
  - Trace 04: Live anchored ward origin with 2-of-2 active `either_of_2` guardians
              and `agent/guardian-message` (`strict_drop`, `effect_grant`) `ADMIT` plus
              1-of-2 downgrade refusal (`GUARDIAN_QUORUM_UNMET`) and separate-process
              chain-bound `FencedJournal` restart recovery.
  - Trace 05: Historical eternal credential across live regtest 30-block name expiry AND
              lawful re-registration of the exact same spelling (`id/t5-school`) by a new
              owner — verified from ONE cold-observer `ChainView` proving simultaneously:
              live new owner `ADMIT`, live old-owner pin `NAME_OWNER_MISMATCH`, historical
              eternal diploma `ADMIT`, and post-expiry anchor `NAME_EXPIRED`.
  - Trace 06: Live 78-byte self-describing `0x0c NAME_BINDING` + 82-byte self-describing
              `0x13 VOLUNTARY_REBIND` (`74 B` payload, `82 B <= 83 B` standard `OP_RETURN`
              relayed live under `-acceptnonstdtxn=0`: `T_offer` -> `T_rebind` -> quiet
              maturity -> Step 3 activation), alien legacy `P2PKH` hijack isolation, hostile
              unrelated `0x13` mempool noise immunity (`D20-FIX-09`), and minimal
              `{origin/1, active B_3}` lifetime backup without `B_1`/`B_2` JSON (`D20-DEC-8`).
  - Trace 07: Live `0x14 LOG_CHECKPOINT` (`release` + `notary` logs with transitive
              `checkpoint_state_id(payload)` `prev_checkpoint_id`/`C_i`, no `denials_delta_root`),
              `PROFILE-artifact-v1` Gatekeeper `hardened`, post-rotation `StateRecordInclusion`,
              live P2WSH `branch` (`either_of_2`) `OwnerScriptPolicy` cold recovery from
              `wit[-1]` (`D17-B15`), and real mined 4-step P2WSH 2-page `SegWitNameUpdateProof`
              Tier-2 SPV fixture with verifier-carried `expected_cursor` (`L4-01`).
  - Trace 08: `v1.0.0-draft.17` live verification (cleanly separating `live_verdicts` from
              `offline_supplementary_checks` per `L4-26`):
              (1) BIP-68 CSV `delay_blocks = 65535` (`03ffff00`) create + cancel under
                  `-acceptnonstdtxn=0` + real `128` (`028000`) spend at `h + 127` (fail)
                  and `h + 128` (pass);
              (2) Full `0x14` `role="cred"` lifecycle (`checkpoint_state_id` transitive
                  binding, subject expiry after `h_cp` survival, reversible
                  `LOG_ENTRY_REVOKED` -> `reinstatement`, honest RBF reorg via
                  `invalidateblock` without false `LOG_COMPROMISED`, Modes 2/3/4 fraud incl.
                  `absent`-slot & queued rotation window, AND real on-chain `0x0B` break
                  inside `OP_NAME_UPDATE` (`nVersion=0x7100`, `signing_digest`) verified
                  cold -> `CRED_ISSUER_CLOSED` (`L4-24`));
              (3) Sparse masked sets `D = 16/20/34` (`seallink-set-head/1` + mempool seal spend
                  + `operator_min_depth = 6` + `SL-IDEN-003` dormant `{"p": H}`);
              (4) Real `ssh-keygen -Y sign -n seallink-v1` + `webauthn-fido2` (`UP`/`UV`,
                  DER->low-S, `UP=0` refuse, module gating, `purpose="auth-challenge"`) +
                  `not_after_unix` via `rebracket_tip` with `mailbox_bindings`;
              (5) Offline supplementary checks (`seq = 1005` iterative `0x14` walk,
                  Tier-2 SPV mainnet `height = 0` without `trusted_checkpoint`,
                  `parentBlock.IsAuxpow()`, unregistered `nmc:main` -> `CHAIN_MISMATCH`).

  - Trace 10: nested v2 activation, rolling suspension and repair, signed manifest, handover of keys,
              both scoped break publications, atomic cold recovery and terminal actor retirement.
              Three further registrations prove signed product issuance, withdrawal, checkpoint
              and freeze, direct and batched assent, arbiter termination and a child row spend.

  - Trace 11: signed artifact publication, proof-of-cause upgrade, independent
              checkpoint counters, a three-log gate, target veto, reinstatement,
              freeze and a historical read through the SealLink evidence producer.

Zero external cryptographic dependencies beyond Python stdlib + `jsonschema` +
repository `tools/seallink_pqc.py`, `tools/seallink_ref.py`, `tools/seallink_verifier.py`, and `tools/nc_rpc_adapter.py`.
"""

from __future__ import annotations

import argparse
import copy
from decimal import Decimal
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_pqc as pqc  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import verify_rc1_gate as rc1_gate  # noqa: E402

NAMECOIN_TX_VERSION = 0x7100
MIN_NAME_SAT = 1_000_000  # 0.01 NMC (Namecoin Core MinNameCoinAmount)
SEAL_SAT = 500_000        # 0.005 NMC (covers single-input revocation fee + change)
FEE_SAT = 200_000         # 0.002 NMC (well above Namecoin Core 0.001 NMC/kB minrelaytxfee)


def _validate_chainview_snapshot(ch_dict: dict[str, Any]) -> str | None:
    """Validate a ColdNamecoinObserver snapshot against closed conformance/schemas/chainview.schema.json."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012

    resources = []
    for sp in sorted((REPO_ROOT / "schemas").glob("*.schema.json")):
        sdoc = json.loads(sp.read_text(encoding="utf-8"))
        uri = sdoc.get("$id", f"https://seallink.org/schemas/{sp.name}")
        resources.append((uri, Resource.from_contents(sdoc, default_specification=DRAFT202012)))
    cv_path = REPO_ROOT / "conformance" / "schemas" / "chainview.schema.json"
    cv_doc = json.loads(cv_path.read_text(encoding="utf-8"))
    cv_uri = cv_doc.get("$id", "https://seallink.org/conformance/schemas/chainview.schema.json")
    resources.append((cv_uri, Resource.from_contents(cv_doc, default_specification=DRAFT202012)))
    reg = Registry().with_resources(resources)
    val = Draft202012Validator({"$ref": f"{cv_uri}#/$defs/ChainViewSnapshot"}, registry=reg)
    err = next(val.iter_errors(ch_dict), None)
    return str(err) if err is not None else None


def _read_current_spec_version() -> str:
    """Dynamically read the active protocol version from spec/SPEC-00-architecture.md (D23-FIX-15)."""
    spec0 = (REPO_ROOT / "spec" / "SPEC-00-architecture.md").read_text(encoding="utf-8")
    m = re.search(r"^- \*\*Version:\*\*\s*`([^`\n]+)`$", spec0, re.MULTILINE)
    if not m:
        raise RuntimeError("Could not parse protocol version from spec/SPEC-00-architecture.md")
    return m.group(1)


def _artifact_targets() -> list[Path]:
    """The 5 executable Python scripts plus all 33 normative schemas and registries (20 `schemas/`, 2
    `conformance/schemas/`, 11 `registry/`) of the pinned 47-file corpus (RT-B H-S6-08 / C-S6-02)."""
    return [
        REPO_ROOT / "conformance" / "traces-regtest" / "run_traces_regtest.py",
        REPO_ROOT / "tools" / "seallink_ref.py",
        REPO_ROOT / "tools" / "seallink_pqc.py",
        REPO_ROOT / "tools" / "seallink_verifier.py",
        REPO_ROOT / "tools" / "nc_rpc_adapter.py",
    ] + [REPO_ROOT / rel for rel in rc1_gate.PINNED_NORMATIVE_FILES if rel.endswith(".json")]


def _collect_artifact_hashes() -> dict[str, str]:
    """Record exact raw SHA-256 digests of reference tools, runner script, registries, and schemas for provenance in observed-traces.json."""
    out: dict[str, str] = {}
    for p in _artifact_targets():
        if p.is_file():
            out[str(p.relative_to(REPO_ROOT))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _collect_artifact_content_hashes(tag: str) -> dict[str, str]:
    """Record release-label-normalized SHA-256 digests (D23-FIX-15 / FORK #1 Option A):
    normative schemas/registries use verify_rc1_gate.normalize_normative_file(rel, raw, tag);
    the 5 executable Python scripts are hashed raw byte-for-byte."""
    out: dict[str, str] = {}
    for p in _artifact_targets():
        if not p.is_file():
            continue
        rel = str(p.relative_to(REPO_ROOT))
        raw = p.read_bytes()
        if rel.endswith(".py"):
            out[rel] = hashlib.sha256(raw).hexdigest()
        else:
            norm = rc1_gate.normalize_normative_file(rel, raw, tag)
            out[rel] = hashlib.sha256(norm).hexdigest()
    return out


# ============================================================================
# 1. Pure-Python RFC 6979 Low-S DER secp256k1 ECDSA & BIP-143 SegWit v0 Builder
# ============================================================================

def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _rfc6979_k_secp256k1(sk_bytes: bytes, msg32: bytes) -> int:
    """Deterministic RFC 6979 nonce for secp256k1 ECDSA (HMAC-SHA256)."""
    n = sl._N
    z_int = int.from_bytes(msg32, "big") % n
    bx = sk_bytes + z_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + bx, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < n:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(val: int) -> bytes:
    b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def ecdsa_sign_der_low_s(msg32: bytes, sk_bytes: bytes, sighash_type: int = 0x01) -> bytes:
    """Strict BIP-62 low-S, BIP-66 DER secp256k1 ECDSA signature + sighash byte."""
    n = sl._N
    d = int.from_bytes(sk_bytes, "big")
    z = int.from_bytes(msg32, "big")
    k = _rfc6979_k_secp256k1(sk_bytes, msg32)
    pt = sl._point_mul(sl._G, k)
    assert pt is not None
    r = pt[0] % n
    s = (pow(k, n - 2, n) * (z + r * d)) % n
    if s > n // 2:
        s = n - s
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body + bytes([sighash_type])


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"regtest-nc28-{label}")
    comp_hex = sl.compressed_pubkey(sk)
    return {
        "label": label,
        "sk": sk,
        "comp": comp_hex,
        "comp_bytes": bytes.fromhex(comp_hex),
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": b"\x00\x14" + sl.hash160(bytes.fromhex(comp_hex)),
    }


def _bip143_sighash(
    version: int,
    inputs: list[dict[str, Any]],
    outputs: list[tuple[int, bytes]],
    locktime: int,
    in_idx: int,
    script_code: bytes,
    value_sat: int,
    sighash_type: int = 0x01,
) -> bytes:
    prevouts = b"".join(bytes.fromhex(i["txid"])[::-1] + struct.pack("<I", i["vout"]) for i in inputs)
    seqs = b"".join(struct.pack("<I", i.get("sequence", 0xFFFFFFFD)) for i in inputs)
    outs = [struct.pack("<Q", val) + varint(len(spk)) + spk for val, spk in outputs]
    inp = inputs[in_idx]
    base_sh = sighash_type & 0x1F
    h_prevouts = b"\x00" * 32 if (sighash_type & 0x80) else dsha256(prevouts)
    h_seqs = b"\x00" * 32 if ((sighash_type & 0x80) or base_sh in (0x02, 0x03)) else dsha256(seqs)
    # BIP-143 hashOutputs: ALL hashes every output, SINGLE only outputs[in_idx] (00*32 past the last output), NONE none.
    if base_sh not in (0x02, 0x03):
        h_outs = dsha256(b"".join(outs))
    elif base_sh == 0x03 and in_idx < len(outs):
        h_outs = dsha256(outs[in_idx])
    else:
        h_outs = b"\x00" * 32
    preimage = (
        struct.pack("<I", version)
        + h_prevouts
        + h_seqs
        + bytes.fromhex(inp["txid"])[::-1]
        + struct.pack("<I", inp["vout"])
        + varint(len(script_code))
        + script_code
        + struct.pack("<Q", value_sat)
        + struct.pack("<I", inp.get("sequence", 0xFFFFFFFD))
        + h_outs
        + struct.pack("<I", locktime)
        + struct.pack("<I", sighash_type)
    )
    return dsha256(preimage)


def build_signed_tx(
    inputs: list[dict[str, Any]],
    outputs: list[tuple[int, bytes]],
    *,
    version: int = 2,
    locktime: int = 0,
) -> tuple[str, str]:
    """Build and sign a SegWit v0 / P2A Bitcoin or Namecoin transaction.

    Each input dict has:
      txid (str), vout (int), value_sat (int), sequence (optional int, default 0xfffffffd),
      kind:
        - "p2wpkh": signer=kp
        - "p2wsh_multisig": witness_script=bytes, signers=[kp1, kp2, ...] (in sorted pk order)
        - "p2wsh_single_key_branch": witness_script=bytes, signer=kp, selectors=[bytes, ...]
        - "p2a": (empty witness stack)
    Returns (txid_hex, raw_tx_hex).
    """
    witnesses: list[list[bytes]] = []
    for idx, inp in enumerate(inputs):
        kind = inp["kind"]
        if kind == "p2wpkh":
            k = inp["signer"]
            sh_t = int(inp.get("sighash_type", 0x01))
            sc = b"\x76\xa9\x14" + sl.hash160(k["comp_bytes"]) + b"\x88\xac"
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, sc, inp["value_sat"], sighash_type=sh_t)
            sig = ecdsa_sign_der_low_s(sh, k["sk"], sighash_type=sh_t)
            witnesses.append([sig, k["comp_bytes"]])
        elif kind == "p2wsh_multisig":
            ws = inp["witness_script"]
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, ws, inp["value_sat"])
            # Sort signers by compressed pubkey to match canonical sorted multisig witnessScript!
            ordered = sorted(inp["signers"], key=lambda x: x["comp"])
            sigs = [ecdsa_sign_der_low_s(sh, k["sk"]) for k in ordered]
            witnesses.append([b""] + sigs + [ws])
        elif kind == "p2wsh_single_key_branch":
            ws = inp["witness_script"]
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, ws, inp["value_sat"])
            sig = ecdsa_sign_der_low_s(sh, inp["signer"]["sk"])
            witnesses.append([sig] + list(inp.get("selectors", [])) + [ws])
        elif kind == "p2wsh_branch_both":
            # Native P2WSH both_of_2(a_spec, b_spec) supporting 1-key OR m-of-n BranchKeySpec (Decision 6A)
            ws = inp["witness_script"]
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, ws, inp["value_sat"])
            a_spec, b_spec = inp["a_spec"], inp["b_spec"]
            lo, hi = sorted([a_spec, b_spec], key=sl._branch_spec_sort_key)
            def _clause_items(spec: Any, signers_for: list[dict[str, Any]]) -> list[bytes]:
                if isinstance(spec, str):
                    return [ecdsa_sign_der_low_s(sh, signers_for[0]["sk"])]
                ordered = sorted(signers_for, key=lambda x: x["comp"])
                return [b""] + [ecdsa_sign_der_low_s(sh, k["sk"]) for k in ordered]
            lo_signers = inp["a_signers"] if lo == a_spec else inp["b_signers"]
            hi_signers = inp["b_signers"] if lo == a_spec else inp["a_signers"]
            # Script executes lo (VERIFY) then hi -> witness pushes hi first, then lo on top!
            witnesses.append(_clause_items(hi, hi_signers) + _clause_items(lo, lo_signers) + [ws])
        elif kind == "p2wsh_branch_either":
            # Native P2WSH either_of_2(a_spec, b_spec) with BranchKeySpec (OP_IF lo OP_ELSE hi OP_ENDIF)
            ws = inp["witness_script"]
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, ws, inp["value_sat"])
            a_spec, b_spec = inp["a_spec"], inp["b_spec"]
            lo, _hi = sorted([a_spec, b_spec], key=sl._branch_spec_sort_key)
            chosen_spec = inp["chosen_spec"]
            chosen_signers = inp["signers"]
            if isinstance(chosen_spec, str):
                items = [ecdsa_sign_der_low_s(sh, chosen_signers[0]["sk"])]
            else:
                ordered = sorted(chosen_signers, key=lambda x: x["comp"])
                items = [b""] + [ecdsa_sign_der_low_s(sh, k["sk"]) for k in ordered]
            selector = b"\x01" if chosen_spec == lo else b""
            witnesses.append(items + [selector, ws])
        elif kind == "p2wsh_arbiter_or_both":
            # Native P2WSH arbiter_or_both(a, b, arbiter): OP_IF OP_2 <a> <b> OP_2 OP_CHECKMULTISIG OP_ELSE <arbiter> OP_ENDIF
            ws = inp["witness_script"]
            sh = _bip143_sighash(version, inputs, outputs, locktime, idx, ws, inp["value_sat"])
            branch = inp["branch"]
            if branch == "both_together":
                ordered = sorted(inp["signers"], key=lambda x: x["comp"])
                sigs = [ecdsa_sign_der_low_s(sh, k["sk"]) for k in ordered]
                witnesses.append([b""] + sigs + [b"\x01", ws])
            elif branch == "arbiter":
                arb_spec = inp["arbiter_spec"]
                if isinstance(arb_spec, str):
                    items = [ecdsa_sign_der_low_s(sh, inp["signers"][0]["sk"])]
                else:
                    ordered = sorted(inp["signers"], key=lambda x: x["comp"])
                    items = [b""] + [ecdsa_sign_der_low_s(sh, k["sk"]) for k in ordered]
                witnesses.append(items + [b"", ws])
            else:
                raise ValueError(f"Unsupported arbiter_or_both branch: {branch}")
        elif kind == "p2a":
            witnesses.append([])
        else:
            raise ValueError(f"Unsupported input kind: {kind}")

    vin_b = varint(len(inputs)) + b"".join(
        bytes.fromhex(i["txid"])[::-1]
        + struct.pack("<I", i["vout"])
        + b"\x00"
        + struct.pack("<I", i.get("sequence", 0xFFFFFFFD))
        for i in inputs
    )
    vout_b = varint(len(outputs)) + b"".join(
        struct.pack("<Q", val) + varint(len(spk)) + spk for val, spk in outputs
    )
    base_tx = struct.pack("<I", version) + vin_b + vout_b + struct.pack("<I", locktime)
    txid = dsha256(base_tx)[::-1].hex()
    has_wit = any(len(w) > 0 for w in witnesses)
    if has_wit:
        wit_b = b"".join(
            varint(len(stack)) + b"".join(varint(len(item)) + item for item in stack)
            for stack in witnesses
        )
        full_tx = struct.pack("<I", version) + b"\x00\x01" + vin_b + vout_b + wit_b + struct.pack("<I", locktime)
    else:
        full_tx = base_tx
    return txid, full_tx.hex()


def op_return_spk(action_byte: int, digest_hex: str) -> bytes:
    """Build exact OP_RETURN <40-byte SLNK frame> scriptPubKey (sl.encode_opreturn includes 0x6a + push)."""
    return sl.encode_opreturn(action_byte, digest_hex)


def encode_0c_spk(binding_obj: dict[str, Any]) -> bytes:
    """Build exact 78-byte self-describing 0x0c NAME_BINDING scriptPubKey (D20-DEC-8)."""
    reg = binding_obj["registration"]
    spk = sl.encode_opreturn(
        0x0C,
        sl.object_id(binding_obj),
        reg_txid_hex=reg["txid"],
        reg_vout=int(reg["vout"]),
    )
    assert len(spk) == 78, f"Expected 78-byte 0x0c scriptPubKey (D20-DEC-8), got {len(spk)}"
    return spk


# ============================================================================
# 2. Two-Node Loopback-Only Namecoin Core nc28.0 Harness + Live RPC ChainView
# ============================================================================

class RegtestCluster:
    """Manages two fresh loopback-only Namecoin Core 28 regtest nodes."""

    def __init__(self, bin_dir: Path, work_dir: Path) -> None:
        self.bin_dir = bin_dir.resolve(strict=True)
        self.work_dir = work_dir.resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.dirs = [
            Path(tempfile.mkdtemp(prefix=f"nc28-node{i}-", dir=self.work_dir)).resolve()
            for i in range(2)
        ]
        socks = [socket.socket() for _ in range(4)]
        for s in socks:
            s.bind(("127.0.0.1", 0))
        self.ports = [s.getsockname()[1] for s in socks]
        for s in socks:
            s.close()
        self.procs: list[subprocess.Popen[Any]] = []
        self.fund_key = kp("cluster-funder")
        self.fund_addr = ""
        self.genesis_hash = ""
        self.coinbase_pool: list[dict[str, Any]] = []
        self.observed_txids: list[str] = []
        # A-14: Dedicated least-privilege read-only RPC credentials for Node B ColdNamecoinObserver
        self.obs_user = "seallink_obs"
        self.obs_password = "seallink-regtest-readonly-obs-pass"
        self.admin_user = "harness_admin"
        self.admin_password = "seallink-regtest-harness-admin-pass"
        self.obs_whitelist = (
            "getblock,getblockchaininfo,getblockhash,getblockheader,"
            "getindexinfo,getrawmempool,getrawtransaction,gettxout,name_history"
        )
        self.admin_whitelist = (
            self.obs_whitelist
            + ",getbestblockhash,getblockcount,getpeerinfo,invalidateblock,name_show,reconsiderblock,stop"
        )
        # R19-3 RPC hygiene: store admin credentials in mode-0600 conf file (never expose -rpcpassword in process argv!)
        self.admin_conf = self.dirs[1] / "admin-cli.conf"
        self.admin_conf.write_text(
            f"rpcuser={self.admin_user}\nrpcpassword={self.admin_password}\n",
            encoding="utf-8",
        )
        os.chmod(self.admin_conf, 0o600)

    @staticmethod
    def _rpcauth_line(username: str, password: str, salt_hex: str) -> str:
        pw_hmac = hmac.new(salt_hex.encode("utf-8"), password.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{username}:{salt_hex}${pw_hmac}"

    def new_cold_observer(self, *, network: str = "regtest", rpc_counter: dict[str, int] | None = None) -> nca.ColdNamecoinObserver:
        """Instantiate a fresh stateless ColdNamecoinObserver with ZERO writer-side state using Node B's read-only rpcwhitelist user."""
        raw_read = nca.make_cli_rpc(
            self.bin_dir,
            self.dirs[1],
            self.ports[1],
            regtest=True,
            rpcuser=self.obs_user,
            rpcpassword=self.obs_password,
        )
        if rpc_counter is not None:
            def _counted_read(method: str, *args: Any, wait: bool = False) -> Any:
                rpc_counter[method] = rpc_counter.get(method, 0) + 1
                return raw_read(method, *args, wait=wait)
            read_fn = _counted_read
        else:
            read_fn = raw_read
        return nca.ColdNamecoinObserver(
            read_fn,
            [("node-a-local", nca.make_cli_rpc(self.bin_dir, self.dirs[0], self.ports[0], regtest=True))],
            network=network,
            clock_mode="regtest_deterministic",
            allow_local_clock_for_testing=True,
        )

    def rpc(self, node: int, method: str, *args: Any, wait: bool = False) -> Any:
        cmd = [
            str(self.bin_dir / "namecoin-cli"),
            "-regtest",
            f"-datadir={self.dirs[node]}",
            f"-rpcport={self.ports[node]}",
            "-rpcconnect=127.0.0.1",
            "-stdin",
        ]
        if node == 1:
            cmd.append(f"-conf={self.admin_conf}")
        if wait:
            cmd.extend(["-rpcwait", "-rpcwaittimeout=25"])
        cmd.append(method)
        vals = [v if isinstance(v, str) else json.dumps(v, separators=(",", ":")) for v in args]
        p = subprocess.run(
            cmd,
            input="\n".join(vals) + ("\n" if vals else ""),
            text=True,
            capture_output=True,
            timeout=30,
        )
        if p.returncode != 0:
            raise RuntimeError(f"node[{node}] {method} failed: {p.stderr.strip()[:400]}")
        out = p.stdout.strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except ValueError:
            return out

    @staticmethod
    def until(pred: Any, limit: float = 180.0) -> bool:
        t0 = time.monotonic()
        while time.monotonic() - t0 < limit:
            if pred():
                return True
            time.sleep(0.15)
        return False

    def start(self) -> dict[str, Any]:
        common_flags = [
            "-regtest",
            "-server=1",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            "-listen=1",
            "-listenonion=0",
            "-onion=0",
            "-onlynet=ipv4",
            "-connect=0",
            "-dnsseed=0",
            "-fixedseeds=0",
            "-discover=0",
            "-txindex=1",
            "-namehistory=1",
            "-acceptnonstdtxn=0",
            "-printtoconsole=0",
            "-par=2",
        ]
        for i in range(2):
            if i == 1:
                extra = [
                    "-disablewallet=1",
                    f"-rpcauth={self._rpcauth_line(self.obs_user, self.obs_password, 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4')}",
                    f"-rpcauth={self._rpcauth_line(self.admin_user, self.admin_password, 'f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3')}",
                    "-rpcwhitelistdefault=0",
                    f"-rpcwhitelist={self.obs_user}:{self.obs_whitelist}",
                    f"-rpcwhitelist={self.admin_user}:{self.admin_whitelist}",
                ]
            else:
                extra = []
            cmd = [
                str(self.bin_dir / "namecoind"),
                f"-datadir={self.dirs[i]}",
                f"-rpcport={self.ports[i]}",
                f"-port={self.ports[2 + i]}",
                f"-bind=127.0.0.1:{self.ports[2 + i]}",
                *common_flags,
                *extra,
            ]
            self.procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for i in range(2):
            info = self.rpc(i, "getblockchaininfo", wait=True)
            assert info["chain"] == "regtest"
        # A-14 live proof: verify read-only observer user CANNOT invoke privileged RPCs (sendrawtransaction/invalidateblock)!
        obs_rpc_probe = nca.make_cli_rpc(
            self.bin_dir, self.dirs[1], self.ports[1], regtest=True, rpcuser=self.obs_user, rpcpassword=self.obs_password
        )
        assert obs_rpc_probe("getblockchaininfo")["chain"] == "regtest"
        try:
            obs_rpc_probe("sendrawtransaction", "00")
            raise AssertionError("Node B rpcwhitelist unexpectedly permitted sendrawtransaction for seallink_obs!")
        except RuntimeError as exc:
            assert "403" in str(exc) or "forbidden" in str(exc).lower() or "not allowed" in str(exc).lower(), (
                f"Expected HTTP 403 / forbidden from rpcwhitelist, got: {exc}"
            )
        # Connect outbound from Node A -> Node B so Node A uses fast 2s outbound inventory trickle (not 5s inbound)
        self.rpc(0, "addnode", f"127.0.0.1:{self.ports[3]}", "onetry")
        assert self.until(
            lambda: all(len(self.rpc(i, "getpeerinfo")) == 1 and self.rpc(i, "getpeerinfo")[0]["version"] > 0 for i in range(2)),
            limit=60.0,
        ), "node A and node B failed to establish loopback peer connection"

        self.genesis_hash = self.rpc(0, "getblockhash", 0)
        assert self.rpc(1, "getblockhash", 0) == self.genesis_hash
        net_info = self.rpc(0, "getnetworkinfo")

        # Derive bech32 address for cluster funder key and mine 175 blocks -> 75 mature coinbase UTXOs
        desc = self.rpc(0, "getdescriptorinfo", f"wpkh({self.fund_key['comp']})")["descriptor"]
        self.fund_addr = self.rpc(0, "deriveaddresses", desc)[0]
        blocks = self.rpc(0, "generatetoaddress", 175, self.fund_addr)
        assert self.until(lambda: self.rpc(1, "getbestblockhash") == blocks[-1], limit=180.0)
        for bh in blocks[:75]:
            cb = self.rpc(0, "getblock", bh, 2)["tx"][0]
            out = next(x for x in cb["vout"] if x["scriptPubKey"].get("address") == self.fund_addr)
            self.coinbase_pool.append({
                "txid": cb["txid"],
                "vout": out["n"],
                "value_sat": int(Decimal(str(out["value"])) * 100_000_000),
                "kind": "p2wpkh",
                "signer": self.fund_key,
            })
        return {
            "subversion": net_info["subversion"],
            "version": net_info["version"],
            "regtest_genesis_hash": self.genesis_hash,
            "initial_tip_height": self.rpc(1, "getblockcount"),
        }

    def stop(self) -> bool:
        for i, p in enumerate(self.procs):
            if p.poll() is None:
                try:
                    self.rpc(i, "stop")
                except Exception:
                    p.terminate()
        for p in self.procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        stopped = all(p.poll() is not None for p in self.procs)
        for d in self.dirs:
            if d.exists():
                shutil.rmtree(d)
        return stopped

    def next_funding_utxo(self) -> dict[str, Any]:
        return self.coinbase_pool.pop(0)

    def mine(self, n: int = 1) -> list[str]:
        blocks = self.rpc(0, "generatetoaddress", n, self.fund_addr)
        assert self.until(lambda: self.rpc(1, "getbestblockhash") == blocks[-1], limit=180.0), "peer B did not sync mined block"
        return blocks

    def mine_raw_txs(self, raw_txs: list[str], txids: list[str] | None = None) -> str:
        """Mine consensus-valid (possibly non-standard, e.g. non-minimal OP_IF CastToBool) raw transactions via generateblock and sync Node B."""
        res = self.rpc(0, "generateblock", self.fund_addr, raw_txs)
        bh = res["hash"]
        assert self.until(lambda: self.rpc(1, "getbestblockhash") == bh, limit=180.0), "peer B did not sync generateblock"
        for tid in txids or []:
            if tid not in self.observed_txids:
                self.observed_txids.append(tid)
        return bh

    def broadcast_and_wait_peer(self, raw_hex: str) -> str:
        txid = self.rpc(0, "sendrawtransaction", raw_hex)
        assert self.until(lambda: txid in self.rpc(1, "getrawmempool"), limit=180.0), f"tx {txid} not observed in peer B mempool"
        if txid not in self.observed_txids:
            self.observed_txids.append(txid)
        return txid

    def split_funding(self, count: int, each_sat: int = 50_000_000) -> list[dict[str, Any]]:
        """Split one mature coinbase UTXO into `count` equal P2WPKH UTXOs for self.fund_key."""
        src = self.next_funding_utxo()
        outs = [(each_sat, self.fund_key["p2wpkh_spk"]) for _ in range(count)]
        rem = src["value_sat"] - count * each_sat - FEE_SAT
        if rem > 10_000:
            outs.append((rem, self.fund_key["p2wpkh_spk"]))
        txid, raw_hex = build_signed_tx([src], outs)
        self.broadcast_and_wait_peer(raw_hex)
        self.mine(1)
        if rem >= 500_000_000:
            self.coinbase_pool.append({
                "txid": txid,
                "vout": count,
                "value_sat": rem,
                "kind": "p2wpkh",
                "signer": self.fund_key,
            })
        return [
            {"txid": txid, "vout": idx, "value_sat": each_sat, "kind": "p2wpkh", "signer": self.fund_key}
            for idx in range(count)
        ]

    def register_names_batch(self, specs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Register a batch of Namecoin names on live nc28.0 regtest:
        NAME_NEW -> mine 13 blocks (maturity >= 12) -> NAME_FIRSTUPDATE -> mine 1 block.

        Each spec: {"name": str, "owner_policy": ScriptPolicy, "value_obj": dict, "rand_label": str}
        Returns {name: {"registration": {txid, vout}, "first_txid": str, "first_raw": str,
                        "new_txid": str, "new_raw": str, "value_sat": int, "owner_policy": dict,
                        "height": int}}.
        """
        funds = self.split_funding(len(specs) * 3, each_sat=3_000_000)
        new_recs: list[dict[str, Any]] = []
        nn_txids: set[str] = set()
        for idx, sp in enumerate(specs):
            name_b = sp["name"].encode("utf-8")
            rand_b = sl.sha256(f"rand-{sp['rand_label']}".encode("utf-8"))[:20]
            h20 = sl.hash160(rand_b + name_b)
            # Self-funded D17-B02 registrations lock NAME_NEW to the owner's trailing_spk directly so
            # OP_NAME_FIRSTUPDATE spends a self-owned SegWit NAME_NEW with SIGHASH_ALL (0x01)!
            if sp.get("self_fund"):
                nn_trailing_spk, nn_ws = sl.compile_script_policy(sp["owner_policy"])
            else:
                nn_trailing_spk, nn_ws = self.fund_key["p2wpkh_spk"], None
            nn_spk = sl.encode_name_output("NAME_NEW", nn_trailing_spk, hash20=h20)
            f = funds[idx * 3]
            change = f["value_sat"] - MIN_NAME_SAT - FEE_SAT
            txid, raw_hex = build_signed_tx(
                [f],
                [(MIN_NAME_SAT, nn_spk), (change, self.fund_key["p2wpkh_spk"])],
                version=NAMECOIN_TX_VERSION,
            )
            self.rpc(0, "sendrawtransaction", raw_hex)
            nn_txids.add(txid)
            new_recs.append({"spec": sp, "rand_b": rand_b, "new_txid": txid, "new_raw": raw_hex, "nn_ws": nn_ws})
        assert self.until(lambda: nn_txids <= set(self.rpc(1, "getrawmempool")), limit=180.0)
        self.mine(13)  # 1 block to confirm NAME_NEW + 12 blocks maturity!

        out_map: dict[str, dict[str, Any]] = {}
        fu_txids: set[str] = set()
        for idx, nr in enumerate(new_recs):
            sp = nr["spec"]
            name = sp["name"]
            val_b = sl.jcs_encode(sp["value_obj"])
            assert len(val_b) <= 520, f"Name value > 520B: {len(val_b)}"
            trailing_spk, ws = sl.compile_script_policy(sp["owner_policy"])
            fu_spk = sl.encode_name_output(
                "NAME_FIRSTUPDATE", trailing_spk, name=name.encode("utf-8"), rand=nr["rand_b"], value=val_b
            )
            f_extra = funds[idx * 3 + 1]
            if sp.get("self_fund"):
                if sp.get("owner_signers"):
                    assert nr["nn_ws"] is not None
                    nn_in = {
                        "txid": nr["new_txid"],
                        "vout": 0,
                        "value_sat": MIN_NAME_SAT,
                        "kind": "p2wsh_multisig",
                        "witness_script": nr["nn_ws"],
                        "signers": sp["owner_signers"],
                    }
                else:
                    nn_in = {"txid": nr["new_txid"], "vout": 0, "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": sp["owner_kp"]}
            else:
                nn_in = {"txid": nr["new_txid"], "vout": 0, "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": self.fund_key}
            change = f_extra["value_sat"] - FEE_SAT
            fu_txid, fu_raw = build_signed_tx(
                [nn_in, f_extra],
                [(MIN_NAME_SAT, fu_spk), (change, self.fund_key["p2wpkh_spk"])],
                version=NAMECOIN_TX_VERSION,
            )
            self.rpc(0, "sendrawtransaction", fu_raw)
            fu_txids.add(fu_txid)
            out_map[name] = {
                "registration": {"txid": fu_txid, "vout": 0},
                "first_txid": fu_txid,
                "first_raw": fu_raw,
                "new_txid": nr["new_txid"],
                "new_raw": nr["new_raw"],
                "current_txid": fu_txid,
                "current_vout": 0,
                "value_sat": MIN_NAME_SAT,
                "owner_policy": sp["owner_policy"],
                "witness_script": ws,
            }
        assert self.until(lambda: fu_txids <= set(self.rpc(1, "getrawmempool")), limit=180.0)
        self.mine(1)
        tip_h = self.rpc(1, "getblockcount")
        for name, rec in out_map.items():
            rec["height"] = tip_h
            shown = self.rpc(1, "name_show", name)
            assert shown["txid"] == rec["first_txid"], f"peer B name_show mismatch for {name}"

        # Batch owner-authored OP_NAME_UPDATE (SL-LDGR-007 SIGHASH_ALL writer proof) for all P2WPKH names!
        upd_txids: set[str] = set()
        upd_pending: list[tuple[str, str, str, dict[str, Any]]] = []
        for idx, nr in enumerate(new_recs):
            sp = nr["spec"]
            owner_kp = sp.get("owner_kp")
            if owner_kp is None or sp.get("skip_auto_update"):
                continue
            name = sp["name"]
            rec = out_map[name]
            val_b = sl.jcs_encode(sp["value_obj"])
            trailing_spk, _ = sl.compile_script_policy(rec["owner_policy"])
            upd_spk = sl.encode_name_output("NAME_UPDATE", trailing_spk, name=name.encode("utf-8"), value=val_b)
            f_upd = funds[idx * 3 + 2]
            name_in = {"txid": rec["current_txid"], "vout": 0, "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": owner_kp}
            u_txid, u_raw = build_signed_tx(
                [name_in, f_upd],
                [(MIN_NAME_SAT, upd_spk), (f_upd["value_sat"] - FEE_SAT, self.fund_key["p2wpkh_spk"])],
                version=NAMECOIN_TX_VERSION,
            )
            self.rpc(0, "sendrawtransaction", u_raw)
            upd_txids.add(u_txid)
            upd_pending.append((name, u_txid, u_raw, rec["owner_policy"]))
        if upd_txids:
            assert self.until(lambda: upd_txids <= set(self.rpc(1, "getrawmempool")), limit=180.0)
            self.mine(1)
            tip_h = self.rpc(1, "getblockcount")
            for name, u_txid, u_raw, pol in upd_pending:
                rec = out_map[name]
                rec["current_txid"] = u_txid
                rec["current_vout"] = 0
                rec["update_txid"] = u_txid
                rec["update_raw"] = u_raw
                rec["height"] = tip_h
        return out_map

    def update_name_p2wpkh(
        self,
        name_rec: dict[str, Any],
        name: str,
        owner_kp: dict[str, Any],
        new_value_obj: dict[str, Any],
        new_owner_policy: dict[str, Any] | None = None,
        extra_outputs: list[tuple[int, bytes]] | None = None,
    ) -> tuple[str, str]:
        """Perform a real OP_NAME_UPDATE spending a P2WPKH name UTXO and mine 1 block."""
        val_b = sl.jcs_encode(new_value_obj)
        assert len(val_b) <= 520
        pol = new_owner_policy or name_rec["owner_policy"]
        trailing_spk, ws = sl.compile_script_policy(pol)
        upd_spk = sl.encode_name_output("NAME_UPDATE", trailing_spk, name=name.encode("utf-8"), value=val_b)
        extra_sat = sum(v for v, _ in (extra_outputs or []))
        fee_in = self.split_funding(1, each_sat=max(500_000, extra_sat + FEE_SAT + 100_000))[0]
        name_in = {
            "txid": name_rec["current_txid"],
            "vout": name_rec["current_vout"],
            "value_sat": MIN_NAME_SAT,
            "kind": "p2wpkh",
            "signer": owner_kp,
        }
        outs: list[tuple[int, bytes]] = [(MIN_NAME_SAT, upd_spk)]
        if extra_outputs:
            outs.extend(extra_outputs)
        outs.append((fee_in["value_sat"] - extra_sat - FEE_SAT, self.fund_key["p2wpkh_spk"]))
        txid, raw_hex = build_signed_tx([name_in, fee_in], outs, version=NAMECOIN_TX_VERSION)
        self.broadcast_and_wait_peer(raw_hex)
        self.mine(1)
        shown = self.rpc(1, "name_show", name)
        assert shown["txid"] == txid
        name_rec["current_txid"] = txid
        name_rec["current_vout"] = 0
        name_rec["owner_policy"] = pol
        name_rec["witness_script"] = ws
        return txid, raw_hex

    def update_name_p2wsh_multisig_via_namepsbt(
        self,
        name_rec: dict[str, Any],
        name: str,
        signers: list[dict[str, Any]],
        new_value_obj: dict[str, Any],
    ) -> dict[str, Any]:
        """Prove nc28.0 `createpsbt` + `namepsbt` + BIP-143 P2WSH 2-of-3 multisig OP_NAME_UPDATE!

        1. Calls Node A `createpsbt` + `namepsbt` with `{"op": "name_update", "name": name, "value": jcs}`
           to obtain nc28.0's own consensus-encoded `OP_NAME_UPDATE` + P2WSH scriptPubKey.
        2. Calls `decodepsbt` and verifies nc28.0's output script equals `sl.encode_name_output(...)` byte-for-byte!
        3. Signs the P2WSH 2-of-3 multisig input with 2-of-3 signers (BIP-143 witness `[b"", sig1, sig2, ws]`),
           broadcasts on Node A, waits for peer B mempool observation, mines 1 block, and verifies `name_show` on Node B!
        """
        val_str = sl.jcs_encode(new_value_obj).decode("utf-8")
        assert len(val_str.encode("utf-8")) <= 520
        pol = name_rec["owner_policy"]
        trailing_spk, ws = sl.compile_script_policy(pol)
        assert ws is not None

        # Derive bech32 P2WSH address for trailing_spk via nc28.0 RPC
        p2wsh_desc = self.rpc(0, "getdescriptorinfo", f"wsh(sortedmulti({pol['m']},{','.join(pol['pks'])}))")["descriptor"]
        p2wsh_addr = self.rpc(0, "deriveaddresses", p2wsh_desc)[0]

        fee_in = self.split_funding(1, each_sat=500_000)[0]
        change_nmc = float(Decimal(fee_in["value_sat"] - FEE_SAT) / Decimal(100_000_000))
        psbt0 = self.rpc(
            0,
            "createpsbt",
            [
                {"txid": name_rec["current_txid"], "vout": name_rec["current_vout"]},
                {"txid": fee_in["txid"], "vout": fee_in["vout"]},
            ],
            [
                {p2wsh_addr: 0.01},
                {self.fund_addr: change_nmc},
            ],
        )
        psbt_named = self.rpc(
            0,
            "namepsbt",
            psbt0,
            0,
            {"op": "name_update", "name": name, "value": val_str},
        )
        psbt_named_str = psbt_named["psbt"] if isinstance(psbt_named, dict) else psbt_named
        decoded_psbt = self.rpc(0, "decodepsbt", psbt_named_str)
        nc_out_spk_hex = decoded_psbt["tx"]["vout"][0]["scriptPubKey"]["hex"]
        expected_upd_spk = sl.encode_name_output("NAME_UPDATE", trailing_spk, name=name.encode("utf-8"), value=val_str.encode("utf-8"))
        assert nc_out_spk_hex == expected_upd_spk.hex(), "nc28.0 namepsbt output script differed from SealLink encoder!"
        assert decoded_psbt["tx"]["version"] == NAMECOIN_TX_VERSION

        # Sign the exact transaction produced by namepsbt with BIP-143 P2WSH 2-of-3 witness + fee input!
        name_in = {
            "txid": name_rec["current_txid"],
            "vout": name_rec["current_vout"],
            "value_sat": MIN_NAME_SAT,
            "kind": "p2wsh_multisig",
            "witness_script": ws,
            "signers": signers,
        }
        txid, raw_hex = build_signed_tx(
            [name_in, fee_in],
            [
                (MIN_NAME_SAT, bytes.fromhex(nc_out_spk_hex)),
                (fee_in["value_sat"] - FEE_SAT, self.fund_key["p2wpkh_spk"]),
            ],
            version=NAMECOIN_TX_VERSION,
        )
        self.broadcast_and_wait_peer(raw_hex)
        self.mine(1)
        shown = self.rpc(1, "name_show", name)
        assert shown["txid"] == txid and shown["value"] == val_str
        name_rec["current_txid"] = txid
        name_rec["current_vout"] = 0
        return {
            "txid": txid,
            "raw_hex": raw_hex,
            "p2wsh_address": p2wsh_addr,
            "namepsbt_script_matched_seallink_encoder": True,
            "decoded_psbt_version": decoded_psbt["tx"]["version"],
            "witness_script_hex": ws.hex(),
            "confirmed_height": self.rpc(1, "getblockcount"),
        }


# ============================================================================
# 3. Five Live End-to-End Regtest Traces (Cold-Observer Verification)
# ============================================================================

def run_trace_01(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 01: Full PROFILE-mail-v1 mail/read with executor_ref provider discovery, named recipient
    (recipient.mode='name' via Q5 depth-16 manifest.sets.auth AuthEntryProof), MIME actual_message_meta
    enforcement, and cold-observer mempool revoke."""
    alice_own = kp("t1-alice-own")
    alice_gr = kp("t1-alice-gr")
    alice_seal = kp("t1-alice-seal")
    host_own = kp("t1-host-own")
    host_rcpt = kp("t1-host-rcpt")
    bob_own = kp("t1-bob-own")
    bob_req = kp("t1-bob-req")
    bob_auth_seal = kp("t1-bob-auth-seal")

    alice_pol = {"kind": "key", "pk": alice_own["comp"]}
    host_pol = {"kind": "key", "pk": host_own["comp"]}
    bob_pol = {"kind": "key", "pk": bob_own["comp"]}
    seal_pol = {"kind": "key", "pk": alice_seal["comp"]}
    bob_auth_seal_pol = {"kind": "key", "pk": bob_auth_seal["comp"]}

    # Mint Bob's disposable sets.auth seal UTXO FIRST so id/t1-bob's manifest commits a real on-chain auth entry (Q5)!
    f_bob = cl.split_funding(1, each_sat=3_000_000)[0]
    bob_auth_seal_spk, _ = sl.compile_script_policy(bob_auth_seal_pol)
    bob_auth_txid, bob_auth_raw = build_signed_tx(
        [f_bob],
        [(SEAL_SAT, bob_auth_seal_spk), (f_bob["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(bob_auth_raw)
    cl.mine(1)

    bob_auth_entry = {
        "key": bob_req["xonly"],
        "label": "bob-auth-1",
        "network": "regtest",
        "owner": "id/t1-bob",
        "salt": sl.sha256(b"t1-bob-auth-salt").hex(),
        "seal": {"script_policy": bob_auth_seal_pol, "txid": bob_auth_txid, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    bob_auth_root, bob_auth_pfs = sl.build_salted_set_merkle(
        [bob_auth_entry], depth=16, mask_seed=sl.sha256(b"t1-bob-auth-mask-seed"),
    )
    bob_auth_head = {
        "merkle_root": bob_auth_root,
        "network": "regtest",
        "owner": "id/t1-bob",
        "seq": 1,
        "set_kind": "auth",
        "type": "seallink-set-head/1",
    }
    bob_auth_head_ca = sl.content_addr(bob_auth_head)
    bob_auth_leaf_dig = sl.signing_digest(bob_auth_entry).hex()
    bob_auth_proof = {
        "entry": bob_auth_entry,
        "head": bob_auth_head,
        "proof": bob_auth_pfs[bob_auth_leaf_dig],
    }
    bob_man = {
        "network": "regtest",
        "owner": "id/t1-bob",
        "seq": 1,
        "sets": {"auth": {"seq": 1, "sha256": bob_auth_head_ca}},
        "type": "seallink-manifest/1",
    }
    bob_man_ca = sl.content_addr(bob_man)

    host_man = {
        "network": "regtest",
        "owner": "id/t1-mail-host",
        "seq": 1,
        "service": {
            "actions": ["mail/read", "mail/send"],
            "endpoint": "https://mail-t1.regtest.invalid/seallink",
            "receipt_key": host_rcpt["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": sl.sha256(b"t1-mail-host-tls-spki").hex(),
        },
        "type": "seallink-manifest/1",
    }
    host_man_ca = sl.content_addr(host_man)

    # Register host + bob first (Bob has ZERO link.nostr — Q5 sets.auth authenticates recipient.mode='name'!)
    names_a = cl.register_names_batch([
        {"name": "id/t1-mail-host", "owner_policy": host_pol, "owner_kp": host_own, "value_obj": {"m": {"h": host_man_ca, "s": 1}}, "rand_label": "t1-host"},
        {"name": "id/t1-bob", "owner_policy": bob_pol, "owner_kp": bob_own, "value_obj": {"m": {"h": bob_man_ca, "s": 1}}, "rand_label": "t1-bob"},
    ])
    alice_man = {
        "network": "regtest",
        "owner": "id/t1-alice",
        "providers": [
            {
                "label": "work",
                "provider": {
                    "name": "id/t1-mail-host",
                    "owner_policy": host_pol,
                    "registration": names_a["id/t1-mail-host"]["registration"],
                },
                "service_type": "mail",
            }
        ],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    alice_man_ca = sl.content_addr(alice_man)
    mal_own, mal_gr = kp("t1-mal-own"), kp("t1-mal-gr")
    mal_pol = {"kind": "key", "pk": mal_own["comp"]}
    names_b = cl.register_names_batch([
        {"name": "id/t1-alice", "owner_policy": alice_pol, "owner_kp": alice_own, "value_obj": {"link": {"grant": alice_gr["xonly"]}, "m": {"h": alice_man_ca, "s": 1}}, "rand_label": "t1-alice"},
        {"name": "id/t1-mallory", "owner_policy": mal_pol, "owner_kp": mal_own, "value_obj": {"link": {"grant": mal_gr["xonly"]}}, "rand_label": "t1-mallory"},
    ])
    names = {**names_a, **names_b}
    upd_txid, upd_raw = names["id/t1-alice"]["update_txid"], names["id/t1-alice"]["update_raw"]

    # Create Alice's P2WPKH seal UTXO (vout=0) + linkage (vout=1), plus Mallory's seal (vout=2) + linkage (vout=3)
    f = cl.split_funding(1, each_sat=5_000_000)[0]
    seal_spk, _ = sl.compile_script_policy(seal_pol)
    seal_txid, seal_raw = build_signed_tx(
        [f],
        [
            (SEAL_SAT, seal_spk),
            (SEAL_SAT, seal_spk),
            (SEAL_SAT, seal_spk),
            (SEAL_SAT, seal_spk),
            (f["value_sat"] - 4 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(seal_raw)
    recent_blk = cl.mine(1)[0]
    tip_h = cl.rpc(1, "getblockcount")

    grant_p = {
        "capabilities": [
            {
                "action": "mail/read",
                "target": "mailbox:id/t1-alice:work",
                "where": {"folder": {"in": ["Invoices"]}, "sender_domain": {"in": ["billing.example"]}},
            }
        ],
        "executor_ref": {"label": "work", "provider_of": "id/t1-alice", "service_type": "mail"},
        "genesis": cl.genesis_hash,
        "issuer": {"name": "id/t1-alice", "owner_policy": alice_pol, "registration": names["id/t1-alice"]["registration"], "role_policy": {"m": 1, "pks": [alice_gr["xonly"]]}},
        "network": "regtest",
        "not_after_height": tip_h + 25,
        "not_before_height": tip_h,
        "recent_block": recent_blk,
        "recipient": {"mode": "name", "name": "id/t1-bob", "owner_policy": bob_pol, "registration": names["id/t1-bob"]["registration"]},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    grant_env = sl.sign_envelope(grant_p, [alice_gr["sk"]])
    gid = sl.object_id(grant_p)

    # Foreign-issuer B-1 attack grant: id/t1-mallory targeting mailbox:id/t1-alice:work
    mal_grant_p = {
        **copy.deepcopy(grant_p),
        "issuer": {"name": "id/t1-mallory", "owner_policy": mal_pol, "registration": names["id/t1-mallory"]["registration"], "role_policy": {"m": 1, "pks": [mal_gr["xonly"]]}},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": seal_pol, "txid": seal_txid, "vout": 2}},
    }
    mal_grant_env = sl.sign_envelope(mal_grant_p, [mal_gr["sk"]])
    mal_gid = sl.object_id(mal_grant_p)

    # Broadcast real 0x01 OP_RETURN issuance txs spending (seal_txid, seal_vout + 1) (Witness Profile W + R3-H1!)
    iss_prep = {"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(grant_env), "grant_id": gid, "type": "seallink-issuance/1"}
    iss_digest_hex = sl.signing_digest(iss_prep).hex()
    iss_txid, iss_raw = build_signed_tx(
        [{"txid": seal_txid, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": alice_seal}],
        [(0, op_return_spk(0x01, iss_digest_hex)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    mal_iss_digest = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(mal_grant_env), "grant_id": mal_gid, "type": "seallink-issuance/1"}).hex()
    mal_iss_txid, mal_iss_raw = build_signed_tx(
        [{"txid": seal_txid, "vout": 3, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": alice_seal}],
        [(0, op_return_spk(0x01, mal_iss_digest)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(iss_raw)
    cl.broadcast_and_wait_peer(mal_iss_raw)
    cl.mine(1)

    manifests = {alice_man_ca: alice_man, host_man_ca: host_man, bob_man_ca: bob_man}
    exec_ref = {"key": host_rcpt["xonly"], "name": "id/t1-mail-host"}
    exec_cfg = {
        **exec_ref,
        "mailbox_bindings": {"mailbox:id/t1-alice:work": {"name": "id/t1-alice", "owner_policy": alice_pol, "registration": names["id/t1-alice"]["registration"]}},
        "pin": {"name": "id/t1-mail-host", "owner_policy": host_pol, "registration": names_a["id/t1-mail-host"]["registration"]},
    }
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, require_jsonschema=True, require_observation_bracket=True)
    journal = sv.FencedJournal(sl.sha256(b"t1-regtest-j").hex())

    def _mk_inv(tag: str, now_s: int, use_gid: str = gid, use_itx: str = iss_txid) -> dict[str, Any]:
        return sl.sign_envelope(
            {
                "action": "mail/read",
                "arguments": {"folder": "Invoices", "message_id": f"msg-{tag}", "sender_domain": "billing.example"},
                "executor": exec_ref,
                "exp": now_s + 600,
                "genesis": cl.genesis_hash,
                "iat": now_s - 10,
                "network": "regtest",
                "nonce": sl.sha256(f"t1-n-{tag}".encode()).hex(),
                "proof_path": [{"grant_id": use_gid, "issuance_txid": use_itx}],
                "target": "mailbox:id/t1-alice:work",
                "type": "seallink-invocation/1",
            },
            [bob_req["sk"]],
        )

    # Cold observer #1 (brand-new stateless observer with ZERO writer state + full bracket + pre_effect_recheck!)
    t1_ctr: dict[str, int] = {}
    obs1 = cl.new_cold_observer(rpc_counter=t1_ctr)
    inv_step1 = _mk_inv("step1", int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"]) + 30)
    inv_mal = _mk_inv("mal-b1", int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"]) + 30, use_gid=mal_gid, use_itx=mal_iss_txid)
    ch1_dict = obs1.build_chain_view(wire_objects=[grant_env, mal_grant_env, inv_step1, inv_mal, bob_auth_proof], manifests=manifests)
    assert t1_ctr.get("getblockchaininfo", 0) >= 2 and ch1_dict["observation_bracket"]["consistent"] is True
    ch1_pre_dict = obs1.pre_effect_recheck(ch1_dict, [(seal_txid, 0), (bob_auth_txid, 0)])
    assert ch1_pre_dict["observation_bracket"]["pre_effect_rechecked"] is True
    ch1 = sv.ChainView(ch1_pre_dict)
    t1_bundle = {
        "grants": [grant_env],
        "manifests": manifests,
        "recipient_auth_proof": bob_auth_proof,
        "recipient_manifest": bob_man,
    }
    # Two-phase R1-A execution: admit_and_reserve() -> execute -> commit_result(late real receipt) -> idempotent retry!
    p1_admit = v.admit_and_reserve(
        inv_step1,
        t1_bundle,
        ch1,
        journal,
        exec_cfg,
        actual_message_meta={"folder": "Invoices", "sender_domain": "billing.example"},
    )
    assert p1_admit.verdict == "ADMIT", f"Trace 01 step 1 admit_and_reserve failed: {p1_admit}"
    rcpt_step1 = sl.sign_envelope(
        {
            "action": "mail/read",
            "executor_name": exec_cfg["name"],
            "genesis": cl.genesis_hash,
            "grant_id": gid,
            "invocation_id": sl.object_id(inv_step1["payload"]),
            "network": "regtest",
            "outcome": "executed",
            "recorded_at": p1_admit.details["recorded_at"],
            "result_sha256": sl.sha256(b"t1-step1-mime-result").hex(),
            "tip_hash": ch1.tip_hash,
            "tip_height": ch1.tip_height,
            "type": "seallink-receipt/1",
        },
        [host_rcpt["sk"]],
    )
    res_admit = v.commit_result(
        rcpt_step1,
        journal,
        exec_cfg,
        invocation_id=p1_admit.details["invocation_id"],
        grant_id=p1_admit.details["grant_id"],
    )
    assert res_admit.verdict == "ADMIT" and res_admit.cached_receipt_content_addr == sl.content_addr(rcpt_step1), f"Trace 01 commit_result failed: {res_admit}"

    # B-1 foreign-issuer mailbox attack MUST refuse GRANT_TARGET_UNAUTHORIZED on live regtest!
    res_mal_b1 = v.verify_invocation(
        inv_mal,
        {"grants": [mal_grant_env], "manifests": manifests, "recipient_auth_proof": bob_auth_proof, "recipient_manifest": bob_man},
        ch1,
        journal,
        exec_cfg,
        actual_message_meta={"folder": "Invoices", "sender_domain": "billing.example"},
    )
    assert (res_mal_b1.verdict, res_mal_b1.refusal_code) == ("REFUSE", "GRANT_TARGET_UNAUTHORIZED"), f"Trace 01 B-1 foreign issuer got {res_mal_b1}"

    # Server MIME metadata mismatch negative control (spoofed sender_domain in MIME headers!)
    inv_mime_bad = _mk_inv("mime-bad", ch1.now)
    res_mime_bad = v.verify_invocation(
        inv_mime_bad,
        t1_bundle,
        ch1,
        journal,
        exec_cfg,
        actual_message_meta={"folder": "Invoices", "sender_domain": "spoofed.invalid"},
    )
    assert (res_mime_bad.verdict, res_mime_bad.refusal_code) == ("REFUSE", "INVOKE_CONSTRAINT_FAILED"), f"Trace 01 MIME mismatch got {res_mime_bad}"

    # Broadcast Alice's P2WPKH seal revocation spend -> observe on peer B mempool BEFORE mining!
    rev_txid, rev_raw = build_signed_tx(
        [{"txid": seal_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": alice_seal}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(rev_txid_raw := rev_raw)
    seen_mempool_b = rev_txid in cl.rpc(1, "getrawmempool")
    assert seen_mempool_b

    # Fresh pre_effect_recheck discovers mempool revocation strictly from Node B `gettxout` + `getrawmempool`!
    inv_step2 = _mk_inv("step2", ch1.now)
    ch2_dict = obs1.pre_effect_recheck(ch1_dict, [(seal_txid, 0), (bob_auth_txid, 0)])
    assert ch2_dict["txs"][rev_txid]["in_mempool"] is True and ch2_dict["txs"][rev_txid].get("confirmed_height") is None
    res_mempool_revoke = v.verify_invocation(
        inv_step2,
        t1_bundle,
        sv.ChainView(ch2_dict),
        journal,
        exec_cfg,
        actual_message_meta={"folder": "Invoices", "sender_domain": "billing.example"},
    )
    assert (res_mempool_revoke.verdict, res_mempool_revoke.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 01 mempool revoke got {res_mempool_revoke}"
    assert journal.lookup_closure({"outpoint": {"txid": seal_txid, "vout": 0}, "subject_kind": "seal"}) is not None, "Trace 01 durable subject_kind=seal closure missing (D24-FIX-12 / F-28)"

    cl.mine(1)
    # Cold observer #3 discovers confirmed revocation from Node B!
    inv_step3 = _mk_inv("step3", int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"]) + 30)
    ch3_dict = cl.new_cold_observer().build_chain_view(wire_objects=[grant_env, inv_step3, bob_auth_proof], manifests=manifests)
    res_closed = v.verify_invocation(
        inv_step3,
        t1_bundle,
        sv.ChainView(ch3_dict),
        journal,
        exec_cfg,
        actual_message_meta={"folder": "Invoices", "sender_domain": "billing.example"},
    )
    # D24-FIX-12 (F-28) / SPEC-06 §4 Step 6d: Revocable grant seal persists durable subject_kind="seal" closure -> subsequent invocations short-circuit SEAL_SPENT with 0 writes!
    assert (res_closed.verdict, res_closed.refusal_code) == ("REFUSE", "SEAL_SPENT") and not res_closed.journal_writes, f"Trace 01 post-closure got {res_closed}"

    return {
        "profile": "PROFILE-mail-v1 (mail/read + executor_ref + recipient.mode=name + actual_message_meta + pre_effect_recheck)",
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "cold_observer_initial_gbi_calls": t1_ctr["getblockchaininfo"],
        "pre_effect_recheck_verified": True,
        "name_new_alice_txid": names["id/t1-alice"]["new_txid"],
        "name_firstupdate_alice_txid": names["id/t1-alice"]["first_txid"],
        "name_update_alice_txid": upd_txid,
        "name_update_alice_raw_hex": upd_raw,
        "name_firstupdate_bob_txid": names["id/t1-bob"]["first_txid"],
        "name_firstupdate_host_txid": names["id/t1-mail-host"]["first_txid"],
        "seal_txid": seal_txid,
        "seal_raw_hex": seal_raw,
        "issuance_0x01_txid": iss_txid,
        "issuance_0x01_raw_hex": iss_raw,
        "revoke_txid": rev_txid,
        "revoke_raw_hex": rev_txid_raw,
        "revoke_seen_in_peer_b_mempool_before_mining": seen_mempool_b,
        "verdicts": {
            "initial_mail_read_executor_ref_named_recipient": {"verdict": res_admit.verdict, "outcome": res_admit.outcome},
            "foreign_issuer_b1_mailbox_target": {"verdict": res_mal_b1.verdict, "refusal_code": res_mal_b1.refusal_code},
            "mime_metadata_mismatch": {"verdict": res_mime_bad.verdict, "refusal_code": res_mime_bad.refusal_code},
            "mempool_revocation": {"verdict": res_mempool_revoke.verdict, "refusal_code": res_mempool_revoke.refusal_code},
            "subsequent_invocation": {"verdict": res_closed.verdict, "refusal_code": res_closed.refusal_code},
        },
    }


def run_trace_02(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 02: Origin (0x09+0x0c), P2WSH 2-of-3 multisig namepsbt update, 0x12 active slot,
    halt spend, 0x0d guardian_slot_pending CSV (non-BIP68-final negative control + post-CSV 0x0e),
    0x0f roster transition, 0x10 RECOVERY_CANCEL, and live Tier1Verifier.verify_assent!"""
    reg_own = kp("t2-reg-own")
    reg_cred = kp("t2-reg-cred")
    # Decision 6A (OQ-007): Native P2WSH 2-of-3 BranchKeySpec for institutional arbiter_pk LIVE on nc28.0!
    arb1, arb2, arb3 = kp("t2-arb-1"), kp("t2-arb-2"), kp("t2-arb-3")
    arb_spec = {"m": 2, "pks": sorted([arb1["comp"], arb2["comp"], arb3["comp"]])}
    disp = kp("t2-disp")
    disp_spec = disp["comp"]
    chal = kp("t2-chal")
    bind_seal = kp("t2-bind")
    stat_cap = kp("t2-scap")
    stat_end = kp("t2-send")
    rec_disp = kp("t2-rdisp")
    rec_arb = kp("t2-rarb")
    g1_own = kp("t2-g1-own")
    g1_gr = kp("t2-g1-gr")
    g1_seal = kp("t2-g1-seal")
    g2_own = kp("t2-g2-own")
    g2_gr = kp("t2-g2-gr")
    g2_seal = kp("t2-g2-seal")
    ward_gr = kp("t2-ward-gr")
    # 3 distinct keys for REAL P2WSH 2-of-3 multisig ward name ownership!
    wm1, wm2, wm3 = kp("t2-wm1"), kp("t2-wm2"), kp("t2-wm3")
    ward_ms_pol = {"kind": "multisig", "m": 2, "pks": sorted([wm1["comp"], wm2["comp"], wm3["comp"]])}

    reg_pol = {"kind": "key", "pk": reg_own["comp"]}
    g1_pol = {"kind": "key", "pk": g1_own["comp"]}
    g2_pol = {"kind": "key", "pk": g2_own["comp"]}

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp_spec, arb_spec)}
    stat_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(stat_cap["comp"], stat_end["comp"])}
    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(rec_disp["comp"], rec_arb["comp"])}
    bind_pol = {"kind": "key", "pk": bind_seal["comp"]}
    g1_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp_spec, g1_seal["comp"])}
    g2_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp_spec, g2_seal["comp"])}
    delay_blocks = 3
    pend_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": delay_blocks,
        "keys": {"disposer": disp_spec, "challenger": chal["comp"], "guardian": g2_seal["comp"]},
    }

    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    stat_spk, stat_ws = sl.compile_script_policy(stat_pol)
    rec_spk, rec_ws = sl.compile_script_policy(rec_pol)
    bind_spk, _ = sl.compile_script_policy(bind_pol)
    g1_act_spk, g1_act_ws = sl.compile_script_policy(g1_act_pol)
    g2_act_spk, _ = sl.compile_script_policy(g2_act_pol)
    pend_spk, pend_ws = sl.compile_script_policy(pend_pol)
    assert vac_ws and stat_ws and rec_ws and g1_act_ws and pend_ws

    # Register registry & guardians BEFORE origin 0x09 (ward name registered STRICTLY AFTER 0x09 per R3-B3!)
    names_pre = cl.register_names_batch([
        {"name": "id/t2-civil-registry", "owner_policy": reg_pol, "owner_kp": reg_own, "value_obj": {"link": {"cred": reg_cred["xonly"]}}, "rand_label": "t2-reg"},
        {"name": "id/t2-parent-a", "owner_policy": g1_pol, "owner_kp": g1_own, "value_obj": {"link": {"grant": g1_gr["xonly"]}}, "rand_label": "t2-g1"},
        {"name": "id/t2-carol", "owner_policy": g2_pol, "owner_kp": g2_own, "value_obj": {"link": {"grant": g2_gr["xonly"]}}, "rand_label": "t2-g2"},
    ])

    # Pre-fund origin seals in a single confirmed setup tx (binding=0, status=1, recovery=2, roster=3, slot1_vacant=4)
    f_orig = cl.split_funding(8, each_sat=5_000_000)
    seals_txid, seals_raw = build_signed_tx(
        [f_orig[0]],
        [
            (SEAL_SAT, bind_spk),
            (SEAL_SAT, stat_spk),
            (SEAL_SAT, rec_spk),
            (SEAL_SAT, vac_spk),
            (SEAL_SAT, vac_spk),
            (f_orig[0]["value_sat"] - 5 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(seals_raw)
    cl.mine(1)

    tip_time = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    maj_unix = tip_time + 100_000_000
    maj_salt = sl.sha256(b"t2-maj-salt").hex()
    g1_salt = sl.sha256(b"t2-g1-salt").hex()
    g1_pin = {"name": "id/t2-parent-a", "owner_policy": g1_pol, "registration": names_pre["id/t2-parent-a"]["registration"]}
    g2_pin = {"name": "id/t2-carol", "owner_policy": g2_pol, "registration": names_pre["id/t2-carol"]["registration"]}

    origin_p = {
        "binding_seal": {"script_policy": bind_pol, "txid": seals_txid, "vout": 0},
        "claims": {
            "intended_name": "id/t2-child-leo",
            "intended_owner_policy": ward_ms_pol,
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix}),
        },
        "genesis": cl.genesis_hash,
        "guardian_policy": {
            "appointment_delay_blocks": delay_blocks,
            "arbiter_pk": arb_spec,
            "challenger_pk": chal["comp"],
            "disposer_pk": disp_spec,
            "quorums": {
                "contract_assent": {"den": 1, "min": 1, "num": 1},
                "custody_change": {"den": 1, "min": 1, "num": 1},
                "effect_grant": {"den": 1, "min": 1, "num": 1},
                "routine_read": {"den": 1, "min": 1, "num": 1},
            },
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": seals_txid, "vout": 3},
            "slots": [
                {
                    "initial_guardian_commitment": sl.clause_commit(g1_salt, g1_pin),
                    "slot": 1,
                    "vacant_utxo": {"txid": seals_txid, "vout": 4},
                }
            ],
        },
        "issuer": {"name": "id/t2-civil-registry", "owner_policy": reg_pol, "registration": names_pre["id/t2-civil-registry"]["registration"], "role_policy": {"m": 1, "pks": [reg_cred["xonly"]]}},
        "name_recovery": {
            "arbiter_pk": rec_arb["comp"],
            "delay_blocks": 144,
            "disposer_pk": rec_disp["comp"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": rec_pol, "txid": seals_txid, "vout": 2},
        },
        "network": "regtest",
        "origin_class": "person",
        "request_sha256": sl.sha256(b"t2-origin-req").hex(),
        "status_seal": {"script_policy": stat_pol, "txid": seals_txid, "vout": 1},
        "subject_initial_key": ward_gr["xonly"],
        "type": "seallink-origin/1",
    }
    origin_env = sl.sign_envelope(origin_p, [reg_cred["sk"]])
    origin_id = sl.object_id(origin_p)

    # Anchor 0x09 Origin on-chain FIRST (h_origin < h_firstupdate per R3-B3)!
    anc09_txid, anc09_raw = build_signed_tx(
        [f_orig[1]],
        [(0, op_return_spk(0x09, sl.content_addr(origin_env))), (f_orig[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc09_raw)
    cl.mine(1)

    # Register id/t2-child-leo & recovery candidate id/t2-child-leo-recovered (P2WSH 2-of-3 multisig!) strictly AFTER 0x09 origin anchor (R3-B3 & BLK-7/D14-B10 link.origin on FIRSTUPDATE)!
    names_ward = cl.register_names_batch([
        {"name": "id/t2-child-leo", "owner_policy": ward_ms_pol, "owner_signers": [wm1, wm2], "self_fund": True, "value_obj": {"link": {"grant": ward_gr["xonly"], "origin": origin_id}}, "rand_label": "t2-ward"},
        {"name": "id/t2-child-leo-recovered", "owner_policy": ward_ms_pol, "owner_signers": [wm1, wm2], "self_fund": True, "value_obj": {"link": {"grant": ward_gr["xonly"], "origin": origin_id}}, "rand_label": "t2-ward-rec"},
    ])
    names = {**names_pre, **names_ward}
    # Renew pre-registered names once so none approach regtest's 30-block TTL during the trace!
    cl.update_name_p2wpkh(names["id/t2-civil-registry"], "id/t2-civil-registry", reg_own, {"link": {"cred": reg_cred["xonly"]}})
    cl.update_name_p2wpkh(names["id/t2-parent-a"], "id/t2-parent-a", g1_own, {"link": {"grant": g1_gr["xonly"]}})
    cl.update_name_p2wpkh(names["id/t2-carol"], "id/t2-carol", g2_own, {"link": {"grant": g2_gr["xonly"]}})

    # Update id/t2-child-leo (P2WSH 2-of-3 multisig!) via REAL `createpsbt` + `namepsbt` + BIP-143 P2WSH 2-of-3 witness to bind origin_id!
    p2wsh_psbt_proof = cl.update_name_p2wsh_multisig_via_namepsbt(
        names["id/t2-child-leo"],
        "id/t2-child-leo",
        [wm1, wm3],  # 2-of-3 keys!
        {"link": {"grant": ward_gr["xonly"], "origin": origin_id}},
    )

    # Anchor 0x0c Name Binding strictly AFTER 0x09 height & FIRSTUPDATE, spending origin.binding_seal!
    binding = {
        "binding_mode": "initial",
        "genesis": cl.genesis_hash,
        "name": "id/t2-child-leo",
        "network": "regtest",
        "origin_id": origin_id,
        "owner_policy": ward_ms_pol,
        "registration": names["id/t2-child-leo"]["registration"],
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    anc0c_txid, anc0c_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": bind_seal},
            f_orig[2],
        ],
        [(0, encode_0c_spk(binding)), (f_orig[2]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc0c_raw)
    cl.mine(1)

    # 0x12 Initial activation of slot 1 (spending both_of_2(disposer, 2-of-3 arbiter) P2WSH -> either_of_2 active seal!)
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": g1_act_pol,
        "active_vout": 0,
        "genesis": cl.genesis_hash,
        "guardian": g1_pin,
        "issuer": origin_p["issuer"],
        "network": "regtest",
        "origin_id": origin_id,
        "prev_outpoint": {"txid": seals_txid, "vout": 4},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec = sl.sign_envelope(g1_rec_p, [reg_cred["sk"]])
    g1_assent = sl.sign_envelope(
        {
            "expires_at": tip_time + 200_000,
            "genesis": cl.genesis_hash,
            "issued_at": tip_time,
            "network": "regtest",
            "nonce": sl.sha256(b"t2-g1-assent").hex(),
            "party_id": "guardian-slot-1",
            "party_name": "id/t2-parent-a",
            "party_role": "guardian",
            "target_id": sl.object_id(g1_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g1_gr["sk"]],
    )
    init12_txid, init12_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 4, "value_sat": SEAL_SAT, "kind": "p2wsh_branch_both", "witness_script": vac_ws, "a_spec": disp_spec, "b_spec": arb_spec, "a_signers": [disp], "b_signers": [arb1, arb2]},
            f_orig[3],
        ],
        [
            (SEAL_SAT, g1_act_spk),
            (0, op_return_spk(0x12, sl.content_addr(g1_rec))),
            (f_orig[3]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    g1_assent_anc_txid, g1_assent_anc_raw = build_signed_tx(
        [f_orig[7]],
        [(0, op_return_spk(0x01, sl.content_addr(g1_assent))), (f_orig[7]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(g1_assent_anc_raw)
    cl.broadcast_and_wait_peer(init12_raw)
    cl.mine(1)

    # R1 #1 live proof: Anchor a real historical ward contract (`0x07`) at rev=1 signed by id/t2-parent-a (K1)
    # BEFORE slot 1 halt, BEFORE 0x0f roster transition to rev=2, and BEFORE id/t2-parent-a rotates link.grant K1 -> K2!
    sch_k = kp("t2-school")
    h_init_tip = cl.rpc(1, "getblockcount")
    t_init_tip = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    hist_contract = {
        "clause_commitments": [sl.clause_commit(sl.sha256(b"t2-hist-c0").hex(), {"text": "Historical Term 1 Enrollment", "title": "Enrollment"})],
        "contract_salt": sl.sha256(b"t2-hist-csalt").hex(),
        "genesis": cl.genesis_hash,
        "network": "regtest",
        "parties": [
            {"name_pin": {"name": "id/t2-child-leo", "owner_policy": ward_ms_pol, "registration": names["id/t2-child-leo"]["registration"]}, "party_id": "student-1", "role": "student_ward", "ward_origin_id": origin_id},
            {"party_id": "school-1", "role": "school", "signing_policy": {"m": 1, "pks": [sch_k["xonly"]]}},
        ],
        "profile": "school-enrollment-v1",
        "type": "seallink-contract/1",
        "window": {"not_after_height": h_init_tip + 30, "not_before_height": h_init_tip - 5},
    }
    hist_cid = sl.object_id(hist_contract)
    assent_hist_g1 = sl.sign_guardian_envelope(
        {
            "expires_at": t_init_tip + 200_000,
            "genesis": cl.genesis_hash,
            "guardian_context": {"event_class": "contract_assent", "origin_id": origin_id, "revision": 1, "ward_name": "id/t2-child-leo"},
            "issued_at": t_init_tip - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t2-hist-a-g1").hex(),
            "party_id": "student-1",
            "party_name": "id/t2-child-leo",
            "party_role": "student_ward",
            "target_id": hist_cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [{"slot": 1, "revision": 1, "guardian_name": "id/t2-parent-a", "signers": [g1_gr["sk"]]}],
    )
    hist_0x07_txid, hist_0x07_raw = build_signed_tx(
        [f_orig[5]],
        [(0, op_return_spk(0x07, hist_cid)), (f_orig[5]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    # D14-H08: Anchor content_addr(assent_hist_g1) on-chain via 0x01 at height <= h_hist_0x07 (same block) to prevent post-emancipation/post-halt backdating!
    hist_assent_0x01_txid, hist_assent_0x01_raw = build_signed_tx(
        [f_orig[6]],
        [(0, op_return_spk(0x01, sl.content_addr(assent_hist_g1))), (f_orig[6]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(hist_0x07_raw)
    cl.broadcast_and_wait_peer(hist_assent_0x01_raw)
    hist_blk = cl.mine(1)[0]
    h_hist_0x07 = cl.rpc(1, "getblockcount")
    t_hist_0x07 = int(cl.rpc(1, "getblockheader", hist_blk)["time"])

    # Halt spend of slot 1's active either_of_2(disposer, g1_seal) seal using the disposer branch -> vacant!
    halt_txid, halt_raw = build_signed_tx(
        [
            {"txid": init12_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wsh_multisig", "witness_script": g1_act_ws, "signers": [disp]},
            f_orig[4],
        ],
        [(SEAL_SAT, vac_spk), (f_orig[4]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(halt_raw)

    # D19-DEC-4 live verification:
    # (a) Mempool halt spend (depth 0 < operator_min_depth=2) persists durable SEAL_SPENT closure (slot 1 == 'halted');
    # (b) Mined at depth 1 (< 2) stays 'halted' with 0 duplicate closures;
    # (c) After split_funding mines 1 more block (depth 2 >= 2, before 0x0f), SAME journal cleanly advances rev-1 slot 1 -> 'vacant'!
    reg_pin_t2_pre = {k: origin_env["payload"]["issuer"][k] for k in ("name", "registration")}
    ob_halt_d19 = {
        "guardian_assent_anchors": {sl.object_id(g1_rec_p): g1_assent_anc_txid},
        "guardian_assents": [g1_assent],
        "guardian_records": [g1_rec],
        "initial_guardian_disclosures": {"1": {"salt_hex": g1_salt}},
        "majority_salt_hex": maj_salt,
        "name_binding": binding,
        "name_binding_txid": anc0c_txid,
        "opened_majority_unix": maj_unix,
        "origin": origin_env,
        "origin_anchor_txid": anc09_txid,
        "recovery_bindings": [],
        "roster_records": [],
    }
    v_halt_d2 = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cl.genesis_hash,
        operator_min_depth=2,
        trusted_origin_issuer_pins=[reg_pin_t2_pre],
        require_jsonschema=True,
        require_observation_bracket=True,
    )
    j_halt_d19 = sv.FencedJournal(sl.sha256(b"t2-d19-dec4-halt-j").hex(), chain_scope=("regtest", cl.genesis_hash))
    ch_halt_mem = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[ob_halt_d19]))
    st_halt_d1, err_halt_d1 = v_halt_d2.verify_origin_and_status(ob_halt_d19, ch_halt_mem, journal=j_halt_d19)
    assert err_halt_d1 is None and st_halt_d1 is not None, f"Trace 02 D19-DEC-4 mempool halt failed: {err_halt_d1}"
    assert st_halt_d1["slots"][1]["state"] == "halted" and len(j_halt_d19.closures) >= 1, (
        f"Trace 02 D19-DEC-4 expected durable halted slot + closure, got state={st_halt_d1['slots']} closures={len(j_halt_d19.closures)}"
    )
    # D20-FIX-06: Durable guardian_slot closure is keyed by immutable (origin_id, outpoint) so it survives 0x0f slot renumbering!
    assert j_halt_d19.lookup_closure(
        {"origin_id": origin_id, "outpoint": {"txid": init12_txid, "vout": 0}, "subject_kind": "guardian_slot"}
    ) is not None, "Trace 02 D20-FIX-06 durable guardian_slot closure missing immutable (origin_id, outpoint) key!"
    cl.mine(1)  # halt_txid depth = 1 (< 2)

    # 0x0f Roster transition to revision 2 (effective_delay_blocks == appointment_delay_blocks per B-15!)
    f_more = cl.split_funding(7, each_sat=2_000_000)  # mines 1 block -> halt_txid depth == 2 >= 2!
    ch_halt_d6 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[ob_halt_d19]))
    st_halt_d6, err_halt_d6 = v_halt_d2.verify_origin_and_status(ob_halt_d19, ch_halt_d6, journal=j_halt_d19)
    assert err_halt_d6 is None and st_halt_d6 is not None and st_halt_d6["slots"][1]["state"] == "vacant", (
        f"Trace 02 D19-DEC-4 expected confirmed vacant at depth >= 2, got {(st_halt_d6, err_halt_d6)}"
    )

    roster2_p = {
        "arbiter_pk": arb_spec,
        "challenger_pk": chal["comp"],
        "disposer_pk": disp_spec,
        "effective_delay_blocks": delay_blocks,
        "genesis": cl.genesis_hash,
        "issuer": origin_p["issuer"],
        "network": "regtest",
        "next_roster_policy": vac_pol,
        "next_roster_vout": 0,
        "origin_id": origin_id,
        "prev_revision": 1,
        "prev_roster_outpoint": {"txid": seals_txid, "vout": 3},
        "quorums": origin_p["guardian_policy"]["quorums"],
        "revision": 2,
        "revision_size": 1,
        "slots": [{"action": "new_vacant", "new_vacant_policy": vac_pol, "new_vacant_vout": 1, "slot": 1}],
        "type": "seallink-guardian-roster/1",
    }
    roster2 = sl.sign_envelope(roster2_p, [reg_cred["sk"]])
    rost0f_txid, rost0f_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 3, "value_sat": SEAL_SAT, "kind": "p2wsh_branch_both", "witness_script": vac_ws, "a_spec": disp_spec, "b_spec": arb_spec, "a_signers": [disp], "b_signers": [arb2, arb3]},
            f_more[0],
        ],
        [
            (SEAL_SAT, vac_spk),
            (SEAL_SAT, vac_spk),
            (0, op_return_spk(0x0F, sl.content_addr(roster2))),
            (f_more[0]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(rost0f_raw)
    cl.mine(delay_blocks + 1)  # Wait for roster effective_delay_blocks to elapse BEFORE 0x0d on new_vacant (B-15)!

    # 0x0d Pending appointment of Carol on rev 2 slot 1 -> places guardian_slot_pending CSV P2WSH at lawful pending_vout=2!
    g2_rec_p = {
        "activation_mode": "appointed",
        "active_policy": g2_act_pol,
        "effective_delay_blocks": delay_blocks,
        "genesis": cl.genesis_hash,
        "guardian": g2_pin,
        "issuer": origin_p["issuer"],
        "network": "regtest",
        "origin_id": origin_id,
        "pending_policy": pend_pol,
        "pending_vout": 2,
        "prev_outpoint": {"txid": rost0f_txid, "vout": 1},
        "revision": 2,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g2_rec = sl.sign_envelope(g2_rec_p, [reg_cred["sk"]])
    g2_assent = sl.sign_envelope(
        {
            "expires_at": tip_time + 200_000,
            "genesis": cl.genesis_hash,
            "issued_at": tip_time,
            "network": "regtest",
            "nonce": sl.sha256(b"t2-g2-assent").hex(),
            "party_id": "guardian-slot-1-rev2",
            "party_name": "id/t2-carol",
            "party_role": "guardian",
            "target_id": sl.object_id(g2_rec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        },
        [g2_gr["sk"]],
    )
    pend0d_txid, pend0d_raw = build_signed_tx(
        [
            {"txid": rost0f_txid, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wsh_branch_both", "witness_script": vac_ws, "a_spec": disp_spec, "b_spec": arb_spec, "a_signers": [disp], "b_signers": [arb1, arb2]},
            f_more[1],
        ],
        [
            (0, op_return_spk(0x0D, sl.content_addr(g2_rec))),
            (f_more[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
            (SEAL_SAT, pend_spk),
        ],
    )
    g2_assent_anc_txid, g2_assent_anc_raw = build_signed_tx(
        [f_more[6]],
        [(0, op_return_spk(0x01, sl.content_addr(g2_assent))), (f_more[6]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(g2_assent_anc_raw)
    cl.broadcast_and_wait_peer(pend0d_raw)
    cl.mine(1)  # Pending depth = 1 (< delay_blocks = 3!)

    # Build 0x0e activation spend of guardian_slot_pending CSV branch at vout=2 -> active seal at mandatory vout=0!
    act0e_txid, act0e_raw = build_signed_tx(
        [
            {
                "txid": pend0d_txid,
                "vout": 2,
                "value_sat": SEAL_SAT,
                "sequence": delay_blocks,
                "kind": "p2wsh_single_key_branch",
                "witness_script": pend_ws,
                "signer": g2_seal,
                "selectors": [b"", b""],  # OP_ELSE -> OP_ELSE -> CSV -> guardian CHECKSIG!
            },
            f_more[2],
        ],
        [
            (SEAL_SAT, g2_act_spk),
            (0, op_return_spk(0x0E, sl.object_id(g2_rec_p))),
            (f_more[2]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
        version=2,
    )

    # NEGATIVE CONTROL ON LIVE nc28.0: premature CSV spend MUST fail BIP-68 (`non-BIP68-final`)!
    premature_check = cl.rpc(0, "testmempoolaccept", [act0e_raw])[0]
    assert not premature_check["allowed"] and "non-BIP68-final" in premature_check.get("reject-reason", ""), f"Expected non-BIP68-final, got {premature_check}"

    # Advance (delay_blocks - 1) more blocks so relative depth reaches delay_blocks, then broadcast SAME 0x0e tx!
    cl.mine(delay_blocks - 1)
    cl.broadcast_and_wait_peer(act0e_raw)
    cl.mine(1)

    # Rotate id/t2-parent-a's link.grant K1 -> K2 AFTER h_hist_0x07 (proving R1 #1 survives guardian key rotation too!)
    g1_gr_rot = kp("t2-g1-gr-rot")
    g1_rot_txid, _ = cl.update_name_p2wpkh(
        names["id/t2-parent-a"], "id/t2-parent-a", g1_own, {"link": {"grant": g1_gr_rot["xonly"]}}
    )

    # Execute live 0x0c recovery attempt spending recovery_seal (both_of_2), THEN cancel it via P2WSH 2-of-3 OP_NAME_UPDATE carrying 0x10 RECOVERY_CANCEL!
    cand_b2 = {
        "binding_mode": "recovery",
        "genesis": cl.genesis_hash,
        "name": "id/t2-child-leo-recovered",
        "network": "regtest",
        "next_recovery_policy": rec_pol,
        "next_recovery_vout": 0,
        "origin_id": origin_id,
        "owner_policy": ward_ms_pol,
        "registration": names["id/t2-child-leo-recovered"]["registration"],
        "seq": 2,
        "supersedes_binding_id": sl.object_id(binding),
        "type": "seallink-name-binding/1",
    }
    cand_b2_id = sl.object_id(cand_b2)
    rec0c_txid, rec0c_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 2, "value_sat": SEAL_SAT, "kind": "p2wsh_multisig", "witness_script": rec_ws, "signers": [rec_disp, rec_arb]},
            f_more[3],
        ],
        [
            (SEAL_SAT, rec_spk),
            (0, encode_0c_spk(cand_b2)),
            (f_more[3]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(rec0c_raw)
    cl.mine(1)

    # Owner-authored P2WSH 2-of-3 OP_NAME_UPDATE on id/t2-child-leo carrying 0x10 RECOVERY_CANCEL!
    ward_spk, ward_ws = sl.compile_script_policy(ward_ms_pol)
    assert ward_ws is not None
    cancel_val_b = sl.jcs_encode({"link": {"grant": ward_gr["xonly"], "origin": origin_id}})
    cancel_name_spk = sl.encode_name_output("NAME_UPDATE", ward_spk, name=b"id/t2-child-leo", value=cancel_val_b)
    rec10_txid, rec10_raw = build_signed_tx(
        [
            {
                "txid": names["id/t2-child-leo"]["current_txid"],
                "vout": names["id/t2-child-leo"]["current_vout"],
                "value_sat": MIN_NAME_SAT,
                "kind": "p2wsh_multisig",
                "witness_script": ward_ws,
                "signers": [wm2, wm3],  # Another 2-of-3 pair!
            },
            f_more[4],
        ],
        [
            (MIN_NAME_SAT, cancel_name_spk),
            (0, op_return_spk(0x10, cand_b2_id)),
            (f_more[4]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(rec10_raw)
    cl.mine(1)
    names["id/t2-child-leo"]["current_txid"] = rec10_txid
    names["id/t2-child-leo"]["current_vout"] = 0

    # Build LIVE ChainView via fresh ColdNamecoinObserver (ZERO writer state!) and verify ALL assents (incl. R1 #1 historical survival)!
    origin_bundle = {
        "guardian_assent_anchors": {
            sl.object_id(g1_rec_p): g1_assent_anc_txid,
            sl.object_id(g2_rec_p): g2_assent_anc_txid,
        },
        "guardian_assents": [g1_assent, g2_assent],
        "guardian_records": [g1_rec, g2_rec],
        "initial_guardian_disclosures": {"1": {"salt_hex": g1_salt}},
        "majority_salt_hex": maj_salt,
        "name_binding": binding,
        "name_binding_txid": anc0c_txid,
        "opened_majority_unix": maj_unix,
        "origin": origin_env,
        "origin_anchor_txid": anc09_txid,
        "recovery_bindings": [cand_b2],
        "roster_records": [roster2],
    }
    t2_ctr: dict[str, int] = {}
    ch_dict = cl.new_cold_observer(rpc_counter=t2_ctr).build_chain_view(wire_objects=[origin_bundle], extra_txids=[hist_0x07_txid, hist_assent_0x01_txid])
    assert t2_ctr.get("getblockchaininfo", 0) >= 2 and ch_dict["observation_bracket"]["consistent"] is True
    ch = sv.ChainView(ch_dict)
    reg_pin_t2 = {k: origin_env["payload"]["issuer"][k] for k in ("name", "registration")}
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cl.genesis_hash,
        trusted_origin_issuer_pins=[reg_pin_t2],
        require_jsonschema=True,
        require_observation_bracket=True,
    )
    wstate_chk, werr_chk = v.verify_origin_and_status(origin_bundle, ch)
    assert werr_chk is None and wstate_chk is not None, f"Trace 02 origin status failed: {werr_chk}"
    assert wstate_chk["recovery_events"] and wstate_chk["recovery_events"][0]["outcome"] == "cancelled_restored"
    contract = {
        "clause_commitments": [sl.clause_commit(sl.sha256(b"t2-c0").hex(), {"text": "Enrollment", "title": "Enrollment"})],
        "contract_salt": sl.sha256(b"t2-csalt").hex(),
        "genesis": cl.genesis_hash,
        "network": "regtest",
        "parties": [
            {"name_pin": {"name": "id/t2-child-leo", "owner_policy": ward_ms_pol, "registration": names["id/t2-child-leo"]["registration"]}, "party_id": "student-1", "role": "student_ward", "ward_origin_id": origin_id},
            {"party_id": "school-1", "role": "school", "signing_policy": {"m": 1, "pks": [sch_k["xonly"]]}},
        ],
        "profile": "school-enrollment-v1",
        "type": "seallink-contract/1",
        "window": {"not_after_height": ch.tip_height + 20, "not_before_height": ch.tip_height - 10},
    }
    cid = sl.object_id(contract)
    base_ap = {
        "expires_at": ch.now + 100_000,
        "genesis": cl.genesis_hash,
        "issued_at": ch.now - 10,
        "network": "regtest",
        "party_id": "student-1",
        "party_name": "id/t2-child-leo",
        "party_role": "student_ward",
        "target_id": cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    assent_ward_self = sl.sign_envelope({**base_ap, "nonce": sl.sha256(b"t2-a-self").hex()}, [ward_gr["sk"]])
    assent_old_g1 = sl.sign_guardian_envelope(
        {**base_ap, "guardian_context": {"event_class": "contract_assent", "origin_id": origin_id, "revision": 2, "ward_name": "id/t2-child-leo"}, "nonce": sl.sha256(b"t2-a-old").hex()},
        [{"slot": 1, "revision": 2, "guardian_name": "id/t2-parent-a", "signers": [g1_gr["sk"]]}],
    )
    assent_new_g2 = sl.sign_guardian_envelope(
        {**base_ap, "guardian_context": {"event_class": "contract_assent", "origin_id": origin_id, "revision": 2, "ward_name": "id/t2-child-leo"}, "nonce": sl.sha256(b"t2-a-new").hex()},
        [{"slot": 1, "revision": 2, "guardian_name": "id/t2-carol", "signers": [g2_gr["sk"]]}],
    )

    r_self = v.verify_assent(assent_ward_self, contract, origin_bundle, ch)
    r_old = v.verify_assent(assent_old_g1, contract, origin_bundle, ch)
    r_new = v.verify_assent(assent_new_g2, contract, origin_bundle, ch)
    # R1 #1 + D14-H08 live verification: historical ward contract anchored at h_hist_0x07 (rev=1, K1) SURVIVES 0x0f (rev=2) + K1->K2 rotation
    # when assent is anchored via 0x01 at height <= h_hist_0x07, and FAILS CLOSED without on-chain assent binding!
    r_hist_ok = v.verify_assent(
        assent_hist_g1,
        hist_contract,
        origin_bundle,
        ch,
        anchor_height=h_hist_0x07,
        anchor_time=t_hist_0x07,
        assent_anchor_txid=hist_assent_0x01_txid,
    )
    r_hist_unanchored = v.verify_assent(assent_hist_g1, hist_contract, origin_bundle, ch, anchor_height=h_hist_0x07, anchor_time=t_hist_0x07)
    assert (r_self.verdict, r_self.refusal_code) == ("REFUSE", "WARD_AUTONOMOUS_FORBIDDEN"), f"Trace 02 self got {r_self}"
    assert (r_old.verdict, r_old.refusal_code) == ("REFUSE", "GUARDIAN_INACTIVE"), f"Trace 02 old got {r_old}"
    assert r_new.verdict == "ADMIT", f"Trace 02 new Carol got {r_new}"
    assert r_hist_ok.verdict == "ADMIT", f"Trace 02 R1 #1 historical ward contract survival failed: {r_hist_ok}"
    assert (r_hist_unanchored.verdict, r_hist_unanchored.refusal_code) == ("REFUSE", "CONTRACT_ASSENT_INVALID"), (
        f"Trace 02 D14-H08 unanchored historical ward assent expected CONTRACT_ASSENT_INVALID, got {r_hist_unanchored}"
    )

    # Decision 1B / R2G-04 live proof: Emancipate id/t2-child-leo via confirmed seallink-capacity/1 (spending status_seal)
    # + P2WSH 2-of-3 custodian handover + adult subject SIGHASH_ALL self-update -> State 4 autonomous assent ADMIT!
    cl.update_name_p2wpkh(names["id/t2-civil-registry"], "id/t2-civil-registry", reg_own, {"link": {"cred": reg_cred["xonly"]}})
    f_s4 = cl.split_funding(3, each_sat=2_000_000)
    adult_own, adult_gr = kp("t2-adult-own"), kp("t2-adult-gr")
    adult_pol = {"kind": "key", "pk": adult_own["comp"]}
    adult_spk, _ = sl.compile_script_policy(adult_pol)
    cap_s4_p = {
        "basis_sha256": sl.sha256(b"t2-capacity-order").hex(),
        "genesis": cl.genesis_hash,
        "issued_at": ch.now,
        "issuer": origin_p["issuer"],
        "network": "regtest",
        "next_status_policy": stat_pol,
        "next_status_vout": 0,
        "origin_id": origin_id,
        "status_prev_outpoint": {"txid": seals_txid, "vout": 1},
        "subject_new_owner_policy": adult_pol,
        "type": "seallink-capacity/1",
    }
    cap_s4_env = sl.sign_envelope(cap_s4_p, [reg_cred["sk"]])
    cap_txid, cap_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wsh_multisig", "witness_script": stat_ws, "signers": [stat_cap]},
            f_s4[0],
        ],
        [
            (SEAL_SAT, stat_spk),
            (0, op_return_spk(0x09, sl.content_addr(cap_s4_env))),
            (f_s4[0]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(cap_raw)
    cl.mine(1)

    # Custodian P2WSH 2-of-3 handover OP_NAME_UPDATE transferring id/t2-child-leo -> adult_pol
    handover_val = sl.jcs_encode({"link": {"grant": adult_gr["xonly"], "origin": origin_id}})
    handover_spk = sl.encode_name_output("NAME_UPDATE", adult_spk, name=b"id/t2-child-leo", value=handover_val)
    ho_txid, ho_raw = build_signed_tx(
        [
            {"txid": names["id/t2-child-leo"]["current_txid"], "vout": names["id/t2-child-leo"]["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wsh_multisig", "witness_script": ward_ws, "signers": [wm1, wm2]},
            f_s4[1],
        ],
        [(MIN_NAME_SAT, handover_spk), (f_s4[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(ho_raw)
    cl.mine(1)
    names["id/t2-child-leo"]["current_txid"] = ho_txid
    names["id/t2-child-leo"]["current_vout"] = 0
    names["id/t2-child-leo"]["owner_policy"] = adult_pol

    # Adult subject's own SIGHASH_ALL OP_NAME_UPDATE confirming autonomy under adult_pol!
    adult_self_txid, _ = cl.update_name_p2wpkh(
        names["id/t2-child-leo"], "id/t2-child-leo", adult_own, {"link": {"grant": adult_gr["xonly"], "origin": origin_id}}
    )
    origin_bundle_s4 = {**origin_bundle, "capacity_record": cap_s4_env}
    ch_s4_dict = cl.new_cold_observer().build_chain_view(wire_objects=[origin_bundle_s4])
    ch_s4 = sv.ChainView(ch_s4_dict)
    wstate_s4, werr_s4 = v.verify_origin_and_status(origin_bundle_s4, ch_s4)
    assert werr_s4 is None and wstate_s4 is not None and wstate_s4["capacity"] == "autonomous", f"Trace 02 State 4 emancipation failed: {(wstate_s4, werr_s4)}"
    assert wstate_s4["effective_binding"]["owner_policy"] == adult_pol
    adult_contract = {
        **copy.deepcopy(contract),
        "contract_salt": sl.sha256(b"t2-adult-csalt").hex(),
        "parties": [
            {"name_pin": {"name": "id/t2-child-leo", "owner_policy": adult_pol, "registration": names["id/t2-child-leo"]["registration"]}, "party_id": "student-1", "role": "student_adult", "signing_policy": {"m": 1, "pks": [adult_gr["xonly"]]}},
            {"party_id": "school-1", "role": "school", "signing_policy": {"m": 1, "pks": [sch_k["xonly"]]}},
        ],
        "window": {"not_after_height": ch_s4.tip_height + 20, "not_before_height": ch_s4.tip_height - 10},
    }
    assent_adult_s4 = sl.sign_envelope(
        {
            "expires_at": ch_s4.now + 100_000,
            "genesis": cl.genesis_hash,
            "issued_at": ch_s4.now - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t2-adult-s4-assent").hex(),
            "party_id": "student-1",
            "party_name": "id/t2-child-leo",
            "party_role": "student_adult",
            "target_id": sl.object_id(adult_contract),
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [adult_gr["sk"]],
    )
    r_adult_s4 = v.verify_assent(assent_adult_s4, adult_contract, origin_bundle_s4, ch_s4)
    assert r_adult_s4.verdict == "ADMIT", f"Trace 02 Decision 1B State-4 autonomous assent failed: {r_adult_s4}"

    # D20-DEC-6 live proof: Anchored autonomous contract assent (0x07 + 0x01) MUST require on-chain assent_anchor_txid!
    adult_cid = sl.object_id(adult_contract)
    ad_07_tx, ad_07_raw = build_signed_tx(
        [f_s4[2]],
        [(0, op_return_spk(0x07, adult_cid)), (f_s4[2]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    f_ad_ass = cl.split_funding(1, each_sat=2_000_000)[0]
    ad_01_tx, ad_01_raw = build_signed_tx(
        [f_ad_ass],
        [(0, op_return_spk(0x01, sl.content_addr(assent_adult_s4))), (f_ad_ass["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(ad_07_raw)
    cl.broadcast_and_wait_peer(ad_01_raw)
    ad_blk = cl.mine(1)[0]
    h_ad_07 = cl.rpc(1, "getblockcount")
    t_ad_07 = int(cl.rpc(1, "getblockheader", ad_blk)["time"])
    ch_ad_anc = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[origin_bundle_s4], extra_txids=[ad_07_tx, ad_01_tx]))
    r_ad_unanc = v.verify_assent(assent_adult_s4, adult_contract, origin_bundle_s4, ch_ad_anc, anchor_height=h_ad_07, anchor_time=t_ad_07)
    assert (r_ad_unanc.verdict, r_ad_unanc.refusal_code) == ("REFUSE", "CONTRACT_ASSENT_INVALID"), (
        f"Trace 02 D20-DEC-6 unanchored autonomous assent expected CONTRACT_ASSENT_INVALID, got {r_ad_unanc}"
    )
    r_ad_anc_ok = v.verify_assent(
        assent_adult_s4, adult_contract, origin_bundle_s4, ch_ad_anc,
        anchor_height=h_ad_07, anchor_time=t_ad_07, assent_anchor_txid=ad_01_tx,
    )
    assert r_ad_anc_ok.verdict == "ADMIT", f"Trace 02 D20-DEC-6 anchored autonomous assent expected ADMIT, got {r_ad_anc_ok}"

    return {
        "decision_6a_branch_key_spec_2of3_verified": True,
        "p2wsh_2of3_namepsbt_update": p2wsh_psbt_proof,
        "origin_seals_txid": seals_txid,
        "origin_0x09_txid": anc09_txid,
        "origin_0x09_raw_hex": anc09_raw,
        "binding_0x0c_txid": anc0c_txid,
        "binding_0x0c_raw_hex": anc0c_raw,
        "init_0x12_txid": init12_txid,
        "init_0x12_raw_hex": init12_raw,
        "historical_ward_contract_0x07_txid": hist_0x07_txid,
        "historical_ward_assent_0x01_txid": hist_assent_0x01_txid,
        "historical_ward_contract_anchor_height": h_hist_0x07,
        "guardian_1_key_rotation_txid": g1_rot_txid,
        "halt_either_of_2_txid": halt_txid,
        "halt_either_of_2_raw_hex": halt_raw,
        "roster_0x0f_txid": rost0f_txid,
        "roster_0x0f_raw_hex": rost0f_raw,
        "pending_0x0d_csv_txid": pend0d_txid,
        "pending_0x0d_csv_raw_hex": pend0d_raw,
        "pending_0x0d_vout": 2,
        "activate_0x0e_active_vout": 0,
        "cold_observer_gbi_calls": t2_ctr["getblockchaininfo"],
        "pending_csv_witness_script_hex": pend_ws.hex(),
        "premature_csv_spend_rejected_by_nc28": not premature_check["allowed"],
        "premature_csv_reject_reason": premature_check.get("reject-reason"),
        "activate_0x0e_csv_txid": act0e_txid,
        "activate_0x0e_csv_raw_hex": act0e_raw,
        "recovery_attempt_0x0c_txid": rec0c_txid,
        "recovery_attempt_0x0c_raw_hex": rec0c_raw,
        "recovery_cancel_0x10_txid": rec10_txid,
        "recovery_cancel_0x10_raw_hex": rec10_raw,
        "recovery_cancelled_restored_verified": True,
        "emancipation_capacity_0x09_txid": cap_txid,
        "emancipation_handover_txid": ho_txid,
        "emancipation_adult_self_update_txid": adult_self_txid,
        "verdicts": {
            "ward_self_assent": {"verdict": r_self.verdict, "refusal_code": r_self.refusal_code},
            "halted_guardian_assent": {"verdict": r_old.verdict, "refusal_code": r_old.refusal_code},
            "d19_dec4_durable_halted_to_vacant_reappoint": {
                "shallow_state": st_halt_d1["slots"][1]["state"],
                "closures_written": len(j_halt_d19.closures),
                "confirmed_depth6_state": st_halt_d6["slots"][1]["state"],
                "reappointed_guardian_assent": r_new.verdict,
            },
            "csv_activated_successor_assent": {"verdict": r_new.verdict, "outcome": r_new.outcome},
            "historical_ward_contract_survives_0x0f_and_key_rot": {"verdict": r_hist_ok.verdict, "outcome": r_hist_ok.outcome},
            "historical_ward_contract_unanchored_assent_refused": {"verdict": r_hist_unanchored.verdict, "refusal_code": r_hist_unanchored.refusal_code},
            "decision_1b_state4_emancipated_autonomous_assent": {"verdict": r_adult_s4.verdict, "outcome": r_adult_s4.outcome},
            "d20_fix06_immutable_guardian_slot_closure": True,
            "d20_dec6_anchored_autonomous_assent_unanchored": {"verdict": r_ad_unanc.verdict, "refusal_code": r_ad_unanc.refusal_code},
            "d20_dec6_anchored_autonomous_assent_anchored": {"verdict": r_ad_anc_ok.verdict, "outcome": r_ad_anc_ok.outcome},
        },
    }


def run_trace_03(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 03: Real depth-2 delegation (parent seconds:3600 pool + 2 live row coins + sibling row_ordinal
    1 & 2 + crash/restart recovery preserving watermarks & receipt_store), single_use_1_of_2 P2WSH
    (branch-0 grantee 0x11 vs branch-1 issuer revoke), AND TRUC v3 zero-fee P2A CPFP revocation package!"""
    alice_own = kp("t3-alice-own")
    alice_gr = kp("t3-alice-gr")
    alice_p_seal = kp("t3-alice-pseal")
    host_own = kp("t3-host-own")
    host_rcpt = kp("t3-host-rcpt")
    su_iss = kp("t3-su-iss")
    su_gr1 = kp("t3-su-gr1")
    su_gr2 = kp("t3-su-gr2")
    agent_req = kp("t3-agent-req")
    # Depth-2 delegation keys
    del_k = kp("t3-del-key")
    row_k = kp("t3-row-key")
    cseal_k = kp("t3-cseal-key")
    child_req = kp("t3-child-req")

    alice_pol = {"kind": "key", "pk": alice_own["comp"]}
    host_pol = {"kind": "key", "pk": host_own["comp"]}
    pseal_pol = {"kind": "key", "pk": alice_p_seal["comp"]}
    row_pol = {"kind": "key", "pk": row_k["comp"]}
    cseal_pol = {"kind": "key", "pk": cseal_k["comp"]}
    su1_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": su_iss["comp"], "grantee": su_gr1["comp"]}}
    su2_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": su_iss["comp"], "grantee": su_gr2["comp"]}}

    pseal_spk, _ = sl.compile_script_policy(pseal_pol)
    row_spk, _ = sl.compile_script_policy(row_pol)
    cseal_spk, _ = sl.compile_script_policy(cseal_pol)
    su1_spk, su1_ws = sl.compile_script_policy(su1_pol)
    su2_spk, su2_ws = sl.compile_script_policy(su2_pol)
    assert su1_ws and su2_ws

    host_man = {
        "network": "regtest",
        "owner": "id/t3-mail-host",
        "seq": 1,
        "service": {
            "actions": ["mail/read", "mail/send"],
            "endpoint": "https://mail-t3.regtest.invalid/seallink",
            "receipt_key": host_rcpt["xonly"],
            "service_type": "mail",
            "tls_spki_sha256": sl.sha256(b"t3-mail-host-tls-spki").hex(),
        },
        "type": "seallink-manifest/1",
    }
    host_man_ca = sl.content_addr(host_man)
    names_h = cl.register_names_batch([
        {"name": "id/t3-mail-host", "owner_policy": host_pol, "owner_kp": host_own, "value_obj": {"m": {"h": host_man_ca, "s": 1}}, "rand_label": "t3-host"},
    ])
    host_pin_t3 = {"name": "id/t3-mail-host", "owner_policy": host_pol, "registration": names_h["id/t3-mail-host"]["registration"]}
    alice_man = {
        "network": "regtest",
        "owner": "id/t3-alice",
        "providers": [
            {"label": lbl, "provider": host_pin_t3, "service_type": "mail"}
            for lbl in ("del", "su1", "su2", "p2a")
        ],
        "seq": 1,
        "type": "seallink-manifest/1",
    }
    alice_man_ca = sl.content_addr(alice_man)
    names_a = cl.register_names_batch([
        {"name": "id/t3-alice", "owner_policy": alice_pol, "owner_kp": alice_own, "value_obj": {"link": {"grant": alice_gr["xonly"]}, "m": {"h": alice_man_ca, "s": 1}}, "rand_label": "t3-alice"},
    ])
    names = {**names_h, **names_a}
    cl.update_name_p2wpkh(names["id/t3-mail-host"], "id/t3-mail-host", host_own, {"m": {"h": host_man_ca, "s": 1}})
    t3_manifests = {host_man_ca: host_man, alice_man_ca: alice_man}

    f = cl.split_funding(8, each_sat=10_000_000)
    # Tx 1: Even vouts = seals, Odd vouts = companion linkage coins (seal_vout + 1 per R3-H1!)
    seals_txid, seals_raw = build_signed_tx(
        [f[0]],
        [
            (1_500_000, pseal_spk),          # vout 0: revocable seal for TRUC v3 P2A revocation
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 1: linkage for grev
            (SEAL_SAT, su1_spk),             # vout 2: single_use_1_of_2 #1 (grantee branch 0 + 0x11)
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 3: linkage for su1
            (SEAL_SAT, su2_spk),             # vout 4: single_use_1_of_2 #2 (issuer branch 1 revoke)
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 5: linkage for su2
            (SEAL_SAT, pseal_spk),           # vout 6: depth-2 parent grant seal
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 7: linkage for parent
            (SEAL_SAT, cseal_spk),           # vout 8: child #1 (row 1) seal
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 9: linkage for child #1
            (SEAL_SAT, cseal_spk),           # vout 10: child #2 (row 2) seal
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 11: linkage for child #2
            (SEAL_SAT, su1_spk),             # vout 12: D20-DEC-4 single_use_1_of_2 #3 (CastToBool selector="00" + 0x11)
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 13: linkage for su_c0
            (SEAL_SAT, su2_spk),             # vout 14: D20-DEC-4 single_use_1_of_2 #4 (CastToBool selector="02" revoke)
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),  # vout 15: linkage for su_c1
            (f[0]["value_sat"] - 1_500_000 - 15 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(seals_raw)

    # Tx 2: 2 contiguous live row coins for depth-2 delegation (vout 0 -> ordinal 1, vout 1 -> ordinal 2)!
    rows_txid, rows_raw = build_signed_tx(
        [f[6]],
        [
            (SEAL_SAT, row_spk),  # vout 0 -> row ordinal 1
            (SEAL_SAT, row_spk),  # vout 1 -> row ordinal 2
            (f[6]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(rows_raw)
    recent_blk = cl.mine(1)[0]
    tip_h = cl.rpc(1, "getblockcount")
    tip_time = int(cl.rpc(1, "getblockheader", recent_blk)["time"])

    exec_ref = {"key": host_rcpt["xonly"], "name": "id/t3-mail-host"}
    exec_cfg = {
        **exec_ref,
        "mailbox_bindings": {
            f"mailbox:id/t3-alice:{lbl}": {"name": "id/t3-alice", "owner_policy": alice_pol, "registration": names["id/t3-alice"]["registration"]}
            for lbl in ("del", "su1", "su2", "p2a")
        },
        "pin": host_pin_t3,
    }

    # --- Part A: Real Depth-2 Delegation + Sibling row_ordinal (1 & 2) + Crash/Restart Recovery ---
    parent_gp = {
        "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/t3-alice:del", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t3-alice:del", "where": {}}],
        "delegate": {
            "child_seal_key": cseal_k["comp"],
            "groups": [{
                "ranges": [{"count": 2, "first": 0, "script_policy": row_pol, "txid": rows_txid}],
                "template": {
                    "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "2", "resource": "mailbox:id/t3-alice:del", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t3-alice:del", "where": {}}],
                    "executor": exec_ref,
                    "notary_mode": "none",
                    "recipient_rule": {"key": child_req["xonly"], "mode": "exact_key"},
                },
            }],
            "key": del_k["xonly"],
            "pools": [{"kind": "seallink/count", "max": "4", "resource": "mailbox:id/t3-alice:del", "unit": "calls", "window": "seconds:3600"}],
        },
        "executor": exec_ref,
        "genesis": cl.genesis_hash,
        "issuer": {"name": "id/t3-alice", "owner_policy": alice_pol, "registration": names["id/t3-alice"]["registration"], "role_policy": {"m": 1, "pks": [alice_gr["xonly"]]}},
        "network": "regtest",
        "not_after_height": tip_h + 25,
        "not_before_height": tip_h,
        "recent_block": recent_blk,
        "recipient": {"key": agent_req["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": pseal_pol, "txid": seals_txid, "vout": 6}},
        "type": "seallink-grant/1",
    }
    parent_env = sl.sign_envelope(parent_gp, [alice_gr["sk"]])
    parent_gid = sl.object_id(parent_gp)

    def _mk_child(ordinal: int, seal_vout: int, row_max: str) -> tuple[dict[str, Any], str]:
        cp = {
            "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": row_max, "resource": "mailbox:id/t3-alice:del", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t3-alice:del", "where": {}}],
            "executor": exec_ref,
            "genesis": cl.genesis_hash,
            "network": "regtest",
            "not_after_height": tip_h + 24,
            "not_before_height": tip_h,
            "parent": {"grant_id": parent_gid, "ordinal": ordinal},
            "recent_block": recent_blk,
            "recipient": {"key": child_req["xonly"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": cseal_pol, "txid": seals_txid, "vout": seal_vout}},
            "type": "seallink-grant/1",
        }
        return sl.sign_envelope(cp, [del_k["sk"]]), sl.object_id(cp)

    c1_env, c1_gid = _mk_child(1, 8, "2")
    c2_env, c2_gid = _mk_child(2, 10, "2")

    def _mk_su_grant(vout: int, pol: dict[str, Any], tag: str) -> tuple[dict[str, Any], str]:
        tgt = f"mailbox:id/t3-alice:{tag}"
        gp = {
            "capabilities": [{
                "action": "mail/send",
                "quotas": [{"kind": "seallink/count", "max": "5", "resource": tgt, "unit": "messages", "window": "term"}],
                "target": tgt,
                "where": {},
            }],
            "executor": exec_ref,
            "genesis": cl.genesis_hash,
            "issuer": {"name": "id/t3-alice", "owner_policy": alice_pol, "registration": names["id/t3-alice"]["registration"], "role_policy": {"m": 1, "pks": [alice_gr["xonly"]]}},
            "network": "regtest",
            "not_after_height": tip_h + 25,
            "not_before_height": tip_h,
            "recent_block": recent_blk,
            "recipient": {"key": agent_req["xonly"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "single_use", "mode": "seal", "seal": {"script_policy": pol, "txid": seals_txid, "vout": vout}},
            "type": "seallink-grant/1",
        }
        return sl.sign_envelope(gp, [alice_gr["sk"]]), sl.object_id(gp)

    g1_env, g1_id = _mk_su_grant(2, su1_pol, "su1")
    g2_env, g2_id = _mk_su_grant(4, su2_pol, "su2")
    gc0_env, gc0_id = _mk_su_grant(12, su1_pol, "su1")
    gc1_env, gc1_id = _mk_su_grant(14, su2_pol, "su2")
    gp_rev = {
        "capabilities": [{
            "action": "mail/send",
            "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/t3-alice:p2a", "unit": "messages", "window": "term"}],
            "target": "mailbox:id/t3-alice:p2a",
            "where": {},
        }],
        "executor": exec_ref,
        "genesis": cl.genesis_hash,
        "issuer": {"name": "id/t3-alice", "owner_policy": alice_pol, "registration": names["id/t3-alice"]["registration"], "role_policy": {"m": 1, "pks": [alice_gr["xonly"]]}},
        "network": "regtest",
        "not_after_height": tip_h + 25,
        "not_before_height": tip_h,
        "recent_block": recent_blk,
        "recipient": {"key": agent_req["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": pseal_pol, "txid": seals_txid, "vout": 0}},
        "type": "seallink-grant/1",
    }
    grev_env = sl.sign_envelope(gp_rev, [alice_gr["sk"]])
    grev_id = sl.object_id(gp_rev)

    def _issue(g_env: dict[str, Any], gid: str, link_vout: int) -> tuple[str, str]:
        d_hex = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(g_env), "grant_id": gid, "type": "seallink-issuance/1"}).hex()
        txid, raw_h = build_signed_tx(
            [{"txid": seals_txid, "vout": link_vout, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": cl.fund_key}],
            [(0, op_return_spk(0x01, d_hex)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        )
        cl.broadcast_and_wait_peer(raw_h)
        return txid, raw_h

    def _issue_child_spending_row(c_env: dict[str, Any], c_gid: str, row_vout: int, link_vout: int) -> tuple[str, str]:
        d_hex = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(c_env), "grant_id": c_gid, "type": "seallink-issuance/1"}).hex()
        txid, raw_h = build_signed_tx(
            [
                {"txid": rows_txid, "vout": row_vout, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": row_k},
                {"txid": seals_txid, "vout": link_vout, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": cl.fund_key},
            ],
            [(0, op_return_spk(0x01, d_hex)), (2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        )
        cl.broadcast_and_wait_peer(raw_h)
        return txid, raw_h

    iss_par_txid, iss_par_raw = _issue(parent_env, parent_gid, 7)
    iss_c1_txid, iss_c1_raw = _issue_child_spending_row(c1_env, c1_gid, 0, 9)
    iss_c2_txid, iss_c2_raw = _issue_child_spending_row(c2_env, c2_gid, 1, 11)
    iss1_txid, iss1_raw = _issue(g1_env, g1_id, 3)
    iss2_txid, iss2_raw = _issue(g2_env, g2_id, 5)
    issc0_txid, issc0_raw = _issue(gc0_env, gc0_id, 13)
    issc1_txid, issc1_raw = _issue(gc1_env, gc1_id, 15)
    issr_txid, issr_raw = _issue(grev_env, grev_id, 1)
    cl.mine(1)

    # Child #1 single_use: Grantee spends single_use_1_of_2 via BRANCH 0 (selector=b"") + 0x11 OP_RETURN!
    su1_body = b"su1-body"
    inv1_env = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(su1_body).hex(), "size_bytes": str(len(su1_body)), "subject": "SU1", "to": "su1@example.com"},
            "executor": exec_ref,
            "exp": tip_time + 1200,
            "genesis": cl.genesis_hash,
            "iat": tip_time - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t3-su1-n").hex(),
            "proof_path": [{"grant_id": g1_id, "issuance_txid": iss1_txid}],
            "target": "mailbox:id/t3-alice:su1",
            "type": "seallink-invocation/1",
        },
        [agent_req["sk"]],
    )
    use1_txid, use1_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 2, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": su1_ws, "signer": su_gr1, "selectors": [b""]},
            f[4],
        ],
        [
            (0, op_return_spk(0x11, sl.content_addr(inv1_env))),
            (f[4]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(use1_raw)

    # Child #2 single_use: Issuer revokes single_use_1_of_2 via BRANCH 1 (selector=b"\x01", NO 0x11)!
    rev2_txid, rev2_raw = build_signed_tx(
        [{"txid": seals_txid, "vout": 4, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": su2_ws, "signer": su_iss, "selectors": [b"\x01"]}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(rev2_raw)
    cl.mine(1)

    # D20-DEC-4 live consensus proof: Non-minimal OP_IF witness selectors b"\x00" (false -> branch 0 + 0x11)
    # and b"\x02" (true -> branch 1 issuer revoke) are rejected by relay MINIMALIF policy (`testmempoolaccept`),
    # yet ACCEPTED by Namecoin nc28.0 consensus (`generateblock` + Node B sync) and verified cleanly via CastToBool!
    c0_body = b"c0-body"
    inv_c0_env = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(c0_body).hex(), "size_bytes": str(len(c0_body)), "subject": "C0", "to": "c0@example.com"},
            "executor": exec_ref,
            "exp": tip_time + 1200,
            "genesis": cl.genesis_hash,
            "iat": tip_time - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t3-c0-n").hex(),
            "proof_path": [{"grant_id": gc0_id, "issuance_txid": issc0_txid}],
            "target": "mailbox:id/t3-alice:su1",
            "type": "seallink-invocation/1",
        },
        [agent_req["sk"]],
    )
    use_c0_txid, use_c0_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 12, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": su1_ws, "signer": su_gr1, "selectors": [b"\x00"]},
            f[7],
        ],
        [
            (0, op_return_spk(0x11, sl.content_addr(inv_c0_env))),
            (f[7]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    rev_c1_txid, rev_c1_raw = build_signed_tx(
        [{"txid": seals_txid, "vout": 14, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": su2_ws, "signer": su_iss, "selectors": [b"\x02"]}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    tma_c0 = cl.rpc(0, "testmempoolaccept", [use_c0_raw])[0]
    tma_c1 = cl.rpc(0, "testmempoolaccept", [rev_c1_raw])[0]
    assert tma_c0["allowed"] is False and "op_if/notif argument must be minimal" in str(tma_c0.get("reject-reason", "")).lower(), f"Expected MINIMALIF mempool rejection on 0x00 selector, got {tma_c0}"
    assert tma_c1["allowed"] is False and "op_if/notif argument must be minimal" in str(tma_c1.get("reject-reason", "")).lower(), f"Expected MINIMALIF mempool rejection on 0x02 selector, got {tma_c1}"
    cl.mine_raw_txs([use_c0_raw, rev_c1_raw], [use_c0_txid, rev_c1_txid])

    # R17-8 M-3: Negative control — 239-sat P2A output (1 sat below 240-sat nc28.0 dust floor) MUST be rejected as dust!
    p2a_239_parent_txid, p2a_239_parent_raw = build_signed_tx(
        [{"txid": seals_txid, "vout": 0, "value_sat": 1_500_000, "kind": "p2wpkh", "signer": alice_p_seal}],
        [(1_500_000 - 239, cl.fund_key["p2wpkh_spk"]), (239, sl.P2A_SCRIPTPUBKEY)],  # 0 fee, 239-sat sub-dust P2A!
        version=3,
    )
    p2a_239_child_txid, p2a_239_child_raw = build_signed_tx(
        [
            {"txid": p2a_239_parent_txid, "vout": 1, "value_sat": 239, "kind": "p2a"},
            f[5],
        ],
        [(f[5]["value_sat"] + 239 - 500_000, cl.fund_key["p2wpkh_spk"])],
        version=3,
    )
    pkg_239_res = cl.rpc(0, "submitpackage", [p2a_239_parent_raw, p2a_239_child_raw])
    assert pkg_239_res.get("package_msg") != "success", f"Expected 239-sat P2A package rejection, got {pkg_239_res}"
    p2a_239_reason = ""
    for _txr in (pkg_239_res.get("tx-results") or {}).values():
        if isinstance(_txr, dict) and _txr.get("error"):
            p2a_239_reason = str(_txr["error"])
            if "dust" in p2a_239_reason.lower():
                break
    assert "dust" in p2a_239_reason.lower(), f"Expected 239-sat P2A dust rejection reason, got {pkg_239_res}"

    # TRUC v3 zero-fee parent revocation of seals_txid:0 with exact 240-sat P2A (0x51024e73) + v3 child CPFP via submitpackage!
    p2a_parent_txid, p2a_parent_raw = build_signed_tx(
        [{"txid": seals_txid, "vout": 0, "value_sat": 1_500_000, "kind": "p2wpkh", "signer": alice_p_seal}],
        [(1_500_000 - 240, cl.fund_key["p2wpkh_spk"]), (240, sl.P2A_SCRIPTPUBKEY)],  # 0 fee, exact 240-sat P2A dust floor!
        version=3,
    )
    p2a_child_txid, p2a_child_raw = build_signed_tx(
        [
            {"txid": p2a_parent_txid, "vout": 1, "value_sat": 240, "kind": "p2a"},
            f[5],
        ],
        [(f[5]["value_sat"] + 240 - 500_000, cl.fund_key["p2wpkh_spk"])],  # 500,000 sat CPFP fee!
        version=3,
    )
    alone_res = cl.rpc(0, "testmempoolaccept", [p2a_parent_raw])[0]
    assert not alone_res["allowed"] and alone_res.get("reject-reason") == "min relay fee not met", f"Expected min relay fee not met, got {alone_res}"

    pkg_res = cl.rpc(0, "submitpackage", [p2a_parent_raw, p2a_child_raw])
    assert pkg_res["package_msg"] == "success", f"submitpackage failed: {pkg_res}"
    peer_saw_p2a = cl.until(lambda: {p2a_parent_txid, p2a_child_txid} <= set(cl.rpc(1, "getrawmempool")), limit=180.0)
    assert peer_saw_p2a, "Peer B did not observe TRUC v3 240-sat P2A revocation package in mempool before mining!"

    # Build LIVE ChainView via fresh ColdNamecoinObserver (ZERO writer state!)
    ch_dict = cl.new_cold_observer().build_chain_view(
        wire_objects=[parent_env, c1_env, c2_env, g1_env, g2_env, gc0_env, gc1_env, grev_env, inv1_env, inv_c0_env],
        extra_txids=[iss_par_txid, iss_c1_txid, iss_c2_txid, iss1_txid, iss2_txid, issc0_txid, issc1_txid, issr_txid, use1_txid, use_c0_txid, rev_c1_txid],
        manifests=t3_manifests,
    )
    ch = sv.ChainView(ch_dict)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, require_jsonschema=True, require_observation_bracket=True)
    journal = sv.FencedJournal(sl.sha256(b"t3-regtest-j").hex())

    # 1. Depth-2 sibling row_ordinal (row 1 + row 2) + pool enforcement + crash/restart recovery!
    def _mk_del_inv(child_gid: str, child_itx: str, tag: str) -> dict[str, Any]:
        return sl.sign_envelope(
            {
                "action": "mail/read",
                "arguments": {"folder": "INBOX", "message_id": f"del-{tag}"},
                "executor": exec_ref,
                "exp": ch.now + 600,
                "genesis": cl.genesis_hash,
                "iat": ch.now - 10,
                "network": "regtest",
                "nonce": sl.sha256(f"t3-del-{tag}".encode()).hex(),
                "proof_path": [{"grant_id": parent_gid, "issuance_txid": iss_par_txid}, {"grant_id": child_gid, "issuance_txid": child_itx}],
                "target": "mailbox:id/t3-alice:del",
                "type": "seallink-invocation/1",
            },
            [child_req["sk"]],
        )

    del_bundle = {"grants": [parent_env, c1_env, c2_env], "manifests": t3_manifests}
    inv_r1_1 = _mk_del_inv(c1_gid, iss_c1_txid, "r1-1")
    rcpt_r1_1 = sl.sign_envelope(
        {
            "action": "mail/read",
            "executor_name": exec_cfg["name"],
            "genesis": cl.genesis_hash,
            "grant_id": c1_gid,
            "invocation_id": sl.object_id(inv_r1_1["payload"]),
            "network": "regtest",
            "outcome": "executed",
            "recorded_at": ch.now,
            "result_sha256": sl.sha256(b"t3-r1-1-res").hex(),
            "settlements": [
                {"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/t3-alice:del", "settled": "1", "unit": "calls", "window": "seconds:3600"},
                {"account": "row", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/t3-alice:del", "row_ordinal": 1, "settled": "1", "unit": "calls", "window": "seconds:3600"},
            ],
            "tip_hash": ch.tip_hash,
            "tip_height": ch.tip_height,
            "type": "seallink-receipt/1",
        },
        [host_rcpt["sk"]],
    )
    r_d_r1 = v.verify_invocation(inv_r1_1, del_bundle, ch, journal, exec_cfg, receipt_env_for_cache=rcpt_r1_1, actual_message_meta={"folder": "INBOX"})
    assert r_d_r1.verdict == "ADMIT", f"Trace 03 depth-2 row 1 failed: {r_d_r1}"
    inv_r2_1 = _mk_del_inv(c2_gid, iss_c2_txid, "r2-1")
    rcpt_r2_1 = sl.sign_envelope(
        {**rcpt_r1_1["payload"], "grant_id": c2_gid, "invocation_id": sl.object_id(inv_r2_1["payload"]), "result_sha256": sl.sha256(b"t3-r2-1-res").hex(),
         "settlements": [{"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/t3-alice:del", "settled": "1", "unit": "calls", "window": "seconds:3600"},
                         {"account": "row", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/t3-alice:del", "row_ordinal": 2, "settled": "1", "unit": "calls", "window": "seconds:3600"}]},
        [host_rcpt["sk"]],
    )
    inv_r2_2 = _mk_del_inv(c2_gid, iss_c2_txid, "r2-2")
    rcpt_r2_2 = sl.sign_envelope({**rcpt_r2_1["payload"], "invocation_id": sl.object_id(inv_r2_2["payload"]), "result_sha256": sl.sha256(b"t3-r2-2-res").hex()}, [host_rcpt["sk"]])
    r_d_r2_1 = v.verify_invocation(inv_r2_1, del_bundle, ch, journal, exec_cfg, receipt_env_for_cache=rcpt_r2_1, actual_message_meta={"folder": "INBOX"})
    r_d_r2_2 = v.verify_invocation(inv_r2_2, del_bundle, ch, journal, exec_cfg, receipt_env_for_cache=rcpt_r2_2, actual_message_meta={"folder": "INBOX"})
    assert r_d_r2_1.verdict == "ADMIT" and r_d_r2_2.verdict == "ADMIT", f"Trace 03 row 2 calls failed: {r_d_r2_1}, {r_d_r2_2}"
    # Row 2 now at 2/2 -> next call on row 2 MUST refuse QUOTA_EXCEEDED with 0 writes!
    before_over = len(journal.entries)
    r_d_over = v.verify_invocation(_mk_del_inv(c2_gid, iss_c2_txid, "r2-over"), del_bundle, ch, journal, exec_cfg, actual_message_meta={"folder": "INBOX"})
    assert (r_d_over.verdict, r_d_over.refusal_code) == ("REFUSE", "QUOTA_EXCEEDED") and len(journal.entries) == before_over

    # Persist journal + receipt_store to JSON, reconstruct fresh FencedJournal via witness-verified replay_persisted_entries!
    persisted_entries = json.loads(json.dumps(journal.entries))
    persisted_store = json.loads(json.dumps(journal.receipt_store))
    restarted_j = sv.FencedJournal.replay_persisted_entries(
        journal.journal_id, persisted_entries, chain_scope=("regtest", cl.genesis_hash), receipt_store=persisted_store,
        witness_pos=journal.witness_pos, witness_commitment=journal.witness_commitment,
    )
    assert restarted_j.check_continuity() is None
    assert restarted_j.commitment == journal.commitment and restarted_j.quotas_used == journal.quotas_used
    assert restarted_j.quota_watermarks == journal.quota_watermarks
    # H-8 / D25-FIX-07 (SPEC-06:169): truncated rollback relative to witness_pos MUST refuse JOURNAL_FENCED!
    rollback_j = sv.FencedJournal.replay_persisted_entries(
        journal.journal_id, persisted_entries[:-1], chain_scope=("regtest", cl.genesis_hash), receipt_store=persisted_store,
        witness_pos=journal.witness_pos, witness_commitment=journal.witness_commitment,
    )
    assert rollback_j.check_continuity() == "JOURNAL_FENCED", f"Expected JOURNAL_FENCED on rollback, got {rollback_j.check_continuity()}"
    # Check distinct row_ordinal accounts preserved!
    r1_scopes = [v_u for (sc, _q, _b), v_u in restarted_j.quotas_used.items() if sc == f"row:{parent_gid}:1"]
    r2_scopes = [v_u for (sc, _q, _b), v_u in restarted_j.quotas_used.items() if sc == f"row:{parent_gid}:2"]
    assert r1_scopes == [1] and r2_scopes == [2], f"Distinct row_ordinal accounts failed: r1={r1_scopes}, r2={r2_scopes}"

    # Post-restart clock rollback (fresh observer clock starting 1s behind persisted journal watermark) MUST refuse QUOTA_CLOCK_REGRESSION!
    ch_back_dict = json.loads(json.dumps(ch_dict))
    ch_back_dict["now"] = ch.now - 1
    ch_back_dict["clock_watermark"] = ch.now - 1
    if isinstance(ch_back_dict.get("rebracket_tip"), dict):
        ch_back_dict["rebracket_tip"]["now"] = ch.now - 1
    r_d_back = v.verify_invocation(_mk_del_inv(c1_gid, iss_c1_txid, "r1-back"), del_bundle, sv.ChainView(ch_back_dict), restarted_j, exec_cfg, actual_message_meta={"folder": "INBOX"})
    assert (r_d_back.verdict, r_d_back.refusal_code) == ("REFUSE", "QUOTA_CLOCK_REGRESSION"), f"Post-restart clock rollback got {r_d_back}"

    # Post-restart idempotent retry of row 1 call #1 MUST return exact cached signed receipt with 0 writes!
    before_retry = len(restarted_j.entries)
    r_d_retry = v.verify_invocation(inv_r1_1, del_bundle, ch, restarted_j, exec_cfg, actual_message_meta={"folder": "INBOX"})
    assert r_d_retry.verdict == "ADMIT" and len(restarted_j.entries) == before_retry
    assert r_d_retry.cached_receipt_content_addr == sl.content_addr(rcpt_r1_1)

    # Simulated crash before settlement on a fresh journal -> UNCERTAIN!
    crash_j = sv.FencedJournal(sl.sha256(b"t3-crash-j").hex())
    inv_crash = _mk_del_inv(c1_gid, iss_c1_txid, "r1-crash")
    r_d_crash = v.verify_invocation(inv_crash, del_bundle, ch, crash_j, exec_cfg, simulate_crash_before_settlement=True, actual_message_meta={"folder": "INBOX"})
    assert r_d_crash.verdict == "UNCERTAIN"

    # 2. Single-use #1 branch-0 0x11 -> two-phase ADMIT + commit_result(real receipt), then new-nonce replay -> INVOKE_REPLAY
    # D8-M3 + R3 Blocker #2: True two-phase self-contained single_use restart recovery strictly from JournalEntry[] + witness!
    p1_su1 = v.admit_and_reserve(inv1_env, {"grants": [g1_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, use_txid=use1_txid, raw_body_bytes=su1_body)
    assert p1_su1.verdict == "ADMIT" and len(p1_su1.journal_writes) == 1, f"Trace 03 su1 Phase 1 failed: {p1_su1}"
    assert p1_su1.journal_writes[0]["entry"]["body"].get("single_use") is True and p1_su1.journal_writes[0]["entry"]["body"].get("use_txid") == use1_txid
    # Execute, then sign the executed receipt only after Phase 1 admission (SPEC-06 §2.2).
    rcpt_su1 = sl.sign_envelope(
        {
            "action": "mail/send",
            "executor_name": exec_cfg["name"],
            "genesis": cl.genesis_hash,
            "grant_id": g1_id,
            "invocation_id": sl.object_id(inv1_env["payload"]),
            "network": "regtest",
            "outcome": "executed",
            "recorded_at": p1_su1.details["recorded_at"],
            "result_sha256": sl.sha256(b"t3-su1-res").hex(),
            "settlements": [{"account": "own", "kind": "seallink/count", "released": "0", "reserved": "1", "resource": "mailbox:id/t3-alice:su1", "settled": "1", "unit": "messages", "window": "term"}],
            "tip_hash": ch.tip_hash,
            "tip_height": ch.tip_height,
            "type": "seallink-receipt/1",
        },
        [host_rcpt["sk"]],
    )
    restarted_j = sv.FencedJournal.replay_persisted_entries(
        restarted_j.journal_id,
        json.loads(json.dumps(restarted_j.entries)),
        chain_scope=("regtest", cl.genesis_hash),
        receipt_store=json.loads(json.dumps(restarted_j.receipt_store)),
        witness_pos=restarted_j.witness_pos,
        witness_commitment=restarted_j.witness_commitment,
    )
    p2_su1 = v.commit_result(
        rcpt_su1,
        restarted_j,
        exec_cfg,
        invocation_id=sl.object_id(inv1_env["payload"]),
        grant_id=g1_id,
    )
    assert p2_su1.verdict == "ADMIT" and len(p2_su1.journal_writes) == 1, f"Trace 03 su1 self-contained Phase 2 failed: {p2_su1}"
    assert p2_su1.journal_writes[0]["entry"]["kind"] == "settlement" and p2_su1.journal_writes[0]["entry"]["body"].get("single_use_consumed") is True and p2_su1.journal_writes[0]["entry"]["body"].get("use_txid") == use1_txid
    r_su1 = p2_su1
    inv1_replay = sl.sign_envelope({**inv1_env["payload"], "nonce": sl.sha256(b"t3-su1-replay").hex()}, [agent_req["sk"]])
    r_su1_rep = v.verify_invocation(inv1_replay, {"grants": [g1_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, use_txid=use1_txid, raw_body_bytes=su1_body)
    assert (r_su1_rep.verdict, r_su1_rep.refusal_code) == ("REFUSE", "INVOKE_REPLAY"), f"Trace 03 su1 replay got {r_su1_rep}"

    # 3. Single-use #2 branch-1 issuer revoke -> SEAL_SPENT -> GRANT_CLOSED
    su2_body = b"su2-body"
    inv2_env = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(su2_body).hex(), "size_bytes": str(len(su2_body)), "subject": "SU2", "to": "su2@example.com"},
            "executor": exec_ref,
            "exp": ch.now + 600,
            "genesis": cl.genesis_hash,
            "iat": ch.now - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t3-su2-n1").hex(),
            "proof_path": [{"grant_id": g2_id, "issuance_txid": iss2_txid}],
            "target": "mailbox:id/t3-alice:su2",
            "type": "seallink-invocation/1",
        },
        [agent_req["sk"]],
    )
    r_su2 = v.verify_invocation(inv2_env, {"grants": [g2_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, raw_body_bytes=su2_body)
    assert (r_su2.verdict, r_su2.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 03 su2 got {r_su2}"
    inv2_sub = sl.sign_envelope({**inv2_env["payload"], "nonce": sl.sha256(b"t3-su2-n2").hex()}, [agent_req["sk"]])
    r_su2_sub = v.verify_invocation(inv2_sub, {"grants": [g2_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, raw_body_bytes=su2_body)
    assert (r_su2_sub.verdict, r_su2_sub.refusal_code) == ("REFUSE", "GRANT_CLOSED"), f"Trace 03 su2 sub got {r_su2_sub}"

    # 3b. D20-DEC-4 live CastToBool checks: non-minimal "00" (0x11 ADMIT) and "02" (issuer revoke SEAL_SPENT)!
    r_c0_admit = v.admit_and_reserve(inv_c0_env, {"grants": [gc0_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, use_txid=use_c0_txid, raw_body_bytes=c0_body)
    assert r_c0_admit.verdict == "ADMIT", f"Trace 03 D20-DEC-4 CastToBool 0x00 selector expected ADMIT, got {r_c0_admit}"
    c1_body = b"c1-body"
    inv_c1_env = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(c1_body).hex(), "size_bytes": str(len(c1_body)), "subject": "C1", "to": "c1@example.com"},
            "executor": exec_ref,
            "exp": ch.now + 600,
            "genesis": cl.genesis_hash,
            "iat": ch.now - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t3-c1-n1").hex(),
            "proof_path": [{"grant_id": gc1_id, "issuance_txid": issc1_txid}],
            "target": "mailbox:id/t3-alice:su2",
            "type": "seallink-invocation/1",
        },
        [agent_req["sk"]],
    )
    r_c1_rev = v.verify_invocation(inv_c1_env, {"grants": [gc1_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, raw_body_bytes=c1_body)
    assert (r_c1_rev.verdict, r_c1_rev.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 03 D20-DEC-4 CastToBool 0x02 selector expected SEAL_SPENT, got {r_c1_rev}"

    # 4. TRUC v3 P2A-boosted revocation observed in peer B mempool -> SEAL_SPENT!
    p2a_body = b"p2a-body"
    inv_p2a = sl.sign_envelope(
        {
            "action": "mail/send",
            "arguments": {"body_sha256": sl.sha256(p2a_body).hex(), "size_bytes": str(len(p2a_body)), "subject": "P2A", "to": "p2a@example.com"},
            "executor": exec_ref,
            "exp": ch.now + 600,
            "genesis": cl.genesis_hash,
            "iat": ch.now - 10,
            "network": "regtest",
            "nonce": sl.sha256(b"t3-p2a-n").hex(),
            "proof_path": [{"grant_id": grev_id, "issuance_txid": issr_txid}],
            "target": "mailbox:id/t3-alice:p2a",
            "type": "seallink-invocation/1",
        },
        [agent_req["sk"]],
    )
    r_p2a = v.verify_invocation(inv_p2a, {"grants": [grev_env], "manifests": t3_manifests}, ch, restarted_j, exec_cfg, raw_body_bytes=p2a_body)
    assert (r_p2a.verdict, r_p2a.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 03 P2A mempool revoke got {r_p2a}"

    # Mine block and verify BOTH TRUC v3 package txs confirm on peer B!
    tip_p2a = cl.mine(1)[0]
    p2a_confirmed_b = {p2a_parent_txid, p2a_child_txid} <= set(cl.rpc(1, "getblock", tip_p2a, 1)["tx"])
    assert p2a_confirmed_b

    return {
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "seals_txid": seals_txid,
        "depth2_rows_txid": rows_txid,
        "depth2_parent_0x01_txid": iss_par_txid,
        "depth2_child_row1_0x01_txid": iss_c1_txid,
        "depth2_child_row2_0x01_txid": iss_c2_txid,
        "depth2_post_restart_row1_used": r1_scopes[0],
        "depth2_post_restart_row2_used": r2_scopes[0],
        "depth2_post_restart_cached_receipt_ca": r_d_retry.cached_receipt_content_addr,
        "single_use_1_branch0_0x11_txid": use1_txid,
        "single_use_1_branch0_0x11_raw_hex": use1_raw,
        "single_use_2_branch1_revoke_txid": rev2_txid,
        "single_use_2_branch1_revoke_raw_hex": rev2_raw,
        "truc_v3_p2a_239_sat_dust_rejected": True,
        "truc_v3_p2a_239_sat_reject_reason": p2a_239_reason,
        "truc_v3_p2a_output_sat": 240,
        "truc_v3_p2a_parent_alone_rejected": not alone_res["allowed"],
        "truc_v3_p2a_parent_alone_reason": alone_res.get("reject-reason"),
        "truc_v3_p2a_parent_txid": p2a_parent_txid,
        "truc_v3_p2a_parent_raw_hex": p2a_parent_raw,
        "truc_v3_p2a_child_txid": p2a_child_txid,
        "truc_v3_p2a_child_raw_hex": p2a_child_raw,
        "truc_v3_p2a_peer_b_mempool_before_mining": peer_saw_p2a,
        "truc_v3_p2a_both_confirmed_on_peer_b": p2a_confirmed_b,
        "verdicts": {
            "depth2_row1_call1": {"verdict": r_d_r1.verdict, "outcome": r_d_r1.outcome},
            "depth2_row2_call1_and_2": {"verdict": r_d_r2_2.verdict, "outcome": r_d_r2_2.outcome},
            "depth2_pool_exceeded": {"verdict": r_d_over.verdict, "refusal_code": r_d_over.refusal_code},
            "depth2_crash_before_settlement": {"verdict": r_d_crash.verdict, "outcome": r_d_crash.outcome},
            "depth2_post_restart_clock_rollback": {"verdict": r_d_back.verdict, "refusal_code": r_d_back.refusal_code},
            "depth2_post_restart_cached_receipt_retry": {"verdict": r_d_retry.verdict, "writes": 0},
            "single_use_branch_0_first": {"verdict": r_su1.verdict, "outcome": r_su1.outcome},
            "single_use_branch_0_replay": {"verdict": r_su1_rep.verdict, "refusal_code": r_su1_rep.refusal_code},
            "single_use_branch_1_revoke": {"verdict": r_su2.verdict, "refusal_code": r_su2.refusal_code},
            "single_use_branch_1_subsequent": {"verdict": r_su2_sub.verdict, "refusal_code": r_su2_sub.refusal_code},
            "d20_dec4_cast_to_bool_00_mempool_rejected_consensus_admit": {"mempool_allowed": tma_c0["allowed"], "verdict": r_c0_admit.verdict},
            "d20_dec4_cast_to_bool_02_mempool_rejected_consensus_revoke": {"mempool_allowed": tma_c1["allowed"], "verdict": r_c1_rev.verdict, "refusal_code": r_c1_rev.refusal_code},
            "p2a_mempool_revocation": {"verdict": r_p2a.verdict, "refusal_code": r_p2a.refusal_code},
        },
    }


def run_trace_04(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 04: Anchored ward origin with 2-of-2 active either_of_2 guardians + live agent/guardian-message ADMIT!"""
    reg_own, reg_cred = kp("t4-reg-own"), kp("t4-reg-cred")
    disp, arb, chal = kp("t4-disp"), kp("t4-arb"), kp("t4-chal")
    bind_seal, stat_cap, stat_end = kp("t4-bind"), kp("t4-scap"), kp("t4-send")
    ga_own, ga_gr, ga_seal = kp("t4-ga-own"), kp("t4-ga-gr"), kp("t4-ga-seal")
    gb_own, gb_gr, gb_seal = kp("t4-gb-own"), kp("t4-gb-gr"), kp("t4-gb-seal")
    ward_own, bridge_req, station_rcpt, gseal_k = kp("t4-ward-own"), kp("t4-bridge"), kp("t4-station"), kp("t4-gseal")

    reg_pol = {"kind": "key", "pk": reg_own["comp"]}
    ga_pol = {"kind": "key", "pk": ga_own["comp"]}
    gb_pol = {"kind": "key", "pk": gb_own["comp"]}
    ward_pol = {"kind": "key", "pk": ward_own["comp"]}
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp["comp"], arb["comp"])}
    stat_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(stat_cap["comp"], stat_end["comp"])}
    bind_pol = {"kind": "key", "pk": bind_seal["comp"]}
    ga_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp["comp"], ga_seal["comp"])}
    gb_act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(disp["comp"], gb_seal["comp"])}
    rec_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp["comp"], arb["comp"])}
    gseal_pol = {"kind": "key", "pk": gseal_k["comp"]}

    vac_spk, vac_ws = sl.compile_script_policy(vac_pol)
    stat_spk, _ = sl.compile_script_policy(stat_pol)
    bind_spk, _ = sl.compile_script_policy(bind_pol)
    ga_act_spk, _ = sl.compile_script_policy(ga_act_pol)
    gb_act_spk, _ = sl.compile_script_policy(gb_act_pol)
    rec_spk, _ = sl.compile_script_policy(rec_pol)
    gseal_spk, _ = sl.compile_script_policy(gseal_pol)
    assert vac_ws

    # Register registry & guardians BEFORE origin 0x09 (id/t4-ward registered strictly AFTER 0x09 per R3-B3!)
    names_pre = cl.register_names_batch([
        {"name": "id/t4-civil-registry", "owner_policy": reg_pol, "owner_kp": reg_own, "value_obj": {"link": {"cred": reg_cred["xonly"]}}, "rand_label": "t4-reg"},
        {"name": "id/t4-guardian-a", "owner_policy": ga_pol, "owner_kp": ga_own, "value_obj": {"link": {"grant": ga_gr["xonly"]}}, "rand_label": "t4-ga"},
        {"name": "id/t4-guardian-b", "owner_policy": gb_pol, "owner_kp": gb_own, "value_obj": {"link": {"grant": gb_gr["xonly"]}}, "rand_label": "t4-gb"},
    ])

    f = cl.split_funding(9, each_sat=10_000_000)
    seals_txid, seals_raw = build_signed_tx(
        [f[0]],
        [
            (SEAL_SAT, bind_spk),                    # 0: binding_seal
            (SEAL_SAT, stat_spk),                    # 1: status_seal
            (SEAL_SAT, vac_spk),                     # 2: roster_seal
            (SEAL_SAT, vac_spk),                     # 3: slot 1 vacant
            (SEAL_SAT, vac_spk),                     # 4: slot 2 vacant
            (SEAL_SAT, rec_spk),                     # 5: recovery_seal (D-2)
            (SEAL_SAT, gseal_spk),                   # 6: g_2of2 grant seal
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),   # 7: g_2of2 linkage (R3-H1)
            (SEAL_SAT, gseal_spk),                   # 8: g_1of2 grant seal
            (SEAL_SAT, cl.fund_key["p2wpkh_spk"]),   # 9: g_1of2 linkage (R3-H1)
            (f[0]["value_sat"] - 10 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(seals_raw)
    recent_blk = cl.mine(1)[0]
    tip_h = cl.rpc(1, "getblockcount")
    tip_time = int(cl.rpc(1, "getblockheader", recent_blk)["time"])
    maj_unix = tip_time + 100_000_000
    maj_salt = sl.sha256(b"t4-maj-salt").hex()
    sa = sl.sha256(b"t4-sa").hex()
    sb = sl.sha256(b"t4-sb").hex()
    ga_pin = {"name": "id/t4-guardian-a", "owner_policy": ga_pol, "registration": names_pre["id/t4-guardian-a"]["registration"]}
    gb_pin = {"name": "id/t4-guardian-b", "owner_policy": gb_pol, "registration": names_pre["id/t4-guardian-b"]["registration"]}

    origin_p = {
        "binding_seal": {"script_policy": bind_pol, "txid": seals_txid, "vout": 0},
        "claims": {
            "intended_name": "id/t4-ward",
            "intended_owner_policy": ward_pol,
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix}),
        },
        "genesis": cl.genesis_hash,
        "guardian_policy": {
            "appointment_delay_blocks": 3,
            "arbiter_pk": arb["comp"],
            "challenger_pk": chal["comp"],
            "disposer_pk": disp["comp"],
            "quorums": {
                "contract_assent": {"den": 1, "min": 2, "num": 1},
                "custody_change": {"den": 1, "min": 2, "num": 1},
                "effect_grant": {"den": 1, "min": 2, "num": 1},
                "routine_read": {"den": 2, "min": 1, "num": 1},
            },
            "revision": 1,
            "revision_size": 2,
            "roster_seal": {"script_policy": vac_pol, "txid": seals_txid, "vout": 2},
            "slots": [
                {"initial_guardian_commitment": sl.clause_commit(sa, ga_pin), "slot": 1, "vacant_utxo": {"txid": seals_txid, "vout": 3}},
                {"initial_guardian_commitment": sl.clause_commit(sb, gb_pin), "slot": 2, "vacant_utxo": {"txid": seals_txid, "vout": 4}},
            ],
        },
        "issuer": {"name": "id/t4-civil-registry", "owner_policy": reg_pol, "registration": names_pre["id/t4-civil-registry"]["registration"], "role_policy": {"m": 1, "pks": [reg_cred["xonly"]]}},
        "name_recovery": {
            "arbiter_pk": arb["comp"],
            "delay_blocks": 144,
            "disposer_pk": disp["comp"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": rec_pol, "txid": seals_txid, "vout": 5},
        },
        "network": "regtest",
        "origin_class": "person",
        "request_sha256": sl.sha256(b"t4-origin-req").hex(),
        "status_seal": {"script_policy": stat_pol, "txid": seals_txid, "vout": 1},
        "subject_initial_key": ga_gr["xonly"],
        "type": "seallink-origin/1",
    }
    origin_env = sl.sign_envelope(origin_p, [reg_cred["sk"]])
    origin_id = sl.object_id(origin_p)

    anc09_txid, anc09_raw = build_signed_tx(
        [f[1]],
        [(0, op_return_spk(0x09, sl.content_addr(origin_env))), (f[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc09_raw)
    cl.mine(1)

    # Register id/t4-ward strictly AFTER 0x09 origin anchor (R3-B3), and renew pre-registered names once!
    names_ward = cl.register_names_batch([
        {"name": "id/t4-ward", "owner_policy": ward_pol, "owner_kp": ward_own, "self_fund": True, "value_obj": {"link": {"grant": ga_gr["xonly"], "origin": origin_id}}, "rand_label": "t4-ward"},
    ])
    names = {**names_pre, **names_ward}
    cl.update_name_p2wpkh(names["id/t4-civil-registry"], "id/t4-civil-registry", reg_own, {"link": {"cred": reg_cred["xonly"]}})
    cl.update_name_p2wpkh(names["id/t4-guardian-a"], "id/t4-guardian-a", ga_own, {"link": {"grant": ga_gr["xonly"]}})
    cl.update_name_p2wpkh(names["id/t4-guardian-b"], "id/t4-guardian-b", gb_own, {"link": {"grant": gb_gr["xonly"]}})
    recent_blk = cl.rpc(1, "getbestblockhash")
    tip_h = cl.rpc(1, "getblockcount")
    tip_time = int(cl.rpc(1, "getblockheader", recent_blk)["mediantime"])

    binding = {
        "binding_mode": "initial",
        "genesis": cl.genesis_hash,
        "name": "id/t4-ward",
        "network": "regtest",
        "origin_id": origin_id,
        "owner_policy": ward_pol,
        "registration": names["id/t4-ward"]["registration"],
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    anc0c_txid, anc0c_raw = build_signed_tx(
        [
            {"txid": seals_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": bind_seal},
            f[2],
        ],
        [(0, encode_0c_spk(binding)), (f[2]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc0c_raw)

    # Activate BOTH slots 1 and 2 via real 0x12 both_of_2 spends!
    def _activate_slot(slot: int, pin: dict[str, Any], salt_h: str, act_pol: dict[str, Any], act_spk: bytes, vac_vout: int, g_gr: dict[str, Any], f_u: dict[str, Any], f_ass: dict[str, Any]):
        gp = {
            "activation_mode": "initial",
            "active_policy": act_pol,
            "active_vout": 0,
            "genesis": cl.genesis_hash,
            "guardian": pin,
            "issuer": origin_p["issuer"],
            "network": "regtest",
            "origin_id": origin_id,
            "prev_outpoint": {"txid": seals_txid, "vout": vac_vout},
            "revision": 1,
            "slot": slot,
            "term": {"mode": "indefinite"},
            "type": "seallink-guardian/1",
        }
        grec = sl.sign_envelope(gp, [reg_cred["sk"]])
        gass = sl.sign_envelope(
            {
                "expires_at": tip_time + 200_000,
                "genesis": cl.genesis_hash,
                "issued_at": tip_time,
                "network": "regtest",
                "nonce": sl.sha256(f"t4-gass-{slot}".encode()).hex(),
                "party_id": f"guardian-slot-{slot}",
                "party_name": pin["name"],
                "party_role": "guardian",
                "target_id": sl.object_id(gp),
                "target_type": "seallink-guardian/1",
                "type": "seallink-assent/1",
            },
            [g_gr["sk"]],
        )
        txid, raw_h = build_signed_tx(
            [
                {"txid": seals_txid, "vout": vac_vout, "value_sat": SEAL_SAT, "kind": "p2wsh_multisig", "witness_script": vac_ws, "signers": [disp, arb]},
                f_u,
            ],
            [
                (SEAL_SAT, act_spk),
                (0, op_return_spk(0x12, sl.content_addr(grec))),
                (f_u["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
            ],
        )
        ass_anc_txid, ass_anc_raw = build_signed_tx(
            [f_ass],
            [(0, op_return_spk(0x01, sl.content_addr(gass))), (f_ass["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        )
        cl.broadcast_and_wait_peer(ass_anc_raw)
        cl.broadcast_and_wait_peer(raw_h)
        return grec, gass, ass_anc_txid, txid, raw_h

    ga_rec, ga_ass, ga_ass_anc_txid, act1_txid, act1_raw = _activate_slot(1, ga_pin, sa, ga_act_pol, ga_act_spk, 3, ga_gr, f[3], f[7])
    gb_rec, gb_ass, gb_ass_anc_txid, act2_txid, act2_raw = _activate_slot(2, gb_pin, sb, gb_act_pol, gb_act_spk, 4, gb_gr, f[4], f[8])

    exec_cfg = {"key": station_rcpt["xonly"], "name": "id/t4-station", "pinned_ward_origin_id": origin_id}
    raw_msg = b"Homework reminder: math worksheet by 18:00."
    msg_sha = sl.sha256(raw_msg).hex()

    def _mk_ward_grant(ev_cls: str, approvs: list[dict[str, Any]], seal_vout: int, link_vout: int):
        gp = {
            "capabilities": [{"action": "agent/guardian-message", "target": f"ward:{origin_id}", "where": {}}],
            "executor": {"key": station_rcpt["xonly"], "name": "id/t4-station"},
            "genesis": cl.genesis_hash,
            "guardian_context": {"event_class": ev_cls, "origin_id": origin_id, "revision": 1, "ward_name": "id/t4-ward"},
            "issuer": {"name": "id/t4-ward", "owner_policy": ward_pol, "registration": names["id/t4-ward"]["registration"]},
            "network": "regtest",
            "not_after_height": tip_h + 15,
            "not_before_height": tip_h,
            "recent_block": recent_blk,
            "recipient": {"key": bridge_req["xonly"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": gseal_pol, "txid": seals_txid, "vout": seal_vout}},
            "type": "seallink-grant/1",
        }
        genv = sl.sign_guardian_envelope(gp, approvs)
        gid = sl.object_id(gp)
        d_hex = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(genv), "grant_id": gid, "type": "seallink-issuance/1"}).hex()
        itx, iraw = build_signed_tx(
            [{"txid": seals_txid, "vout": link_vout, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": cl.fund_key}],
            [(0, op_return_spk(0x01, d_hex)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        )
        cl.broadcast_and_wait_peer(iraw)
        return genv, gid, itx, iraw

    g_2of2, gid_2of2, iss_ok_txid, iss_ok_raw = _mk_ward_grant(
        "effect_grant",
        [
            {"slot": 1, "revision": 1, "guardian_name": "id/t4-guardian-a", "signers": [ga_gr["sk"]]},
            {"slot": 2, "revision": 1, "guardian_name": "id/t4-guardian-b", "signers": [gb_gr["sk"]]},
        ],
        6,
        7,
    )
    g_1of2, gid_1of2, iss_bad_txid, iss_bad_raw = _mk_ward_grant(
        "routine_read",
        [{"slot": 1, "revision": 1, "guardian_name": "id/t4-guardian-a", "signers": [ga_gr["sk"]]}],
        8,
        9,
    )
    cl.mine(1)

    origin_bundle = {
        "guardian_assent_anchors": {
            sl.object_id(ga_rec["payload"]): ga_ass_anc_txid,
            sl.object_id(gb_rec["payload"]): gb_ass_anc_txid,
        },
        "guardian_assents": [ga_ass, gb_ass],
        "guardian_records": [ga_rec, gb_rec],
        "initial_guardian_disclosures": {"1": {"salt_hex": sa}, "2": {"salt_hex": sb}},
        "majority_salt_hex": maj_salt,
        "name_binding": binding,
        "name_binding_txid": anc0c_txid,
        "opened_majority_unix": maj_unix,
        "origin": origin_env,
        "origin_anchor_txid": anc09_txid,
    }
    t4_ctr: dict[str, int] = {}
    ch_dict = cl.new_cold_observer(rpc_counter=t4_ctr).build_chain_view(
        wire_objects=[origin_bundle, g_2of2, g_1of2],
        extra_txids=[iss_ok_txid, iss_bad_txid],
    )
    assert t4_ctr.get("getblockchaininfo", 0) >= 2 and ch_dict["observation_bracket"]["consistent"] is True
    ch = sv.ChainView(ch_dict)
    reg_pin_t4 = {k: origin_env["payload"]["issuer"][k] for k in ("name", "registration")}
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cl.genesis_hash,
        trusted_origin_issuer_pins=[reg_pin_t4],
        require_jsonschema=True,
        require_observation_bracket=True,
    )
    journal = sv.FencedJournal(sl.sha256(b"t4-regtest-j").hex())

    def _mk_agm_inv(gid: str, itx: str, tag: str) -> dict[str, Any]:
        return sl.sign_envelope(
            {
                "action": "agent/guardian-message",
                "arguments": {
                    "channel": "direct",
                    "delivery_mode": "strict_drop",
                    "message_sha256": msg_sha,
                    "origin_id": origin_id,
                    "revision": 1,
                    "subject_ward_name": "id/t4-ward",
                },
                "executor": {"key": station_rcpt["xonly"], "name": "id/t4-station"},
                "exp": ch.now + 600,
                "genesis": cl.genesis_hash,
                "iat": ch.now - 10,
                "network": "regtest",
                "nonce": sl.sha256(f"t4-inv-{tag}".encode()).hex(),
                "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
                "target": f"ward:{origin_id}",
                "type": "seallink-invocation/1",
            },
            [bridge_req["sk"]],
        )

    inv_bad = _mk_agm_inv(gid_1of2, iss_bad_txid, "1of2")
    inv_ok = _mk_agm_inv(gid_2of2, iss_ok_txid, "2of2")

    # R1-A: True two-phase execution! Phase 1 admit_and_reserve() WITHOUT upfront receipt ->
    # execute effect -> sign real receipt -> Phase 2 commit_result(rcpt_ok) -> separate-process restart!
    r_bad = v.verify_invocation(inv_bad, {"grants": [g_1of2], "origin_bundle": origin_bundle}, ch, journal, exec_cfg, raw_message_bytes=raw_msg)
    p1_t4 = v.admit_and_reserve(inv_ok, {"grants": [g_2of2], "origin_bundle": origin_bundle}, ch, journal, exec_cfg, raw_message_bytes=raw_msg)
    assert (r_bad.verdict, r_bad.refusal_code) == ("REFUSE", "GUARDIAN_QUORUM_UNMET"), f"Trace 04 downgrade got {r_bad}"
    assert p1_t4.verdict == "ADMIT" and len(p1_t4.journal_writes) == 1, f"Trace 04 Phase 1 failed: {p1_t4}"
    # PROFILE-agent-v1 §5 step 5: only after admission build the canonical AuthorityFrame; the receipt commits to an
    # AgentGuardianMessageResult with frame_sha256 = SHA256(JCS(AuthorityFrame)), both schema-validated.
    gm_args = inv_ok["payload"]["arguments"]
    gm_frame = {
        "channel": gm_args["channel"],
        "grant_id": p1_t4.details["grant_id"],
        "invocation_id": p1_t4.details["invocation_id"],
        "message_sha256": gm_args["message_sha256"],
        "origin_id": gm_args["origin_id"],
        "recorded_at": p1_t4.details["recorded_at"],
        "revision": gm_args["revision"],
        "subject_ward_name": gm_args["subject_ward_name"],
        "verified_guardians": list(p1_t4.details["verified_guardians"]),
        "verified_slots": list(p1_t4.details["verified_slots"]),
    }
    gm_result = {
        "delivered": True,
        "frame_sha256": sl.sha256(sl.jcs_encode(gm_frame)).hex(),
        "message_sha256": gm_frame["message_sha256"],
        "recorded_at": gm_frame["recorded_at"],
        "verified_guardians": gm_frame["verified_guardians"],
        "verified_slots": gm_frame["verified_slots"],
    }
    assert (gm_frame["verified_slots"], gm_frame["verified_guardians"]) == ([1, 2], ["id/t4-guardian-a", "id/t4-guardian-b"]), f"Trace 04 admitted guardians: {gm_frame}"
    assert gm_result["frame_sha256"] == p1_t4.details["frame_sha256"], f"Trace 04 AuthorityFrame differs from the admitted frame {p1_t4.details['authority_frame']}"
    for gm_def, gm_obj in (("AuthorityFrame", gm_frame), ("AgentGuardianMessageResult", gm_result)):
        assert sv.validate_against_schema(f"schemas/profile-agent.schema.json#/$defs/{gm_def}", gm_obj) is None, f"Trace 04 {gm_def} fails schemas/profile-agent.schema.json: {gm_obj}"
    rcpt_ok = sl.sign_envelope(
        {
            "action": "agent/guardian-message",
            "executor_name": "id/t4-station",
            "genesis": cl.genesis_hash,
            "grant_id": gid_2of2,
            "invocation_id": sl.object_id(inv_ok["payload"]),
            "network": "regtest",
            "outcome": "executed",
            "recorded_at": p1_t4.details["recorded_at"],
            "result_sha256": sl.sha256(sl.jcs_encode(gm_result)).hex(),
            "tip_hash": ch.tip_hash,
            "tip_height": ch.tip_height,
            "type": "seallink-receipt/1",
        },
        [station_rcpt["sk"]],
    )
    rcpt_ok_ca = sl.content_addr(rcpt_ok)
    r_ok = v.commit_result(
        rcpt_ok,
        journal,
        exec_cfg,
        invocation_id=p1_t4.details["invocation_id"],
        grant_id=p1_t4.details["grant_id"],
    )
    assert r_ok.verdict == "ADMIT" and len(r_ok.journal_writes) == 1 and r_ok.journal_writes[0]["entry"]["kind"] == "settlement", f"Trace 04 Phase 2 commit_result failed: {r_ok}"

    # Separate-process witness-verified restart recovery proof for quota-free late-receipt commit (R1-A, SL-GRNT-014, SL-AGNT-003)!
    restart_file = cl.work_dir / "t4-quota-free-restart.json"
    restart_file.write_text(
        json.dumps(
            {
                "journal_id": journal.journal_id,
                "commitment": journal.commitment,
                "witness_pos": journal.witness_pos,
                "witness_commitment": journal.witness_commitment,
                "entries": journal.entries,
                "receipt_store": journal.receipt_store,
                "chain": ch_dict,
                "inv_ok": inv_ok,
                "grant": g_2of2,
                "origin_bundle": origin_bundle,
                "exec_cfg": exec_cfg,
                "raw_msg_hex": raw_msg.hex(),
                "genesis": cl.genesis_hash,
                "trusted_origin_issuer_pins": [reg_pin_t4],
                "expected_rcpt_ca": rcpt_ok_ca,
                "expected_rcpt_jcs_hex": sl.jcs_encode(rcpt_ok).hex(),
            }
        ),
        encoding="utf-8",
    )
    child_code = (
        "import json, sys; from pathlib import Path; "
        f"sys.path.insert(0, {str(REPO_ROOT / 'tools')!r}); "
        "import seallink_ref as sl, seallink_verifier as sv; "
        "d = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')); "
        "rj = sv.FencedJournal.replay_persisted_entries(d['journal_id'], d['entries'], chain_scope=('regtest', d['genesis']), receipt_store=d['receipt_store'], witness_pos=d['witness_pos'], witness_commitment=d['witness_commitment']); "
        "assert rj.check_continuity() is None; "
        "assert rj.commitment == d['commitment']; "
        "assert len(rj.receipts) == 1, f'Expected 1 indexed receipt after restart, got {len(rj.receipts)}'; "
        "inv_id = sl.object_id(d['inv_ok']['payload']); "
        "assert sl.jcs_encode(rj.receipts[inv_id]).hex() == d['expected_rcpt_jcs_hex']; "
        "v = sv.Tier1Verifier(pinned_network='regtest', pinned_genesis=d['genesis'], trusted_origin_issuer_pins=d['trusted_origin_issuer_pins'], require_jsonschema=True, require_observation_bracket=True); "
        "before_n = len(rj.entries); "
        "res = v.verify_invocation(d['inv_ok'], {'grants': [d['grant']], 'origin_bundle': d['origin_bundle']}, sv.ChainView(d['chain']), rj, d['exec_cfg'], raw_message_bytes=bytes.fromhex(d['raw_msg_hex'])); "
        "assert res.verdict == 'ADMIT' and res.details.get('cached_receipt') is True and res.cached_receipt_content_addr == d['expected_rcpt_ca'] and len(rj.entries) == before_n, res; "
        "print('SEPARATE_PROCESS_QUOTA_FREE_RESTART_OK')"
    )
    proc = subprocess.run([sys.executable, "-c", child_code, str(restart_file)], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0 and "SEPARATE_PROCESS_QUOTA_FREE_RESTART_OK" in proc.stdout, (
        f"Separate-process quota-free restart check failed: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    return {
        "cold_observer_gbi_calls": t4_ctr["getblockchaininfo"],
        "origin_0x09_txid": anc09_txid,
        "origin_0x09_raw_hex": anc09_raw,
        "binding_0x0c_txid": anc0c_txid,
        "binding_0x0c_raw_hex": anc0c_raw,
        "slot_1_0x12_txid": act1_txid,
        "slot_1_0x12_raw_hex": act1_raw,
        "slot_2_0x12_txid": act2_txid,
        "slot_2_0x12_raw_hex": act2_raw,
        "grant_2of2_0x01_txid": iss_ok_txid,
        "grant_2of2_0x01_raw_hex": iss_ok_raw,
        "quota_free_terminal_settlement_committed": True,
        "quota_free_separate_process_restart_receipt_ca": rcpt_ok_ca,
        "verdicts": {
            "downgraded_1of2_routine_read": {"verdict": r_bad.verdict, "refusal_code": r_bad.refusal_code},
            "full_2of2_effect_grant_strict_drop": {"verdict": r_ok.verdict, "outcome": r_ok.outcome},
            "quota_free_post_restart_separate_process_cached_retry": {"verdict": "ADMIT", "writes": 0, "second_delivery": False},
        },
    }


def run_trace_05(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 05: Cold-observer historical eternal diploma across live regtest 30-block expiry
    AND lawful re-registration of the exact same spelling (`id/t5-school`) by a new owner."""
    sch1_own, sch1_cred = kp("t5-sch1-own"), kp("t5-sch1-cred")
    sch2_own, sch2_cred = kp("t5-sch2-own"), kp("t5-sch2-cred")
    grad_k = kp("t5-grad")
    sch1_pol = {"kind": "key", "pk": sch1_own["comp"]}
    sch2_pol = {"kind": "key", "pk": sch2_own["comp"]}

    # 1. Register id/t5-school (Registration #1, Owner #1)
    n1 = cl.register_names_batch([
        {"name": "id/t5-school", "owner_policy": sch1_pol, "owner_kp": sch1_own, "value_obj": {"link": {"cred": sch1_cred["xonly"]}}, "rand_label": "t5-sch-reg1"},
    ])
    reg1 = n1["id/t5-school"]["registration"]
    h_reg1_upd = n1["id/t5-school"]["height"]
    tip_time_1 = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])

    # 2. Issue eternal diploma and anchor 0x09 on-chain while Reg #1 is live!
    dip_ok_p = {
        "claims": {"degree": "MSc Distributed Systems", "graduated": 2026},
        "credential_kind": "education/diploma",
        "genesis": cl.genesis_hash,
        "issued_at": tip_time_1,
        "issuer": {"name": "id/t5-school", "owner_policy": sch1_pol, "registration": reg1, "role_policy": {"m": 1, "pks": [sch1_cred["xonly"]]}},
        "lifecycle": "eternal",
        "network": "regtest",
        "not_before_height": h_reg1_upd,
        "subject": {"key": grad_k["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    dip_ok = sl.sign_envelope(dip_ok_p, [sch1_cred["sk"]])
    f = cl.split_funding(2, each_sat=2_000_000)
    dip_ok_txid, dip_ok_raw = build_signed_tx(
        [f[0]],
        [(0, op_return_spk(0x09, sl.content_addr(dip_ok))), (f[0]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(dip_ok_raw)
    cl.mine(1)
    h_dip_ok = cl.rpc(1, "getblockcount")

    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1, require_jsonschema=True, require_observation_bracket=True)

    # Cold check A: while Reg #1 is live -> ADMIT!
    ch_live = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_ok], extra_txids=[dip_ok_txid]))
    r_live = v.verify_credential(dip_ok, dip_ok_txid, ch_live)
    assert r_live.verdict == "ADMIT", f"Trace 05 live diploma failed: {r_live}"

    # 3. Mine 32 blocks past Namecoin Core regtest's 30-block expiry -> verify id/t5-school expired on Node B!
    cl.mine(32)
    try:
        cl.rpc(1, "name_show", "id/t5-school")
        raise AssertionError("Expected Node B name_show to reject expired id/t5-school")
    except RuntimeError as exc:
        assert "name expired" in str(exc).lower(), f"Unexpected name_show error: {exc}"
    hist_exp = cl.rpc(1, "name_history", "id/t5-school")
    assert hist_exp and hist_exp[-1]["expired"] is True, f"Expected expired entry in name_history, got {hist_exp}"
    h_expired = cl.rpc(1, "getblockcount")

    # Cold check B: eternal diploma AFTER expiry (before re-registration) -> ADMIT!
    ch_exp = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_ok], extra_txids=[dip_ok_txid]))
    r_after_exp = v.verify_credential(dip_ok, dip_ok_txid, ch_exp)
    assert r_after_exp.verdict == "ADMIT", f"Trace 05 post-expiry diploma failed: {r_after_exp}"

    # 4. Anchor a post-expiry credential signed by School #1 AFTER expiry -> MUST refuse NAME_EXPIRED!
    dip_exp_p = {**dip_ok_p, "claims": {"degree": "Post-Expiry Forgery", "graduated": 2026}, "not_before_height": h_expired}
    dip_exp = sl.sign_envelope(dip_exp_p, [sch1_cred["sk"]])
    dip_exp_txid, dip_exp_raw = build_signed_tx(
        [f[1]],
        [(0, op_return_spk(0x09, sl.content_addr(dip_exp))), (f[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(dip_exp_raw)
    cl.mine(1)
    h_dip_exp = cl.rpc(1, "getblockcount")

    # 5. Owner #2 lawfully re-registers the EXACT SAME spelling `id/t5-school` (Registration #2)!
    n2 = cl.register_names_batch([
        {"name": "id/t5-school", "owner_policy": sch2_pol, "owner_kp": sch2_own, "value_obj": {"link": {"cred": sch2_cred["xonly"]}}, "rand_label": "t5-sch-reg2"},
    ])
    reg2 = n2["id/t5-school"]["registration"]
    assert reg2["txid"] != reg1["txid"]
    shown_rereg = cl.rpc(1, "name_show", "id/t5-school")
    assert shown_rereg["expired"] is False and shown_rereg["txid"] == n2["id/t5-school"]["update_txid"]

    # 6. ONE single brand-new ColdNamecoinObserver snapshot at the final tip height MUST answer ALL 4 queries!
    ch_final_dict = cl.new_cold_observer().build_chain_view(
        wire_objects=[dip_ok, dip_exp],
        extra_txids=[dip_ok_txid, dip_exp_txid],
    )
    assert len(ch_final_dict["name_registrations"]["id/t5-school"]) == 2, (
        f"Cold observer expected 2 registration lineages from Node B name_history, got {len(ch_final_dict['name_registrations'].get('id/t5-school', []))}"
    )
    ch_final = sv.ChainView(ch_final_dict)

    # 6a. Live current-owner lookup resolves to Owner #2 (derived purely from Node B witness!) -> ADMIT
    _, err_live_new = v.resolve_name("id/t5-school", ch_final, expected_owner_policy=sch2_pol, expected_registration=reg2)
    assert err_live_new is None, f"Live lookup for new Owner #2 failed: {err_live_new}"
    # 6b. Live lookup pinned to old Owner #1 / Reg #1 -> REFUSE NAME_OWNER_MISMATCH
    _, err_live_old = v.resolve_name("id/t5-school", ch_final, expected_owner_policy=sch1_pol, expected_registration=reg1)
    assert err_live_old == "NAME_OWNER_MISMATCH", f"Expected NAME_OWNER_MISMATCH for old owner live lookup, got {err_live_old}"
    # 6c. Historical eternal diploma anchored while Reg #1 was live -> ADMIT!
    r_after_rereg = v.verify_credential(dip_ok, dip_ok_txid, ch_final)
    assert r_after_rereg.verdict == "ADMIT", f"Historical eternal diploma failed after re-registration: {r_after_rereg}"
    # 6d. Post-expiry credential anchored after Reg #1 expired -> REFUSE NAME_EXPIRED!
    r_post_exp_forgery = v.verify_credential(dip_exp, dip_exp_txid, ch_final)
    assert (r_post_exp_forgery.verdict, r_post_exp_forgery.refusal_code) == ("REFUSE", "NAME_EXPIRED"), (
        f"Expected NAME_EXPIRED for post-expiry anchor, got {r_post_exp_forgery}"
    )

    # 7. Live mid-read tip transition bracket test on REAL nc28.0 nodes!
    #    Mine 1 real block between the observer's opening and closing getblockchaininfo calls:
    #    - retry_on_tip_change=0 -> Tier1Verifier(require_observation_bracket=True) refuses CHAIN_OBSERVATION_VOID!
    #    - retry_on_tip_change=1 -> ColdNamecoinObserver discards straddling snapshot, re-reads new tip -> ADMIT!
    def _make_straddling_observer() -> nca.ColdNamecoinObserver:
        raw_read = nca.make_cli_rpc(
            cl.bin_dir, cl.dirs[1], cl.ports[1], regtest=True, rpcuser=cl.obs_user, rpcpassword=cl.obs_password
        )
        fired = {"mined": False, "gbi": 0}
        def _hooked_read(method: str, *args: Any, wait: bool = False) -> Any:
            res = raw_read(method, *args, wait=wait)
            if method == "getblockchaininfo":
                fired["gbi"] += 1
                if fired["gbi"] == 1 and not fired["mined"]:
                    fired["mined"] = True
                    cl.mine(1)
            return res
        return nca.ColdNamecoinObserver(
            _hooked_read,
            [("node-a-local", nca.make_cli_rpc(cl.bin_dir, cl.dirs[0], cl.ports[0], regtest=True))],
            network="regtest",
            clock_mode="regtest_deterministic",
            allow_local_clock_for_testing=True,
        )

    ch_void_dict = _make_straddling_observer().build_chain_view(wire_objects=[dip_ok], extra_txids=[dip_ok_txid], retry_on_tip_change=0)
    assert ch_void_dict["observation_bracket"]["consistent"] is False
    r_mid_tip_void = v.verify_credential(dip_ok, dip_ok_txid, sv.ChainView(ch_void_dict))
    assert (r_mid_tip_void.verdict, r_mid_tip_void.refusal_code) == ("REFUSE", "CHAIN_OBSERVATION_VOID"), (
        f"Expected CHAIN_OBSERVATION_VOID on live mid-read tip change, got {r_mid_tip_void}"
    )

    ch_retry_dict = _make_straddling_observer().build_chain_view(wire_objects=[dip_ok], extra_txids=[dip_ok_txid], retry_on_tip_change=1)
    assert ch_retry_dict["observation_bracket"]["consistent"] is True and ch_retry_dict["observation_bracket"]["attempts"] == 2
    r_mid_tip_retry = v.verify_credential(dip_ok, dip_ok_txid, sv.ChainView(ch_retry_dict))
    assert r_mid_tip_retry.verdict == "ADMIT", f"Expected ADMIT after bracket retry on new tip, got {r_mid_tip_retry}"

    # 8. Live B-9 transfer-written value check on REAL nc28.0:
    #    Outgoing Owner #2 transfers id/t5-school to Owner #3 while writing Owner #3's value -> NAME_WRITER_UNVERIFIED!
    #    Then Owner #3 signs its own OP_NAME_UPDATE -> ADMIT!
    sch3_own, sch3_cred = kp("t5-sch3-own"), kp("t5-sch3-cred")
    sch3_pol = {"kind": "key", "pk": sch3_own["comp"]}
    xfer_txid, _ = cl.update_name_p2wpkh(
        n2["id/t5-school"], "id/t5-school", sch2_own, {"link": {"cred": sch3_cred["xonly"]}}, new_owner_policy=sch3_pol
    )
    ch_xfer = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[], extra_names=["id/t5-school"], extra_policies=[sch3_pol]))
    _, err_xfer_b9 = v.resolve_name("id/t5-school", ch_xfer, expected_owner_policy=sch3_pol, expected_registration=reg2)
    assert err_xfer_b9 == "NAME_WRITER_UNVERIFIED", f"Live B-9 transfer-written value expected NAME_WRITER_UNVERIFIED, got {err_xfer_b9}"
    self_upd_txid, _ = cl.update_name_p2wpkh(
        n2["id/t5-school"], "id/t5-school", sch3_own, {"link": {"cred": sch3_cred["xonly"]}}
    )
    ch_self = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[], extra_names=["id/t5-school"], extra_policies=[sch3_pol]))
    _, err_self_ok = v.resolve_name("id/t5-school", ch_self, expected_owner_policy=sch3_pol, expected_registration=reg2)
    assert err_self_ok is None, f"Live B-9 post-self-update expected ADMIT, got {err_self_ok}"

    # 9. Live A-2 invalidateblock active-chain reorg check on Node B:
    #    Disconnect Node B's tip block (orphan), verify ColdNamecoinObserver refuses peer divergence / non-active block,
    #    then reconsiderblock to restore full Node A <-> Node B sync!
    reorg_blk = cl.mine(1)[0]
    cl.rpc(1, "invalidateblock", reorg_blk)
    ch_reorg_dict = cl.new_cold_observer().build_chain_view(wire_objects=[], extra_txids=[self_upd_txid], extra_block_hashes=[reorg_blk])
    assert reorg_blk not in ch_reorg_dict.get("blocks", {}), "Orphaned block after invalidateblock must NOT appear in active-chain blocks map!"
    cl.rpc(1, "reconsiderblock", reorg_blk)
    assert cl.until(lambda: cl.rpc(1, "getbestblockhash") == reorg_blk, limit=60.0)

    return {
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "name": "id/t5-school",
        "reg1_firstupdate_txid": reg1["txid"],
        "reg1_update_height": h_reg1_upd,
        "diploma_ok_0x09_txid": dip_ok_txid,
        "diploma_ok_0x09_raw_hex": dip_ok_raw,
        "diploma_ok_anchor_height": h_dip_ok,
        "expired_height_verified_on_peer_b": h_expired,
        "post_expiry_forgery_0x09_txid": dip_exp_txid,
        "post_expiry_forgery_anchor_height": h_dip_exp,
        "reg2_firstupdate_txid": reg2["txid"],
        "reg2_update_txid": n2["id/t5-school"]["update_txid"],
        "b9_transfer_txid": xfer_txid,
        "b9_owner3_self_update_txid": self_upd_txid,
        "a2_invalidated_reorg_block_excluded": True,
        "cold_discovered_registration_lineages": len(ch_final_dict["name_registrations"]["id/t5-school"]),
        "live_mid_read_tip_change_retry_attempts": ch_retry_dict["observation_bracket"]["attempts"],
        "verdicts": {
            "diploma_while_reg1_live": {"verdict": r_live.verdict, "outcome": r_live.outcome},
            "diploma_after_30_block_expiry": {"verdict": r_after_exp.verdict, "outcome": r_after_exp.outcome},
            "same_chainview_live_new_owner": {"verdict": "ADMIT", "refusal_code": err_live_new},
            "same_chainview_live_old_owner_pin": {"verdict": "REFUSE", "refusal_code": err_live_old},
            "same_chainview_historical_diploma_after_reregistration": {"verdict": r_after_rereg.verdict, "outcome": r_after_rereg.outcome},
            "same_chainview_post_expiry_forgery": {"verdict": r_post_exp_forgery.verdict, "refusal_code": r_post_exp_forgery.refusal_code},
            "live_mid_read_tip_change_no_retry": {"verdict": r_mid_tip_void.verdict, "refusal_code": r_mid_tip_void.refusal_code},
            "live_mid_read_tip_change_with_retry": {"verdict": r_mid_tip_retry.verdict, "outcome": r_mid_tip_retry.outcome},
            "live_b9_transfer_written_value": {"verdict": "REFUSE", "refusal_code": err_xfer_b9},
            "live_b9_new_owner_self_update": {"verdict": "ADMIT", "refusal_code": err_self_ok},
        },
    }


# ============================================================================
# Trace 06: Live 0x13 VOLUNTARY_REBIND (T_offer -> T_rebind -> D=144 -> Step 3
#           -> real 30-block B_1 expiry -> alien legacy P2PKH re-registration)
# ============================================================================

def run_trace_06(cl: RegtestCluster) -> dict[str, Any]:
    reg_own, reg_cred = kp("t6-reg-own"), kp("t6-reg-cred")
    b1_own, b1_gr, b1_cred = kp("t6-b1-own"), kp("t6-b1-gr"), kp("t6-b1-cred")
    b2_own, b2_gr = kp("t6-b2-own"), kp("t6-b2-gr")
    bseal_k, stat_k = kp("t6-bseal"), kp("t6-stat")
    hijack_k = kp("t6-hijack-p2pkh")
    other_party_k = kp("t6-other-party")

    reg_pol = {"kind": "key", "pk": reg_own["comp"]}
    b1_pol = {"kind": "key", "pk": b1_own["comp"]}
    b2_pol = {"kind": "key", "pk": b2_own["comp"]}
    bseal_pol = {"kind": "key", "pk": bseal_k["comp"]}
    stat_pol = {"kind": "key", "pk": stat_k["comp"]}

    # 1. Register id/t6-registry and mint binding_seal + status_seal, then anchor 0x09 autonomous origin (mode="none")!
    n_reg = cl.register_names_batch([
        {"name": "id/t6-registry", "owner_policy": reg_pol, "owner_kp": reg_own, "value_obj": {"link": {"cred": reg_cred["xonly"]}}, "rand_label": "t6-reg"},
    ])
    reg_pin = {"name": "id/t6-registry", "owner_policy": reg_pol, "registration": n_reg["id/t6-registry"]["registration"]}
    reg_issuer = {**reg_pin, "role_policy": {"m": 1, "pks": [reg_cred["xonly"]]}}

    f = cl.split_funding(8, each_sat=3_000_000)
    seals_txid, seals_raw = build_signed_tx(
        [f[0]],
        [
            (SEAL_SAT, bseal_k["p2wpkh_spk"]),
            (SEAL_SAT, stat_k["p2wpkh_spk"]),
            (f[0]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(seals_raw)
    cl.mine(1)

    orig_p = {
        "binding_seal": {"script_policy": bseal_pol, "txid": seals_txid, "vout": 0},
        "claims": {"intended_name": "id/t6-alice-v1", "intended_owner_policy": b1_pol},
        "genesis": cl.genesis_hash,
        "issuer": reg_issuer,
        "name_recovery": {"mode": "none"},
        "network": "regtest",
        "origin_class": "person",
        "request_sha256": sl.sha256(b"t6-orig-req").hex(),
        "status_seal": {"script_policy": stat_pol, "txid": seals_txid, "vout": 1},
        "subject_initial_key": b1_gr["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [reg_cred["sk"]])
    oid = sl.object_id(orig_p)
    anc09_txid, anc09_raw = build_signed_tx(
        [f[1]],
        [(0, op_return_spk(0x09, sl.content_addr(orig_env))), (f[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc09_raw)
    cl.mine(1)

    # 2. Register id/t6-alice-v1 (B_1) and id/t6-alice-v2 (B_2, value="{}") strictly AFTER h_origin!
    n_ab = cl.register_names_batch([
        {"name": "id/t6-alice-v1", "owner_policy": b1_pol, "owner_kp": b1_own, "self_fund": True, "value_obj": {"link": {"cred": b1_cred["xonly"], "grant": b1_gr["xonly"], "origin": oid}}, "rand_label": "t6-b1"},
        {"name": "id/t6-alice-v2", "owner_policy": b2_pol, "owner_kp": b2_own, "self_fund": True, "value_obj": {}, "rand_label": "t6-b2"},
    ])
    b1_rec = n_ab["id/t6-alice-v1"]
    b2_rec = n_ab["id/t6-alice-v2"]

    b1_obj = {
        "binding_mode": "initial",
        "genesis": cl.genesis_hash,
        "name": "id/t6-alice-v1",
        "network": "regtest",
        "origin_id": oid,
        "owner_policy": b1_pol,
        "registration": b1_rec["registration"],
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    b1_id = sl.object_id(b1_obj)
    anc0c_txid, anc0c_raw = build_signed_tx(
        [{"txid": seals_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": bseal_k}, f[2]],
        [(0, encode_0c_spk(b1_obj)), (f[2]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(anc0c_raw)
    cl.mine(1)

    # 3. Anchor an eternal credential signed by B_1's link.cred at h_dip < h_13 (must survive 0x13 + expiry + alien hijack!)
    tip_t_dip = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    dip_b1_p = {
        "claims": {"note": "Pre-rebind eternal attestation on B_1"},
        "credential_kind": "education/diploma",
        "genesis": cl.genesis_hash,
        "issued_at": tip_t_dip,
        "issuer": {"name": "id/t6-alice-v1", "owner_policy": b1_pol, "registration": b1_rec["registration"], "role_policy": {"m": 1, "pks": [b1_cred["xonly"]]}},
        "lifecycle": "eternal",
        "network": "regtest",
        "not_before_height": b1_rec["height"],
        "subject": {"key": other_party_k["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    dip_b1 = sl.sign_envelope(dip_b1_p, [b1_cred["sk"]])
    dip_b1_txid, dip_b1_raw = build_signed_tx(
        [f[3]],
        [(0, op_return_spk(0x09, sl.content_addr(dip_b1))), (f[3]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(dip_b1_raw)
    cl.mine(1)
    h_dip_b1 = cl.rpc(1, "getblockcount")

    # 4. Broadcast & mine T_offer (nVersion=0x7100 OP_NAME_UPDATE on id/t6-alice-v2 value="{}" + non-name consent_utxo at vout=1!)
    t_offer_txid, t_offer_raw = cl.update_name_p2wpkh(
        b2_rec, "id/t6-alice-v2", b2_own, {}, extra_outputs=[(SEAL_SAT, b2_own["p2wpkh_spk"])]
    )
    h_offer = cl.rpc(1, "getblockcount")

    # 5. Build voluntary NameBinding B_2 (delay_blocks=144) and broadcast T_rebind with NON-DEFAULT vin/vout order!
    #    vin[0]=fee, vin[1]=consent_utxo (T_offer:1), vin[2]=B_1 name UTXO
    #    vout[0]=change, vout[1]=OP_NAME_UPDATE B_1 value="{}" preserving b1_pol,
    #    vout[2]=OP_RETURN 0x13 (82-byte self-describing frame: cand_id || b2_reg_txid || b2_reg_vout(u32) || delay_blocks(u32) || loc_type=0x00)
    b2_obj = {
        "binding_mode": "voluntary",
        "consent_outpoint": {"txid": t_offer_txid, "vout": 1},
        "delay_blocks": 144,
        "genesis": cl.genesis_hash,
        "name": "id/t6-alice-v2",
        "network": "regtest",
        "origin_id": oid,
        "owner_policy": b2_pol,
        "registration": b2_rec["registration"],
        "seq": 2,
        "supersedes_binding_id": b1_id,
        "type": "seallink-name-binding/1",
    }
    b2_id = sl.object_id(b2_obj)
    op13_spk = sl.encode_opreturn(
        0x13,
        b2_id,
        b2_reg_txid_hex=b2_rec["registration"]["txid"],
        b2_reg_vout=b2_rec["registration"]["vout"],
        delay_blocks=144,
    )
    assert len(op13_spk) == 82, f"Expected 82-byte standard 0x13 scriptPubKey (D19-DEC-2A), got {len(op13_spk)}"
    b1_rebind_spk = sl.encode_name_output("NAME_UPDATE", b1_own["p2wpkh_spk"], name=b"id/t6-alice-v1", value=b"{}")
    t_rebind_txid, t_rebind_raw = build_signed_tx(
        [
            f[4],
            {"txid": t_offer_txid, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": b2_own},
            {"txid": b1_rec["current_txid"], "vout": b1_rec["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": b1_own},
        ],
        [
            (f[4]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
            (MIN_NAME_SAT, b1_rebind_spk),
            (0, op13_spk),
        ],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(t_rebind_raw)
    cl.mine(1)
    h_13 = cl.rpc(1, "getblockcount")
    b1_rec["current_txid"] = t_rebind_txid
    b1_rec["current_vout"] = 1

    ob = {
        "name_binding": b1_obj,
        "name_binding_txid": anc0c_txid,
        "origin": orig_env,
        "origin_anchor_txid": anc09_txid,
        "recovery_bindings": [],
        "voluntary_rebind_bindings": [b2_obj],
    }
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cl.genesis_hash,
        operator_min_depth=1,
        trusted_origin_issuer_pins=[{"name": reg_pin["name"], "registration": reg_pin["registration"]}],
        require_jsonschema=True,
        require_observation_bracket=True,
    )

    # Verdict 1: Inside delay window (h_13 < tip < h_13 + 144) -> REFUSE RECOVERY_FORBIDDEN!
    cl.mine(1)
    ch_win = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[ob]))
    _, err_win = v.verify_origin_and_status(ob, ch_win)
    assert err_win == "RECOVERY_FORBIDDEN", f"Trace 06 in-window expected RECOVERY_FORBIDDEN, got {err_win}"

    # Mine through D=144 while renewing id/t6-alice-v2 (value="{}") every 20 blocks so B_2 never expires on regtest (30-block TTL)!
    h_maturity = h_13 + 144
    while cl.rpc(1, "getblockcount") < h_maturity:
        cur_h = cl.rpc(1, "getblockcount")
        rem = h_maturity - cur_h
        if rem > 20:
            cl.mine(19)
            cl.update_name_p2wpkh(b2_rec, "id/t6-alice-v2", b2_own, {})
        else:
            # Renew B_2 once right before maturity if needed so it has fresh TTL at h_maturity
            if rem > 5:
                cl.mine(rem - 2)
                cl.update_name_p2wpkh(b2_rec, "id/t6-alice-v2", b2_own, {})
                rem = h_maturity - cl.rpc(1, "getblockcount")
            if rem > 0:
                cl.mine(rem)
    assert cl.rpc(1, "getblockcount") == h_maturity

    # Verdict 2: At exact maturity h_13 + 144 BEFORE Step 3 activation (awaiting_activation) -> REFUSE ORIGIN_BINDING_INVALID!
    ch_await_dict = cl.new_cold_observer().build_chain_view(wire_objects=[ob])
    assert str(h_maturity) in ch_await_dict.get("block_times", {}), "Cold observer must auto-populate quiet maturity MTP in block_times!"
    _, err_await = v.verify_origin_and_status(ob, sv.ChainView(ch_await_dict))
    assert err_await == "ORIGIN_BINDING_INVALID", f"Trace 06 awaiting_activation expected ORIGIN_BINDING_INVALID, got {err_await}"

    # 6. Step 3 activation on B_2 (OP_NAME_UPDATE writing link.origin == oid + link.grant == b2_gr)!
    step3_txid, _ = cl.update_name_p2wpkh(
        b2_rec, "id/t6-alice-v2", b2_own, {"link": {"grant": b2_gr["xonly"], "origin": oid}}
    )
    h_act = cl.rpc(1, "getblockcount")

    # 7. Verify B_1 has ALREADY expired on live nc28.0 regtest (h_act - h_13 >= 145 >> 30), then ALIEN hijacker re-registers
    #    id/t6-alice-v1 with a LEGACY P2PKH scriptPubKey (OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG)!
    try:
        cl.rpc(1, "name_show", "id/t6-alice-v1")
        raise AssertionError("Expected id/t6-alice-v1 to be expired after 144+ blocks on regtest")
    except RuntimeError as exc:
        assert "name expired" in str(exc).lower(), f"Unexpected name_show error on expired B_1: {exc}"

    p2pkh_spk = b"\x76\xa9\x14" + sl.hash160(hijack_k["comp_bytes"]) + b"\x88\xac"
    rand_hij = sl.sha256(b"t6-alien-p2pkh-rand")[:20]
    h20_hij = sl.hash160(rand_hij + b"id/t6-alice-v1")
    nn_hij_spk = sl.encode_name_output("NAME_NEW", cl.fund_key["p2wpkh_spk"], hash20=h20_hij)
    nn_hij_txid, nn_hij_raw = build_signed_tx(
        [f[5]],
        [(MIN_NAME_SAT, nn_hij_spk), (f[5]["value_sat"] - MIN_NAME_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(nn_hij_raw)
    cl.mine(13)
    # Keep B_2 fresh while hijacking B_1!
    cl.update_name_p2wpkh(b2_rec, "id/t6-alice-v2", b2_own, {"link": {"grant": b2_gr["xonly"], "origin": oid}})
    fu_hij_spk = sl.encode_name_output("NAME_FIRSTUPDATE", p2pkh_spk, name=b"id/t6-alice-v1", rand=rand_hij, value=b'{"hijacked":true}')
    fu_hij_txid, fu_hij_raw = build_signed_tx(
        [{"txid": nn_hij_txid, "vout": 0, "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": cl.fund_key}, f[6]],
        [(MIN_NAME_SAT, fu_hij_spk), (f[6]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(fu_hij_raw)
    cl.mine(1)
    shown_hij = cl.rpc(1, "name_show", "id/t6-alice-v1")
    assert shown_hij["txid"] == fu_hij_txid

    # D20-FIX-09 live proof: Unrelated hostile 0x13 mempool noise MUST NOT cause ColdNamecoinObserver Step 4b CHAIN_UNHEALTHY!
    noise_op13 = sl.encode_opreturn(0x13, sl.sha256(b"t6-noise-b2").hex(), b2_reg_txid_hex=sl.sha256(b"t6-noise-reg").hex(), b2_reg_vout=0, delay_blocks=144)
    noise_txid, noise_raw = build_signed_tx(
        [f[7]],
        [(0, noise_op13), (f[7]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(noise_raw)

    # 8. Build ONE single cold-observer ChainView from Node B at final tip (with unrelated 0x13 in mempool!) and verify ALL 4 final verdicts!
    ch_fin_dict = cl.new_cold_observer().build_chain_view(wire_objects=[ob, dip_b1], extra_txids=[dip_b1_txid])
    assert len(ch_fin_dict["name_registrations"]["id/t6-alice-v1"]) == 2, "Expected 2 lineages on id/t6-alice-v1 (B_1 + alien P2PKH)"
    assert str(h_maturity) in ch_fin_dict.get("block_times", {}), "Quiet maturity MTP must persist in final cold ChainView!"
    ch_fin = sv.ChainView(ch_fin_dict)

    # Verdict 3: verify_origin_and_status -> ADMIT_AUTONOMOUS with active B_2!
    st_fin, err_fin = v.verify_origin_and_status(ob, ch_fin)
    assert err_fin is None and st_fin is not None, f"Trace 06 final origin_status failed: {err_fin}"
    assert st_fin["capacity"] == "autonomous" and st_fin["binding"]["name"] == "id/t6-alice-v2"
    assert st_fin["voluntary_rebind_events"][-1]["outcome"] == "promoted"

    # Verdict 4: Historical eternal diploma issued by B_1 at h_dip < h_13 ->
    # D17-H06 universal origin gate: REFUSE ORIGIN_UNVERIFIED without issuer_origin_bundle, ADMIT with issuer_origin_bundle=ob!
    r_dip_no_ob = v.verify_credential(dip_b1, dip_b1_txid, ch_fin)
    assert (r_dip_no_ob.verdict, r_dip_no_ob.refusal_code) == ("REFUSE", "ORIGIN_UNVERIFIED"), (
        f"Trace 06 D17-H06 B_1 diploma without issuer_origin_bundle expected ORIGIN_UNVERIFIED, got {r_dip_no_ob}"
    )
    r_dip_fin = v.verify_credential(dip_b1, dip_b1_txid, ch_fin, issuer_origin_bundle=ob)
    assert r_dip_fin.verdict == "ADMIT", f"Trace 06 historical B_1 diploma failed after rebind + alien P2PKH hijack: {r_dip_fin}"

    # Verdict 5: Autonomous contract assent under active B_2 -> ADMIT!
    c_seal_pol = {"kind": "key", "pk": other_party_k["comp"]}
    c_b2 = {
        "clause_commitments": [sl.clause_commit(sl.sha256(b"t6-c0").hex(), {"text": "Post-rebind contract"})],
        "contract_salt": sl.sha256(b"t6-cs").hex(),
        "genesis": cl.genesis_hash,
        "network": "regtest",
        "parties": [
            {"name_pin": {"name": "id/t6-alice-v2", "owner_policy": b2_pol, "registration": b2_rec["registration"]}, "party_id": "alice", "role": "client", "signing_policy": {"m": 1, "pks": [b2_gr["xonly"]]}},
            {"party_id": "counterparty", "role": "vendor", "signing_policy": {"m": 1, "pks": [other_party_k["xonly"]]}},
        ],
        "profile": "org.seallink/generic-v1",
        "seal": {"script_policy": c_seal_pol, "txid": sl.sha256(b"t6-cseal").hex(), "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_after_height": ch_fin.tip_height + 20, "not_before_height": ch_fin.tip_height - 10},
    }
    ass_b2 = sl.sign_envelope(
        {
            "expires_at": ch_fin.now + 100_000, "genesis": cl.genesis_hash, "issued_at": ch_fin.now - 10,
            "network": "regtest", "nonce": sl.sha256(b"t6-ass-b2").hex(), "party_id": "alice",
            "party_name": "id/t6-alice-v2", "party_role": "client", "target_id": sl.object_id(c_b2),
            "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [b2_gr["sk"]],
    )
    r_ass_b2 = v.verify_assent(ass_b2, c_b2, ob, ch_fin)
    assert r_ass_b2.verdict == "ADMIT", f"Trace 06 B_2 assent failed: {r_ass_b2}"

    # Verdict 6: Alien hijacker / superseded B_1 pin attempting live assent -> REFUSE!
    c_hij = {
        **copy.deepcopy(c_b2),
        "contract_salt": sl.sha256(b"t6-cs-hij").hex(),
        "parties": [
            {"name_pin": {"name": "id/t6-alice-v1", "owner_policy": b1_pol, "registration": b1_rec["registration"]}, "party_id": "alice", "role": "client", "signing_policy": {"m": 1, "pks": [b1_gr["xonly"]]}},
            {"party_id": "counterparty", "role": "vendor", "signing_policy": {"m": 1, "pks": [other_party_k["xonly"]]}},
        ],
    }
    ass_hij = sl.sign_envelope(
        {
            "expires_at": ch_fin.now + 100_000, "genesis": cl.genesis_hash, "issued_at": ch_fin.now - 10,
            "network": "regtest", "nonce": sl.sha256(b"t6-ass-hij").hex(), "party_id": "alice",
            "party_name": "id/t6-alice-v1", "party_role": "client", "target_id": sl.object_id(c_hij),
            "target_type": "seallink-contract/1", "type": "seallink-assent/1",
        },
        [b1_gr["sk"]],
    )
    # D20-DEC-5 live proof: Observed alien legacy P2PKH re-registration MUST NOT set history_truncated=True (emits unsupported_script cleanly -> NAME_OWNER_MISMATCH)!
    hij_lin = ch_fin_dict["name_registrations"]["id/t6-alice-v1"][1]
    assert not hij_lin.get("history_truncated") and hij_lin["updates"][0]["owner_policy"]["kind"] == "unsupported_script", (
        f"Trace 06 D20-DEC-5 expected complete observed unsupported_script lineage (history_truncated=False), got {hij_lin}"
    )
    r_ass_hij = v.verify_assent(ass_hij, c_hij, ob, ch_fin)
    assert (r_ass_hij.verdict, r_ass_hij.refusal_code) == ("REFUSE", "NAME_OWNER_MISMATCH"), (
        f"Trace 06 superseded/P2PKH-hijacked B_1 live assent should fail closed with NAME_OWNER_MISMATCH (D20-DEC-5), got {r_ass_hij}"
    )

    # 9. D20-DEC-8 live proof: Second voluntary rebind B_2 -> B_3 (seq=3) and TRUE minimal lifetime backup
    #    {origin/1, active B_3} with ZERO B_1 JSON and ZERO B_2 JSON (cold-discovered strictly from 78B 0x0c + 82B 0x13)!
    b3_own, b3_gr = kp("t6-b3-own"), kp("t6-b3-gr")
    b3_pol = {"kind": "key", "pk": b3_own["comp"]}
    f_b3 = cl.split_funding(2, each_sat=3_000_000)
    # Keep B_2 fresh before registering B_3 (~15 blocks)
    cl.update_name_p2wpkh(b2_rec, "id/t6-alice-v2", b2_own, {"link": {"grant": b2_gr["xonly"], "origin": oid}})
    n_b3 = cl.register_names_batch([
        {"name": "id/t6-alice-v3", "owner_policy": b3_pol, "owner_kp": b3_own, "self_fund": True, "value_obj": {}, "rand_label": "t6-b3"},
    ])
    b3_rec = n_b3["id/t6-alice-v3"]
    t_off3_tx, _ = cl.update_name_p2wpkh(b3_rec, "id/t6-alice-v3", b3_own, {}, extra_outputs=[(SEAL_SAT, b3_own["p2wpkh_spk"])])
    b3_obj = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": t_off3_tx, "vout": 1}, "delay_blocks": 144,
        "genesis": cl.genesis_hash, "name": "id/t6-alice-v3", "network": "regtest", "origin_id": oid,
        "owner_policy": b3_pol, "registration": b3_rec["registration"], "seq": 3,
        "supersedes_binding_id": b2_id, "type": "seallink-name-binding/1",
    }
    b3_id = sl.object_id(b3_obj)
    op13_b3 = sl.encode_opreturn(0x13, b3_id, b2_reg_txid_hex=b3_rec["registration"]["txid"], b2_reg_vout=b3_rec["registration"]["vout"], delay_blocks=144)
    b2_reb_spk = sl.encode_name_output("NAME_UPDATE", b2_own["p2wpkh_spk"], name=b"id/t6-alice-v2", value=b"{}")
    t_reb3_tx, t_reb3_raw = build_signed_tx(
        [
            f_b3[0],
            {"txid": t_off3_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": b3_own},
            {"txid": b2_rec["current_txid"], "vout": b2_rec["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": b2_own},
        ],
        [(f_b3[0]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]), (MIN_NAME_SAT, b2_reb_spk), (0, op13_b3)],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(t_reb3_raw)
    cl.mine(1)
    h_13_b3 = cl.rpc(1, "getblockcount")
    h_mat_b3 = h_13_b3 + 144
    while cl.rpc(1, "getblockcount") < h_mat_b3:
        rem3 = h_mat_b3 - cl.rpc(1, "getblockcount")
        if rem3 > 20:
            cl.mine(19)
            cl.update_name_p2wpkh(b3_rec, "id/t6-alice-v3", b3_own, {})
        else:
            if rem3 > 5:
                cl.mine(rem3 - 2)
                cl.update_name_p2wpkh(b3_rec, "id/t6-alice-v3", b3_own, {})
                rem3 = h_mat_b3 - cl.rpc(1, "getblockcount")
            if rem3 > 0:
                cl.mine(rem3)
    step3_b3_tx, _ = cl.update_name_p2wpkh(b3_rec, "id/t6-alice-v3", b3_own, {"link": {"grant": b3_gr["xonly"], "origin": oid}})
    ob_b3_minimal = {
        "name_binding_txid": anc0c_txid,
        "origin": orig_env,
        "origin_anchor_txid": anc09_txid,
        "recovery_bindings": [],
        "voluntary_rebind_bindings": [b3_obj],
    }
    ch_b3_dict = cl.new_cold_observer().build_chain_view(wire_objects=[ob_b3_minimal])
    st_b3, err_b3 = v.verify_origin_and_status(ob_b3_minimal, sv.ChainView(ch_b3_dict))
    assert err_b3 is None and st_b3 is not None and st_b3["capacity"] == "autonomous", f"Trace 06 D20-DEC-8 minimal B_3 without B_1/B_2 JSON failed: {(st_b3, err_b3)}"
    assert st_b3["binding"]["name"] == "id/t6-alice-v3" and st_b3["binding"]["seq"] == 3, f"Expected active B_3 seq=3, got {st_b3['binding']}"

    return {
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "origin_id": oid,
        "origin_0x09_txid": anc09_txid,
        "b1_initial_0x0c_txid": anc0c_txid,
        "b1_historical_diploma_0x09_txid": dip_b1_txid,
        "b1_historical_diploma_height": h_dip_b1,
        "t_offer_txid": t_offer_txid,
        "t_offer_height": h_offer,
        "t_rebind_0x13_spk_bytes": len(op13_spk),
        "t_rebind_txid": t_rebind_txid,
        "t_rebind_raw_hex": t_rebind_raw,
        "t_rebind_height": h_13,
        "quiet_maturity_height": h_maturity,
        "quiet_maturity_mtp_captured_cold": str(h_maturity) in ch_fin_dict.get("block_times", {}),
        "b2_step3_activation_txid": step3_txid,
        "b2_step3_activation_height": h_act,
        "alien_p2pkh_hijack_firstupdate_txid": fu_hij_txid,
        "hostile_mempool_0x13_noise_txid": noise_txid,
        "b3_rebind_txid": t_reb3_tx,
        "b3_step3_activation_txid": step3_b3_tx,
        "cold_discovered_b1_lineages": len(ch_fin_dict["name_registrations"]["id/t6-alice-v1"]),
        "verdicts": {
            "in_delay_window_d144": {"verdict": "REFUSE", "refusal_code": err_win},
            "matured_awaiting_step3_activation": {"verdict": "REFUSE", "refusal_code": err_await},
            "post_step3_and_alien_p2pkh_hijack_origin_status": {"verdict": "ADMIT_AUTONOMOUS", "active_name": st_fin["binding"]["name"], "rebind_outcome": st_fin["voluntary_rebind_events"][-1]["outcome"]},
            "historical_b1_diploma_without_origin_bundle_refused": {"verdict": r_dip_no_ob.verdict, "refusal_code": r_dip_no_ob.refusal_code},
            "historical_b1_diploma_after_rebind_and_hijack": {"verdict": r_dip_fin.verdict, "outcome": r_dip_fin.outcome},
            "post_rebind_b2_assent": {"verdict": r_ass_b2.verdict, "outcome": r_ass_b2.outcome},
            "superseded_b1_after_alien_p2pkh_hijack_assent": {"verdict": r_ass_hij.verdict, "refusal_code": r_ass_hij.refusal_code},
            "d20_fix09_unrelated_mempool_0x13_noise_immune": True,
            "d20_dec8_minimal_b3_without_b1_b2_json": {"verdict": "ADMIT_AUTONOMOUS", "active_name": st_b3["binding"]["name"], "active_seq": st_b3["binding"]["seq"]},
        },
    }


# ============================================================================
# Trace 07: Live 0x14 LOG_CHECKPOINT (canonical vout 1 + terminal len(vout)==1) +
#           seallink-release/1 + log_tracked seallink-notary/1 + SMT revocation +
#           PROFILE-artifact-v1 Gatekeeper + REAL MINED P2WPKH->P2WSH 2-of-2
#           2-page Tier-2 SPV Proof (BLK-2 / BLK-8 / M-14)
# ============================================================================

def _btc_merkle_branches_from_hashes_le(hashes_le: list[bytes]) -> tuple[bytes, list[list[str]]]:
    n = len(hashes_le)
    branches: list[list[str]] = [[] for _ in range(n)]
    level = list(hashes_le)
    idxs = list(range(n))
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        for i in range(n):
            branches[i].append(level[idxs[i] ^ 1][::-1].hex())
            idxs[i] >>= 1
        level = [sl.dsha256(level[j] + level[j + 1]) for j in range(0, len(level), 2)]
    return level[0], branches


def run_trace_07(cl: RegtestCluster, *, spv_fixture_out: Path | None = None) -> dict[str, Any]:
    rel_own, rel_role, rel_seal = kp("t7-rel-own"), kp("t7-rel-role"), kp("t7-rel-seal")
    not_own, not_role, not_seal = kp("t7-not-own"), kp("t7-not-role"), kp("t7-not-seal")
    not_ms1, not_ms2, not_role2 = kp("t7-not-ms1"), kp("t7-not-ms2"), kp("t7-not-role2")

    rel_pol = {"kind": "key", "pk": rel_own["comp"]}
    not_pol = {"kind": "key", "pk": not_own["comp"]}
    not_ms_pks = sorted([not_ms1["comp"], not_ms2["comp"]])
    not_pol2 = {"kind": "multisig", "m": 2, "pks": not_ms_pks}
    rel_seal_pol = {"kind": "key", "pk": rel_seal["comp"]}
    not_seal_pol = {"kind": "key", "pk": not_seal["comp"]}

    # 1. Register id/t7-release-op (link.release) and id/t7-notary-1 (link.notary) on live nc28.0!
    names = cl.register_names_batch([
        {"name": "id/t7-release-op", "owner_policy": rel_pol, "owner_kp": rel_own, "value_obj": {"link": {"release": rel_role["xonly"]}}, "rand_label": "t7-rel"},
        {"name": "id/t7-notary-1", "owner_policy": not_pol, "owner_kp": not_own, "value_obj": {"link": {"notary": not_role["xonly"]}}, "rand_label": "t7-not"},
    ])
    rel_rec, not_rec = names["id/t7-release-op"], names["id/t7-notary-1"]
    rel_pin = {"name": "id/t7-release-op", "owner_policy": rel_pol, "registration": rel_rec["registration"]}
    rel_role_pin = {**rel_pin, "role_policy": {"m": 1, "pks": [rel_role["xonly"]]}}
    not_pin = {"name": "id/t7-notary-1", "owner_policy": not_pol, "registration": not_rec["registration"]}
    not_role_pin = {**not_pin, "role_policy": {"m": 1, "pks": [not_role["xonly"]]}}

    # 2. Mint genesis log seals for both release log & notary log!
    f = cl.split_funding(10, each_sat=3_000_000)
    gen_txid, gen_raw = build_signed_tx(
        [f[0]],
        [
            (SEAL_SAT, rel_seal["p2wpkh_spk"]),
            (SEAL_SAT, not_seal["p2wpkh_spk"]),
            (f[0]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(gen_raw)
    cl.mine(1)

    rel_gen_op = {"txid": gen_txid, "vout": 0}
    not_gen_op = {"txid": gen_txid, "vout": 1}
    rel_log_id = sl.compute_log_id("regtest", cl.genesis_hash, "release", "id/t7-release-op", rel_rec["registration"], rel_gen_op)
    not_log_id = sl.compute_log_id("regtest", cl.genesis_hash, "notary", "id/t7-notary-1", not_rec["registration"], not_gen_op)

    # 3. Create canonical fsverity-sha256 artifact (salt_hex=""), log_tracked seallink-release/1 & log_tracked seallink-notary/1
    fsv_art = {"digest": sl.fsverity_sha256_digest(b"t7-curator-bundle-v2.1"), "params": {"block_size": 4096, "hash_alg": "sha256", "salt_hex": "", "version": 1}, "scheme": "fsverity-sha256"}
    fsv_tid = sl.artifact_target_id(fsv_art)
    tip_h0 = cl.rpc(1, "getblockcount")
    tip_bh0 = cl.rpc(1, "getbestblockhash")
    tip_t0 = int(cl.rpc(1, "getblockheader", tip_bh0)["time"])

    rel_p = {
        "artifact_identity": fsv_art, "genesis": cl.genesis_hash, "issuer": rel_role_pin,
        "lifecycle": "log_tracked", "log_id": rel_log_id, "network": "regtest",
        "product_id": "works.relux/curator-cli", "release_seq": 10, "released_at": tip_t0,
        "target_sha256": fsv_tid, "type": "seallink-release/1", "version_str": "2.1.0",
    }
    rel_env = sl.sign_envelope(rel_p, [rel_role["sk"]])
    rel_id = sl.object_id(rel_p)

    not_p = {
        "act_kind": "artifact-notarization", "attested_at": tip_t0,
        "details": {"artifact_identity": fsv_art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": cl.genesis_hash, "lifecycle": "log_tracked", "log_id": not_log_id, "network": "regtest",
        "notary": not_role_pin, "target_sha256": fsv_tid, "tip_hash": tip_bh0, "tip_height": tip_h0,
        "type": "seallink-notary/1",
    }
    not_env = sl.sign_envelope(not_p, [not_role["sk"]])
    not_id = sl.object_id(not_p)

    # 4. Anchor 0x14 cp1 (seq=1) and cp2 (seq=2) using canonical BLK-2 layout: vout 0=OP_RETURN, vout 1=next_log_outpoint, vout 2=change!
    # Q4: no denials_delta_root; #1 / D17-B04: prev_checkpoint_id & ckpt_leaf use transitive checkpoint_state_id(payload), 0x14 OP_RETURN commits content_addr(env)!
    rel_e1 = sl.log_entry_digest(0x01, sl.content_addr(rel_env))
    rel_b1_root, rel_b1_pfs = sl.build_log_batch_root([rel_e1])
    rel_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": rel_b1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": rel_gen_op,
        "issuer": rel_role_pin, "log_id": rel_log_id, "network": "regtest",
        "next_log_policy": rel_seal_pol, "next_log_vout": 1, "prev_log_outpoint": rel_gen_op,
        "role": "release", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [rel_role["sk"]])
    rel_cp1_ca = sl.content_addr(rel_cp1)
    rel_cp1_oid = sl.checkpoint_state_id(rel_cp1["payload"])
    rel_cp1_tx, rel_cp1_raw = build_signed_tx(
        [{"txid": gen_txid, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": rel_seal}, f[1]],
        [
            (0, op_return_spk(0x14, rel_cp1_ca)),
            (SEAL_SAT, rel_seal["p2wpkh_spk"]),  # canonical BLK-2 next_log_vout = 1!
            (f[1]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(rel_cp1_raw)

    not_e1 = sl.log_entry_digest(0x01, sl.content_addr(not_env))
    not_b1_root, not_b1_pfs = sl.build_log_batch_root([not_e1])
    not_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": not_b1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": not_gen_op,
        "issuer": not_role_pin, "log_id": not_log_id, "network": "regtest",
        "next_log_policy": not_seal_pol, "next_log_vout": 1, "prev_log_outpoint": not_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [not_role["sk"]])
    not_cp1_ca = sl.content_addr(not_cp1)
    not_cp1_oid = sl.checkpoint_state_id(not_cp1["payload"])
    not_cp1_tx, not_cp1_raw = build_signed_tx(
        [{"txid": gen_txid, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": not_seal}, f[2]],
        [
            (0, op_return_spk(0x14, not_cp1_ca)),
            (SEAL_SAT, not_seal["p2wpkh_spk"]),  # canonical BLK-2 next_log_vout = 1!
            (f[2]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(not_cp1_raw)
    cl.mine(1)

    # cp2 (seq=2) spending cp1:1 for BOTH logs!
    rel_l1 = [sl.ckpt_leaf(1, rel_cp1_oid)]
    rel_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(rel_l1).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": rel_gen_op,
        "issuer": rel_role_pin, "log_id": rel_log_id, "network": "regtest",
        "next_log_policy": rel_seal_pol, "next_log_vout": 1, "prev_checkpoint_id": rel_cp1_oid,
        "prev_log_outpoint": {"txid": rel_cp1_tx, "vout": 1}, "role": "release", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [rel_role["sk"]])
    rel_cp2_ca = sl.content_addr(rel_cp2)
    rel_cp2_tx, rel_cp2_raw = build_signed_tx(
        [{"txid": rel_cp1_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": rel_seal}, f[3]],
        [
            (0, op_return_spk(0x14, rel_cp2_ca)),
            (SEAL_SAT, rel_seal["p2wpkh_spk"]),
            (f[3]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(rel_cp2_raw)

    not_l1 = [sl.ckpt_leaf(1, not_cp1_oid)]
    not_cp2 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(not_l1).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": not_gen_op,
        "issuer": not_role_pin, "log_id": not_log_id, "network": "regtest",
        "next_log_policy": not_seal_pol, "next_log_vout": 1, "prev_checkpoint_id": not_cp1_oid,
        "prev_log_outpoint": {"txid": not_cp1_tx, "vout": 1}, "role": "notary", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [not_role["sk"]])
    not_cp2_ca = sl.content_addr(not_cp2)
    not_cp2_oid = sl.checkpoint_state_id(not_cp2["payload"])
    not_cp2_tx, not_cp2_raw = build_signed_tx(
        [{"txid": not_cp1_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": not_seal}, f[4]],
        [
            (0, op_return_spk(0x14, not_cp2_ca)),
            (SEAL_SAT, not_seal["p2wpkh_spk"]),
            (f[4]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(not_cp2_raw)
    cl.mine(1)

    tkt_ok = {
        "artifact_identity": fsv_art, "genesis": cl.genesis_hash, "network": "regtest",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove({}, f"act:{not_id}|*"),
            "batch_proof": not_b1_pfs[not_e1],
            "checkpoint": not_cp1, "checkpoint_txid": not_cp1_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(not_l1, 0),
            "head_checkpoint": not_cp2, "head_checkpoint_txid": not_cp2_tx,
            "notary_act": not_env,
            "target_smt_proof": sl.smt_prove({}, f"target:{fsv_tid}|*"),
        }],
        "release": rel_env, "release_batch_proof": rel_b1_pfs[rel_e1],
        "release_checkpoint": rel_cp1, "release_checkpoint_txid": rel_cp1_tx,
        "release_checkpoints_proof": sl.rfc9162_inclusion_proof(rel_l1, 0),
        "release_head_checkpoint": rel_cp2, "release_head_checkpoint_txid": rel_cp2_tx,
        "release_smt_proof": sl.smt_prove({}, f"rel:{rel_id}|*"),
        "target_sha256": fsv_tid, "type": "seallink-ticket/1",
    }
    gk_pol = {
        "allow_reinstatement": False, "mode": "hardened", "quorum_m": 1,
        "release_floor": {"works.relux/curator-cli": 10}, "require_release": True,
        "required_claims": ["seallink.org/build-repro"],
        "trusted_notaries": [{"log_id": not_log_id, "notary_pin": {"name": not_pin["name"], "registration": not_pin["registration"]}}],
        "trusted_release_issuers": [{"allowed_product_prefixes": ["works.relux/"], "issuer_pin": {"name": rel_pin["name"], "registration": rel_pin["registration"]}, "log_id": rel_log_id}],
    }

    v_art = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        require_jsonschema=True, require_observation_bracket=True,
        enabled_modules=["core", "artifact-notarization"],
    )
    v_core = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        require_jsonschema=True, require_observation_bracket=True,
        enabled_modules=["core"],
    )

    # BLK-2 / M-14: Cold observer walks 0x14 backwards along canonical vout=1 automatically — ZERO manual cp1..3 hints!
    ch1 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[tkt_ok]))
    j_log = sv.FencedJournal(sl.sha256(b"t7-log-journal").hex())

    # Verdict 1: verify_log_checkpoint cp2 (chained to cp1 via canonical vout=1) + FencedJournal log-head restart replay!
    r_cp2 = v_art.verify_log_checkpoint(rel_cp2, rel_cp2_tx, ch1, prev_cp_env=rel_cp1, prev_cp_txid=rel_cp1_tx, journal=j_log)
    assert r_cp2.verdict == "ADMIT", f"Trace 07 cp2 verification failed: {r_cp2}"
    j_log_rep = sv.FencedJournal.replay_persisted_entries(
        j_log.journal_id, json.loads(json.dumps(j_log.entries)),
        chain_scope=("regtest", cl.genesis_hash),
        witness_pos=j_log.witness_pos, witness_commitment=j_log.witness_commitment, write_token_active=True,
    )
    assert j_log_rep.check_continuity() is None and j_log_rep.log_heads == j_log.log_heads

    # Verdict 2: verify_release (log_tracked Core primitive) -> ADMIT!
    r_rel = v_core.verify_release(
        rel_env, ch1,
        log_ctx={
            "batch_proof": rel_b1_pfs[rel_e1], "checkpoint": rel_cp1, "checkpoint_txid": rel_cp1_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(rel_l1, 0),
            "head_checkpoint": rel_cp2, "head_checkpoint_txid": rel_cp2_tx,
            "smt_proof": sl.smt_prove({}, f"rel:{rel_id}|*"),
        },
        journal=j_log_rep,
    )
    assert r_rel.verdict == "ADMIT", f"Trace 07 verify_release failed: {r_rel}"

    # Verdict 3: verify_artifact_ticket (PROFILE-artifact-v1 Gatekeeper hardened 1-of-1 + release_floor) -> ADMIT!
    r_tkt_ok = v_art.verify_artifact_ticket(tkt_ok, gk_pol, ch1, journal=j_log_rep)
    assert r_tkt_ok.verdict == "ADMIT", f"Trace 07 Gatekeeper ADMIT failed: {r_tkt_ok}"

    # 5. Emit SMT target:<tid>|* revocation in non-terminal cp3 (seq=3, canonical vout=1) on notary log!
    rev_t = sl.sign_envelope({
        "denial_key": f"target:{fsv_tid}|*", "genesis": cl.genesis_hash, "issued_at": tip_t0 + 60,
        "issuer": not_role_pin, "log_id": not_log_id, "network": "regtest",
        "reason_code": "supply-chain-alert", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [not_role["sk"]])
    rev_t_ca = sl.content_addr(rev_t)
    e_rev = sl.log_entry_digest(0x02, rev_t_ca)
    not_b3_root, not_b3_pfs = sl.build_log_batch_root([e_rev])
    not_l2 = not_l1 + [sl.ckpt_leaf(2, not_cp2_oid)]
    kv_rev = {f"target:{fsv_tid}|*": rev_t_ca}
    not_cp3 = sl.sign_envelope({
        "batch_count": 1, "batch_root": not_b3_root, "checkpoints_root": sl.rfc9162_mth(not_l2).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv_rev),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": not_gen_op,
        "issuer": not_role_pin, "log_id": not_log_id, "network": "regtest",
        "next_log_policy": not_seal_pol, "next_log_vout": 1,
        "prev_checkpoint_id": not_cp2_oid, "prev_log_outpoint": {"txid": not_cp2_tx, "vout": 1},
        "role": "notary", "seq": 3, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [not_role["sk"]])
    not_cp3_ca = sl.content_addr(not_cp3)
    not_cp3_oid = sl.checkpoint_state_id(not_cp3["payload"])
    not_cp3_tx, not_cp3_raw = build_signed_tx(
        [{"txid": not_cp2_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": not_seal}, f[5]],
        [
            (0, op_return_spk(0x14, not_cp3_ca)),
            (SEAL_SAT, not_seal["p2wpkh_spk"]),
            (f[5]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    cl.broadcast_and_wait_peer(not_cp3_raw)
    cl.mine(1)

    tkt_rev = copy.deepcopy(tkt_ok)
    tkt_rev["notarizations"][0].update({
        "act_smt_proof": sl.smt_prove(kv_rev, f"act:{not_id}|*"),
        "checkpoints_proof": sl.rfc9162_inclusion_proof(not_l2, 0),
        "head_checkpoint": not_cp3, "head_checkpoint_txid": not_cp3_tx,
        "target_smt_proof": sl.smt_prove(kv_rev, f"target:{fsv_tid}|*"),
        "target_state_record": rev_t,
    })
    # Zero manual not_cp2 passed — cold observer discovers not_cp2 purely via backward 0x14 vout=1 chain!
    ch2 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[tkt_rev]))
    # Verdict 4: Revoked target in cp3 SMT -> REFUSE ARTIFACT_POLICY_DENIED!
    r_tkt_rev = v_art.verify_artifact_ticket(tkt_rev, gk_pol, ch2)
    assert (r_tkt_rev.verdict, r_tkt_rev.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), (
        f"Trace 07 revoked ticket expected ARTIFACT_POLICY_DENIED, got {r_tkt_rev}"
    )

    # Verdict 5 (B2): Fresh stateless verifier MUST reject old tkt_ok (superseded head=not_cp2 whose vout=1 was spent by not_cp3)!
    r_stale_fresh = v_art.verify_artifact_ticket(tkt_ok, gk_pol, ch2, journal=None)
    assert (r_stale_fresh.verdict, r_stale_fresh.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), (
        f"Trace 07 B2 fresh stale head expected TICKET_PROOF_INVALID, got {r_stale_fresh}"
    )

    # 5b (B8 / BLK-2 / BLK-8 / M-14): Live link.notary K1->K2 + P2WPKH -> P2WSH 2-of-2 cold rotation + canonical terminal len(vout)==1 cp4!
    rot_tx1, _ = cl.update_name_p2wpkh(not_rec, "id/t7-notary-1", not_own, {"link": {"notary": not_role2["xonly"]}}, new_owner_policy=not_pol2)
    rot2_proof = cl.update_name_p2wsh_multisig_via_namepsbt(not_rec, "id/t7-notary-1", [not_ms1, not_ms2], {"link": {"notary": not_role2["xonly"]}})
    rot_tx2 = rot2_proof["txid"]
    not_role_pin_v2 = {"name": "id/t7-notary-1", "owner_policy": not_pol2, "registration": not_rec["registration"], "role_policy": {"m": 1, "pks": [not_role2["xonly"]]}}
    not_l3 = not_l2 + [sl.ckpt_leaf(3, not_cp3_oid)]
    not_cp4 = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(not_l3).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv_rev),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": not_gen_op,
        "issuer": not_role_pin_v2, "log_id": not_log_id, "network": "regtest",
        "prev_checkpoint_id": not_cp3_oid, "prev_log_outpoint": {"txid": not_cp3_tx, "vout": 1},
        "role": "notary", "seq": 4, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [not_role2["sk"]])
    not_cp4_ca = sl.content_addr(not_cp4)
    # BLK-2: Terminal 0x14 checkpoint has strictly len(vout) == 1 (only vout 0 OP_RETURN; entire SEAL_SAT paid as fee, NO vout 1)!
    not_cp4_tx, not_cp4_raw = build_signed_tx(
        [{"txid": not_cp3_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": not_seal}],
        [(0, op_return_spk(0x14, not_cp4_ca))],
    )
    cl.broadcast_and_wait_peer(not_cp4_raw)
    cl.mine(1)

    tkt_rev_rot = copy.deepcopy(tkt_ok)
    tkt_rev_rot["notarizations"][0].update({
        "act_smt_proof": sl.smt_prove(kv_rev, f"act:{not_id}|*"),
        "checkpoints_proof": sl.rfc9162_inclusion_proof(not_l3, 0),
        "head_checkpoint": not_cp4, "head_checkpoint_txid": not_cp4_tx,
        "target_smt_proof": sl.smt_prove(kv_rev, f"target:{fsv_tid}|*"),
        "target_state_record": rev_t,
        "target_state_inclusion": {
            "batch_proof": not_b3_pfs[e_rev], "checkpoint": not_cp3, "checkpoint_txid": not_cp3_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(not_l3, 2),
        },
    })
    # Zero manual not_cp1..3 / rel_cp1 passed — cold observer walks entire 0x14 chain & verifies P2WSH 2-of-2 from live witness!
    ch3_dict = cl.new_cold_observer().build_chain_view(wire_objects=[tkt_rev_rot])
    ch3_err = _validate_chainview_snapshot(ch3_dict)
    assert ch3_err is None, f"Trace 07 ColdNamecoinObserver snapshot failed closed ChainViewSnapshot schema: {ch3_err}"
    ch3 = sv.ChainView(ch3_dict)
    # Verdict 6 (B8): K1-signed revocation carried into K2-signed terminal cp4 verifies via StateRecordInclusion -> ARTIFACT_POLICY_DENIED!
    r_rot_rev = v_art.verify_artifact_ticket(tkt_rev_rot, gk_pol, ch3)
    assert (r_rot_rev.verdict, r_rot_rev.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), (
        f"Trace 07 B8 post-rotation revocation expected ARTIFACT_POLICY_DENIED, got {r_rot_rev}"
    )
    # Verdict 7 (B8): Unchanged K1-signed rev_t across K1->K2 + P2WPKH->P2WSH rotation MUST NOT trigger false illegal_reversion fraud!
    fraud_no_fp = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(not_l3, 2),
        "cp_a": not_cp3, "cp_a_txid": not_cp3_tx, "cp_b": not_cp4, "cp_b_txid": not_cp4_tx,
        "fraud_mode": "illegal_reversion", "genesis": cl.genesis_hash, "genesis_seal_outpoint": not_gen_op,
        "log_id": not_log_id, "network": "regtest", "rec_a": rev_t, "rec_b": rev_t, "role": "notary",
        "smt_proof_a": sl.smt_prove(kv_rev, f"target:{fsv_tid}|*"),
        "smt_proof_b": sl.smt_prove(kv_rev, f"target:{fsv_tid}|*"),
        "type": "seallink-log-fraud/1",
    }
    r_no_fp = v_art.verify_log_fraud(fraud_no_fp, ch3)
    assert (r_no_fp.verdict, r_no_fp.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), (
        f"Trace 07 B8 unchanged rec_b==rec_a after rotation must NOT be fraud, got {r_no_fp}"
    )

    # D20-DEC-2 / D24-FIX-02 live proof: Policy-only closed TrustedEpochAnchor (seq=2, terminal=False, root_log_id=not_log_id) -> ADMIT cp4 (with RFC 9162 TEA+2 catch-up proofs), reject mismatched seq=3!
    tea_not_cp2 = {
        "checkpoint_state_id": not_cp2_oid, "checkpoint_txid": not_cp2_tx,
        "checkpoints_root": not_cp2["payload"]["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT, "genesis_seal_outpoint": not_gen_op,
        "issuer_name": "id/t7-notary-1", "issuer_registration": not_rec["registration"],
        "log_id": not_log_id, "log_root_height": int(ch3.get_tx(not_cp1_tx)["confirmed_height"]),
        "next_log_policy": not_seal_pol, "next_log_vout": 1,
        "root_log_id": not_log_id, "seq": 2, "terminal": False,
    }
    r_tea_ok = v_art.verify_log_checkpoint(
        not_cp4, not_cp4_tx, ch3,
        trusted_epoch_anchor=tea_not_cp2,
        head_inclusion_proof=sl.rfc9162_inclusion_proof(not_l3, 1),
        head_consistency_proof=sl.rfc9162_consistency_proof(not_l3, 1, 3),
    )
    assert r_tea_ok.verdict == "ADMIT", f"Trace 07 D20-DEC-2 TEA cp2->cp4 expected ADMIT, got {r_tea_ok}"
    r_tea_badseq = v_art.verify_log_checkpoint(not_cp4, not_cp4_tx, ch3, trusted_epoch_anchor={**tea_not_cp2, "seq": 3})
    assert (r_tea_badseq.verdict, r_tea_badseq.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), (
        f"Trace 07 D20-DEC-2 TEA seq mismatch expected CHAIN_FRAME_INVALID, got {r_tea_badseq}"
    )

    # D20-DEC-9 / D20-FIX-15 / D21-FIX-02 live proof: Gatekeeper stateful skip-catchup seq=2 -> seq=4 requires BOTH head_inclusion_proof AND RFC 9162 head_consistency_proof!
    # j_log_rep already persisted not_cp2 (seq=2, tree_size=1) from Verdict 3 (tkt_ok @ ch1); skip seq=3 straight to terminal cp4 (seq=4, tree_size=3)!
    assert j_log_rep.log_heads[not_log_id]["max_seq"] == 2
    r_cp4_nocons = v_art.verify_log_checkpoint(not_cp4, not_cp4_tx, ch3, journal=j_log_rep, head_inclusion_proof=sl.rfc9162_inclusion_proof(not_l3, 1))
    assert (r_cp4_nocons.verdict, r_cp4_nocons.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), (
        f"Trace 07 D21-FIX-02 seq=2->4 jump without head_consistency_proof expected CHAIN_FRAME_INVALID, got {r_cp4_nocons}"
    )
    assert j_log_rep.log_heads[not_log_id]["max_seq"] == 2
    not_cp2_to_4_cons = sl.rfc9162_consistency_proof(not_l3, 1, 3)
    tkt_rev_skip = copy.deepcopy(tkt_rev_rot)
    tkt_rev_skip["notarizations"][0]["head_inclusion_proof"] = sl.rfc9162_inclusion_proof(not_l3, 1)
    tkt_rev_skip["notarizations"][0]["head_consistency_proof"] = not_cp2_to_4_cons
    r_gk_skip = v_art.verify_artifact_ticket(tkt_rev_skip, gk_pol, ch3, journal=j_log_rep)
    assert (r_gk_skip.verdict, r_gk_skip.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), (
        f"Trace 07 D20-FIX-15 Gatekeeper skip-catchup seq=2->4 expected ARTIFACT_POLICY_DENIED, got {r_gk_skip}"
    )
    assert j_log_rep.log_heads[not_log_id]["max_seq"] == 2, "D20-FIX-15(b): Refused Gatekeeper ticket MUST NOT mutate log-head!"
    r_cp4_skip = v_art.verify_log_checkpoint(
        not_cp4, not_cp4_tx, ch3, journal=j_log_rep,
        head_inclusion_proof=sl.rfc9162_inclusion_proof(not_l3, 1),
        head_consistency_proof=not_cp2_to_4_cons,
    )
    assert r_cp4_skip.verdict == "ADMIT" and j_log_rep.log_heads[not_log_id]["max_seq"] == 4, (
        f"Trace 07 D21-FIX-02 stateful checkpoint skip-catchup seq=2->4 with RFC 9162 consistency proof expected ADMIT, got {r_cp4_skip}"
    )

    # 6. Extract a REAL MINED 4-STEP CHAINED Tier-2 SPV page (OP_NAME_FIRSTUPDATE -> OP_NAME_UPDATE -> P2WPKH->P2WSH 2-of-2 rotation -> P2WSH self-update + wire headers[] + 2-page cursor pagination) from Node B's 9-method rpcwhitelist!
    obs_rpc = nca.make_cli_rpc(cl.bin_dir, cl.dirs[1], cl.ports[1], regtest=True, rpcuser=cl.obs_user, rpcpassword=cl.obs_password)

    def _extract_header_proof(h_num: int) -> dict[str, Any]:
        bh = obs_rpc("getblockhash", h_num)
        b_raw_hex = obs_rpc("getblock", bh, 0)
        b_v1 = obs_rpc("getblock", bh, 1)
        ent: dict[str, Any] = {"header_hex": b_raw_hex[:160], "height": h_num}
        if isinstance(b_v1.get("auxpow"), dict):
            ap = b_v1["auxpow"]
            pb = ap["parentblock"]
            prev_h = bytes.fromhex(pb.get("previousblockhash", "00" * 32))[::-1]
            parent_hdr = (
                struct.pack("<I", int(pb["version"]))
                + prev_h
                + bytes.fromhex(pb["merkleroot"])[::-1]
                + struct.pack("<III", int(pb["time"]), int(pb["bits"], 16), int(pb["nonce"]))
            )
            assert sl.dsha256(parent_hdr)[::-1].hex() == pb["hash"], "reconstructed parent_hdr hash mismatch"
            c_branch = list(ap["chainmerklebranch"])
            # Parse chain_merkle_nonce from the parent coinbase scriptSig: find the chain merkle root (header hash folded at
            # chainindex) as CAuxPow::check does, then read the 4B size + 4B nonce after it (with or without fabe6d6d).
            pcb_parsed = sl.parse_raw_tx(bytes.fromhex(ap["tx"]["hex"]), allow_empty_vout=True)
            ss_b = pcb_parsed["vin"][0]["script_sig"]
            c_idx = int(ap["chainindex"])
            c_root = sl.dsha256(bytes.fromhex(ent["header_hex"]))
            for c_i, c_sib in enumerate(c_branch):
                c_sib_le = bytes.fromhex(c_sib)[::-1]
                c_root = sl.dsha256(c_sib_le + c_root) if (c_idx >> c_i) & 1 else sl.dsha256(c_root + c_sib_le)
            root_pos = ss_b.find(c_root[::-1])
            assert root_pos != -1 and root_pos + 40 <= len(ss_b), f"chain merkle root commitment not found in parent coinbase at height {h_num}"
            parsed_size, parsed_nonce = struct.unpack("<II", ss_b[root_pos + 32 : root_pos + 40])
            assert parsed_size == 1 << len(c_branch) and sl.auxpow_expected_index(parsed_nonce, sl.NAMECOIN_AUX_CHAIN_ID, parsed_size) == c_idx, (
                f"parent coinbase merkle size/nonce do not match chainindex at height {h_num}"
            )
            ent["auxpow"] = {
                "chain_branch": c_branch,
                "chain_merkle_nonce": parsed_nonce,
                "chain_merkle_size": 1 << len(c_branch),
                "coinbase_branch": list(ap["merklebranch"]),
                "parent_coinbase_hex": ap["tx"]["hex"],
                "parent_header_hex": parent_hdr.hex(),
            }
        return ent

    def _extract_spv_proof(target_txid: str) -> dict[str, Any]:
        txd = obs_rpc("getrawtransaction", target_txid, True)
        raw_hex = txd["hex"]
        tx_parsed = sl.parse_raw_tx(bytes.fromhex(raw_hex))
        prev_raw_hex = None
        for vin in tx_parsed["vin"]:
            cand_raw = obs_rpc("getrawtransaction", vin["prev_txid"], False)
            cand_p = sl.parse_raw_tx(bytes.fromhex(cand_raw))
            # Consensus CNameScript parser (as the Tier-2 verifier uses), so OP_NOP-only name outputs are found too.
            if vin["prev_vout"] < len(cand_p["vout"]) and sl.parse_name_output_raw(cand_p["vout"][vin["prev_vout"]]["script_pubkey"]) is not None:
                prev_raw_hex = cand_raw
                break
        assert prev_raw_hex is not None, f"could not locate name-input prevout for {target_txid}"
        bh = txd["blockhash"]
        b_raw_hex = obs_rpc("getblock", bh, 0)
        b_v2 = obs_rpc("getblock", bh, 2)
        tx_list = b_v2["tx"]
        t_idx = next(i for i, tx in enumerate(tx_list) if tx["txid"] == target_txid)
        txids_le = [bytes.fromhex(tx["txid"])[::-1] for tx in tx_list]
        wtxids_le = [b"\x00" * 32] + [bytes.fromhex(tx["hash"])[::-1] for tx in tx_list[1:]]
        _, t_branches = _btc_merkle_branches_from_hashes_le(txids_le)
        _, w_branches = _btc_merkle_branches_from_hashes_le(wtxids_le)
        return {
            "block_hash": bh,
            "block_header_hex": b_raw_hex[:160],
            "block_height": int(b_v2["height"]),
            "coinbase_merkle_branch": t_branches[0],
            "coinbase_tx_hex": tx_list[0]["hex"],
            "prevout_tx_hex": prev_raw_hex,
            "tx_hex": raw_hex,
            "tx_index": t_idx,
            "txid_branch": t_branches[t_idx],
            "wtxid_branch": w_branches[t_idx],
            "wtxid_coinbase_branch": w_branches[0],
        }

    fu_spv = _extract_spv_proof(not_rec["first_txid"])
    upd_spv = _extract_spv_proof(not_rec["update_txid"])
    rot1_spv = _extract_spv_proof(rot_tx1)
    rot2_spv = _extract_spv_proof(rot_tx2)
    h_lo, h_hi = fu_spv["block_height"], rot2_spv["block_height"]
    contiguous_headers = [_extract_header_proof(h_n) for h_n in range(h_lo, h_hi + 1)]
    bh_lo = obs_rpc("getblockhash", h_lo)
    hdr_lo = obs_rpc("getblockheader", bh_lo)
    epoch_start_h = (h_lo // 2016) * 2016
    epoch_start_t = int(obs_rpc("getblockheader", obs_rpc("getblockhash", epoch_start_h))["time"])
    r11_start = max(0, h_lo - 10)
    tc_h_lo = {
        "block_hash": bh_lo,
        "epoch_start_time": epoch_start_t,
        "height": h_lo,
        "nbits_hex": hdr_lo["bits"],
        "recent_11_times": [int(obs_rpc("getblockheader", obs_rpc("getblockhash", hi))["time"]) for hi in range(r11_start, h_lo + 1)],
    }
    tier2_page = {
        "genesis": cl.genesis_hash, "has_more": False, "headers": contiguous_headers,
        "limit": 10, "name": "id/t7-notary-1", "network": "regtest",
        "registration": not_rec["registration"],
        "type": "seallink-tier2-name-history/1",
        "updates": [fu_spv, upd_spv, rot1_spv, rot2_spv],
    }

    # Verdict 8 (BLK-8 / D14-B08 / D19-DEC-9A): REAL mined 4-step chained nc28.0 Tier-2 page anchored to TrustedHeaderCheckpoint (with recent_11_times MTP(11)) & wire headers[] (P2WPKH -> P2WSH 2-of-2 cold rotation!) -> ADMIT!
    # D19-DEC-9A: Cold-rotated terminal Page-1 derives P_1 from witness and verifies final_owner_policy == expected_owner_policy (not_pol2 -> ADMIT; stale pre-rotation not_pol -> TICKET_PROOF_INVALID)!
    r_spv_ok = v_art.verify_tier2_name_history_page(tier2_page, not_pol2, trusted_checkpoint=tc_h_lo, expected_registration=not_rec["registration"])
    assert r_spv_ok.verdict == "ADMIT", f"Trace 07 REAL mined 4-step nc28.0 Tier-2 SPV page failed: {r_spv_ok}"
    r_spv_stale_pol = v_art.verify_tier2_name_history_page(tier2_page, not_pol, trusted_checkpoint=tc_h_lo, expected_registration=not_rec["registration"])
    assert (r_spv_stale_pol.verdict, r_spv_stale_pol.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), (
        f"Trace 07 D19-DEC-9A stale pre-rotation expected_owner_policy must refuse TICKET_PROOF_INVALID, got {r_spv_stale_pol}"
    )
    r_spv_bad_reg = v_art.verify_tier2_name_history_page(
        tier2_page, not_pol2, trusted_checkpoint=tc_h_lo, expected_registration={"txid": sl.sha256(b"t7-wrong-reg").hex(), "vout": 0}
    )
    assert (r_spv_bad_reg.verdict, r_spv_bad_reg.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), (
        f"Trace 07 D19-DEC-9B expected_registration mismatch must refuse TICKET_PROOF_INVALID, got {r_spv_bad_reg}"
    )
    v_upds = r_spv_ok.details["verified_updates"]
    oa_flags = [u["owner_authored"] for u in v_upds]
    assert oa_flags == [False, True, False, True], f"Trace 07 BLK-8 owner_authored flags expected [False, True, False, True], got {oa_flags}"
    assert r_spv_ok.details["final_owner_policy"] == not_pol2, f"Trace 07 final_owner_policy mismatch: {r_spv_ok.details}"

    # Verdict 9 (BLK-8 / M-14 / D14-B08 / D19-FIX-18): 2-page Tier-2 pagination across P2WPKH -> P2WSH 2-of-2 rotation carrying BOTH next_cursor (binding name+registration+owner_policy) AND next_header_checkpoint!
    p1_headers = [h for h in contiguous_headers if h["height"] <= rot1_spv["block_height"]]
    p2_headers = [h for h in contiguous_headers if h["height"] >= rot1_spv["block_height"]]
    tier2_page_1 = {
        "genesis": cl.genesis_hash, "has_more": True, "headers": p1_headers,
        "limit": 3, "name": "id/t7-notary-1", "network": "regtest",
        "next_cursor": {
            "custody_broken": False, "entries_seen": 3, "h_seg": fu_spv["block_height"],
            "height": rot1_spv["block_height"], "last_block_hash": rot1_spv["block_hash"],
            "last_tx_index": rot1_spv["tx_index"],
            "name": "id/t7-notary-1", "owner_policy": not_pol2, "registration": not_rec["registration"],
            "registration_height": fu_spv["block_height"], "tip_value_validated": False,
            "txid": rot_tx1, "vout": 0, "writer_verified": False,
        },
        "registration": not_rec["registration"],
        "type": "seallink-tier2-name-history/1",
        "updates": [fu_spv, upd_spv, rot1_spv],
    }
    tier2_page_2 = {
        "cursor_height": rot1_spv["block_height"], "cursor_owner_policy": not_pol2,
        "cursor_txid": rot_tx1, "cursor_vout": 0,
        "genesis": cl.genesis_hash, "has_more": False, "headers": p2_headers,
        "limit": 3, "name": "id/t7-notary-1", "network": "regtest",
        "registration": not_rec["registration"],
        "type": "seallink-tier2-name-history/1",
        "updates": [rot2_spv],
    }
    r_spv_p1 = v_art.verify_tier2_name_history_page(tier2_page_1, not_pol2, trusted_checkpoint=tc_h_lo, expected_registration=not_rec["registration"])
    assert r_spv_p1.verdict == "ADMIT", f"Trace 07 Tier-2 page 1 failed: {r_spv_p1}"
    assert r_spv_p1.details["final_owner_policy"] == not_pol2
    r_spv_p2 = v_art.verify_tier2_name_history_page(
        tier2_page_2,
        not_pol2,
        trusted_checkpoint=r_spv_p1.details["next_header_checkpoint"],
        expected_cursor=r_spv_p1.details["next_cursor"],
        expected_registration=not_rec["registration"],
    )
    assert r_spv_p2.verdict == "ADMIT", f"Trace 07 Tier-2 page 2 (P2WSH 2-of-2 + next_header_checkpoint + expected_cursor resume) failed: {r_spv_p2}"
    assert [u["owner_authored"] for u in r_spv_p2.details["verified_updates"]] == [True]

    # Verdict 10: Core-only verifier refuses Tier-2 module page with ACTION_UNSUPPORTED!
    r_spv_core = v_core.verify_tier2_name_history_page(tier2_page, not_pol)
    assert (r_spv_core.verdict, r_spv_core.refusal_code) == ("REFUSE", "ACTION_UNSUPPORTED"), (
        f"Trace 07 core-only expected ACTION_UNSUPPORTED, got {r_spv_core}"
    )

    # Verdict 11 (D17-B15): Live P2WSH `branch` (`either_of_2` with BranchKeySpec 1-key vs 2-of-2 multisig)
    # OwnerScriptPolicy cold recovery strictly from on-chain `wit[-1]` (ZERO `extra_policies` hints)!
    br_k1, br_k2, br_k3, br_cred = kp("t7-br-k1"), kp("t7-br-k2"), kp("t7-br-k3"), kp("t7-br-cred")
    br_b_spec = {"m": 2, "pks": sorted([br_k2["comp"], br_k3["comp"]])}
    br_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(br_k1["comp"], br_b_spec)}
    br_spk, br_ws = sl.compile_script_policy(br_pol)
    assert br_ws is not None and sl.parse_p2wsh_owner_policy(br_ws) == br_pol
    br_names = cl.register_names_batch([
        {"name": "id/t7-branch-owner", "owner_policy": br_pol, "value_obj": {"link": {"cred": br_cred["xonly"]}}, "rand_label": "t7-branch"},
    ])
    br_rec = br_names["id/t7-branch-owner"]
    br_upd_spk = sl.encode_name_output(
        "NAME_UPDATE", br_spk, name=b"id/t7-branch-owner", value=sl.jcs_encode({"link": {"cred": br_cred["xonly"]}})
    )
    br_upd_txid, br_upd_raw = build_signed_tx(
        [
            {
                "txid": br_rec["current_txid"],
                "vout": br_rec["current_vout"],
                "value_sat": MIN_NAME_SAT,
                "kind": "p2wsh_branch_either",
                "witness_script": br_ws,
                "a_spec": br_pol["keys"]["a"],
                "b_spec": br_pol["keys"]["b"],
                "chosen_spec": br_b_spec,
                "signers": [br_k2, br_k3],
            },
            f[6],
        ],
        [(MIN_NAME_SAT, br_upd_spk), (f[6]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    cl.broadcast_and_wait_peer(br_upd_raw)
    cl.mine(1)
    ch_br_dict = cl.new_cold_observer().build_chain_view(extra_names=["id/t7-branch-owner"])
    assert _validate_chainview_snapshot(ch_br_dict) is None, "Trace 07 D17-B15 branch ChainViewSnapshot failed schema"
    br_upds = ch_br_dict["names"]["id/t7-branch-owner"]["updates"]
    assert len(br_upds) == 2 and br_upds[0]["owner_policy"] == br_pol and br_upds[1]["owner_policy"] == br_pol, (
        f"Trace 07 D17-B15 cold observer failed to recover branch OwnerScriptPolicy from wit[-1]: {br_upds}"
    )
    br_nrec, br_err = v_core.resolve_name(
        "id/t7-branch-owner",
        sv.ChainView(ch_br_dict),
        expected_owner_policy=br_pol,
        expected_registration=br_rec["registration"],
    )
    assert br_err is None and br_nrec is not None and br_nrec["owner_policy"] == br_pol, (
        f"Trace 07 D17-B15 resolve_name on cold-recovered branch policy failed: {(br_nrec, br_err)}"
    )

    if spv_fixture_out is not None:
        spv_fixture = {
            "description": "Real mined Namecoin Core nc28.0 regtest 4-step Tier-2 SPV fixture (OP_NAME_FIRSTUPDATE -> OP_NAME_UPDATE -> P2WPKH->P2WSH 2-of-2 cold rotation -> P2WSH 2-of-2 self-update) with TrustedHeaderCheckpoint (recent_11_times MTP(11)), contiguous AuxPoW headers, and 2-page cursor + next_header_checkpoint split for offline Go/Rust verification.",
            "expected_final_owner_policy": not_pol2,
            "expected_initial_owner_policy": not_pol,
            "expected_owner_authored": [False, True, False, True],
            "full_page": tier2_page,
            "genesis": cl.genesis_hash,
            "network": "regtest",
            "page_1": tier2_page_1,
            "page_2": tier2_page_2,
            "trusted_checkpoint": tc_h_lo,
        }
        spv_fixture_out.parent.mkdir(parents=True, exist_ok=True)
        spv_fixture_out.write_text(json.dumps(spv_fixture, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "cold_observer_snapshot_schema_valid": True,
        "cold_observer_zero_manual_checkpoint_hints": True,
        "release_log_id": rel_log_id,
        "notary_log_id": not_log_id,
        "artifact_target_sha256": fsv_tid,
        "release_cp1_0x14_txid": rel_cp1_tx,
        "release_cp2_0x14_txid": rel_cp2_tx,
        "notary_cp1_0x14_txid": not_cp1_tx,
        "notary_cp2_0x14_txid": not_cp2_tx,
        "notary_cp3_revocation_0x14_txid": not_cp3_tx,
        "notary_cp4_terminal_0x14_txid": not_cp4_tx,
        "notary_cp4_terminal_vout_count": 1,
        "notary_cold_rotation_p2wsh_2of2_txids": [rot_tx1, rot_tx2],
        "canonical_next_log_vout": 1,
        "real_mined_spv_chained_steps": 4,
        "real_mined_spv_owner_authored": oa_flags,
        "real_mined_spv_firstupdate_txid": not_rec["first_txid"],
        "real_mined_spv_txid": not_rec["update_txid"],
        "real_mined_spv_block_range": [h_lo, h_hi],
        "real_mined_spv_headers_verified": len(contiguous_headers),
        "real_mined_spv_auxpow_verified": all("auxpow" in h for h in contiguous_headers),
        "d17_b15_branch_owner_update_txid": br_upd_txid,
        "d17_b15_branch_owner_policy_cold_recovered": True,
        "verdicts": {
            "log_checkpoint_cp2_and_journal_replay": {"verdict": r_cp2.verdict, "outcome": r_cp2.outcome},
            "log_tracked_release_core": {"verdict": r_rel.verdict, "outcome": r_rel.outcome},
            "artifact_gatekeeper_hardened_admit": {"verdict": r_tkt_ok.verdict, "outcome": r_tkt_ok.outcome},
            "artifact_gatekeeper_post_cp3_smt_revocation": {"verdict": r_tkt_rev.verdict, "refusal_code": r_tkt_rev.refusal_code},
            "fresh_verifier_stale_cp2_head_rejected": {"verdict": r_stale_fresh.verdict, "refusal_code": r_stale_fresh.refusal_code},
            "post_rotation_k1_to_k2_p2wsh_state_inclusion_revocation": {"verdict": r_rot_rev.verdict, "refusal_code": r_rot_rev.refusal_code},
            "post_rotation_unchanged_rec_no_false_fraud": {"verdict": r_no_fp.verdict, "refusal_code": r_no_fp.refusal_code},
            "d20_dec2_policy_only_tea_admit": {"verdict": r_tea_ok.verdict},
            "d20_dec2_policy_only_tea_badseq_refused": {"verdict": r_tea_badseq.verdict, "refusal_code": r_tea_badseq.refusal_code},
            "d20_fix15_gatekeeper_skip_catchup_seq2_to_4": {"ticket_verdict": r_gk_skip.verdict, "ticket_refusal": r_gk_skip.refusal_code, "zero_writes_on_refusal": True, "cp4_skip_admit": r_cp4_skip.verdict},
            "real_mined_nc28_4step_p2wsh_tier2_spv_page": {"verdict": r_spv_ok.verdict, "outcome": r_spv_ok.outcome},
            "d19_dec9a_live_cold_rotation_spv_post_policy": {"verdict": r_spv_ok.verdict, "stale_pre_rot_refusal": r_spv_stale_pol.refusal_code, "bad_reg_refusal": r_spv_bad_reg.refusal_code},
            "real_mined_nc28_2page_p2wsh_tier2_pagination": {"page1": r_spv_p1.verdict, "page2": r_spv_p2.verdict},
            "tier2_module_core_only_gating": {"verdict": r_spv_core.verdict, "refusal_code": r_spv_core.refusal_code},
            "d17_b15_p2wsh_branch_either_of_2_cold_recovery": {"verdict": "ADMIT", "owner_policy_kind": "branch", "template": "either_of_2"},
        },
    }


def _parse_sshsig_armored(armored: str) -> tuple[str, str]:
    """Parse stock OpenSSH `ssh-keygen -Y sign` armored SSHSIG blob -> (ed25519_pubkey_hex, raw_64b_sig_hex)."""
    import base64

    lines = [ln.strip() for ln in armored.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
    blob = base64.b64decode("".join(lines))
    assert blob[:6] == b"SSHSIG", "Invalid SSHSIG magic"
    off = 10  # skip 6B magic + 4B version (1)

    def _read_str(buf: bytes, pos: int) -> tuple[bytes, int]:
        ln = struct.unpack(">I", buf[pos : pos + 4])[0]
        return buf[pos + 4 : pos + 4 + ln], pos + 4 + ln

    pk_blob, off = _read_str(blob, off)
    _ns, off = _read_str(blob, off)
    _res, off = _read_str(blob, off)
    _halg, off = _read_str(blob, off)
    sig_blob, off = _read_str(blob, off)

    pk_type, p_off = _read_str(pk_blob, 0)
    assert pk_type == b"ssh-ed25519"
    pk_raw, _ = _read_str(pk_blob, p_off)
    assert len(pk_raw) == 32

    sig_type, s_off = _read_str(sig_blob, 0)
    assert sig_type == b"ssh-ed25519"
    sig_raw, _ = _read_str(sig_blob, s_off)
    assert len(sig_raw) == 64
    return pk_raw.hex(), sig_raw.hex()


def run_trace_08(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 08 (v1.0.0-draft.17): Live nc28.0 verification of all draft.17 protocol upgrades
    (cleanly separating live nc28.0 cold-observed verdicts from offline_supplementary_checks per L4-26):
    (1) BIP-68 CSV delay_blocks=65535 (03ffff00) create+cancel under -acceptnonstdtxn=0 AND real
        delay_blocks=128 (028000) spend failing at h+127 (non-BIP68-final) and passing at h+128;
    (2) Full 0x14 role='cred' lifecycle (transitive checkpoint_state_id -> subject expiry/re-reg
        survival -> LOG_ENTRY_REVOKED -> reinstatement -> honest RBF reorg via invalidateblock
        without LOG_COMPROMISED -> Modes 2/3/4 fraud incl. absent-slot & queued rotation window
        -> REAL on-chain 0x0B break inside OP_NAME_UPDATE verified cold -> CRED_ISSUER_CLOSED [L4-24]);
    (3) Sparse masked sets D=16/20/34 (seallink-set-head/1 + live mempool seal spend +
        operator_min_depth=6 + SL-IDEN-003 dormant {"p": H} collision);
    (4) Real `ssh-keygen -Y sign -n seallink-v1` + webauthn-fido2 (UP/UV, DER->low-S, UP=0 refuse,
        module gating, purpose="auth-challenge") + grant.not_after_unix expiry via rebracket_tip
        with mailbox_bindings;
    (5) Offline supplementary checks (seq=1005 iterative 0x14 walk, Tier-2 SPV height=0 without
        trusted_checkpoint, parentBlock.IsAuxpow(), unregistered nmc:main).
    """
    f_all = cl.split_funding(20, each_sat=3_000_000)
    fi = 0

    # --- 8.1 BIP-68 CSV 65535 (03ffff00) create + disposer cancel AND 128 (028000) h+127 fail / h+128 pass ---
    disp_k, chal_k, guard_k = kp("t8-csv-disp"), kp("t8-csv-chal"), kp("t8-csv-guard")
    pol_65535 = {
        "delay_blocks": 65535,
        "keys": {"challenger": chal_k["comp"], "disposer": disp_k["comp"], "guardian": guard_k["comp"]},
        "kind": "branch",
        "template": "guardian_slot_pending",
    }
    spk_65535, ws_65535 = sl.compile_script_policy(pol_65535)
    assert "03ffff00" in ws_65535.hex(), "CSV 65535 witnessScript must encode 03ffff00"
    tx_65535_fund, raw_65535_fund = build_signed_tx(
        [f_all[fi]],
        [(SEAL_SAT, spk_65535), (f_all[fi]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(raw_65535_fund)
    cl.mine(1)
    # Disposer immediate cancel branch (OP_IF -> disposer CHECKSIG) under -acceptnonstdtxn=0!
    tx_65535_cancel, raw_65535_cancel = build_signed_tx(
        [{"txid": tx_65535_fund, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wsh_single_key_branch", "witness_script": ws_65535, "signer": disp_k, "selectors": [b"\x01"]}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(raw_65535_cancel)
    cl.mine(1)

    pol_128 = {
        "delay_blocks": 128,
        "keys": {"challenger": chal_k["comp"], "disposer": disp_k["comp"], "guardian": guard_k["comp"]},
        "kind": "branch",
        "template": "guardian_slot_pending",
    }
    spk_128, ws_128 = sl.compile_script_policy(pol_128)
    assert "028000" in ws_128.hex(), "CSV 128 witnessScript must encode 028000"
    tx_128_fund, raw_128_fund = build_signed_tx(
        [f_all[fi]],
        [(SEAL_SAT, spk_128), (f_all[fi]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(raw_128_fund)
    cl.mine(1)
    # Advance to h_fund + 127 (127 confirmations: 1 initial + 126 more) -> CSV spend MUST fail non-BIP68-final!
    cl.mine(126)
    tx_128_spend, raw_128_spend = build_signed_tx(
        [{"txid": tx_128_fund, "vout": 0, "value_sat": SEAL_SAT, "sequence": 128, "kind": "p2wsh_single_key_branch", "witness_script": ws_128, "signer": guard_k, "selectors": [b"", b""]}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=2,
    )
    csv_127_rejected = False
    try:
        cl.rpc(0, "sendrawtransaction", raw_128_spend)
    except RuntimeError as exc:
        assert "non-BIP68-final" in str(exc) or "mandatory-script-verify-flag-failed" in str(exc), f"Unexpected CSV 127 error: {exc}"
        csv_127_rejected = True
    assert csv_127_rejected, "CSV 128 spend MUST be rejected at h + 127"
    # Mine 1 more block (h_fund + 128) -> exact same tx MUST succeed!
    cl.mine(1)
    cl.broadcast_and_wait_peer(raw_128_spend)
    cl.mine(1)

    # --- 8.2 Full 0x14 role='cred' lifecycle (B-05, Q7f, H-02 RBF, B-06 absent-slot, H-03 rotation, live 0x0B L4-24) ---
    univ_own, univ_c1, univ_c2, univ_c3, univ_seal = (
        kp("t8-univ-own"), kp("t8-univ-c1"), kp("t8-univ-c2"), kp("t8-univ-c3"), kp("t8-univ-seal")
    )
    brk_subj = kp("t8-brk-subj")
    stu_own, stu_new_own = kp("t8-stu-own"), kp("t8-stu-new-own")
    univ_pol = {"kind": "key", "pk": univ_own["comp"]}
    univ_seal_pol = {"kind": "key", "pk": univ_seal["comp"]}
    stu_pol = {"kind": "key", "pk": stu_own["comp"]}
    stu_new_pol = {"kind": "key", "pk": stu_new_own["comp"]}

    names_c = cl.register_names_batch([
        {"name": "id/t8-univ", "owner_policy": univ_pol, "owner_kp": univ_own, "value_obj": {"link": {"cred": univ_c1["xonly"]}}, "rand_label": "t8-univ"},
        {"name": "id/t8-student", "owner_policy": stu_pol, "owner_kp": stu_own, "value_obj": {}, "rand_label": "t8-stu1"},
    ])
    univ_rec, stu_rec = names_c["id/t8-univ"], names_c["id/t8-student"]
    univ_pin = {"name": "id/t8-univ", "owner_policy": univ_pol, "registration": univ_rec["registration"]}
    univ_role_pin1 = {**univ_pin, "role_policy": {"m": 1, "pks": [univ_c1["xonly"]]}}
    stu_pin = {"name": "id/t8-student", "owner_policy": stu_pol, "registration": stu_rec["registration"]}

    cgen_tx, cgen_raw = build_signed_tx(
        [f_all[fi]],
        [(SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(cgen_raw)
    cl.mine(1)
    cgen_op = {"txid": cgen_tx, "vout": 0}
    cred_log_id = sl.compute_log_id("regtest", cl.genesis_hash, "cred", "id/t8-univ", univ_rec["registration"], cgen_op)

    tip_h_c = cl.rpc(1, "getblockcount")
    tip_t = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    dip_p = {
        "claims": {"degree": "BSc Computer Science"},
        "credential_kind": "education/diploma",
        "genesis": cl.genesis_hash,
        "issued_at": tip_t,
        "issuer": univ_role_pin1,
        "lifecycle": "log_tracked",
        "log_id": cred_log_id,
        "network": "regtest",
        "not_before_height": tip_h_c - 1,
        "subject": {"mode": "name", "name_pin": stu_pin},
        "type": "seallink-credential/1",
    }
    dip_env = sl.sign_envelope(dip_p, [univ_c1["sk"]])
    dip_id = sl.object_id(dip_p)
    dip_dkey = f"cred:{dip_id}|*"

    # cp1 (seq=1) anchors dip_env
    ce1 = sl.log_entry_digest(0x01, sl.content_addr(dip_env))
    cb1_root, cb1_pfs = sl.build_log_batch_root([ce1])
    cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": cb1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "next_log_policy": univ_seal_pol, "next_log_vout": 1, "prev_log_outpoint": cgen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [univ_c1["sk"]])
    cp1_ca, cp1_oid = sl.content_addr(cp1), sl.checkpoint_state_id(cp1["payload"])
    cp1_tx, cp1_raw = build_signed_tx(
        [{"txid": cgen_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}, f_all[fi]],
        [(0, op_return_spk(0x14, cp1_ca)), (SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(cp1_raw)
    cl.mine(1)

    # Keep id/t8-univ renewed while letting id/t8-student expire (>30 blocks on regtest) and re-register to stu_new_own!
    cl.mine(15)
    cl.update_name_p2wpkh(univ_rec, "id/t8-univ", univ_own, {"link": {"cred": univ_c1["xonly"]}})
    cl.mine(15)
    # Renew id/t8-univ BEFORE register_names_batch (which mines 14 blocks!) so id/t8-univ never expires while id/t8-student (>30 blocks old) is expired!
    cl.update_name_p2wpkh(univ_rec, "id/t8-univ", univ_own, {"link": {"cred": univ_c1["xonly"]}})
    # Re-register id/t8-student under a completely different owner_policy (B-05: historical log_tracked MUST STILL ADMIT!)
    cl.register_names_batch([
        {"name": "id/t8-student", "owner_policy": stu_new_pol, "owner_kp": stu_new_own, "value_obj": {}, "rand_label": "t8-stu2"},
    ])
    cl.update_name_p2wpkh(univ_rec, "id/t8-univ", univ_own, {"link": {"cred": univ_c1["xonly"]}})

    v_core = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])
    j_cred = sv.FencedJournal(sl.sha256(b"t8-cred-j").hex())
    ch_b05 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_env, cp1], extra_txids=[cp1_tx]))
    r_b05_admit = v_core.verify_credential(
        dip_env, None, ch_b05, journal=j_cred, expected_log_id=cred_log_id,
        log_ctx={"batch_proof": cb1_pfs[ce1], "checkpoint": cp1, "checkpoint_txid": cp1_tx, "head_checkpoint": cp1, "head_checkpoint_txid": cp1_tx, "smt_proof": sl.smt_prove({}, dip_dkey)},
    )
    assert r_b05_admit.verdict == "ADMIT", f"Trace 08 B-05 log_tracked after subject expiry/rereg expected ADMIT, got {r_b05_admit}"

    # cp2 (seq=2): revoke dip_dkey -> non-closing LOG_ENTRY_REVOKED (Q7f)!
    rev1 = sl.sign_envelope({
        "denial_key": dip_dkey, "genesis": cl.genesis_hash, "issued_at": tip_t + 100,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "reason_code": "grade-audit", "role": "cred", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [univ_c1["sk"]])
    rev1_ca = sl.content_addr(rev1)
    ce2 = sl.log_entry_digest(0x02, rev1_ca)
    cb2_root, cb2_pfs = sl.build_log_batch_root([ce2])
    cl1 = [sl.ckpt_leaf(1, cp1_oid)]
    kv_c2 = {dip_dkey: rev1_ca}
    cp2 = sl.sign_envelope({
        "batch_count": 1, "batch_root": cb2_root, "checkpoints_root": sl.rfc9162_mth(cl1).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root(kv_c2),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "next_log_policy": univ_seal_pol, "next_log_vout": 1, "prev_checkpoint_id": cp1_oid,
        "prev_log_outpoint": {"txid": cp1_tx, "vout": 1}, "role": "cred", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [univ_c1["sk"]])
    cp2_ca, cp2_oid = sl.content_addr(cp2), sl.checkpoint_state_id(cp2["payload"])
    cp2_tx, cp2_raw = build_signed_tx(
        [{"txid": cp1_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}, f_all[fi]],
        [(0, op_return_spk(0x14, cp2_ca)), (SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(cp2_raw)
    cl.mine(1)

    ch_rev = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_env, cp1, cp2, rev1], extra_txids=[cp1_tx, cp2_tx]))
    r_q7f_rev = v_core.verify_credential(
        dip_env, None, ch_rev, journal=j_cred, allow_reinstatement=True, expected_log_id=cred_log_id,
        log_ctx={
            "batch_proof": cb1_pfs[ce1], "checkpoint": cp1, "checkpoint_txid": cp1_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(cl1, 0),
            "head_checkpoint": cp2, "head_checkpoint_txid": cp2_tx,
            "smt_proof": sl.smt_prove(kv_c2, dip_dkey), "state_record": rev1,
        },
    )
    assert (r_q7f_rev.verdict, r_q7f_rev.refusal_code) == ("REFUSE", "LOG_ENTRY_REVOKED"), f"Trace 08 Q7f expected LOG_ENTRY_REVOKED, got {r_q7f_rev}"
    # D26-FIX-15 (ReadOnlyJournalOverlay): REFUSE / LOG_ENTRY_REVOKED MUST NOT advance j_cred.log_heads; advance explicitly via verify_log_checkpoint(cp2)!
    assert j_cred.log_heads[cred_log_id]["max_seq"] == 1, f"Trace 08 D26-FIX-15 expected zero log-head advance on REFUSE, got {j_cred.log_heads[cred_log_id]}"
    r_cp2_adv = v_core.verify_log_checkpoint(cp2, cp2_tx, ch_rev, journal=j_cred)
    assert r_cp2_adv.verdict == "ADMIT" and j_cred.log_heads[cred_log_id]["max_seq"] == 2, f"Trace 08 cp2 advance failed: {r_cp2_adv}"

    # cp3 (seq=3): reinstate dip_dkey (state_seq=2) -> ADMIT again!
    reinst2 = sl.sign_envelope({
        "denial_key": dip_dkey, "genesis": cl.genesis_hash, "issued_at": tip_t + 200,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "prev_record_id": sl.object_id(rev1["payload"]), "reason_code": "audit-cleared",
        "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [univ_c1["sk"]])
    reinst2_ca = sl.content_addr(reinst2)
    ce3 = sl.log_entry_digest(0x03, reinst2_ca)
    cb3_root, cb3_pfs = sl.build_log_batch_root([ce3])
    cl2 = cl1 + [sl.ckpt_leaf(2, cp2_oid)]
    kv_c3 = {dip_dkey: reinst2_ca}
    cp3_p = {
        "batch_count": 1, "batch_root": cb3_root, "checkpoints_root": sl.rfc9162_mth(cl2).hex(),
        "cumulative_entries_count": 3, "denials_root": sl.smt_root(kv_c3),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "next_log_policy": univ_seal_pol, "next_log_vout": 1, "prev_checkpoint_id": cp2_oid,
        "prev_log_outpoint": {"txid": cp2_tx, "vout": 1}, "role": "cred", "seq": 3, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp3 = sl.sign_envelope(cp3_p, [univ_c1["sk"]])
    cp3_ca, cp3_oid = sl.content_addr(cp3), sl.checkpoint_state_id(cp3["payload"])
    cp3_tx, cp3_raw = build_signed_tx(
        [{"txid": cp2_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}, f_all[fi]],
        [(0, op_return_spk(0x14, cp3_ca)), (SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(cp3_raw)
    blk_cp3 = cl.mine(1)[0]

    ch_reinst = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_env, cp1, cp2, cp3, reinst2], extra_txids=[cp1_tx, cp2_tx, cp3_tx]))
    r_reinst = v_core.verify_credential(
        dip_env, None, ch_reinst, journal=j_cred, allow_reinstatement=True, expected_log_id=cred_log_id,
        log_ctx={
            "batch_proof": cb1_pfs[ce1], "checkpoint": cp1, "checkpoint_txid": cp1_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(cl2, 0),
            "head_checkpoint": cp3, "head_checkpoint_txid": cp3_tx,
            "smt_proof": sl.smt_prove(kv_c3, dip_dkey), "state_record": reinst2,
        },
    )
    assert r_reinst.verdict == "ADMIT", f"Trace 08 reinstatement expected ADMIT, got {r_reinst}"

    # H-02 + D19-FIX-02: Honest RBF reorg via invalidateblock at non-(2^k+1) seq=3 -> same checkpoint_state_id mined in a different tx
    # MUST update journal physical anchor WITHOUT false LOG_COMPROMISED AND MUST preserve authenticated checkpoints_peaks[] & cumulative_entries_count!
    peaks_before_rbf = list(j_cred.log_heads[cred_log_id]["checkpoints_peaks"])
    cum_before_rbf = int(j_cred.log_heads[cred_log_id]["cumulative_entries_count"])
    assert len(peaks_before_rbf) >= 1
    cl.rpc(0, "invalidateblock", blk_cp3)
    cl.rpc(1, "invalidateblock", blk_cp3)
    cp3_rbf_tx, cp3_rbf_raw = build_signed_tx(
        [{"txid": cp2_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}, f_all[fi]],
        [(0, op_return_spk(0x14, cp3_ca)), (SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - (FEE_SAT + 50_000), cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    assert cp3_rbf_tx != cp3_tx
    cl.broadcast_and_wait_peer(cp3_rbf_raw)
    cl.mine(2)
    ch_rbf = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[cp3], extra_txids=[cp3_rbf_tx]))
    r_rbf_ok = v_core.verify_log_checkpoint(cp3, cp3_rbf_tx, ch_rbf, journal=j_cred)
    assert r_rbf_ok.verdict == "ADMIT", f"Trace 08 H-02 honest RBF reorg must NOT self-kill log, got {r_rbf_ok}"
    assert j_cred.log_heads[cred_log_id]["checkpoint_txid"] == cp3_rbf_tx
    assert j_cred.log_heads[cred_log_id]["checkpoints_peaks"] == peaks_before_rbf, (
        f"Trace 08 D19-FIX-02 honest same-seq RBF dropped checkpoints_peaks: {j_cred.log_heads[cred_log_id]['checkpoints_peaks']} vs {peaks_before_rbf}"
    )
    assert int(j_cred.log_heads[cred_log_id]["cumulative_entries_count"]) == cum_before_rbf, (
        f"Trace 08 D19-FIX-02 honest same-seq RBF dropped cumulative_entries_count: {j_cred.log_heads[cred_log_id]['cumulative_entries_count']} vs {cum_before_rbf}"
    )

    # H-03: Rotate id/t8-univ link.cred K1->K2 with queued K1-signed record anchored in cp4 -> Mode 3d MUST NOT falsely convict!
    rev_q_key = f"cred:{sl.sha256(b't8-queued-cred').hex()}|*"
    rev_q = sl.sign_envelope({
        "denial_key": rev_q_key, "genesis": cl.genesis_hash, "issued_at": tip_t + 250,
        "issuer": univ_role_pin1, "log_id": cred_log_id, "network": "regtest",
        "reason_code": "queued-before-rot", "role": "cred", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [univ_c1["sk"]])
    rev_q_ca = sl.content_addr(rev_q)
    cl.update_name_p2wpkh(univ_rec, "id/t8-univ", univ_own, {"link": {"cred": univ_c2["xonly"]}})
    univ_role_pin2 = {**univ_pin, "role_policy": {"m": 1, "pks": [univ_c2["xonly"]]}}
    ce4 = sl.log_entry_digest(0x02, rev_q_ca)
    cb4_root, _cb4_pfs = sl.build_log_batch_root([ce4])
    cl3 = cl2 + [sl.ckpt_leaf(3, cp3_oid)]
    kv_c4 = {**kv_c3, rev_q_key: rev_q_ca}
    cp4 = sl.sign_envelope({
        "batch_count": 1, "batch_root": cb4_root, "checkpoints_root": sl.rfc9162_mth(cl3).hex(),
        "cumulative_entries_count": 4, "denials_root": sl.smt_root(kv_c4),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "issuer": univ_role_pin2, "log_id": cred_log_id, "network": "regtest",
        "next_log_policy": univ_seal_pol, "next_log_vout": 1, "prev_checkpoint_id": cp3_oid,
        "prev_log_outpoint": {"txid": cp3_rbf_tx, "vout": 1}, "role": "cred", "seq": 4, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, [univ_c2["sk"]])
    cp4_ca, cp4_oid = sl.content_addr(cp4), sl.checkpoint_state_id(cp4["payload"])
    cp4_tx, cp4_raw = build_signed_tx(
        [{"txid": cp3_rbf_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}, f_all[fi]],
        [(0, op_return_spk(0x14, cp4_ca)), (SEAL_SAT, univ_seal["p2wpkh_spk"]), (f_all[fi]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(cp4_raw)
    cl.mine(1)
    h_cp4 = cl.rpc(1, "getblockcount")
    ch_rot = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[cp3, cp4, rev_q], extra_txids=[cp3_rbf_tx, cp4_tx]))
    fraud_q_rot = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(cl3, 2),
        "cp_a": cp3, "cp_a_txid": cp3_rbf_tx, "cp_b": cp4, "cp_b_txid": cp4_tx,
        "fraud_mode": "illegal_reversion", "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "log_id": cred_log_id, "network": "regtest", "rec_b": rev_q, "role": "cred",
        "smt_proof_a": sl.smt_prove(kv_c3, rev_q_key),
        "smt_proof_b": sl.smt_prove(kv_c4, rev_q_key),
        "type": "seallink-log-fraud/1",
    }
    r_h03_nofraud = v_core.verify_log_fraud(fraud_q_rot, ch_rot)
    assert (r_h03_nofraud.verdict, r_h03_nofraud.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), (
        f"Trace 08 H-03 queued record across K1->K2 rotation must NOT trigger fraud, got {r_h03_nofraud}"
    )

    # B-06: Mode 3 absent-slot illegal_reversion (forged rec_b with state_seq=2 on previously absent slot) -> ADMIT + LOG_COMPROMISED!
    bad_key = f"cred:{sl.sha256(b't8-absent-fraud').hex()}|*"
    bad_rec = sl.sign_envelope({
        "denial_key": bad_key, "genesis": cl.genesis_hash, "issued_at": tip_t + 300,
        "issuer": univ_role_pin2, "log_id": cred_log_id, "network": "regtest",
        "prev_record_id": sl.sha256(b"fake-prev").hex(), "reason_code": "forged-absent",
        "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [univ_c2["sk"]])
    bad_rec_ca = sl.content_addr(bad_rec)
    cl4 = cl3 + [sl.ckpt_leaf(4, cp4_oid)]
    kv_c5 = {**kv_c4, bad_key: bad_rec_ca}
    cp5_bad = sl.sign_envelope({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(cl4).hex(),
        "cumulative_entries_count": 4, "denials_root": sl.smt_root(kv_c5),
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "issuer": univ_role_pin2, "log_id": cred_log_id, "network": "regtest",
        "prev_checkpoint_id": cp4_oid, "prev_log_outpoint": {"txid": cp4_tx, "vout": 1},
        "role": "cred", "seq": 5, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [univ_c2["sk"]])
    cp5_bad_ca = sl.content_addr(cp5_bad)
    cp5_bad_tx, cp5_bad_raw = build_signed_tx(
        [{"txid": cp4_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": univ_seal}],
        [(0, op_return_spk(0x14, cp5_bad_ca))],
    )
    cl.broadcast_and_wait_peer(cp5_bad_raw)
    cl.mine(1)
    ch_fraud = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_env, cp1, cp4, cp5_bad, bad_rec], extra_txids=[cp1_tx, cp4_tx, cp5_bad_tx]))
    fraud_absent = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(cl4, 3),
        "cp_a": cp4, "cp_a_txid": cp4_tx, "cp_b": cp5_bad, "cp_b_txid": cp5_bad_tx,
        "fraud_mode": "illegal_reversion", "genesis": cl.genesis_hash, "genesis_seal_outpoint": cgen_op,
        "log_id": cred_log_id, "network": "regtest", "rec_b": bad_rec, "role": "cred",
        "smt_proof_a": sl.smt_prove(kv_c4, bad_key),
        "smt_proof_b": sl.smt_prove(kv_c5, bad_key),
        "type": "seallink-log-fraud/1",
    }
    r_b06_fraud = v_core.verify_log_fraud(fraud_absent, ch_fraud, journal=j_cred)
    assert r_b06_fraud.verdict == "ADMIT" and r_b06_fraud.refusal_code is None, (
        f"Trace 08 B-06 absent-slot fraud proof expected ADMIT (closing log), got {r_b06_fraud}"
    )
    r_b06_post = v_core.verify_credential(
        dip_env, None, ch_fraud, journal=j_cred, allow_reinstatement=True, expected_log_id=cred_log_id,
        log_ctx={
            "batch_proof": cb1_pfs[ce1], "checkpoint": cp1, "checkpoint_txid": cp1_tx,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(cl4, 0),
            "head_checkpoint": cp5_bad, "head_checkpoint_txid": cp5_bad_tx,
            "smt_proof": sl.smt_prove(kv_c5, dip_dkey), "state_record": reinst2,
        },
    )
    assert (r_b06_post.verdict, r_b06_post.refusal_code) == ("REFUSE", "LOG_COMPROMISED"), (
        f"Trace 08 B-06 post-fraud credential expected LOG_COMPROMISED, got {r_b06_post}"
    )

    # L4-24: REAL on-chain 0x0B credential-compromise break inside OP_NAME_UPDATE (nVersion=0x7100, signing_digest)
    # on id/t8-univ rotating link.cred univ_c2 -> univ_c3, verified cold -> ADMIT before break, CRED_ISSUER_CLOSED after!
    h_pre_brk = cl.rpc(1, "getblockcount")
    t_pre_brk = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    dip_brk_p = {
        "claims": {"degree": "MSc Systems Security"},
        "credential_kind": "education/diploma",
        "genesis": cl.genesis_hash,
        "issued_at": t_pre_brk,
        "issuer": univ_role_pin2,
        "lifecycle": "eternal",
        "network": "regtest",
        "not_before_height": h_pre_brk - 1,
        "subject": {"key": brk_subj["xonly"], "mode": "key"},
        "type": "seallink-credential/1",
    }
    dip_brk = sl.sign_envelope(dip_brk_p, [univ_c2["sk"]])
    dip_brk_tx, dip_brk_raw = build_signed_tx(
        [f_all[fi]],
        [(0, op_return_spk(0x09, sl.content_addr(dip_brk))), (f_all[fi]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(dip_brk_raw)
    cl.mine(1)
    h_dip_brk = cl.rpc(1, "getblockcount")
    ch_pre_brk = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_brk], extra_txids=[dip_brk_tx]))
    r_brk_pre = v_core.verify_credential(dip_brk, dip_brk_tx, ch_pre_brk)
    assert r_brk_pre.verdict == "ADMIT", f"Trace 08 L4-24 pre-0x0B eternal credential expected ADMIT, got {r_brk_pre}"

    brk_p = {
        "compromised_policy": {"m": 1, "pks": [univ_c2["xonly"]]},
        "genesis": cl.genesis_hash,
        "h_c": h_dip_brk,
        "issuer": {"name": "id/t8-univ", "registration": univ_rec["registration"]},
        "name_input": {"txid": univ_rec["current_txid"], "vout": univ_rec["current_vout"]},
        "role": "cred",
        "type": "seallink-credential-break/1",
    }
    brk_op_spk = sl.encode_opreturn(0x0B, sl.signing_digest(brk_p).hex(), h_c=h_dip_brk)
    brk_tx, brk_raw = cl.update_name_p2wpkh(
        univ_rec,
        "id/t8-univ",
        univ_own,
        {"link": {"cred": univ_c3["xonly"]}},
        extra_outputs=[(0, brk_op_spk)],
    )
    assert len(brk_tx) == 64
    ch_brk = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[dip_brk], extra_txids=[dip_brk_tx]))
    r_brk_post = v_core.verify_credential(dip_brk, dip_brk_tx, ch_brk)
    assert (r_brk_post.verdict, r_brk_post.refusal_code) == ("REFUSE", "CRED_ISSUER_CLOSED"), (
        f"Trace 08 L4-24 live on-chain 0x0B expected CRED_ISSUER_CLOSED, got {r_brk_post}"
    )

    # D19-DEC-1C + D19-DEC-1D live verification:
    # (1) 0x0b(role="cred") MUST NOT kill the 0x14 checkpoint spine (cp4 still verifies statelessly as historical checkpoint)!
    ch_cp4_post_cred_brk = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[cp4], extra_txids=[cp4_tx]))
    r_1c_spine_ok = v_core.verify_log_checkpoint(cp4, cp4_tx, ch_cp4_post_cred_brk, is_head=False)
    assert r_1c_spine_ok.verdict == "ADMIT", f"Trace 08 D19-DEC-1C 0x0b(role='cred') must NOT kill 0x14 spine, got {r_1c_spine_ok}"
    # (2) REAL on-chain 0x0b(role="log_seal", log_id=cred_log_id, h_c=h_cp4) inside OP_NAME_UPDATE freezes the log at h_cp4:
    #     cp4 (>= h_cp4) MUST refuse CRED_ISSUER_CLOSED, while cp3_rbf (< h_cp4) ADMITS as frozen EOL head (is_head=True)!
    brk_ls_p = {
        "genesis": cl.genesis_hash,
        "h_c": h_cp4,
        "issuer": {"name": "id/t8-univ", "registration": univ_rec["registration"]},
        "log_id": cred_log_id,
        "name_input": {"txid": univ_rec["current_txid"], "vout": univ_rec["current_vout"]},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    brk_ls_spk = sl.encode_opreturn(0x0B, sl.signing_digest(brk_ls_p).hex(), h_c=h_cp4)
    brk_ls_tx, _ = cl.update_name_p2wpkh(
        univ_rec,
        "id/t8-univ",
        univ_own,
        {"link": {"cred": univ_c3["xonly"]}},
        extra_outputs=[(0, brk_ls_spk)],
    )
    ch_ls_freeze = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[cp3, cp4], extra_txids=[cp3_rbf_tx, cp4_tx]))
    r_1d_cp4_closed = v_core.verify_log_checkpoint(cp4, cp4_tx, ch_ls_freeze, is_head=False)
    assert (r_1d_cp4_closed.verdict, r_1d_cp4_closed.refusal_code) == ("REFUSE", "CRED_ISSUER_CLOSED"), (
        f"Trace 08 D19-DEC-1D cp4 at h_cp4 >= h_c expected CRED_ISSUER_CLOSED, got {r_1d_cp4_closed}"
    )
    r_1d_cp3_frozen_head = v_core.verify_log_checkpoint(cp3, cp3_rbf_tx, ch_ls_freeze, is_head=True)
    assert r_1d_cp3_frozen_head.verdict == "ADMIT", (
        f"Trace 08 D19-DEC-1D cp3_rbf at < h_c expected ADMIT as frozen EOL head, got {r_1d_cp3_frozen_head}"
    )

    # B-08 (offline supplementary check): Iterative _verify_0x14_utxo_chain at seq=1005 (proving zero RecursionError!)
    chain_1005_txs: dict[str, Any] = {}
    blocks_1005: dict[str, int] = {}
    fund_tx_1005 = sl.sha256(b"t8-iter-fund").hex()
    bh_fund_1005 = sl.sha256(b"t8-iter-blk-1").hex()
    blocks_1005[bh_fund_1005] = 1
    chain_1005_txs[fund_tx_1005] = {
        "block_hash": bh_fund_1005, "confirmed_height": 1, "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": univ_seal["p2wpkh_spk"].hex()}},
    }
    prev_tx_1005 = sl.sha256(b"t8-iter-gen").hex()
    prev_op_1005 = {"txid": prev_tx_1005, "vout": 0}
    bh_gen_1005 = sl.sha256(b"t8-iter-blk-2").hex()
    blocks_1005[bh_gen_1005] = 2
    chain_1005_txs[prev_tx_1005] = {
        "block_hash": bh_gen_1005, "confirmed_height": 2,
        "inputs": [sv.make_segwit_input(fund_tx_1005, 0, witness_extra=[univ_seal["comp"]])],
        "outputs": {"0": {"script_pubkey_hex": univ_seal["p2wpkh_spk"].hex()}},
    }
    for s_i in range(1, 1005):
        cur_tx = sl.sha256(f"t8-iter-{s_i}".encode()).hex()
        cur_bh = sl.sha256(f"t8-iter-blk-{2 + s_i}".encode()).hex()
        blocks_1005[cur_bh] = 2 + s_i
        opr_hex = op_return_spk(0x14, sl.sha256(f"ca-{s_i}".encode()).hex()).hex()
        chain_1005_txs[cur_tx] = {
            "block_hash": cur_bh,
            "confirmed_height": 2 + s_i,
            "inputs": [sv.make_segwit_input(prev_op_1005["txid"], prev_op_1005["vout"], witness_extra=[univ_seal["comp"]])],
            "opreturn_hex": opr_hex,
            "outputs": {
                "0": {"script_pubkey_hex": opr_hex, "value_sat": 0},
                "1": {"script_pubkey_hex": univ_seal["p2wpkh_spk"].hex(), "value_sat": 10000},
            },
        }
        prev_op_1005 = {"txid": cur_tx, "vout": 1}
    tip_1005 = sl.sha256(b"tip1005").hex()
    blocks_1005[tip_1005] = 2000
    ch_1005 = sv.ChainView({"network": "regtest", "genesis": cl.genesis_hash, "tip_height": 2000, "tip_hash": tip_1005, "now": tip_t + 1000, "txs": chain_1005_txs, "blocks": blocks_1005, "names": {}})
    assert v_core._verify_0x14_utxo_chain(1005, prev_op_1005, sl.sha256(b"ca-1004").hex(), {"txid": prev_tx_1005, "vout": 0}, ch_1005) is True

    # --- 8.3 Sparse masked sets D=16/20/34 + mempool seal spend + operator_min_depth=6 + SL-IDEN-003 dormant {"p": H} ---
    org_own, org_gr, org_dormant = kp("t8-org-own"), kp("t8-org-gr"), kp("t8-org-dormant")
    org_auth_k, org_auth_s, org_mem_s, org_cert_s = kp("t8-org-authk"), kp("t8-org-auths"), kp("t8-org-mems"), kp("t8-org-certs")
    org_pol = {"kind": "key", "pk": org_own["comp"]}
    dormant_pin_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": [org_dormant["xonly"]]})).hex()

    # Register id/t8-org and id/t8-na-host FIRST so org_rec["registration"] is live for cert_stmt,
    # org_man binds id/t8-na-host as mail provider (for 8.4 H-04), AND s3_tx is minted AFTER registration
    # so s3_tx genuinely starts at depth < 6 for H-05 operator_min_depth=6 verification!
    na_exec_own, na_exec_rcpt, na_rec_k, na_seal_k = kp("t8-na-eown"), kp("t8-na-ercpt"), kp("t8-na-rec"), kp("t8-na-seal")
    na_exec_pol = {"kind": "key", "pk": na_exec_own["comp"]}
    na_man = {
        "network": "regtest", "owner": "id/t8-na-host", "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://t8-na.regtest.invalid/seallink", "receipt_key": na_exec_rcpt["xonly"], "service_type": "mail", "tls_spki_sha256": sl.sha256(b"t8-na-tls").hex()},
        "type": "seallink-manifest/1",
    }
    na_man_ca = sl.content_addr(na_man)
    names_org_na = cl.register_names_batch([
        {"name": "id/t8-org", "owner_policy": org_pol, "owner_kp": org_own, "value_obj": {"link": {"grant": org_gr["xonly"], "notary": {"p": dormant_pin_h}}}, "rand_label": "t8-org"},
        {"name": "id/t8-na-host", "owner_policy": na_exec_pol, "owner_kp": na_exec_own, "value_obj": {"m": {"h": na_man_ca, "s": 1}}, "rand_label": "t8-na-host"},
    ])
    org_rec = names_org_na["id/t8-org"]
    na_host_rec = names_org_na["id/t8-na-host"]

    s3_tx, s3_raw = build_signed_tx(
        [f_all[fi]],
        [
            (SEAL_SAT, org_auth_s["p2wpkh_spk"]),
            (SEAL_SAT, org_cert_s["p2wpkh_spk"]),
            (SEAL_SAT, org_mem_s["p2wpkh_spk"]),
            (f_all[fi]["value_sat"] - 3 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi += 1
    cl.broadcast_and_wait_peer(s3_raw)
    cl.mine(1)

    auth_ent_ok = {
        "key": org_auth_k["xonly"], "label": "org-auth-1", "network": "regtest", "owner": "id/t8-org",
        "salt": sl.sha256(b"t8-a-salt1").hex(),
        "seal": {"script_policy": {"kind": "key", "pk": org_auth_s["comp"]}, "txid": s3_tx, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    auth_ent_dormant = {
        "key": org_dormant["xonly"], "label": "org-auth-dormant", "network": "regtest", "owner": "id/t8-org",
        "salt": sl.sha256(b"t8-a-salt2").hex(),
        "seal": {"script_policy": {"kind": "key", "pk": org_auth_s["comp"]}, "txid": s3_tx, "vout": 0},
        "type": "seallink-auth-entry/1",
    }
    a_root, a_pfs = sl.build_salted_set_merkle([auth_ent_ok, auth_ent_dormant], depth=16, mask_seed=sl.sha256(b"t8-ms-16"))
    a_head = {"merkle_root": a_root, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "auth", "type": "seallink-set-head/1"}
    a_pf_ok = {"entry": auth_ent_ok, "head": a_head, "proof": a_pfs[sl.signing_digest(auth_ent_ok).hex()]}
    a_pf_dorm = {"entry": auth_ent_dormant, "head": a_head, "proof": a_pfs[sl.signing_digest(auth_ent_dormant).hex()]}

    mem_ent = {
        "name": stu_pin["name"], "network": "regtest", "owner": "id/t8-org",
        "owner_policy": stu_pin["owner_policy"], "registration": stu_pin["registration"],
        "roles": ["engineer"], "salt": sl.sha256(b"t8-m-salt").hex(),
        "seal": {"script_policy": {"kind": "key", "pk": org_mem_s["comp"]}, "txid": s3_tx, "vout": 2},
        "type": "seallink-member-entry/1",
    }
    m_root, m_pfs = sl.build_salted_set_merkle([mem_ent], depth=34, mask_seed=sl.sha256(b"t8-ms-34"))
    m_head = {"merkle_root": m_root, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
    m_pf = {"entry": mem_ent, "head": m_head, "proof": m_pfs[sl.signing_digest(mem_ent).hex()]}

    # D=20 sets.certs (unified seallink-set-head/1 with live org_rec["registration"])
    cert_now = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"])
    cert_stmt = sl.sign_envelope({
        "genesis": cl.genesis_hash,
        "issuer": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_rec["registration"]},
        "network": "regtest", "not_after": cert_now + 86400, "not_before": cert_now - 60,
        "seal": {"script_policy": {"kind": "key", "pk": org_cert_s["comp"]}, "txid": s3_tx, "vout": 1},
        "seq": 1, "statement_kind": "transport-binding",
        "subject": {"endpoint": "ssh://t8.regtest.invalid:22", "key_alg": "ed25519", "key_hex": sl.ed25519_pubkey(sl.sha256(b"t8-host-ssh")), "transport": "ssh"},
        "type": "seallink-statement/1",
    }, [org_gr["sk"]])
    cert_ent = {
        "network": "regtest", "owner": "id/t8-org", "salt": sl.sha256(b"t8-c-salt").hex(),
        "seq": 1, "statement_content_addr": sl.content_addr(cert_stmt),
        "statement_id": sl.object_id(cert_stmt["payload"]), "statement_kind": "transport-binding",
        "type": "seallink-cert-entry/1",
    }
    c20_root, c20_pfs = sl.build_salted_set_merkle([cert_ent], depth=20, mask_seed=sl.sha256(b"t8-ms-20"))
    c20_head = {"merkle_root": c20_root, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "certs", "type": "seallink-set-head/1"}
    c20_pf = {"entry": cert_ent, "head": c20_head, "proof": c20_pfs[sl.signing_digest(cert_ent).hex()]}
    assert len(c20_pf["proof"]["steps"]) == 20 and len(a_pf_ok["proof"]["steps"]) == 16 and len(m_pf["proof"]["steps"]) == 34

    org_man = {
        "network": "regtest", "owner": "id/t8-org",
        "providers": [{
            "label": "inbox",
            "provider": {"name": "id/t8-na-host", "owner_policy": na_exec_pol, "registration": na_host_rec["registration"]},
            "service_type": "mail",
        }],
        "seq": 1,
        "sets": {
            "auth": {"seq": 1, "sha256": sl.content_addr(a_head)},
            "certs": {"seq": 1, "sha256": sl.content_addr(c20_head)},
            "members": {"seq": 1, "sha256": sl.content_addr(m_head)},
        },
        "type": "seallink-manifest/1",
    }
    org_man_ca = sl.content_addr(org_man)
    cl.update_name_p2wpkh(org_rec, "id/t8-org", org_own, {"link": {"grant": org_gr["xonly"], "notary": {"p": dormant_pin_h}}, "m": {"h": org_man_ca, "s": 1}})

    # H-05: operator_min_depth = 6 refuses SEAL_UNAVAILABLE at depth=2 (< 6), then ADMIT after mining 4 more blocks (depth=6)!
    v_d6 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=6, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])
    ch_d2 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[m_pf, a_pf_ok], manifests={org_man_ca: org_man}))
    r_d6_unconf = v_d6.verify_set_entry(m_pf, "members", "id/t8-org", ch_d2, owner_manifest=org_man)
    assert (r_d6_unconf.verdict, r_d6_unconf.refusal_code) == ("REFUSE", "SEAL_UNAVAILABLE"), f"Trace 08 H-05 depth<6 expected SEAL_UNAVAILABLE, got {r_d6_unconf}"

    cl.mine(4)
    ch_d6 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[m_pf, a_pf_ok, a_pf_dorm, c20_pf, cert_stmt], manifests={org_man_ca: org_man}))
    r_d6_ok = v_d6.verify_set_entry(m_pf, "members", "id/t8-org", ch_d6, owner_manifest=org_man)
    assert r_d6_ok.verdict == "ADMIT", f"Trace 08 H-05 depth>=6 expected ADMIT, got {r_d6_ok}"
    r_c20_ok = v_core.verify_cert_entry_proof(c20_pf, cert_stmt, ch_d6, owner_manifest=org_man)
    assert r_c20_ok.verdict == "ADMIT", f"Trace 08 D=20 CertEntryProof expected ADMIT, got {r_c20_ok}"

    # H-09: SL-IDEN-003 dormant {"p": H} collision MUST refuse NAME_VALUE_INVALID!
    r_h09_coll = v_core.verify_set_entry(a_pf_dorm, "auth", "id/t8-org", ch_d6, owner_manifest=org_man)
    assert (r_h09_coll.verdict, r_h09_coll.refusal_code) == ("REFUSE", "NAME_VALUE_INVALID"), f"Trace 08 H-09 dormant collision expected NAME_VALUE_INVALID, got {r_h09_coll}"

    # Live mempool spend of D=34 member seal -> SEAL_SPENT before mining!
    m_rev_tx, m_rev_raw = build_signed_tx(
        [{"txid": s3_tx, "vout": 2, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": org_mem_s}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(m_rev_raw)
    ch_m_mem = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[m_pf], manifests={org_man_ca: org_man}))
    r_m_mem = v_core.verify_set_entry(m_pf, "members", "id/t8-org", ch_m_mem, owner_manifest=org_man)
    assert (r_m_mem.verdict, r_m_mem.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 08 D=34 mempool seal spend expected SEAL_SPENT, got {r_m_mem}"
    cl.mine(1)

    # --- 8.4 Real `ssh-keygen -Y sign -n seallink-v1` + webauthn-fido2 (UP/UV, UP=0 refuse, module gating) + not_after_unix ---
    ssh_used_binary = False
    ssh_td = Path(tempfile.mkdtemp(prefix="seallink-t8-ssh-"))
    try:
        ssh_key_path = ssh_td / "id_ed25519"
        ssh_msg_path = ssh_td / "digest.bin"
        if shutil.which("ssh-keygen"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh_key_path)], check=True)
            ssh_used_binary = True
            # Sign a fresh challenge digest using real OpenSSH ssh-keygen -Y sign -n seallink-v1
            tmp_digest = sl.sha256(b"t8-ssh-live-digest")
            ssh_msg_path.write_bytes(tmp_digest)
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(ssh_key_path), "-n", "seallink-v1", str(ssh_msg_path)], check=True)
            ssh_pk_hex, ssh_sig_hex = _parse_sshsig_armored((ssh_td / "digest.bin.sig").read_text(encoding="utf-8"))
            assert sl.ssh_ed25519_verify(tmp_digest, ssh_pk_hex, ssh_sig_hex), "Live ssh-keygen signature failed ssh_ed25519_verify"
        else:
            ssh_seed = sl.sha256(b"t8-ssh-fallback-seed")
            ssh_pk_hex = sl.ed25519_pubkey(ssh_seed)
            ssh_sig_hex = sl.ssh_ed25519_sign(sl.sha256(b"t8-ssh-live-digest"), ssh_seed)
            assert sl.ssh_ed25519_verify(sl.sha256(b"t8-ssh-live-digest"), ssh_pk_hex, ssh_sig_hex)
    finally:
        shutil.rmtree(ssh_td, ignore_errors=True)

    # webauthn-fido2: disabled -> ACTION_UNSUPPORTED; enabled UV -> ADMIT; UP=0 -> WIRE_SIGNATURE
    f2_sk = sl.sha256(b"t8-fido2-p256-sk")
    f2_pk = sl.p256_compressed_pubkey(f2_sk)
    f2_now = int(cl.rpc(1, "getblockheader", cl.rpc(1, "getbestblockhash"))["time"]) + 10
    f2_svc = "https://auth.t8.example"
    f2_p = {
        "auth_alg": "fido2-es256", "auth_pubkey": f2_pk,
        "expires_at": f2_now + 60, "genesis": cl.genesis_hash, "issued_at": f2_now,
        "network": "regtest", "nonce": sl.sha256(b"t8-f2-nonce").hex(), "rp_id": "auth.t8.example",
        "service_id": f2_svc, "type": "seallink-auth-challenge/1",
    }
    f2_env_uv = sl.sign_envelope(f2_p, [f2_sk], alg="fido2-es256", rp_id="auth.t8.example", origin=f2_svc, fido2_flags=0x05)
    f2_up0_n = sl.sha256(b"t8-f2-n-up0").hex()
    f2_env_up0 = sl.sign_envelope({**f2_p, "nonce": f2_up0_n}, [f2_sk], alg="fido2-es256", rp_id="auth.t8.example", origin=f2_svc, fido2_flags=0x00)
    v_f2 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cl.genesis_hash, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core", "webauthn-fido2"])
    j_f2 = sv.FencedJournal(sl.sha256(b"t8-f2-j").hex())
    j_f2.auth_nonces[f2_p["nonce"]] = {"expires_at": f2_now + 60, "issued_at": f2_now, "purpose": "auth-challenge", "service_id": f2_svc, "used": False}
    j_f2.auth_nonces[f2_up0_n] = {"expires_at": f2_now + 60, "issued_at": f2_now, "purpose": "auth-challenge", "service_id": f2_svc, "used": False}
    ch_f2 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[]))
    r_f2_disabled = v_core.verify_auth_challenge(f2_env_uv, ch_f2, j_f2, f2_svc, expected_rp_id="auth.t8.example")
    assert (r_f2_disabled.verdict, r_f2_disabled.refusal_code) == ("REFUSE", "ACTION_UNSUPPORTED")
    r_f2_up0 = v_f2.verify_auth_challenge(f2_env_up0, ch_f2, j_f2, f2_svc, expected_rp_id="auth.t8.example")
    assert (r_f2_up0.verdict, r_f2_up0.refusal_code) == ("REFUSE", "WIRE_SIGNATURE")
    r_f2_uv = v_f2.verify_auth_challenge(f2_env_uv, ch_f2, j_f2, f2_svc, expected_rp_id="auth.t8.example")
    assert r_f2_uv.verdict == "ADMIT", f"Trace 08 webauthn-fido2 UV expected ADMIT, got {r_f2_uv}"

    # H-04: grant.not_after_unix expiry caught during Step 12 pre_effect_recheck via rebracket_tip!
    na_seal_tx, na_seal_raw = build_signed_tx(
        [f_all[fi]],
        [(SEAL_SAT, na_seal_k["p2wpkh_spk"]), (SEAL_SAT, na_seal_k["p2wpkh_spk"]), (f_all[fi]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi += 1
    cl.broadcast_and_wait_peer(na_seal_raw)
    na_blk = cl.mine(1)[0]
    na_h = cl.rpc(1, "getblockcount")
    na_now = int(cl.rpc(1, "getblockheader", na_blk)["time"])
    na_grant_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/t8-org:inbox", "where": {}}],
        "executor": {"key": na_exec_rcpt["xonly"], "name": "id/t8-na-host"},
        "genesis": cl.genesis_hash,
        "issuer": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_rec["registration"], "role_policy": {"m": 1, "pks": [org_gr["xonly"]]}},
        "network": "regtest", "not_after_height": na_h + 10, "not_after_unix": na_now + 180, "not_before_height": na_h,
        "recent_block": na_blk, "recipient": {"key": na_rec_k["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": na_seal_k["comp"]}, "txid": na_seal_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    na_grant_env = sl.sign_envelope(na_grant_p, [org_gr["sk"]])
    na_gid = sl.object_id(na_grant_p)
    na_iss_tx, na_iss_raw = build_signed_tx(
        [{"txid": na_seal_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": na_seal_k}],
        [(0, op_return_spk(0x01, sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(na_grant_env), "grant_id": na_gid, "type": "seallink-issuance/1"}).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(na_iss_raw)
    cl.mine(1)
    na_inv = sl.sign_envelope({
        "action": "mail/read", "arguments": {"folder": "Inbox", "message_id": "m1"},
        "executor": {"key": na_exec_rcpt["xonly"], "name": "id/t8-na-host"},
        "exp": na_now + 300, "genesis": cl.genesis_hash, "iat": na_now, "network": "regtest",
        "nonce": sl.sha256(b"t8-na-n1").hex(), "proof_path": [{"grant_id": na_gid, "issuance_txid": na_iss_tx}],
        "target": "mailbox:id/t8-org:inbox", "type": "seallink-invocation/1",
    }, [na_rec_k["sk"]])
    na_manifests = {na_man_ca: na_man, org_man_ca: org_man}
    ch_na_dict = cl.new_cold_observer().build_chain_view(wire_objects=[na_grant_env, na_inv], manifests=na_manifests)
    # Simulate clock advancing past grant.not_after_unix right at Step 12 rebracket_tip!
    assert int(ch_na_dict["credible_utc_interval"][1]) < na_grant_p["not_after_unix"], (
        f"Unexpected regtest clock drift: {ch_na_dict['credible_utc_interval']} >= {na_grant_p['not_after_unix']}"
    )
    ch_na_dict["rebracket_tip"] = {
        "first_sight": ch_na_dict["tip_first_sight"], "hash": ch_na_dict["tip_hash"],
        "header_time": ch_na_dict["tip_header_time"], "height": ch_na_dict["tip_height"],
        "now": na_grant_p["not_after_unix"] + 5,
    }
    r_h04_rebracket = v_core.admit_and_reserve(
        na_inv, {"grants": [na_grant_env], "manifests": na_manifests}, sv.ChainView(ch_na_dict),
        sv.FencedJournal(sl.sha256(b"t8-na-j").hex()),
        {
            "key": na_exec_rcpt["xonly"],
            "mailbox_bindings": {"mailbox:id/t8-org:inbox": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_rec["registration"]}},
            "name": "id/t8-na-host",
            "pin": {"name": "id/t8-na-host", "owner_policy": na_exec_pol, "registration": na_host_rec["registration"]},
        },
        actual_message_meta={"folder": "Inbox"},
    )
    assert (r_h04_rebracket.verdict, r_h04_rebracket.refusal_code) == ("REFUSE", "GRANT_WINDOW_CLOSED"), f"Trace 08 H-04 expected GRANT_WINDOW_CLOSED, got {r_h04_rebracket}"

    # --- 8.5 Tier-2 SPV hardening (B-09): height=0 without checkpoint, parentBlock.IsAuxpow(), nmc:main ---
    GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    v_spv_main = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
    # Real 80-byte Namecoin mainnet genesis block header (merkle=41c62dbd...0d, hash == GENESIS_MAIN)
    hdr0 = (
        struct.pack("<I", 1) + (b"\x00" * 32)
        + bytes.fromhex("41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d")[::-1]
        + struct.pack("<III", 1303000001, 0x1C007FFF, 0xA21EA192)
    )
    assert dsha256(hdr0)[::-1].hex() == GENESIS_MAIN
    spv_h0_page = {
        "genesis": GENESIS_MAIN, "has_more": True, "headers": [{"header_hex": hdr0.hex(), "height": 0}],
        "limit": 1, "name": "id/t8-spv", "network": "main",
        "next_header_checkpoint": {"block_hash": GENESIS_MAIN, "epoch_start_time": 1303000001, "height": 0, "nbits_hex": "1c007fff", "recent_11_times": [1303000001]},
        "registration": org_rec["registration"], "type": "seallink-tier2-name-history/1", "updates": [],
    }
    r_spv_h0 = v_spv_main.verify_tier2_name_history_page(spv_h0_page, org_pol, trusted_checkpoint=None, current_time=1700000000)
    assert (r_spv_h0.verdict, r_spv_h0.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID")
    # parentBlock.IsAuxpow() (0x100 bit set on parent version): positive control (0x20000000) MUST pass True, bad parent (0x20000100) MUST fail False!
    nmc_hdr = struct.pack("<I32s32sIII", 0x00010104, b"\x00" * 32, b"\x22" * 32, 1700000000, 0x207FFFFF, 0)
    aux_root_be = dsha256(nmc_hdr)[::-1]
    cb_script = b"\xfa\xbe\x6d\x6d" + aux_root_be + struct.pack("<II", 1, 0)
    cb_tx = (
        struct.pack("<I", 1) + b"\x01" + (b"\x00" * 32) + struct.pack("<I", 0xFFFFFFFF)
        + bytes([len(cb_script)]) + cb_script + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01" + struct.pack("<Q", 0) + b"\x00" + struct.pack("<I", 0)
    )
    cb_merkle_le = dsha256(cb_tx)
    reg_target = sl.bits_to_target(0x207FFFFF)
    ok_parent_hdr = next(
        h for n in range(1000)
        if int.from_bytes(dsha256(h := struct.pack("<I32s32sIII", 0x20000000, b"\x00" * 32, cb_merkle_le, 1700000000, 0x207FFFFF, n)), "little") <= reg_target
    )
    bad_parent_hdr = next(
        h for n in range(1000)
        if int.from_bytes(dsha256(h := struct.pack("<I32s32sIII", 0x20000100, b"\x00" * 32, cb_merkle_le, 1700000000, 0x207FFFFF, n)), "little") <= reg_target
    )
    aux_base = {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": cb_tx.hex()}
    assert sl.verify_namecoin_auxpow(nmc_hdr.hex(), {**aux_base, "parent_header_hex": ok_parent_hdr.hex()}, height=20000, network="regtest") is True
    assert sl.verify_namecoin_auxpow(nmc_hdr.hex(), {**aux_base, "parent_header_hex": bad_parent_hdr.hex()}, height=20000, network="regtest") is False
    # Unregistered qualified network nmc:main -> CHAIN_MISMATCH
    v_unreg = sv.Tier1Verifier(pinned_network="nmc:main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=["core"])
    r_nmc_main = v_unreg.verify_credential(dip_env, None, sv.ChainView({"network": "nmc:main", "genesis": GENESIS_MAIN, "tip_height": 100, "tip_hash": sl.sha256(b"t").hex(), "now": tip_t, "txs": {}, "blocks": {}, "names": {}}))
    assert (r_nmc_main.verdict, r_nmc_main.refusal_code) == ("REFUSE", "CHAIN_MISMATCH")

    return {
        "csv_65535_fund_txid": tx_65535_fund,
        "csv_65535_cancel_txid": tx_65535_cancel,
        "csv_128_fund_txid": tx_128_fund,
        "csv_128_rejected_at_127": csv_127_rejected,
        "csv_128_spend_txid": tx_128_spend,
        "cred_log_id": cred_log_id,
        "live_0x0b_cred_0x09_txid": dip_brk_tx,
        "live_0x0b_break_txid": brk_tx,
        "live_0x0b_log_seal_break_txid": brk_ls_tx,
        "ssh_keygen_binary_used": ssh_used_binary,
        "verdicts": {
            "b05_log_tracked_post_subject_expiry": {"verdict": r_b05_admit.verdict},
            "q7f_reversible_log_entry_revoked": {"verdict": r_q7f_rev.verdict, "refusal_code": r_q7f_rev.refusal_code},
            "cred_reinstatement_admit": {"verdict": r_reinst.verdict},
            "h02_honest_rbf_reorg_admit": {"verdict": r_rbf_ok.verdict, "peaks_preserved": len(peaks_before_rbf), "cumulative_preserved": cum_before_rbf},
            "h03_queued_rotation_no_false_fraud": {"verdict": r_h03_nofraud.verdict, "refusal_code": r_h03_nofraud.refusal_code},
            "b06_absent_slot_fraud_admit": {"verdict": r_b06_fraud.verdict},
            "b06_post_fraud_log_compromised": {"verdict": r_b06_post.verdict, "refusal_code": r_b06_post.refusal_code},
            "l4_24_pre_0x0b_credential_admit": {"verdict": r_brk_pre.verdict},
            "l4_24_live_0x0b_cred_issuer_closed": {"verdict": r_brk_post.verdict, "refusal_code": r_brk_post.refusal_code},
            "d19_dec1c_0x0b_cred_preserves_0x14_spine": {"verdict": r_1c_spine_ok.verdict},
            "d19_dec1d_0x0b_log_seal_cp4_closed": {"verdict": r_1d_cp4_closed.verdict, "refusal_code": r_1d_cp4_closed.refusal_code},
            "d19_dec1d_0x0b_log_seal_cp3_frozen_head": {"verdict": r_1d_cp3_frozen_head.verdict},
            "h05_operator_min_depth_6_unconf": {"verdict": r_d6_unconf.verdict, "refusal_code": r_d6_unconf.refusal_code},
            "h05_operator_min_depth_6_admit": {"verdict": r_d6_ok.verdict},
            "d20_cert_entry_proof_admit": {"verdict": r_c20_ok.verdict},
            "h09_dormant_pin_collision": {"verdict": r_h09_coll.verdict, "refusal_code": r_h09_coll.refusal_code},
            "d34_mempool_seal_spend": {"verdict": r_m_mem.verdict, "refusal_code": r_m_mem.refusal_code},
            "fido2_module_disabled": {"verdict": r_f2_disabled.verdict, "refusal_code": r_f2_disabled.refusal_code},
            "fido2_up0_refused": {"verdict": r_f2_up0.verdict, "refusal_code": r_f2_up0.refusal_code},
            "fido2_uv_admit": {"verdict": r_f2_uv.verdict},
            "h04_not_after_unix_rebracket": {"verdict": r_h04_rebracket.verdict, "refusal_code": r_h04_rebracket.refusal_code},
        },
        "offline_supplementary_checks": {
            "b08_seq_1005_iterative_walk": {"passed": True, "seq": 1005},
            "spv_h0_no_checkpoint": {"verdict": r_spv_h0.verdict, "refusal_code": r_spv_h0.refusal_code},
            "parent_block_is_auxpow_rejected": {"positive_ok": True, "auxpow_parent_rejected": True},
            "unregistered_nmc_main": {"verdict": r_nmc_main.verdict, "refusal_code": r_nmc_main.refusal_code},
        },
    }


# ============================================================================
# Trace 09: draft.18 Complete 19/19 OP_RETURN Action-Byte Coverage (0x02, 0x03,
#           0x04, 0x05, 0x08 arbiter_or_both both_together+arbiter+forgery, 0x0a)
#           + Live ColdNamecoinObserver Stop-Coin (D18-B10) + Live 0x14 Handover
#           L_0->L_1 with peaks[]/cumulative_entries_count (D18-DEC-3) + Live
#           service-migration (stage->fence->activate with label, D18-DEC-6) +
#           Live 0x13 aborted_b2_invalid preserving B_1 (D18-DEC-2)
# ============================================================================

def run_trace_09(cl: RegtestCluster) -> dict[str, Any]:
    """Execute draft.18 live 2-node nc28.0 cold-observer trace closing 19/19 OP_RETURN action bytes and D18-DEC-2..6."""
    v_core = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"],
    )
    v_mig = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core", "service-migration"],
    )

    # ------------------------------------------------------------------------
    # 9.1 Live 0x02 (BATCH_ANCHOR), 0x03 (GRANT_VIOLATION_TERMINATION),
    #     and ColdNamecoinObserver Stop-Coin (delegate.groups[].ranges + 1-based ordinal, D18-B10)
    # ------------------------------------------------------------------------
    al_own, al_gr = kp("t9-al-own"), kp("t9-al-gr")
    h1_own, h1_rcpt = kp("t9-h1-own"), kp("t9-h1-rcpt")
    h2_own, h2_rcpt = kp("t9-h2-own"), kp("t9-h2-rcpt")
    not_own, not_rk, not_ck = kp("t9-not-own"), kp("t9-not-rk"), kp("t9-not-ck")
    ag_k, del_k, ch_req, mod_k = kp("t9-ag"), kp("t9-del"), kp("t9-ch-req"), kp("t9-mod")
    b_seal, b_link, p_seal, p_link = kp("t9-bs"), kp("t9-bl"), kp("t9-ps"), kp("t9-pl")
    row_k, stop_k, c1_seal, c1_link, cmod_seal = kp("t9-rk"), kp("t9-sk"), kp("t9-c1s"), kp("t9-c1l"), kp("t9-cms")
    al_pol = {"kind": "key", "pk": al_own["comp"]}
    h1_pol = {"kind": "key", "pk": h1_own["comp"]}
    h2_pol = {"kind": "key", "pk": h2_own["comp"]}
    not_pol = {"kind": "key", "pk": not_own["comp"]}

    h1_man = {
        "network": "regtest", "owner": "id/t9-host", "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://t9-h1.regtest.invalid/seallink", "receipt_key": h1_rcpt["xonly"], "service_type": "mail", "tls_spki_sha256": sl.sha256(b"t9-h1-tls").hex()},
        "type": "seallink-manifest/1",
    }
    h2_man = {
        "network": "regtest", "owner": "id/t9-dst-host", "seq": 1,
        "service": {"actions": ["mail/read"], "endpoint": "https://t9-h2.regtest.invalid/seallink", "receipt_key": h2_rcpt["xonly"], "service_type": "mail", "tls_spki_sha256": sl.sha256(b"t9-h2-tls").hex()},
        "type": "seallink-manifest/1",
    }
    h1_man_ca, h2_man_ca = sl.content_addr(h1_man), sl.content_addr(h2_man)

    names_9 = cl.register_names_batch([
        {"name": "id/t9-host", "owner_policy": h1_pol, "owner_kp": h1_own, "value_obj": {"m": {"h": h1_man_ca, "s": 1}}, "rand_label": "t9-h1"},
        {"name": "id/t9-dst-host", "owner_policy": h2_pol, "owner_kp": h2_own, "value_obj": {"m": {"h": h2_man_ca, "s": 1}}, "rand_label": "t9-h2"},
        {"name": "id/t9-alice", "owner_policy": al_pol, "owner_kp": al_own, "value_obj": {"link": {"grant": al_gr["xonly"]}}, "rand_label": "t9-al"},
        {"name": "id/t9-notary", "owner_policy": not_pol, "owner_kp": not_own, "value_obj": {"link": {"cred": not_ck["xonly"], "notary": not_rk["xonly"]}}, "rand_label": "t9-not"},
    ])
    al_rec, h1_rec, h2_rec, not_rec = names_9["id/t9-alice"], names_9["id/t9-host"], names_9["id/t9-dst-host"], names_9["id/t9-notary"]
    al_pin = {"name": "id/t9-alice", "owner_policy": al_pol, "registration": al_rec["registration"]}
    h1_pin = {"name": "id/t9-host", "owner_policy": h1_pol, "registration": h1_rec["registration"]}
    h2_pin = {"name": "id/t9-dst-host", "owner_policy": h2_pol, "registration": h2_rec["registration"]}
    not_pin = {"name": "id/t9-notary", "owner_policy": not_pol, "registration": not_rec["registration"]}

    al_man_v1 = {
        "network": "regtest", "owner": "id/t9-alice",
        "providers": [{"label": "work", "provider": h1_pin, "service_type": "mail"}],
        "seq": 1, "type": "seallink-manifest/1",
    }
    al_man_v1_ca = sl.content_addr(al_man_v1)
    cl.update_name_p2wpkh(al_rec, "id/t9-alice", al_own, {"link": {"grant": al_gr["xonly"]}, "m": {"h": al_man_v1_ca, "s": 1}})

    f9 = cl.split_funding(34, each_sat=7_000_000)
    fi9 = 0

    # Mint 9.1 seals, row coins, and stop coins!
    seals_91_tx, seals_91_raw = build_signed_tx(
        [f9[fi9]],
        [
            (SEAL_SAT, b_seal["p2wpkh_spk"]),      # vout 0: batch root grant seal
            (SEAL_SAT, b_link["p2wpkh_spk"]),      # vout 1: batch root grant linkage
            (SEAL_SAT, p_seal["p2wpkh_spk"]),      # vout 2: delegated parent seal
            (SEAL_SAT, p_link["p2wpkh_spk"]),      # vout 3: delegated parent linkage
            (SEAL_SAT, c1_seal["p2wpkh_spk"]),     # vout 4: delegated child seal
            (SEAL_SAT, c1_link["p2wpkh_spk"]),     # vout 5: delegated child linkage
            (SEAL_SAT, cmod_seal["p2wpkh_spk"]),   # vout 6: moderated contract seal
            (f9[fi9]["value_sat"] - 7 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi9 += 1
    rows_91_tx, rows_91_raw = build_signed_tx(
        [f9[fi9]],
        [
            (SEAL_SAT, row_k["p2wpkh_spk"]),       # vout 0 -> ordinal 1
            (SEAL_SAT, row_k["p2wpkh_spk"]),       # vout 1 -> ordinal 2
            (f9[fi9]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi9 += 1
    stops_91_tx, stops_91_raw = build_signed_tx(
        [f9[fi9]],
        [
            (SEAL_SAT, stop_k["p2wpkh_spk"]),      # vout 0 -> stop-coin for ordinal 1
            (SEAL_SAT, stop_k["p2wpkh_spk"]),      # vout 1 -> stop-coin for ordinal 2
            (f9[fi9]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(seals_91_raw)
    cl.broadcast_and_wait_peer(rows_91_raw)
    cl.broadcast_and_wait_peer(stops_91_raw)
    blk_91 = cl.mine(1)[0]
    h_91 = cl.rpc(1, "getblockcount")
    t_91 = int(cl.rpc(1, "getblockheader", blk_91)["time"])

    exec_ref_9 = {"key": h1_rcpt["xonly"], "name": "id/t9-host"}
    exec_cfg_9 = {
        **exec_ref_9,
        "mailbox_bindings": {"mailbox:id/t9-alice:work": {"name": "id/t9-alice", "owner_policy": al_pol, "registration": al_rec["registration"]}},
        "pin": h1_pin,
    }
    t9_mans = {h1_man_ca: h1_man, h2_man_ca: h2_man, al_man_v1_ca: al_man_v1}
    al_iss_pin = {**al_pin, "role_policy": {"m": 1, "pks": [al_gr["xonly"]]}}

    # Root grant anchored via 0x02 BATCH_ANCHOR
    gb_p = {
        "capabilities": [{"action": "mail/read", "target": "mailbox:id/t9-alice:work", "where": {}}],
        "executor": exec_ref_9, "genesis": cl.genesis_hash, "issuer": al_iss_pin,
        "network": "regtest", "not_after_height": h_91 + 20, "not_before_height": h_91,
        "recent_block": blk_91, "recipient": {"key": ag_k["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": b_seal["comp"]}, "txid": seals_91_tx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    gb_env = sl.sign_envelope(gb_p, [al_gr["sk"]])
    gb_id = sl.object_id(gb_p)
    iss_dig_b = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(gb_env), "grant_id": gb_id, "type": "seallink-issuance/1"}).hex()
    b02_root, b02_pfs = sl.build_merkle_tree([iss_dig_b, sl.sha256(b"t9-batch-sib").hex()])
    batch02_tx, batch02_raw = build_signed_tx(
        [{"txid": seals_91_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": b_link}],
        [(0, op_return_spk(0x02, b02_root)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )

    # Delegated parent grant with optional_stop stop-coin range (D18-B10) + depth-2 child (ordinal=1)
    row_pol = {"kind": "key", "pk": row_k["comp"]}
    stop_pol = {"kind": "key", "pk": stop_k["comp"]}
    par_sc_p = {
        "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mailbox:id/t9-alice:work", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t9-alice:work", "where": {}}],
        "delegate": {
            "child_seal_key": c1_seal["comp"],
            "groups": [{
                "ranges": [{"count": 2, "first": 0, "script_policy": row_pol, "stop_first": 0, "stop_script_policy": stop_pol, "stop_txid": stops_91_tx, "txid": rows_91_tx}],
                "template": {
                    "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "2", "resource": "mailbox:id/t9-alice:work", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t9-alice:work", "where": {}}],
                    "executor": exec_ref_9, "notary_mode": "optional_stop", "notary_name": "id/t9-notary",
                    "recipient_rule": {"key": ch_req["xonly"], "mode": "exact_key"},
                },
            }],
            "key": del_k["xonly"],
            "notaries": [not_pin],
            "pools": [{"kind": "seallink/count", "max": "4", "resource": "mailbox:id/t9-alice:work", "unit": "calls", "window": "seconds:3600"}],
        },
        "executor": exec_ref_9, "genesis": cl.genesis_hash, "issuer": al_iss_pin,
        "network": "regtest", "not_after_height": h_91 + 20, "not_before_height": h_91,
        "recent_block": blk_91, "recipient": {"key": ag_k["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": p_seal["comp"]}, "txid": seals_91_tx, "vout": 2}},
        "type": "seallink-grant/1",
    }
    par_sc_env = sl.sign_envelope(par_sc_p, [al_gr["sk"]])
    par_sc_gid = sl.object_id(par_sc_p)
    ch_sc_p = {
        "capabilities": [{"action": "mail/read", "quotas": [{"kind": "seallink/count", "max": "2", "resource": "mailbox:id/t9-alice:work", "unit": "calls", "window": "seconds:3600"}], "target": "mailbox:id/t9-alice:work", "where": {}}],
        "executor": exec_ref_9, "genesis": cl.genesis_hash,
        "network": "regtest", "not_after_height": h_91 + 19, "not_before_height": h_91,
        "parent": {"grant_id": par_sc_gid, "ordinal": 1},
        "recent_block": blk_91, "recipient": {"key": ch_req["xonly"], "mode": "key"},
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": c1_seal["comp"]}, "txid": seals_91_tx, "vout": 4}},
        "type": "seallink-grant/1",
    }
    ch_sc_env = sl.sign_envelope(ch_sc_p, [del_k["sk"]])
    ch_sc_gid = sl.object_id(ch_sc_p)
    par_iss_dig = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(par_sc_env), "grant_id": par_sc_gid, "type": "seallink-issuance/1"}).hex()
    ch_iss_dig = sl.signing_digest({"genesis": cl.genesis_hash, "grant_content_addr": sl.content_addr(ch_sc_env), "grant_id": ch_sc_gid, "type": "seallink-issuance/1"}).hex()
    par_iss_tx, par_iss_raw = build_signed_tx(
        [{"txid": seals_91_tx, "vout": 3, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": p_link}],
        [(0, op_return_spk(0x01, par_iss_dig)), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    ch_iss_tx, ch_iss_raw = build_signed_tx(
        [
            {"txid": rows_91_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": row_k},
            {"txid": seals_91_tx, "vout": 5, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": c1_link},
        ],
        [(0, op_return_spk(0x01, ch_iss_dig)), (2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(batch02_raw)
    cl.broadcast_and_wait_peer(par_iss_raw)
    cl.broadcast_and_wait_peer(ch_iss_raw)
    cl.mine(1)

    ch_91a_dict = cl.new_cold_observer().build_chain_view(wire_objects=[gb_env], extra_txids=[batch02_tx], manifests=t9_mans)
    ch_91a = sv.ChainView(ch_91a_dict)
    j_91 = sv.FencedJournal(sl.sha256(b"t9-j-91").hex())
    inv_b1 = sl.sign_envelope({
        "action": "mail/read", "arguments": {"folder": "INBOX", "message_id": "t9-b1"},
        "executor": exec_ref_9, "exp": ch_91a.now + 600, "genesis": cl.genesis_hash, "iat": ch_91a.now - 5,
        "network": "regtest", "nonce": sl.sha256(b"t9-inv-b1").hex(),
        "proof_path": [{"batch_proof": b02_pfs[iss_dig_b], "grant_id": gb_id, "issuance_txid": batch02_tx}],
        "target": "mailbox:id/t9-alice:work", "type": "seallink-invocation/1",
    }, [ag_k["sk"]])
    r_02_admit = v_core.verify_invocation(inv_b1, {"grants": [gb_env], "manifests": t9_mans}, ch_91a, j_91, exec_cfg_9, actual_message_meta={"folder": "INBOX"})
    assert r_02_admit.verdict == "ADMIT", f"Trace 09 live 0x02 BATCH_ANCHOR expected ADMIT, got {r_02_admit}"

    # Spend gb_env's seal with live 0x03 GRANT_VIOLATION_TERMINATION!
    c_mod = {
        "clause_commitments": [sl.clause_commit(sl.sha256(b"t9-cm0").hex(), {"text": "Moderated policy"})],
        "contract_salt": sl.sha256(b"t9-cm-s").hex(), "genesis": cl.genesis_hash,
        "moderation": {"moderator_key": mod_k["xonly"], "moderator_kind": "organization", "rules_sha256": sl.sha256(b"t9-mod-rules").hex()},
        "network": "regtest",
        "parties": [
            {"name_pin": al_pin, "party_id": "p1", "role": "client", "signing_policy": {"m": 1, "pks": [al_gr["xonly"]]}},
            {"party_id": "p2", "role": "vendor", "signing_policy": {"m": 1, "pks": [ag_k["xonly"]]}},
        ],
        "profile": "org.seallink/generic-v1",
        "seal": {"script_policy": {"kind": "key", "pk": cmod_seal["comp"]}, "txid": seals_91_tx, "vout": 6},
        "type": "seallink-contract/1", "window": {"not_after_height": h_91 + 20, "not_before_height": h_91},
    }
    verd_03_p = {
        "contract_id": sl.object_id(c_mod), "genesis": cl.genesis_hash, "grant_id": gb_id,
        "network": "regtest", "ordinal": 1,
        "request_salted_sha256": sl.sha256(b"t9-v-req").hex(), "response_salted_sha256": sl.sha256(b"t9-v-resp").hex(),
        "rules_sha256": c_mod["moderation"]["rules_sha256"], "tip_height": h_91,
        "type": "seallink-verdict/1", "violated_rule": "rule-abuse-01",
    }
    verd_03 = sl.sign_envelope(verd_03_p, [mod_k["sk"]])
    term03_tx, term03_raw = build_signed_tx(
        [{"txid": seals_91_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": b_seal}],
        [(0, op_return_spk(0x03, sl.signing_digest(verd_03_p).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(term03_raw)
    cl.mine(1)
    ch_91b = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[gb_env, c_mod, verd_03], extra_txids=[batch02_tx, term03_tx], manifests=t9_mans))
    r_03_verdict = v_core.verify_verdict(verd_03, c_mod, ch_91b, anchor_txid=term03_tx)
    assert r_03_verdict.verdict == "ADMIT", f"Trace 09 live 0x03 verify_verdict expected ADMIT, got {r_03_verdict}"
    inv_b2 = sl.sign_envelope({**inv_b1["payload"], "nonce": sl.sha256(b"t9-inv-b2").hex()}, [ag_k["sk"]])
    r_03_spent = v_core.verify_invocation(inv_b2, {"grants": [gb_env], "manifests": t9_mans}, ch_91b, j_91, exec_cfg_9, actual_message_meta={"folder": "INBOX"})
    assert (r_03_spent.verdict, r_03_spent.refusal_code) == ("REFUSE", "SEAL_SPENT"), f"Trace 09 post-0x03 grant expected SEAL_SPENT, got {r_03_spent}"

    # Live ColdNamecoinObserver Stop-Coin test (ZERO extra_txids for stop_coin!)
    inv_sc1 = sl.sign_envelope({
        "action": "mail/read", "arguments": {"folder": "INBOX", "message_id": "t9-sc1"},
        "executor": exec_ref_9, "exp": ch_91b.now + 600, "genesis": cl.genesis_hash, "iat": ch_91b.now - 5,
        "network": "regtest", "nonce": sl.sha256(b"t9-inv-sc1").hex(),
        "proof_path": [{"grant_id": par_sc_gid, "issuance_txid": par_iss_tx}, {"grant_id": ch_sc_gid, "issuance_txid": ch_iss_tx}],
        "target": "mailbox:id/t9-alice:work", "type": "seallink-invocation/1",
    }, [ch_req["sk"]])
    ch_sc_pre_dict = cl.new_cold_observer().build_chain_view(wire_objects=[par_sc_env, ch_sc_env, inv_sc1], manifests=t9_mans)
    assert stops_91_tx in ch_sc_pre_dict["txs"], "ColdNamecoinObserver failed to auto-discover stop_txid from delegate.groups[].ranges!"
    r_sc_pre = v_core.verify_invocation(inv_sc1, {"grants": [par_sc_env, ch_sc_env], "manifests": t9_mans}, sv.ChainView(ch_sc_pre_dict), j_91, exec_cfg_9, actual_message_meta={"folder": "INBOX"})
    assert r_sc_pre.verdict == "ADMIT", f"Trace 09 pre-stop-coin expected ADMIT, got {r_sc_pre}"

    stop_spend_tx, stop_spend_raw = build_signed_tx(
        [{"txid": stops_91_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": stop_k}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(stop_spend_raw)
    cl.mine(1)
    inv_sc2 = sl.sign_envelope({**inv_sc1["payload"], "nonce": sl.sha256(b"t9-inv-sc2").hex()}, [ch_req["sk"]])
    ch_sc_post_dict = cl.new_cold_observer().build_chain_view(wire_objects=[par_sc_env, ch_sc_env, inv_sc2], manifests=t9_mans)
    r_sc_post = v_core.verify_invocation(inv_sc2, {"grants": [par_sc_env, ch_sc_env], "manifests": t9_mans}, sv.ChainView(ch_sc_post_dict), j_91, exec_cfg_9, actual_message_meta={"folder": "INBOX"})
    assert (r_sc_post.verdict, r_sc_post.refusal_code) == ("REFUSE", "GRANT_ROW_STOPPED"), f"Trace 09 post-stop-coin expected GRANT_ROW_STOPPED, got {r_sc_post}"

    # ------------------------------------------------------------------------
    # 9.2 Live 0x04 (NOTARY_ACT eternal+revocable), 0x05 (NOTARY_WITHDRAWAL_FOR_CAUSE),
    #     0x0a (CREDENTIAL_WITHDRAWAL_FOR_CAUSE), and 0x08 (CONTRACT_TERMINATION on
    #     arbiter_or_both P2WSH: both_together + arbiter + live forgery refusal!)
    # ------------------------------------------------------------------------
    # Keep id/t9-notary, id/t9-alice, id/t9-host, id/t9-dst-host fresh before continuing!
    cl.update_name_p2wpkh(not_rec, "id/t9-notary", not_own, {"link": {"cred": not_ck["xonly"], "notary": not_rk["xonly"]}})
    cl.update_name_p2wpkh(al_rec, "id/t9-alice", al_own, {"link": {"grant": al_gr["xonly"]}, "m": {"h": al_man_v1_ca, "s": 1}})
    cl.update_name_p2wpkh(h1_rec, "id/t9-host", h1_own, {"m": {"h": h1_man_ca, "s": 1}})
    cl.update_name_p2wpkh(h2_rec, "id/t9-dst-host", h2_own, {"m": {"h": h2_man_ca, "s": 1}})

    nrev_seal_k, crev_seal_k = kp("t9-nrev-s"), kp("t9-crev-s")
    pa_k, pb_k, arb_k = kp("t9-ct-pa"), kp("t9-ct-pb"), kp("t9-ct-arb")
    arb_signer = kp("t9-ct-offchain-arb")
    pa_lo, pb_hi = sorted([pa_k, pb_k], key=lambda x: x["comp"])
    aob_pol = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": pa_lo["comp"], "b": pb_hi["comp"], "arbiter": arb_k["comp"]}}
    aob_spk, aob_ws = sl.compile_script_policy(aob_pol)
    assert aob_ws is not None

    seals_92_tx, seals_92_raw = build_signed_tx(
        [f9[fi9]],
        [
            (SEAL_SAT, nrev_seal_k["p2wpkh_spk"]),  # vout 0: revocable notary seal (0x05)
            (SEAL_SAT, crev_seal_k["p2wpkh_spk"]),  # vout 1: revocable cred seal (0x0a)
            (SEAL_SAT, aob_spk),                    # vout 2: contract seal (0x08 both_together)
            (SEAL_SAT, aob_spk),                    # vout 3: contract seal (0x08 arbiter)
            (SEAL_SAT, aob_spk),                    # vout 4: contract seal (0x08 forged branch)
            (f9[fi9]["value_sat"] - 5 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(seals_92_raw)
    blk_92 = cl.mine(1)[0]
    h_92 = cl.rpc(1, "getblockcount")
    t_92 = int(cl.rpc(1, "getblockheader", blk_92)["time"])

    not_role_pin = {**not_pin, "role_policy": {"m": 1, "pks": [not_rk["xonly"]]}}
    cred_role_pin = {**not_pin, "role_policy": {"m": 1, "pks": [not_ck["xonly"]]}}
    not_et_p = {
        "act_kind": "fact-attestation", "attested_at": t_92,
        "details": {"fact_schema": "org.seallink/fact-v1", "fact_sha256": sl.sha256(b"t9-eternal-fact").hex(), "kind": "fact-attestation"},
        "genesis": cl.genesis_hash, "lifecycle": "eternal", "network": "regtest",
        "notary": not_role_pin, "target_sha256": sl.sha256(b"t9-eternal-fact").hex(),
        "tip_hash": blk_92, "tip_height": h_92, "type": "seallink-notary/1",
    }
    not_et_env = sl.sign_envelope(not_et_p, [not_rk["sk"]])
    not_rv_p = {
        "act_kind": "fact-attestation", "attested_at": t_92,
        "details": {"fact_schema": "org.seallink/fact-v1", "fact_sha256": sl.sha256(b"t9-rev-fact").hex(), "kind": "fact-attestation"},
        "genesis": cl.genesis_hash, "lifecycle": "revocable", "network": "regtest",
        "notary": not_role_pin,
        "notary_seal": {"script_policy": {"kind": "key", "pk": nrev_seal_k["comp"]}, "txid": seals_92_tx, "vout": 0},
        "target_sha256": sl.sha256(b"t9-rev-fact").hex(),
        "tip_hash": blk_92, "tip_height": h_92, "type": "seallink-notary/1",
    }
    not_rv_env = sl.sign_envelope(not_rv_p, [not_rk["sk"]])
    not_rv_id = sl.object_id(not_rv_p)
    cred_rv_p = {
        "claims": {"license": "operator-v1"}, "credential_kind": "license/operator",
        "genesis": cl.genesis_hash, "issued_at": t_92, "issuer": cred_role_pin,
        "lifecycle": "revocable", "network": "regtest", "not_before_height": h_92,
        "revocation_seal": {"script_policy": {"kind": "key", "pk": crev_seal_k["comp"]}, "txid": seals_92_tx, "vout": 1},
        "subject": {"key": ag_k["xonly"], "mode": "key"}, "type": "seallink-credential/1",
    }
    cred_rv_env = sl.sign_envelope(cred_rv_p, [not_ck["sk"]])
    cred_rv_id = sl.object_id(cred_rv_p)

    not_et_tx, not_et_raw = build_signed_tx(
        [f9[fi9]], [(0, op_return_spk(0x04, sl.content_addr(not_et_env))), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    not_rv_tx, not_rv_raw = build_signed_tx(
        [f9[fi9]], [(0, op_return_spk(0x04, sl.content_addr(not_rv_env))), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cred_rv_tx, cred_rv_raw = build_signed_tx(
        [f9[fi9]], [(0, op_return_spk(0x09, sl.content_addr(cred_rv_env))), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(not_et_raw)
    cl.broadcast_and_wait_peer(not_rv_raw)
    cl.broadcast_and_wait_peer(cred_rv_raw)
    cl.mine(1)

    ch_92a = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[not_et_env, not_rv_env, cred_rv_env], extra_txids=[not_et_tx, not_rv_tx, cred_rv_tx]))
    r_04_et = v_core.verify_notary_act(not_et_env, not_et_tx, ch_92a)
    r_04_rv_pre = v_core.verify_notary_act(not_rv_env, not_rv_tx, ch_92a)
    r_cred_rv_pre = v_core.verify_credential(cred_rv_env, cred_rv_tx, ch_92a)
    assert r_04_et.verdict == "ADMIT", f"Trace 09 live 0x04 eternal expected ADMIT, got {r_04_et}"
    assert r_04_rv_pre.verdict == "ADMIT", f"Trace 09 live 0x04 revocable pre-spend expected ADMIT, got {r_04_rv_pre}"
    assert r_cred_rv_pre.verdict == "ADMIT", f"Trace 09 live revocable credential pre-0x0a expected ADMIT, got {r_cred_rv_pre}"

    # Spend revocable notary seal with 0x05 + revocable credential seal with 0x0a!
    wd_not_doc = {"cause_sha256": sl.sha256(b"t9-not-cause").hex(), "credential_id": not_rv_id, "genesis": cl.genesis_hash, "type": "seallink-credential-withdrawal/1"}
    wd_cred_doc = {"cause_sha256": sl.sha256(b"t9-cred-cause").hex(), "credential_id": cred_rv_id, "genesis": cl.genesis_hash, "type": "seallink-credential-withdrawal/1"}
    wd05_tx, wd05_raw = build_signed_tx(
        [{"txid": seals_92_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": nrev_seal_k}],
        [(0, op_return_spk(0x05, sl.signing_digest(wd_not_doc).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    wd0a_tx, wd0a_raw = build_signed_tx(
        [{"txid": seals_92_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": crev_seal_k}],
        [(0, op_return_spk(0x0A, sl.signing_digest(wd_cred_doc).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )

    # 0x08 CONTRACT_TERMINATION on real arbiter_or_both P2WSH seals (both_together, arbiter, and live forged branch!)
    def _mk_aob_contract(salt_lbl: str, seal_vout: int) -> dict[str, Any]:
        return {
            "arbiter_signing_policy": {"m": 1, "pks": [arb_signer["xonly"]]},
            "clause_commitments": [sl.clause_commit(sl.sha256(f"t9-c-{salt_lbl}".encode()).hex(), {"text": f"Contract {salt_lbl}"})],
            "contract_salt": sl.sha256(f"t9-cs-{salt_lbl}".encode()).hex(),
            "genesis": cl.genesis_hash, "network": "regtest",
            "parties": [
                {"party_id": "a", "role": "client", "signing_policy": {"m": 1, "pks": [pa_lo["xonly"]]}},
                {"party_id": "b", "role": "vendor", "signing_policy": {"m": 1, "pks": [pb_hi["xonly"]]}},
            ],
            "profile": "org.seallink/generic-v1",
            "seal": {"script_policy": aob_pol, "txid": seals_92_tx, "vout": seal_vout},
            "type": "seallink-contract/1",
            "window": {"not_after_height": h_92 + 50, "not_before_height": h_92},
        }

    c_both = _mk_aob_contract("both", 2)
    c_arb = _mk_aob_contract("arb", 3)
    c_forge = _mk_aob_contract("forge", 4)
    term_both_p = {"contract_id": sl.object_id(c_both), "genesis": cl.genesis_hash, "issued_at": t_92, "network": "regtest", "reason": "mutual-close", "termination_branch": "both_together", "type": "seallink-termination/1"}
    term_both = sl.sign_envelope(term_both_p, [pa_lo["sk"]])
    term_arb_p = {"contract_id": sl.object_id(c_arb), "genesis": cl.genesis_hash, "issued_at": t_92, "network": "regtest", "reason": "arbiter-ruling", "termination_branch": "arbiter", "type": "seallink-termination/1"}
    term_arb = sl.sign_envelope(term_arb_p, [arb_signer["sk"]])
    term_forge_p = {"contract_id": sl.object_id(c_forge), "genesis": cl.genesis_hash, "issued_at": t_92, "network": "regtest", "reason": "forged-branch", "termination_branch": "arbiter", "type": "seallink-termination/1"}
    term_forge = sl.sign_envelope(term_forge_p, [arb_signer["sk"]])

    term08_both_tx, term08_both_raw = build_signed_tx(
        [{"txid": seals_92_tx, "vout": 2, "value_sat": SEAL_SAT, "kind": "p2wsh_arbiter_or_both", "witness_script": aob_ws, "branch": "both_together", "signers": [pa_lo, pb_hi]}],
        [(0, op_return_spk(0x08, sl.signing_digest(term_both_p).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    term08_arb_tx, term08_arb_raw = build_signed_tx(
        [{"txid": seals_92_tx, "vout": 3, "value_sat": SEAL_SAT, "kind": "p2wsh_arbiter_or_both", "witness_script": aob_ws, "branch": "arbiter", "arbiter_spec": arb_k["comp"], "signers": [arb_k]}],
        [(0, op_return_spk(0x08, sl.signing_digest(term_arb_p).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    # Forgery test: witness spends both_together (selector 0x01) while 0x08 claims arbiter!
    term08_forge_tx, term08_forge_raw = build_signed_tx(
        [{"txid": seals_92_tx, "vout": 4, "value_sat": SEAL_SAT, "kind": "p2wsh_arbiter_or_both", "witness_script": aob_ws, "branch": "both_together", "signers": [pa_lo, pb_hi]}],
        [(0, op_return_spk(0x08, sl.signing_digest(term_forge_p).hex())), (SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    for raw_t in (wd05_raw, wd0a_raw, term08_both_raw, term08_arb_raw, term08_forge_raw):
        cl.broadcast_and_wait_peer(raw_t)
    cl.mine(1)

    ch_92b = sv.ChainView(cl.new_cold_observer().build_chain_view(
        wire_objects=[not_rv_env, cred_rv_env, c_both, c_arb, c_forge, term_both, term_arb, term_forge],
        extra_txids=[not_rv_tx, cred_rv_tx, wd05_tx, wd0a_tx, term08_both_tx, term08_arb_tx, term08_forge_tx],
    ))
    r_05_rev = v_core.verify_notary_act(not_rv_env, not_rv_tx, ch_92b, withdrawal_doc=wd_not_doc)
    r_05_badwd = v_core.verify_notary_act(not_rv_env, not_rv_tx, ch_92b, withdrawal_doc={**wd_not_doc, "cause_sha256": sl.sha256(b"t9-wrong-cause").hex()})
    assert (r_05_badwd.verdict, r_05_badwd.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), f"Trace 09 D20-FIX-16 0x05 bad withdrawal_doc got {r_05_badwd}"
    r_0a_rev = v_core.verify_credential(cred_rv_env, cred_rv_tx, ch_92b, withdrawal_doc=wd_cred_doc)
    r_08_both = v_core.verify_termination(term_both, c_both, ch_92b, spend_txid=term08_both_tx)
    r_08_arb = v_core.verify_termination(term_arb, c_arb, ch_92b, spend_txid=term08_arb_tx)
    r_08_forge = v_core.verify_termination(term_forge, c_forge, ch_92b, spend_txid=term08_forge_tx)
    assert (r_05_rev.verdict, r_05_rev.refusal_code) == ("REFUSE", "CRED_REVOKED_FOR_CAUSE"), f"Trace 09 live 0x05 got {r_05_rev}"
    assert (r_0a_rev.verdict, r_0a_rev.refusal_code) == ("REFUSE", "CRED_REVOKED_FOR_CAUSE"), f"Trace 09 live 0x0a got {r_0a_rev}"
    assert r_08_both.verdict == "ADMIT", f"Trace 09 live 0x08 both_together got {r_08_both}"
    assert r_08_arb.verdict == "ADMIT", f"Trace 09 live 0x08 arbiter got {r_08_arb}"
    assert (r_08_forge.verdict, r_08_forge.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), f"Trace 09 live 0x08 branch forgery got {r_08_forge}"

    # ------------------------------------------------------------------------
    # 9.3 Live 0x14 Log Handover (L_0 -> L_1) with checkpoints_peaks[] & cumulative_entries_count (D18-DEC-3)
    # ------------------------------------------------------------------------
    l0_seal_k, l1_seal_k = kp("t9-l0-s"), kp("t9-l1-s")
    l0_seal_pol = {"kind": "key", "pk": l0_seal_k["comp"]}
    l1_seal_pol = {"kind": "key", "pk": l1_seal_k["comp"]}
    ho_gen_tx, ho_gen_raw = build_signed_tx(
        [f9[fi9]], [(SEAL_SAT, l0_seal_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(ho_gen_raw)
    cl.mine(1)
    l0_gen_op = {"txid": ho_gen_tx, "vout": 0}
    l0_id = sl.compute_log_id("regtest", cl.genesis_hash, "notary", "id/t9-notary", not_rec["registration"], l0_gen_op)

    e_l0_1 = sl.log_entry_digest(0x01, sl.sha256(b"t9-l0-e1").hex())
    b_l0_1_root, _ = sl.build_log_batch_root([e_l0_1])
    l0_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": b_l0_1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": l0_gen_op,
        "issuer": not_role_pin, "log_id": l0_id, "network": "regtest",
        "next_log_policy": l0_seal_pol, "next_log_vout": 1, "prev_log_outpoint": l0_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [not_rk["sk"]])
    l0_cp1_sid = sl.checkpoint_state_id(l0_cp1["payload"])
    l0_cp1_tx, l0_cp1_raw = build_signed_tx(
        [{"txid": ho_gen_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": l0_seal_k}, f9[fi9]],
        [(0, op_return_spk(0x14, sl.content_addr(l0_cp1))), (SEAL_SAT, l0_seal_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(l0_cp1_raw)
    cl.mine(1)
    j_ho = sv.FencedJournal(sl.sha256(b"t9-j-ho").hex())
    ch_ho_1 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[l0_cp1], extra_txids=[l0_cp1_tx]))
    r_l0_1 = v_core.verify_log_checkpoint(l0_cp1, l0_cp1_tx, ch_ho_1, journal=j_ho)
    assert r_l0_1.verdict == "ADMIT", f"Trace 09 L_0 cp1 failed: {r_l0_1}"

    e_l0_2 = sl.log_entry_digest(0x01, sl.sha256(b"t9-l0-e2").hex())
    b_l0_2_root, _ = sl.build_log_batch_root([e_l0_2])
    l0_ckpts_1 = [sl.ckpt_leaf(1, l0_cp1_sid)]
    l0_cp2 = sl.sign_envelope({
        "batch_count": 1, "batch_root": b_l0_2_root, "checkpoints_root": sl.rfc9162_mth(l0_ckpts_1).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": l0_gen_op,
        "handover_next_policy": l1_seal_pol, "handover_next_vout": 1,
        "issuer": not_role_pin, "log_id": l0_id, "network": "regtest",
        "prev_checkpoint_id": l0_cp1_sid, "prev_log_outpoint": {"txid": l0_cp1_tx, "vout": 1},
        "role": "notary", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, [not_rk["sk"]])
    l0_cp2_tx, l0_cp2_raw = build_signed_tx(
        [{"txid": l0_cp1_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": l0_seal_k}, f9[fi9]],
        [(0, op_return_spk(0x14, sl.content_addr(l0_cp2))), (SEAL_SAT, l1_seal_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(l0_cp2_raw)
    cl.mine(1)
    ch_ho_2 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[l0_cp2], extra_txids=[l0_cp2_tx]))
    r_l0_2 = v_core.verify_log_checkpoint(l0_cp2, l0_cp2_tx, ch_ho_2, journal=j_ho)
    assert r_l0_2.verdict == "ADMIT", f"Trace 09 L_0 terminal cp2 failed: {r_l0_2}"
    assert j_ho.log_heads[l0_id]["terminal"] is True
    assert len(j_ho.log_heads[l0_id]["checkpoints_peaks"]) == 1 and j_ho.log_heads[l0_id]["cumulative_entries_count"] == 2

    # Successor log L_1 spending l0_cp2:1!
    l1_gen_op = {"txid": l0_cp2_tx, "vout": 1}
    l1_id = sl.compute_log_id(
        "regtest", cl.genesis_hash, "notary", "id/t9-notary", not_rec["registration"], l1_gen_op,
        predecessor_log_id=l0_id, predecessor_terminal_denials_root=l0_cp2["payload"]["denials_root"],
    )
    e_l1_1 = sl.log_entry_digest(0x01, sl.sha256(b"t9-l1-e1").hex())
    b_l1_1_root, _ = sl.build_log_batch_root([e_l1_1])
    l1_cp1 = sl.sign_envelope({
        "batch_count": 1, "batch_root": b_l1_1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": l0_cp2["payload"]["denials_root"],
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": l1_gen_op,
        "issuer": not_role_pin, "log_id": l1_id, "network": "regtest",
        "next_log_policy": l1_seal_pol, "next_log_vout": 1,
        "predecessor_log_id": l0_id, "predecessor_terminal_denials_root": l0_cp2["payload"]["denials_root"],
        "prev_log_outpoint": l1_gen_op, "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [not_rk["sk"]])
    l1_cp1_sid = sl.checkpoint_state_id(l1_cp1["payload"])
    l1_cp1_tx, l1_cp1_raw = build_signed_tx(
        [{"txid": l0_cp2_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": l1_seal_k}, f9[fi9]],
        [(0, op_return_spk(0x14, sl.content_addr(l1_cp1))), (SEAL_SAT, l1_seal_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(l1_cp1_raw)
    cl.mine(1)
    # O(1) stateful handover L_0 -> L_1 using persisted terminal head (no predecessor_terminal_checkpoint arg needed!)
    ch_ho_3 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[l1_cp1], extra_txids=[l1_cp1_tx]))
    r_l1_1 = v_core.verify_log_checkpoint(l1_cp1, l1_cp1_tx, ch_ho_3, journal=j_ho)
    assert r_l1_1.verdict == "ADMIT", f"Trace 09 L_1 O(1) handover cp1 failed: {r_l1_1}"

    e_l1_2 = sl.log_entry_digest(0x01, sl.sha256(b"t9-l1-e2").hex())
    b_l1_2_root, _ = sl.build_log_batch_root([e_l1_2])
    l1_ckpts_1 = [sl.ckpt_leaf(1, l1_cp1_sid)]
    l1_cp2 = sl.sign_envelope({
        "batch_count": 1, "batch_root": b_l1_2_root, "checkpoints_root": sl.rfc9162_mth(l1_ckpts_1).hex(),
        "cumulative_entries_count": 2, "denials_root": l0_cp2["payload"]["denials_root"],
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": l1_gen_op,
        "issuer": not_role_pin, "log_id": l1_id, "network": "regtest",
        "next_log_policy": l1_seal_pol, "next_log_vout": 1,
        "predecessor_log_id": l0_id,
        "prev_checkpoint_id": l1_cp1_sid, "prev_log_outpoint": {"txid": l1_cp1_tx, "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, [not_rk["sk"]])
    l1_cp2_tx, l1_cp2_raw = build_signed_tx(
        [{"txid": l1_cp1_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": l1_seal_k}, f9[fi9]],
        [(0, op_return_spk(0x14, sl.content_addr(l1_cp2))), (SEAL_SAT, l1_seal_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(l1_cp2_raw)
    cl.mine(1)
    ch_ho_4 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[l1_cp2], extra_txids=[l1_cp2_tx]))
    r_l1_2 = v_core.verify_log_checkpoint(l1_cp2, l1_cp2_tx, ch_ho_4, journal=j_ho)
    assert r_l1_2.verdict == "ADMIT", f"Trace 09 L_1 stateful peaks cp2 failed: {r_l1_2}"
    assert len(j_ho.log_heads[l1_id]["checkpoints_peaks"]) == 1 and j_ho.log_heads[l1_id]["cumulative_entries_count"] == 2

    # D20-DEC-2 / D24-FIX-02 live proof: Terminal handover TrustedEpochAnchor (l0_cp2 -> l1_cp2) preserves root_log_id == l0_id & log_root_height!
    tea_l0_term = {
        "checkpoint_state_id": sl.checkpoint_state_id(l0_cp2["payload"]), "checkpoint_txid": l0_cp2_tx,
        "checkpoints_root": l0_cp2["payload"]["checkpoints_root"],
        "denials_root": l0_cp2["payload"]["denials_root"], "genesis_seal_outpoint": l0_gen_op,
        "handover_next_policy": l1_seal_pol, "handover_next_vout": 1,
        "issuer_name": "id/t9-notary", "issuer_registration": not_rec["registration"],
        "log_id": l0_id, "log_root_height": int(j_ho.log_heads[l0_id]["log_root_height"]),
        "root_log_id": l0_id, "seq": 2, "terminal": True,
    }
    j_ho_tea = sv.FencedJournal(sl.sha256(b"t9-j-ho-tea").hex(), chain_scope=("regtest", cl.genesis_hash))
    r_l1_tea = v_core.verify_log_checkpoint(l1_cp2, l1_cp2_tx, ch_ho_4, journal=j_ho_tea, trusted_epoch_anchor=tea_l0_term)
    assert r_l1_tea.verdict == "ADMIT" and j_ho_tea.log_heads[l1_id]["root_log_id"] == l0_id, (
        f"Trace 09 D20-DEC-2 terminal handover TEA failed: {(r_l1_tea, j_ho_tea.log_heads)}"
    )

    # D20-DEC-1 live proof: Mode 4 bare-genesis cp_next_raw_hex without cp_prev MUST refuse WIRE_MEMBER!
    r_m4_bare = v_core.verify_log_fraud({
        "cp_next_raw_hex": "deadbeef", "cp_next_txid": l1_cp1_tx, "fraud_mode": "invalid_checkpoint_chain",
        "genesis": cl.genesis_hash, "genesis_seal_outpoint": l1_gen_op, "log_id": l1_id,
        "network": "regtest", "role": "notary", "type": "seallink-log-fraud/1",
    }, ch_ho_4)
    assert (r_m4_bare.verdict, r_m4_bare.refusal_code) == ("REFUSE", "WIRE_MEMBER"), f"Trace 09 D20-DEC-1 bare Mode 4 got {r_m4_bare}"

    # D20-FIX-11 live proof: Real on-chain 0x0b(role="log_seal", log_id=l0_id) on id/t9-notary propagates across L_0 -> L_1 handover!
    h_ho_pre_brk = cl.rpc(1, "getblockcount")
    brk_ls_doc = {
        "genesis": cl.genesis_hash, "h_c": h_ho_pre_brk - 2,
        "issuer": {"name": "id/t9-notary", "registration": not_rec["registration"]},
        "log_id": l0_id, "name_input": {"txid": not_rec["current_txid"], "vout": not_rec["current_vout"]},
        "role": "log_seal", "type": "seallink-credential-break/1",
    }
    op0b_ls_spk = sl.encode_opreturn(0x0B, sl.signing_digest(brk_ls_doc).hex(), h_c=h_ho_pre_brk - 2)
    not_brk_tx, _ = cl.update_name_p2wpkh(
        not_rec, "id/t9-notary", not_own, {"link": {"notary": not_rk["xonly"]}},
        extra_outputs=[(0, op0b_ls_spk)],
    )
    ch_ho_brk = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[l0_cp2, l1_cp2], extra_txids=[l0_cp2_tx, l1_cp2_tx, not_brk_tx]))
    j_ho_brk = sv.FencedJournal(sl.sha256(b"t9-j-ho-brk").hex(), chain_scope=("regtest", cl.genesis_hash))
    r_l1_frozen = v_core.verify_log_checkpoint(l1_cp2, l1_cp2_tx, ch_ho_brk, journal=j_ho_brk, trusted_epoch_anchor=tea_l0_term)
    assert (r_l1_frozen.verdict, r_l1_frozen.refusal_code) == ("REFUSE", "CRED_ISSUER_CLOSED"), (
        f"Trace 09 D20-FIX-11 0x0b(log_seal, L_0) handover propagation expected CRED_ISSUER_CLOSED, got {r_l1_frozen}"
    )

    # ------------------------------------------------------------------------
    # 9.4 Live service-migration (stage -> fence -> activate with mandatory label="work", D18-DEC-6)
    # ------------------------------------------------------------------------
    cl.update_name_p2wpkh(h1_rec, "id/t9-host", h1_own, {"m": {"h": h1_man_ca, "s": 1}})
    cl.update_name_p2wpkh(h2_rec, "id/t9-dst-host", h2_own, {"m": {"h": h2_man_ca, "s": 1}})
    pred_s_k = kp("t9-mig-pred-s")
    pred_seal_tx, pred_seal_raw = build_signed_tx(
        [f9[fi9]], [(SEAL_SAT, pred_s_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(pred_seal_raw)
    cl.mine(1)
    mig_now = int(cl.rpc(1, "getblockchaininfo")["mediantime"])
    mig_id = sl.sha256(b"t9-mig-work-1").hex()
    mig_jc = sl.sha256(b"t9-mig-jc-1").hex()
    mig_inv = {
        "holder_name": "id/t9-alice",
        "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": sl.sha256(b"t9-eml").hex(), "size_bytes": "128"}],
        "label": "work", "migration_id": mig_id, "service_type": "mail",
    }
    mig_inv_sha = sl.sha256(sl.jcs_encode(mig_inv)).hex()
    mig_p = {
        "dest_executor": h2_pin, "genesis": cl.genesis_hash, "holder": al_pin,
        "inventory_sha256": mig_inv_sha, "issued_at": mig_now,
        "journal_commitment": mig_jc, "journal_pos": 7, "label": "work",
        "migration_id": mig_id, "network": "regtest", "outstanding_exposure": [],
        "service_type": "mail", "source_executor": h1_pin, "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [h1_rcpt["sk"]])

    # Stage mode (pre-fence) -> ADMIT; wrong inventory label -> SERVICE_MIGRATION_INVALID!
    ch_mig_st = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[mig_env], manifests=t9_mans))
    j_mig = sv.FencedJournal(sl.sha256(b"t9-j-mig").hex(), enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r_mig_stage = v_mig.verify_migration(mig_env, {"inventory": mig_inv, "source_journal_commitment": mig_jc, "source_journal_pos": 7}, j_mig, ch_mig_st, t9_mans, mode="stage", local_executor_pin=h2_pin)
    assert r_mig_stage.verdict == "ADMIT", f"Trace 09 migration stage expected ADMIT, got {r_mig_stage}"
    mig_inv_bad = {**mig_inv, "label": "personal"}
    mig_env_bad = sl.sign_envelope({**mig_p, "inventory_sha256": sl.sha256(sl.jcs_encode(mig_inv_bad)).hex()}, [h1_rcpt["sk"]])
    r_mig_badlbl = v_mig.verify_migration(mig_env_bad, {"inventory": mig_inv_bad, "source_journal_commitment": mig_jc, "source_journal_pos": 7}, j_mig, ch_mig_st, t9_mans, mode="stage", local_executor_pin=h2_pin)
    assert (r_mig_badlbl.verdict, r_mig_badlbl.refusal_code) == ("REFUSE", "SERVICE_MIGRATION_INVALID"), f"Trace 09 wrong label expected SERVICE_MIGRATION_INVALID, got {r_mig_badlbl}"

    # Fence: spend predecessor grant seal + update holder's manifest on live nc28.0 to bind (mail, "work", id/t9-dst-host)!
    pred_sp_tx, pred_sp_raw = build_signed_tx(
        [{"txid": pred_seal_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": pred_s_k}],
        [(SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    cl.broadcast_and_wait_peer(pred_sp_raw)
    cl.mine(1)
    al_man_v2 = {
        "network": "regtest", "owner": "id/t9-alice",
        "providers": [{"label": "work", "provider": h2_pin, "service_type": "mail"}],
        "seq": 2, "type": "seallink-manifest/1",
    }
    al_man_v2_ca = sl.content_addr(al_man_v2)
    cl.update_name_p2wpkh(al_rec, "id/t9-alice", al_own, {"link": {"grant": al_gr["xonly"]}, "m": {"h": al_man_v2_ca, "s": 2}})
    t9_mans[al_man_v2_ca] = al_man_v2

    mig_act_now = int(cl.rpc(1, "getblockchaininfo")["mediantime"])
    f_stmt = sl.sign_envelope({
        "genesis": cl.genesis_hash, "issuer": h1_pin, "network": "regtest",
        "not_after": mig_act_now + 3600, "not_before": mig_act_now - 60, "seq": 1,
        "statement_kind": "migration-fence",
        "subject": {
            "dest_executor": h2_pin, "holder": al_pin, "inventory_sha256": mig_inv_sha,
            "migration_id": mig_id,
            "predecessor_grant_seals": [{"script_policy": {"kind": "key", "pk": pred_s_k["comp"]}, "txid": pred_seal_tx, "vout": 0}],
            "source_journal_commitment": mig_jc, "source_journal_pos": 7,
        },
        "type": "seallink-statement/1",
    }, [h1_rcpt["sk"]])
    ha_env = sl.sign_envelope({
        "expires_at": mig_act_now + 3600, "genesis": cl.genesis_hash, "issued_at": mig_act_now - 60,
        "network": "regtest", "nonce": sl.sha256(b"t9-mig-ha").hex(), "party_id": "holder",
        "party_name": "id/t9-alice", "party_role": "holder",
        "target_id": sl.object_id(mig_p), "target_type": "seallink-migration/1", "type": "seallink-assent/1",
    }, [al_gr["sk"]])
    acc_env = sl.sign_envelope({
        "genesis": cl.genesis_hash, "issuer": h2_pin, "network": "regtest",
        "not_after": mig_act_now + 3600, "not_before": mig_act_now - 60, "seq": 1,
        "statement_kind": "migration-accept",
        "subject": {"fencing_statement_id": sl.object_id(f_stmt["payload"]), "holder": al_pin, "inventory_sha256": mig_inv_sha, "migration_id": mig_id, "source_executor": h1_pin},
        "type": "seallink-statement/1",
    }, [h2_rcpt["sk"]])
    eb_act = {"fencing_statement": f_stmt, "inventory": mig_inv, "source_journal_commitment": mig_jc, "source_journal_pos": 7}
    ch_mig_act = sv.ChainView(cl.new_cold_observer().build_chain_view(
        wire_objects=[mig_env, f_stmt, ha_env, acc_env], extra_txids=[pred_seal_tx, pred_sp_tx], manifests=t9_mans,
    ))
    r_mig_act = v_mig.verify_migration(mig_env, eb_act, j_mig, ch_mig_act, t9_mans, holder_assent=ha_env, dest_accept_stmt=acc_env, mode="activate", local_executor_pin=h2_pin)
    assert r_mig_act.verdict == "ADMIT", f"Trace 09 migration activate expected ADMIT, got {r_mig_act}"

    # ------------------------------------------------------------------------
    # 9.5 Live 0x13 aborted_b2_invalid branch preserving B_1 active (D18-DEC-2)
    # ------------------------------------------------------------------------
    r9_own, r9_cred = kp("t9-reg-own"), kp("t9-reg-cred")
    b1_o, b1_g, b2_o, b2_alien = kp("t9-b1-o"), kp("t9-b1-g"), kp("t9-b2-o"), kp("t9-b2-alien")
    bs9_k, st9_k = kp("t9-bs9"), kp("t9-st9")
    r9_pol, b1_pol, b2_pol, b2_alien_pol = {"kind": "key", "pk": r9_own["comp"]}, {"kind": "key", "pk": b1_o["comp"]}, {"kind": "key", "pk": b2_o["comp"]}, {"kind": "key", "pk": b2_alien["comp"]}
    n_r9 = cl.register_names_batch([
        {"name": "id/t9-origin-reg", "owner_policy": r9_pol, "owner_kp": r9_own, "value_obj": {"link": {"cred": r9_cred["xonly"]}}, "rand_label": "t9-oreg"},
    ])
    r9_pin = {"name": "id/t9-origin-reg", "owner_policy": r9_pol, "registration": n_r9["id/t9-origin-reg"]["registration"]}
    r9_iss = {**r9_pin, "role_policy": {"m": 1, "pks": [r9_cred["xonly"]]}}
    o9_seals_tx, o9_seals_raw = build_signed_tx(
        [f9[fi9]], [(SEAL_SAT, bs9_k["p2wpkh_spk"]), (SEAL_SAT, st9_k["p2wpkh_spk"]), (f9[fi9]["value_sat"] - 2 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(o9_seals_raw)
    cl.mine(1)
    orig9_p = {
        "binding_seal": {"script_policy": {"kind": "key", "pk": bs9_k["comp"]}, "txid": o9_seals_tx, "vout": 0},
        "claims": {"intended_name": "id/t9-reb-b1", "intended_owner_policy": b1_pol},
        "genesis": cl.genesis_hash, "issuer": r9_iss, "name_recovery": {"mode": "none"},
        "network": "regtest", "origin_class": "person", "request_sha256": sl.sha256(b"t9-o9-req").hex(),
        "status_seal": {"script_policy": {"kind": "key", "pk": st9_k["comp"]}, "txid": o9_seals_tx, "vout": 1},
        "subject_initial_key": b1_g["xonly"], "type": "seallink-origin/1",
    }
    orig9_env = sl.sign_envelope(orig9_p, [r9_cred["sk"]])
    oid9 = sl.object_id(orig9_p)
    o9_anc_tx, o9_anc_raw = build_signed_tx(
        [f9[fi9]], [(0, op_return_spk(0x09, sl.content_addr(orig9_env))), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(o9_anc_raw)
    cl.mine(1)

    n_ab9 = cl.register_names_batch([
        {"name": "id/t9-reb-b1", "owner_policy": b1_pol, "owner_kp": b1_o, "self_fund": True, "value_obj": {"link": {"grant": b1_g["xonly"], "origin": oid9}}, "rand_label": "t9-rb1"},
        {"name": "id/t9-reb-b2", "owner_policy": b2_pol, "owner_kp": b2_o, "self_fund": True, "value_obj": {}, "rand_label": "t9-rb2"},
    ])
    b1_rec9, b2_rec9 = n_ab9["id/t9-reb-b1"], n_ab9["id/t9-reb-b2"]
    b1_obj9 = {"binding_mode": "initial", "genesis": cl.genesis_hash, "name": "id/t9-reb-b1", "network": "regtest", "origin_id": oid9, "owner_policy": b1_pol, "registration": b1_rec9["registration"], "seq": 1, "type": "seallink-name-binding/1"}
    b1_id9 = sl.object_id(b1_obj9)
    o9_0c_tx, o9_0c_raw = build_signed_tx(
        [{"txid": o9_seals_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": bs9_k}, f9[fi9]],
        [(0, encode_0c_spk(b1_obj9)), (f9[fi9]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(o9_0c_raw)
    cl.mine(1)

    t_off9_tx, _ = cl.update_name_p2wpkh(b2_rec9, "id/t9-reb-b2", b2_o, {}, extra_outputs=[(SEAL_SAT, b2_o["p2wpkh_spk"])])
    b2_obj9 = {
        "binding_mode": "voluntary", "consent_outpoint": {"txid": t_off9_tx, "vout": 1}, "delay_blocks": 144,
        "genesis": cl.genesis_hash, "name": "id/t9-reb-b2", "network": "regtest", "origin_id": oid9,
        "owner_policy": b2_pol, "registration": b2_rec9["registration"], "seq": 2,
        "supersedes_binding_id": b1_id9, "type": "seallink-name-binding/1",
    }
    b2_id9 = sl.object_id(b2_obj9)
    op13_9 = sl.encode_opreturn(0x13, b2_id9, b2_reg_txid_hex=b2_rec9["registration"]["txid"], b2_reg_vout=b2_rec9["registration"]["vout"], delay_blocks=144)
    b1_reb_spk9 = sl.encode_name_output("NAME_UPDATE", b1_o["p2wpkh_spk"], name=b"id/t9-reb-b1", value=b"{}")
    t_reb9_tx, t_reb9_raw = build_signed_tx(
        [
            f9[fi9],
            {"txid": t_off9_tx, "vout": 1, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": b2_o},
            {"txid": b1_rec9["current_txid"], "vout": b1_rec9["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": b1_o},
        ],
        [(f9[fi9]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]), (MIN_NAME_SAT, b1_reb_spk9), (0, op13_9)],
        version=NAMECOIN_TX_VERSION,
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(t_reb9_raw)
    cl.mine(1)
    h_13_9 = cl.rpc(1, "getblockcount")
    b1_rec9["current_txid"] = t_reb9_tx
    b1_rec9["current_vout"] = 1

    # Violate B_2's on-chain invariant inside [h_13, h_13 + 144) by changing B_2's owner_policy to b2_alien_pol!
    b2_viol_tx, _ = cl.update_name_p2wpkh(b2_rec9, "id/t9-reb-b2", b2_o, {}, new_owner_policy=b2_alien_pol)
    # Keep B_1 renewed (writing link.origin=oid9 back after violation, or keeping B_1 live) through maturity h_13 + 144!
    h_mat9 = h_13_9 + 144
    while cl.rpc(1, "getblockcount") < h_mat9:
        rem9 = h_mat9 - cl.rpc(1, "getblockcount")
        if rem9 > 20:
            cl.mine(19)
            cl.update_name_p2wpkh(b1_rec9, "id/t9-reb-b1", b1_o, {"link": {"grant": b1_g["xonly"], "origin": oid9}})
        else:
            if rem9 > 5:
                cl.mine(rem9 - 2)
                cl.update_name_p2wpkh(b1_rec9, "id/t9-reb-b1", b1_o, {"link": {"grant": b1_g["xonly"], "origin": oid9}})
                rem9 = h_mat9 - cl.rpc(1, "getblockcount")
            if rem9 > 0:
                cl.mine(rem9)
    # Also ensure B_1 is non-expired with link.origin == oid9 and renew id/t9-origin-reg if needed (origin historical at h_orig doesn't need renew)
    ob9 = {
        "name_binding": b1_obj9, "name_binding_txid": o9_0c_tx,
        "origin": orig9_env, "origin_anchor_txid": o9_anc_tx,
        "recovery_bindings": [], "voluntary_rebind_bindings": [b2_obj9],
    }
    v_o9 = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        trusted_origin_issuer_pins=[{"name": r9_pin["name"], "registration": r9_pin["registration"]}], require_jsonschema=True, require_observation_bracket=True,
    )
    ch_o9 = sv.ChainView(cl.new_cold_observer().build_chain_view(wire_objects=[ob9]))
    st_o9, err_o9 = v_o9.verify_origin_and_status(ob9, ch_o9)
    assert err_o9 is None and st_o9 is not None, f"Trace 09 0x13 aborted_b2_invalid expected ADMIT_AUTONOMOUS preserving B_1, got {err_o9}"
    assert st_o9["capacity"] == "autonomous" and st_o9["binding"]["name"] == "id/t9-reb-b1", f"Expected B_1 preserved, got {st_o9}"
    assert st_o9["voluntary_rebind_events"][-1]["outcome"] == "aborted_b2_invalid", f"Expected aborted_b2_invalid, got {st_o9['voluntary_rebind_events']}"

    # ------------------------------------------------------------------------
    # 9.6 Live D21-FIX-08: Consensus CNameScript non-canonical OP_DROP OP_DROP OP_DROP + non-UTF-8 inert update on nc28.0!
    # ------------------------------------------------------------------------
    cn_o, cn_g = kp("t9-cn-o"), kp("t9-cn-g")
    cn_pol = {"kind": "key", "pk": cn_o["comp"]}
    n_cn = cl.register_names_batch([
        {"name": "id/t9-cnamescript", "owner_policy": cn_pol, "owner_kp": cn_o, "self_fund": True, "value_obj": {"link": {"grant": cn_g["xonly"]}}, "rand_label": "t9-cn"},
    ])
    cn_rec = n_cn["id/t9-cnamescript"]
    # Build consensus-valid OP_NAME_UPDATE with non-canonical OP_DROP OP_DROP OP_DROP (0x75 0x75 0x75) + non-UTF-8 value bytes,
    # signed with SIGHASH_NONE (0x02) so it is non-owner-authored & inert without breaking custody!
    cn_name_b = b"id/t9-cnamescript"
    cn_nonutf8_val = b"\xff\xfe\x00inert-non-utf8"
    cn_noncanon_spk = (
        bytes([0x53])
        + bytes([len(cn_name_b)]) + cn_name_b
        + bytes([len(cn_nonutf8_val)]) + cn_nonutf8_val
        + b"\x75\x75\x75"
        + cn_o["p2wpkh_spk"]
    )
    assert sl.parse_name_output_raw(cn_noncanon_spk)["value_bytes"] == cn_nonutf8_val
    cn_inert_tx, cn_inert_raw = build_signed_tx(
        [
            {"txid": cn_rec["current_txid"], "vout": cn_rec["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": cn_o, "sighash_type": 0x02},
            f9[fi9],
        ],
        [(MIN_NAME_SAT, cn_noncanon_spk), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    fi9 += 1
    cl.mine_raw_txs([cn_inert_raw], txids=[cn_inert_tx])
    cn_rec["current_txid"] = cn_inert_tx
    cn_rec["current_vout"] = 0
    # Follow with clean owner-authored canonical update restoring tip!
    cn_clean_tx, _ = cl.update_name_p2wpkh(cn_rec, "id/t9-cnamescript", cn_o, {"link": {"grant": cn_g["xonly"]}})
    # Live D23-FIX-04 / D23-FIX-19 (R22-3 B-03): Mainnet-standard (-acceptnonstdtxn=0) OP_NOP-only CNameScript
    # (`OP_NAME_UPDATE <name> <val> OP_NOP <P2WPKH>`) accepted by testmempoolaccept, relayed P2P, mined, and
    # cold-observed without history_truncated!
    cn_nop_val = sl.jcs_encode({"link": {"grant": cn_g["xonly"]}})
    cn_nop_spk = (
        bytes([0x53])
        + sl._push_data(cn_name_b)
        + sl._push_data(cn_nop_val)
        + bytes([0x61])
        + cn_o["p2wpkh_spk"]
    )
    assert sl.parse_name_output_raw(cn_nop_spk)["value_bytes"] == cn_nop_val
    cn_nop_tx, cn_nop_raw = build_signed_tx(
        [
            {"txid": cn_rec["current_txid"], "vout": cn_rec["current_vout"], "value_sat": MIN_NAME_SAT, "kind": "p2wpkh", "signer": cn_o},
            f9[fi9],
        ],
        [(MIN_NAME_SAT, cn_nop_spk), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
        version=NAMECOIN_TX_VERSION,
    )
    fi9 += 1
    cn_nop_tma = cl.rpc(0, "testmempoolaccept", [cn_nop_raw])
    assert isinstance(cn_nop_tma, list) and len(cn_nop_tma) == 1 and cn_nop_tma[0].get("allowed") is True, (
        f"Trace 09 D23-FIX-04 OP_NOP-only CNameScript must pass standard testmempoolaccept under -acceptnonstdtxn=0, got {cn_nop_tma}"
    )
    cl.broadcast_and_wait_peer(cn_nop_raw)
    cl.mine(1)
    cn_rec["current_txid"] = cn_nop_tx
    cn_rec["current_vout"] = 0
    ch_cn_dict = cl.new_cold_observer().build_chain_view(extra_names=["id/t9-cnamescript"])
    ch_cn_err = _validate_chainview_snapshot(ch_cn_dict)
    assert ch_cn_err is None, f"Trace 09 D21-FIX-08/D23-FIX-04 ChainViewSnapshot schema failed: {ch_cn_err}"
    cn_lin = ch_cn_dict["names"]["id/t9-cnamescript"]
    assert not cn_lin.get("history_truncated") and len(cn_lin["updates"]) == 5, (
        f"Trace 09 D21-FIX-08/D23-FIX-04 expected complete 5-update lineage without truncation, got {cn_lin}"
    )
    assert cn_lin["updates"][2]["txid"] == cn_inert_tx and cn_lin["updates"][2]["output_script_hex"] == cn_noncanon_spk.hex(), (
        f"Trace 09 D21-FIX-08 expected non-canonical DROP*3 + non-UTF-8 inert update preserved verbatim, got {cn_lin['updates'][2]}"
    )
    assert sl.parse_name_output_raw(bytes.fromhex(cn_lin["updates"][2]["output_script_hex"]))["value_bytes"] == cn_nonutf8_val
    assert cn_lin["updates"][4]["txid"] == cn_nop_tx and cn_lin["updates"][4]["output_script_hex"] == cn_nop_spk.hex(), (
        f"Trace 09 D23-FIX-04 expected OP_NOP-only CNameScript update preserved verbatim, got {cn_lin['updates'][4]}"
    )
    assert sl.parse_name_output_raw(bytes.fromhex(cn_lin["updates"][4]["output_script_hex"]))["value_bytes"] == cn_nop_val
    cn_res, cn_err = v_o9.resolve_name("id/t9-cnamescript", sv.ChainView(ch_cn_dict), expected_owner_policy=cn_pol)
    assert cn_err is None and cn_res is not None and cn_res["_value_obj"]["link"]["grant"] == cn_g["xonly"], (
        f"Trace 09 D21-FIX-08/D23-FIX-04 resolve_name expected ADMIT after OP_DROP*3 & OP_NOP-only CNameScript updates, got ({cn_res}, {cn_err})"
    )

    # ------------------------------------------------------------------------
    # 9.7 Live D21-FIX-13: Unspent self-funded P2WSH 2-of-2 B_1 & unspent self-funded 0x0c B_2 witness owner_policy recovery on nc28.0!
    # ------------------------------------------------------------------------
    sf_b1_k1, sf_b1_k2, sf_b1_g = kp("t9-sf-b1-k1"), kp("t9-sf-b1-k2"), kp("t9-sf-b1-g")
    sf_b2_o, sf_bs_k, sf_st_k = kp("t9-sf-b2-o"), kp("t9-sf-bs"), kp("t9-sf-st")
    sf_rd, sf_ra = kp("t9-sf-rd"), kp("t9-sf-ra")
    sf_b1_ms_pol = {"kind": "multisig", "m": 2, "pks": sorted([sf_b1_k1["comp"], sf_b1_k2["comp"]])}
    sf_b2_pol = {"kind": "key", "pk": sf_b2_o["comp"]}
    sf_rec_pol = {"kind": "multisig", "m": 2, "pks": sorted([sf_rd["comp"], sf_ra["comp"]])}
    sf_rec_spk, sf_rec_ws = sl.compile_script_policy(sf_rec_pol)
    assert sf_rec_ws is not None
    sf_seals_tx, sf_seals_raw = build_signed_tx(
        [f9[fi9]],
        [
            (SEAL_SAT, sf_bs_k["p2wpkh_spk"]),
            (SEAL_SAT, sf_st_k["p2wpkh_spk"]),
            (SEAL_SAT, sf_rec_spk),
            (f9[fi9]["value_sat"] - 3 * SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"]),
        ],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(sf_seals_raw)
    cl.mine(1)
    # Register a fresh origin issuer id/t9-sf-oreg (since id/t9-origin-reg expired during section 9.5's 144-block loop!)
    r9s_own, r9s_cred = kp("t9-sf-reg-own"), kp("t9-sf-reg-cred")
    r9s_pol = {"kind": "key", "pk": r9s_own["comp"]}
    n_r9s = cl.register_names_batch([
        {"name": "id/t9-sf-oreg", "owner_policy": r9s_pol, "owner_kp": r9s_own, "self_fund": True, "value_obj": {"link": {"cred": r9s_cred["xonly"]}}, "rand_label": "t9-sforeg"},
    ])
    r9s_pin = {"name": "id/t9-sf-oreg", "owner_policy": r9s_pol, "registration": n_r9s["id/t9-sf-oreg"]["registration"]}
    r9s_iss = {**r9s_pin, "role_policy": {"m": 1, "pks": [r9s_cred["xonly"]]}}
    orig9s_p = {
        "binding_seal": {"script_policy": {"kind": "key", "pk": sf_bs_k["comp"]}, "txid": sf_seals_tx, "vout": 0},
        "claims": {"intended_name": "id/t9-sf-b1", "intended_owner_policy": sf_b1_ms_pol},
        "genesis": cl.genesis_hash, "issuer": r9s_iss,
        "name_recovery": {
            "arbiter_pk": sf_ra["comp"], "delay_blocks": 144, "disposer_pk": sf_rd["comp"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": sf_rec_pol, "txid": sf_seals_tx, "vout": 2},
        },
        "network": "regtest", "origin_class": "person", "request_sha256": sl.sha256(b"t9-orig9s-req").hex(),
        "status_seal": {"script_policy": {"kind": "key", "pk": sf_st_k["comp"]}, "txid": sf_seals_tx, "vout": 1},
        "subject_initial_key": sf_b1_g["xonly"], "type": "seallink-origin/1",
    }
    orig9s_env = sl.sign_envelope(orig9s_p, [r9s_cred["sk"]])
    oid9s = sl.object_id(orig9s_p)
    o9s_anc_tx, o9s_anc_raw = build_signed_tx(
        [f9[fi9]], [(0, op_return_spk(0x09, sl.content_addr(orig9s_env))), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])]
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(o9s_anc_raw)
    cl.mine(1)
    # Register BOTH id/t9-sf-b1 (self-funded P2WSH 2-of-2) and id/t9-sf-b2 (self-funded P2WPKH) with ZERO subsequent NAME_UPDATEs (100% UNSPENT)!
    n_sf9 = cl.register_names_batch([
        {"name": "id/t9-sf-b1", "owner_policy": sf_b1_ms_pol, "owner_signers": [sf_b1_k1, sf_b1_k2], "self_fund": True, "value_obj": {"link": {"grant": sf_b1_g["xonly"], "origin": oid9s}}, "rand_label": "t9-sfb1"},
        {"name": "id/t9-sf-b2", "owner_policy": sf_b2_pol, "owner_kp": sf_b2_o, "self_fund": True, "skip_auto_update": True, "value_obj": {"link": {"origin": oid9s}}, "rand_label": "t9-sfb2"},
    ])
    sf_b1_obj = {
        "binding_mode": "initial", "genesis": cl.genesis_hash, "name": "id/t9-sf-b1", "network": "regtest",
        "origin_id": oid9s, "owner_policy": sf_b1_ms_pol, "registration": n_sf9["id/t9-sf-b1"]["registration"],
        "seq": 1, "type": "seallink-name-binding/1",
    }
    sf_b1_id = sl.object_id(sf_b1_obj)
    sf_0c_b1_tx, sf_0c_b1_raw = build_signed_tx(
        [{"txid": sf_seals_tx, "vout": 0, "value_sat": SEAL_SAT, "kind": "p2wpkh", "signer": sf_bs_k}, f9[fi9]],
        [(0, encode_0c_spk(sf_b1_obj)), (f9[fi9]["value_sat"] + SEAL_SAT - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(sf_0c_b1_raw)
    cl.mine(1)
    v_o9s = sv.Tier1Verifier(
        pinned_network="regtest", pinned_genesis=cl.genesis_hash, operator_min_depth=1,
        trusted_origin_issuer_pins=[{"name": r9s_pin["name"], "registration": r9s_pin["registration"]}], require_jsonschema=True, require_observation_bracket=True,
    )
    # First verify unspent self-funded P2WSH 2-of-2 B_1 cold -> ADMIT_AUTONOMOUS!
    ob9s_pre = {
        "name_binding": sf_b1_obj, "name_binding_txid": sf_0c_b1_tx,
        "origin": orig9s_env, "origin_anchor_txid": o9s_anc_tx,
        "recovery_bindings": [], "voluntary_rebind_bindings": [],
    }
    ch_9s_pre_dict = cl.new_cold_observer().build_chain_view(wire_objects=[ob9s_pre])
    assert _validate_chainview_snapshot(ch_9s_pre_dict) is None
    assert len(ch_9s_pre_dict["names"]["id/t9-sf-b1"]["updates"]) == 1 and ch_9s_pre_dict["names"]["id/t9-sf-b1"]["updates"][0]["owner_policy"] == sf_b1_ms_pol, (
        f"Trace 09 D21-FIX-13 unspent self-funded P2WSH 2-of-2 B_1 must derive concrete owner_policy from NAME_NEW witness, got {ch_9s_pre_dict['names']['id/t9-sf-b1']['updates']}"
    )
    st_9s_pre, err_9s_pre = v_o9s.verify_origin_and_status(ob9s_pre, sv.ChainView(ch_9s_pre_dict))
    assert err_9s_pre is None and st_9s_pre is not None and st_9s_pre["capacity"] == "autonomous" and st_9s_pre["binding"]["name"] == "id/t9-sf-b1", (
        f"Trace 09 D21-FIX-13 unspent self-funded P2WSH 2-of-2 B_1 expected ADMIT_AUTONOMOUS, got ({st_9s_pre}, {err_9s_pre})"
    )
    # Now spend recovery_seal with 78B 0x0c targeting 100% UNSPENT self-funded id/t9-sf-b2 -> witness derives concrete owner_policy & origin freezes RECOVERY_FORBIDDEN (never ORIGIN_STATUS_INCOMPLETE)!
    sf_b2_obj = {
        "binding_mode": "recovery", "genesis": cl.genesis_hash, "name": "id/t9-sf-b2", "network": "regtest",
        "next_recovery_policy": sf_rec_pol, "next_recovery_vout": 0,
        "origin_id": oid9s, "owner_policy": sf_b2_pol, "registration": n_sf9["id/t9-sf-b2"]["registration"],
        "seq": 2, "supersedes_binding_id": sf_b1_id, "type": "seallink-name-binding/1",
    }
    sf_0c_b2_tx, sf_0c_b2_raw = build_signed_tx(
        [{"txid": sf_seals_tx, "vout": 2, "value_sat": SEAL_SAT, "kind": "p2wsh_multisig", "witness_script": sf_rec_ws, "signers": [sf_rd, sf_ra]}, f9[fi9]],
        [(SEAL_SAT, sf_rec_spk), (0, encode_0c_spk(sf_b2_obj)), (f9[fi9]["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])],
    )
    fi9 += 1
    cl.broadcast_and_wait_peer(sf_0c_b2_raw)
    cl.mine(1)
    ob9s = {
        "name_binding": sf_b1_obj, "name_binding_txid": sf_0c_b1_tx,
        "origin": orig9s_env, "origin_anchor_txid": o9s_anc_tx,
        "recovery_bindings": [sf_b2_obj], "voluntary_rebind_bindings": [],
    }
    ch_9s_dict = cl.new_cold_observer().build_chain_view(wire_objects=[ob9s])
    ch_9s_err = _validate_chainview_snapshot(ch_9s_dict)
    assert ch_9s_err is None, f"Trace 09 D21-FIX-13 ChainViewSnapshot schema failed: {ch_9s_err}"
    assert len(ch_9s_dict["names"]["id/t9-sf-b1"]["updates"]) == 1 and ch_9s_dict["names"]["id/t9-sf-b1"]["updates"][0]["owner_policy"] == sf_b1_ms_pol
    assert len(ch_9s_dict["names"]["id/t9-sf-b2"]["updates"]) == 1 and ch_9s_dict["names"]["id/t9-sf-b2"]["updates"][0]["owner_policy"] == sf_b2_pol, (
        f"Trace 09 D21-FIX-13 unspent self-funded B_2 must derive concrete owner_policy from NAME_NEW witness, got {ch_9s_dict['names']['id/t9-sf-b2']['updates']}"
    )
    st_9s, err_9s = v_o9s.verify_origin_and_status(ob9s, sv.ChainView(ch_9s_dict))
    assert st_9s is None and err_9s == "RECOVERY_FORBIDDEN", (
        f"Trace 09 D21-FIX-13 pending 0x0c recovery targeting unspent self-funded B_2 expected RECOVERY_FORBIDDEN, got ({st_9s}, {err_9s})"
    )

    return {
        "cold_observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
        "batch_0x02_txid": batch02_tx,
        "verdict_0x03_txid": term03_tx,
        "stop_coin_txid": stops_91_tx,
        "stop_coin_spend_txid": stop_spend_tx,
        "notary_eternal_0x04_txid": not_et_tx,
        "notary_revocable_0x04_txid": not_rv_tx,
        "notary_withdrawal_0x05_txid": wd05_tx,
        "cred_withdrawal_0x0a_txid": wd0a_tx,
        "contract_termination_0x08_both_txid": term08_both_tx,
        "contract_termination_0x08_arbiter_txid": term08_arb_tx,
        "contract_termination_0x08_forged_txid": term08_forge_tx,
        "handover_l0_log_id": l0_id,
        "handover_l1_log_id": l1_id,
        "handover_l0_cp2_txid": l0_cp2_tx,
        "handover_l1_cp1_txid": l1_cp1_tx,
        "handover_l1_cp2_txid": l1_cp2_tx,
        "migration_id": mig_id,
        "migration_pred_seal_spend_txid": pred_sp_tx,
        "rebind_aborted_0x13_txid": t_reb9_tx,
        "rebind_b2_violation_txid": b2_viol_tx,
        "verdicts": {
            "live_0x02_batch_anchor_admit": {"verdict": r_02_admit.verdict},
            "live_0x03_verdict_admit": {"verdict": r_03_verdict.verdict},
            "live_0x03_grant_seal_spent": {"verdict": r_03_spent.verdict, "refusal_code": r_03_spent.refusal_code},
            "live_stop_coin_pre_spend_admit": {"verdict": r_sc_pre.verdict},
            "live_stop_coin_post_spend_stopped": {"verdict": r_sc_post.verdict, "refusal_code": r_sc_post.refusal_code},
            "live_0x04_notary_eternal_admit": {"verdict": r_04_et.verdict},
            "live_0x04_notary_revocable_pre_admit": {"verdict": r_04_rv_pre.verdict},
            "live_0x05_notary_withdrawal_for_cause": {"verdict": r_05_rev.verdict, "refusal_code": r_05_rev.refusal_code},
            "d20_fix16_0x05_bad_withdrawal_doc_refused": {"verdict": r_05_badwd.verdict, "refusal_code": r_05_badwd.refusal_code},
            "live_revocable_cred_pre_admit": {"verdict": r_cred_rv_pre.verdict},
            "live_0x0a_cred_withdrawal_for_cause": {"verdict": r_0a_rev.verdict, "refusal_code": r_0a_rev.refusal_code},
            "live_0x08_arbiter_or_both_both_together_admit": {"verdict": r_08_both.verdict},
            "live_0x08_arbiter_or_both_arbiter_admit": {"verdict": r_08_arb.verdict},
            "live_0x08_arbiter_or_both_branch_forgery_refused": {"verdict": r_08_forge.verdict, "refusal_code": r_08_forge.refusal_code},
            "live_0x14_handover_l0_to_l1_peaks_admit": {"l0_cp2": r_l0_2.verdict, "l1_cp1": r_l1_1.verdict, "l1_cp2": r_l1_2.verdict, "l1_peaks_len": len(j_ho.log_heads[l1_id]["checkpoints_peaks"]), "l1_cumulative": j_ho.log_heads[l1_id]["cumulative_entries_count"]},
            "d20_dec2_terminal_handover_tea_root_log_id": {"verdict": r_l1_tea.verdict, "root_log_id_matches_l0": j_ho_tea.log_heads[l1_id]["root_log_id"] == l0_id},
            "d20_dec1_bare_genesis_mode4_refused": {"verdict": r_m4_bare.verdict, "refusal_code": r_m4_bare.refusal_code},
            "d20_fix11_0x0b_log_seal_handover_propagation": {"verdict": r_l1_frozen.verdict, "refusal_code": r_l1_frozen.refusal_code},
            "live_service_migration_stage_admit": {"verdict": r_mig_stage.verdict},
            "live_service_migration_wrong_label_refused": {"verdict": r_mig_badlbl.verdict, "refusal_code": r_mig_badlbl.refusal_code},
            "live_service_migration_activate_admit": {"verdict": r_mig_act.verdict},
            "live_0x13_aborted_b2_invalid_preserves_b1": {"verdict": "ADMIT_AUTONOMOUS", "active_name": st_o9["binding"]["name"], "rebind_outcome": st_o9["voluntary_rebind_events"][-1]["outcome"]},
            "d21_fix08_live_cnamescript_noncanon_drop3_nonutf8_inert": {"verdict": "ADMIT", "history_truncated": bool(cn_lin.get("history_truncated", False)), "inert_txid": cn_inert_tx, "clean_txid": cn_clean_tx, "updates_count": len(cn_lin["updates"])},
            "d23_fix04_live_cnamescript_op_nop_only_standard": {"verdict": "ADMIT", "testmempoolaccept_allowed": True, "history_truncated": bool(cn_lin.get("history_truncated", False)), "op_nop_txid": cn_nop_tx, "op_nop_raw_tx_hex": cn_nop_raw, "updates_count": len(cn_lin["updates"])},
            "d21_fix13_live_unspent_self_funded_p2wsh_b1_and_b2_witness": {"b1_pre_verdict": "ADMIT_AUTONOMOUS", "b1_derived_kind": ch_9s_dict["names"]["id/t9-sf-b1"]["updates"][0]["owner_policy"]["kind"], "b2_derived_kind": ch_9s_dict["names"]["id/t9-sf-b2"]["updates"][0]["owner_policy"]["kind"], "b2_pending_0x0c_refusal": err_9s},
        },
    }


TRACE10 = "trace_10_draft29_v2_controller_continuity_rolling_0x0b"


def _check_product_anchors(t: dict[str, Any]) -> dict[str, str]:
    """Recheck the mined address, authority, seal and quota evidence from the cold snapshots."""
    chain = sv.ChainView(t["observed_chain"])
    assert _validate_chainview_snapshot(chain.raw) is None
    assert chain.network == "namecoin:regtest" and chain.name_expiry_blocks == 30
    modules = {"core", "notarization-v1", "transparency-v1", "delegation-pools-v1", "artifact-release-v1", "contracts-v1"}
    verifier = sv.Tier1Verifier(chain.network, chain.genesis, enabled_profiles=frozenset({"seallink_v2"}),
                                enabled_modules=modules)
    journal = sv.FencedJournalV2(sl.sha256(b"trace10-products").hex(), chain_scope=(chain.network, chain.genesis),
                                 enabled_modules=modules)
    env, ids, parties = t["envelopes"], t["txids"], t["parties"]
    assert t["log_pin"] == sl.sha256(b"trace10-product-log").hex()
    assert t["log_ctx"]["head"] == {"checkpoint": env["checkpoint"], "checkpoint_txid": ids["checkpoint"]}
    assert parties["issuer"]["proof_bundle"]["credential_breaks"] == {sl.object_id(env["freeze"]["payload"]): env["freeze"]}
    # Check the signed form and actual confirmed bytes of every transaction, including repeated opcodes.
    opcodes = {"act": 4, "credential": 9, "release": 9, "checkpoint": 20, "parent": 2,
               "child": 1, "assent_a": 1, "assent_b": 2, "contract": 7, "termination": 8,
               "withdraw_act": 5, "withdraw_credential": 10, "freeze": 11}
    assert ids.keys() == opcodes.keys() == t["raw_transactions"].keys()
    assert len(set(ids.values())) == len(opcodes) == 13
    for label, code in opcodes.items():
        tx = sl.parse_raw_tx(bytes.fromhex(t["raw_transactions"][label]))
        assert tx["txid"] == ids[label]
        observed = chain.get_tx(tx["txid"])
        assert chain.raw["blocks"][observed["block_hash"]] == observed["confirmed_height"]
        assert len(observed["inputs"]) == len(tx["vin"]) == 1 and tx["vout"][0]["value_sat"] == 0
        vin = tx["vin"][0]
        assert all(observed["inputs"][0][k] == vin[k] for k in ("prev_txid", "prev_vout", "sequence"))
        assert observed["inputs"][0]["script_sig_hex"] == vin["script_sig"].hex()
        assert observed["inputs"][0]["witness"] == [item.hex() for item in vin["witness"]]
        script = tx["vout"][0]["script_pubkey"]
        assert observed["outputs"]["0"]["script_pubkey_hex"] == script.hex()
        frame = sl.decode_opreturn(script, allow_v2=label == "freeze")
        assert frame["action"] == f"0x{code:02x}" and frame["version"] == (2 if label == "freeze" else 1)
        expected = sl.content_addr(env[label])
        if code == 2:
            expected = sl.build_merkle_tree([expected])[0]
        elif label == "contract":
            expected = sl.object_id(env[label])
        elif label == "freeze":
            assert frame["h_c"] == env[label]["payload"]["cutoff_height"]
            expected = sl.object_id(env[label]["payload"])
        assert frame["commitment"] == expected

    verdicts: dict[str, str] = {}

    def expect(label: str, result: sv.VerifierResult, code: str | None = None, kind: str | None = None) -> None:
        assert result.refusal_code == code and result.verdict == ("REFUSE" if code else "ADMIT"), (label, result.refusal_code)
        assert [e["kind"] for e in result.journal_writes] == ([kind] if kind else []), label
        verdicts[label] = code or "PASS"

    issuance = chain.get_tx(ids["act"])["confirmed_height"]
    assert issuance < chain.get_tx(ids["withdraw_act"])["confirmed_height"] == chain.tip_height
    assert chain.get_tx(ids["parent"])["confirmed_height"] < chain.get_tx(ids["child"])["confirmed_height"]
    assert chain.get_tx(ids["freeze"])["confirmed_height"] == chain.tip_height
    # Formation is checked against a separate pre-spend snapshot. The termination needs
    # both a confirmed P2WSH arbiter branch and a signature under the independent PQ pin.
    before = sv.ChainView(t["formation_chain"])
    assert _validate_chainview_snapshot(before.raw) is None
    assert before.tip_height == issuance and before.tip_hash == chain.get_tx(ids["contract"])["block_hash"]
    agreement = {"contract": env["contract"], "contract_anchor_txid": ids["contract"],
                 "disclosures": [t["opening"]], "assents": [
                     {**parties["issuer"], "raw_or_env": env["assent_a"], "anchor_txid": ids["assent_a"]},
                     {**parties["delegator"], "raw_or_env": env["assent_b"], "anchor_txid": ids["assent_b"],
                      "batch_proof": t["assent_proof"]}]}
    # At formation the later freeze transaction did not yet exist.
    initial = copy.deepcopy(agreement)
    initial["assents"][0]["proof_bundle"].pop("break_txids")
    initial["assents"][0]["proof_bundle"]["credential_breaks"] = {}
    expect("formed", verifier.verify_contract_assents_v2(**initial, chain=before, journal_v2=journal))

    issuer = {**parties["issuer"], "chain": chain, "journal_v2": journal}
    earlier = {**issuer, "eval_height": issuance, "horizon_height": issuance}
    # Equal logical IDs, different indexed signatures. Only the mined subset proves issuance.
    act, alternate = env["act"], env["alternate"]
    assert act["payload"] == alternate["payload"] and sl.content_addr(act) != sl.content_addr(alternate)
    assert [[s["i"] for s in a["sigs"]] for a in (act, alternate)] == [[0, 1], [0, 2]]
    expect("act", verifier.verify_notary_act_v2(act, anchor_txid=ids["act"], **earlier))
    expect("other_subset", verifier.verify_notary_act_v2(alternate, anchor_txid=ids["act"], **earlier),
           "CRED_ANCHOR_MISSING")
    cred = {"anchor_txid": ids["credential"], "subject_proof_bundle": parties["caller"]}
    result = verifier.verify_credential_v2(env["credential"], **cred, **earlier)
    expect("credential", result)
    assert result.details["subject_epoch_matched"] is True
    expect("release", verifier.verify_release_v2(env["release"], anchor_txid=ids["release"], **issuer))
    log = {"log_ctx": t["log_ctx"], "expected_log_id": t["log_pin"]}
    expect("logged", verifier.verify_notary_act_v2(env["logged"], **log, **earlier))
    expect("frozen", verifier.verify_notary_act_v2(env["logged"], **log, **issuer),
           "CRED_ISSUER_CLOSED", "log-freeze")
    # The same issuer still proves the individual causes. A freeze is not a global role break.
    expect("unattributed", verifier.verify_notary_act_v2(act, anchor_txid=ids["act"], **issuer),
           "SEAL_SPENT", "item-withdrawal")
    expect("withdraw_act", verifier.verify_notary_act_v2(act, anchor_txid=ids["act"],
           withdrawal_doc=env["withdraw_act"], **issuer), "CRED_REVOKED_FOR_CAUSE", "item-withdrawal")
    expect("other_subset_closed", verifier.verify_notary_act_v2(alternate, anchor_txid=ids["act"], **issuer),
           "CRED_REVOKED_FOR_CAUSE")
    expect("withdraw_credential", verifier.verify_credential_v2(env["credential"], **cred, **issuer,
           withdrawal_doc=env["withdraw_credential"]), "CRED_REVOKED_FOR_CAUSE", "item-withdrawal")
    # Require the confirmed row spend and both independent quota accounts on an actual reservation.
    parent = {"issuer": parties["issuer"], "recipient": parties["delegator"],
              "anchor_txid": ids["parent"], "batch_proof": t["parent_proof"]}
    presentation = {"issuer": parties["delegator"], "recipient": parties["caller"],
                    "delegation_proof": {"parent_grant": env["parent"], "row_txid": ids["child"],
                                         "presentation": parent}}
    args = (env["invocation"], env["child"], presentation, chain, {"executor": t["executor"]}, journal)
    admitted = verifier.admit_and_reserve_v2(*args)
    expect("child", admitted, kind="reservation")
    debits = admitted.details["debits"]
    assert [(d["account"], d["amount"]) for d in debits] == [("own", "1"), ("row", "1")]
    assert debits[1]["parent_grant_id"] == sl.object_id(env["parent"]["payload"]) and debits[1]["row_ordinal"] == 1
    expect("retry", verifier.admit_and_reserve_v2(*args), "INVOKE_REPLAY")
    expect("terminated", verifier.verify_termination_v2(env["termination"], agreement, chain,
                                                        journal_v2=journal), kind="item-withdrawal")
    expect("contract_spent", verifier.verify_contract_assents_v2(**agreement, chain=chain,
                                                                 journal_v2=journal), "SEAL_SPENT")
    assert journal.pos == journal.external_witness["pos"] == 6
    return verdicts


def _mine_product_anchors(cl: RegtestCluster) -> dict[str, Any]:
    """Trace 10 product lane. Sign only after the real funding outpoints are known."""
    network = "namecoin:regtest"
    alg = "ml-dsa-65"
    env: dict[str, Any] = {}
    parties: dict[str, Any] = {}
    common: dict[str, Any] = {}
    policies: dict[str, Any] = {}
    keys: dict[str, Any] = {}
    names = []

    def setup(label: str, *, device: bool = False) -> str:
        n = 3 if label == "issuer/notary" else 1
        pairs = [pqc.keygen(alg, sl.sha256(f"trace10/products/{label}/{i}".encode())) for i in range(n)]
        pks = [sl.base64url_nopad(pk) for pk, _ in pairs]
        policies[label] = {"alg": alg, "pk": pks[0]} if device else {"alg": alg, "m": min(2, n), "pks": pks}
        keys[label] = [sk for _, sk in pairs]
        return sl.object_id(policies[label])

    def sign(label: str, payload: dict[str, Any], *, alternate: bool = False) -> dict[str, Any]:
        indices = (0, 2) if alternate else range(policies[label].get("m", 1))
        return sl.sign_v2_envelope(payload, policies[label], {i: keys[label][i] for i in indices})

    def issue(actor: str, authority: str, kind: str, **fields: Any) -> dict[str, Any]:
        label = actor + "/" + authority
        return sign(label, {**common[actor], "type": f"seallink-{kind}/2",
                            "role_policy_sha256": sl.object_id(policies[label]), **fields})

    # Distinct registered actors and independently derived grant, holder and service keys.
    for who in ("issuer", "delegator", "caller"):
        name = "id/t10-" + who
        control = who + "/control"
        preimage = {"network": network, "genesis": cl.genesis_hash, "created_at": 1765756800,
                    "controller_policy_sha256": setup(control), "recovery_policy_sha256": setup(who + "/recovery"),
                    "genesis_nonce": sl.sha256(name.encode()).hex()}
        common[who] = {"network": network, "genesis": cl.genesis_hash, "controller_epoch": 1,
                       "actor_id": sl.derive_actor_id_v2(preimage)}
        active = ("grant", "cred", "notary", "release") if who == "issuer" else ("grant",)
        roles = {r: setup(who + "/" + r) for r in active}
        record = sign(control, {**preimage, **common[who], "type": "seallink-controller-record/2",
                                "role_policies_sha256": sl.object_id(roles)})
        ctrl = sl.object_id(record["payload"])
        parties[who] = {"name": name, "proof_bundle": {"controller_records": {ctrl: record},
                        "role_policy_maps": {sl.object_id(roles): roles}, "manifests": {},
                        "credential_breaks": {}, "detached_proofs": {}}}
        owner = kp(name)
        names.append({"name": name, "owner_policy": {"kind": "key", "pk": owner["comp"]}, "owner_kp": owner,
                      "value_obj": {"link": {"c": "r", "v": 2, "ctrl": ctrl}}, "rand_label": name,
                      "self_fund": True, "skip_auto_update": True})
    cl.register_names_batch(names)
    receivers = ("act", "credential", "release", "checkpoint", "parent", "child", "withdraw_act",
                 "withdraw_credential", "freeze", "parent_seal", "child_seal", "stop",
                 "assent_a", "assent_b", "contract", "termination")
    signers = {r: kp("t10-coin-" + r) for r in receivers}
    amount = 3_000_000
    fund = cl.split_funding(1, each_sat=amount * len(receivers) + FEE_SAT)[0]
    pair = sl.canonical_branch_pair(kp("t10-a")["comp"], kp("t10-b")["comp"])
    branch = {"kind": "branch", "template": "arbiter_or_both",
              "keys": {**pair, "arbiter": signers["termination"]["comp"]}}
    spk, witness = sl.compile_script_policy(branch)
    outputs = [(amount, spk if label == "termination" else key["p2wpkh_spk"]) for label, key in signers.items()]
    funding, raw = build_signed_tx([fund], outputs)
    published = cl.broadcast_and_wait_peer(raw)
    assert published == funding
    recent = cl.mine()[0]
    start = int(cl.rpc(1, "getblockcount"))
    coins = {r: {"txid": funding, "vout": i} for i, r in enumerate(receivers)}
    seals = {r: {**coin, "script_policy": {"kind": "key", "pk": signers[r]["comp"]}} for r, coin in coins.items()}
    ids = {}

    def anchor(label: str, opcode: int, *, commitment: str | None = None, **opts: Any) -> None:
        coin = {**coins[label], "kind": "p2wpkh", "signer": signers[label], "value_sat": amount}
        if label == "termination":
            coin = {**coins[label], "value_sat": amount, "kind": "p2wsh_arbiter_or_both", "branch": "arbiter",
                    "witness_script": witness, "signers": [signers[label]], "arbiter_spec": branch["keys"]["arbiter"]}
        script = sl.encode_opreturn(opcode, commitment or sl.content_addr(env[label]), **opts)
        txid, raw_tx = build_signed_tx([coin], [(0, script), (amount - FEE_SAT, cl.fund_key["p2wpkh_spk"])])
        observed_id = cl.broadcast_and_wait_peer(raw_tx)
        assert observed_id == txid
        ids[label] = txid

    approval = {"act_kind": "document-approval", "target_sha256": sl.sha256(b"Trace 10 report").hex(),
                "purpose": "review", "approval_scope": "regtest"}
    env["act"] = issue("issuer", "notary", "notary", **approval, lifecycle="revocable", notary_seal=seals["withdraw_act"])
    env["alternate"] = sign("issuer/notary", env["act"]["payload"], alternate=True)
    env["credential"] = issue("issuer", "cred", "credential", lifecycle="revocable",
                              subject_actor_id=common["caller"]["actor_id"], subject_controller_epoch=1,
                              credential_kind="regtest/badge", claims={"qualified": True}, not_before=start,
                              not_after=start + 20, credential_seal=seals["withdraw_credential"])
    artifact = {"scheme": "sha256", "digest": sl.sha256(b"Trace 10 artifact").hex()}
    env["release"] = issue("issuer", "release", "release", artifact=artifact, target_sha256=sl.artifact_target_id(artifact),
                           product="trace10", version="1", sequence=1, lifecycle="eternal")
    log_pin = sl.sha256(b"trace10-product-log").hex()
    env["logged"] = issue("issuer", "notary", "notary", **approval, lifecycle="log_tracked", log_id=log_pin)
    leaf = sl.tagged_hash("seallink-log-entry/2", b"\x01" + bytes.fromhex(sl.content_addr(env["logged"]))).hex()
    root, paths = sl.build_log_batch_root([leaf])
    env["checkpoint"] = issue("issuer", "notary", "log-checkpoint", role="notary", log_id=log_pin, seq=1,
                              genesis_seal_outpoint=coins["checkpoint"], prev_log_outpoint=coins["checkpoint"],
                              next_log_vout=1, next_log_policy={"kind": "key", "pk": cl.fund_key["comp"]},
                              terminal=False, batch_count=1, cumulative_entries_count=1, batch_root=root,
                              denials_root=sl.SMT_EMPTY_ROOT, checkpoints_root=sl.EMPTY_CHECKPOINTS_ROOT)

    executor = {"actor_id": common["issuer"]["actor_id"], "controller_epoch": 1,
                "policy_sha256": setup("executor", device=True)}
    recipient = {"actor_id": common["caller"]["actor_id"], "controller_epoch": 1,
                 "policy_sha256": setup("caller", device=True)}
    action = {"action": "agent/brief", "target": "station:id/t10-issuer:jobs"}
    quotas = [{"kind": "seallink/count", "resource": action["target"], "unit": "starts", "max": "1", "window": "term"}]
    row = {"row_ordinal": 1, "row_coin": seals["child"], "stop_coin": seals["stop"],
           "quotas": quotas, "capabilities": [action]}
    grant = {"executor": executor, "recent_block": recent, "not_before_height": start,
             "not_after_height": start + 12, "quotas": quotas}
    env["parent"] = issue("issuer", "grant", "grant", **grant, capabilities=[{**action, "quotas": quotas}],
                          revocation={"mode": "seal", "kind": "revocable", "seal": seals["parent_seal"]},
                          recipient={"actor_id": common["delegator"]["actor_id"], "controller_epoch": 1,
                                     "policy_sha256": sl.object_id(policies["delegator/grant"])},
                          delegate={"rows": [row], "pools": quotas})
    clause = {"machine_terms": {"capabilities": [action]}}
    salt = sl.sha256(b"t10-salt").hex()
    setup("caller/arbiter")
    participants = [{"actor_id": common[r]["actor_id"], "controller_epoch": 1, "party_id": r,
                     "policy_sha256": sl.object_id(policies[r + "/grant"])} for r in ("issuer", "delegator")]
    env["contract"] = {"type": "seallink-contract/2", "network": network, "genesis": cl.genesis_hash,
                       "window": {"not_before_height": start, "not_after_height": start + 20}, "parties": participants,
                       "contract_salt": sl.sha256(b"t10-contract").hex(), "machine_clause_indices": [0],
                       "clause_commitments": [sl.clause_commit(salt, clause)], "seal": {**coins["termination"],
                       "script_policy": branch}, "arbiter_signing_policy": policies["caller/arbiter"]}
    cid = sl.object_id(env["contract"])
    issued = int(cl.rpc(1, "getblockheader", recent)["mediantime"])
    for label, who in (("assent_a", "issuer"), ("assent_b", "delegator")):
        env[label] = issue(who, "grant", "assent", target_type="seallink-contract/2", target_id=cid,
                           party_id=who, issued_at=issued, expires_at=issued + 3600, nonce=sl.sha256(label.encode()).hex())
    anchor("assent_a", 1)
    assent_addr = sl.content_addr(env["assent_b"])
    assent_root, assent_paths = sl.build_merkle_tree([assent_addr])
    anchor("assent_b", 2, commitment=assent_root)
    addr = sl.content_addr(env["parent"])
    batch, proofs = sl.build_merkle_tree([addr])
    anchor("parent", 2, commitment=batch)
    cl.mine()
    env["child"] = issue("delegator", "grant", "grant", **grant, capabilities=[action], recipient=recipient,
                         parent={"grant_id": sl.object_id(env["parent"]["payload"]), "row_ordinal": 1},
                         revocation={"mode": "seal", "kind": "revocable", "seal": seals["child_seal"]})
    for label, code in (("child", 1), ("act", 4), ("credential", 9), ("release", 9), ("checkpoint", 20)):
        anchor(label, code)
    anchor("contract", 7, commitment=cid)
    block = cl.mine()[0]
    header = cl.rpc(1, "getblockheader", block)
    formation = cl.new_cold_observer(network=network).build_chain_view(
        extra_names=[parties[k]["name"] for k in ("issuer", "delegator")],
        extra_txids=[ids[k] for k in ("assent_a", "assent_b", "contract")],
        extra_outpoints=[(funding, coins["termination"]["vout"])], extra_policies=[branch])
    # The next block spends the agreement, withdraws both items and freezes the log at its first checkpoint.
    env["termination"] = issue("caller", "arbiter", "termination", contract_id=cid, termination_branch="arbiter",
                               reason="ended", issued_at=header["time"])
    anchor("termination", 8)
    for target, role, kind, opcode in (("act", "notary", "notary", 5), ("credential", "cred", "credential", 10)):
        label = "withdraw_" + target
        env[label] = issue("issuer", role, "credential-withdrawal", target_kind=kind, reason_code="superseded",
                           withdrawn_id=sl.object_id(env[target]["payload"]), issued_at=header["time"])
        anchor(label, opcode)
    env["freeze"] = sign("issuer/control", {**common["issuer"], "type": "seallink-credential-break/2",
                         "authorizing_policy_sha256": sl.object_id(policies["issuer/control"]), "log_id": log_pin,
                         "role": "log_seal", "affected_role": "notary", "cutoff_height": header["height"]})
    break_id = sl.object_id(env["freeze"]["payload"])
    anchor("freeze", 11, commitment=break_id, h_c=header["height"], version=2)
    cl.mine()
    issuer = parties["issuer"]["proof_bundle"]
    issuer["credential_breaks"][break_id] = env["freeze"]
    issuer["break_txids"] = [ids["freeze"]]

    # Supply lookup hints only. All raw transaction bytes, heights and spentness come from peer B.
    observer = cl.new_cold_observer(network=network)
    chain = observer.build_chain_view(extra_names=[p["name"] for p in parties.values()],
                                      extra_txids=list(ids.values()), extra_block_hashes=[recent], extra_policies=[branch],
                                      extra_outpoints=[(funding, i) for i in range(len(coins))] + [(ids["checkpoint"], 1)])
    raw_txs = {label: observer.read_rpc("getrawtransaction", tid, False) for label, tid in ids.items()}
    now = chain["rebracket_tip"]["now"]
    args = {"task_id": "regtest", "brief_sha256": sl.sha256(b"trace10-job").hex(), "max_duration_sec": "90"}
    env["invocation"] = sign("caller", {**common["caller"], "type": "seallink-invocation/2", **action,
                             "caller_policy_sha256": recipient["policy_sha256"], "executor_actor_id": executor["actor_id"],
                             "grant_id": sl.object_id(env["child"]["payload"]), "arguments": args,
                             "arguments_sha256": sl.object_id(args), "nonce": sl.sha256(b"trace10-call").hex(),
                             "issued_at": now, "expires_at": now + 120})
    key = "act:" + sl.object_id(env["logged"]["payload"]) + "|*"
    log = {"head": {"checkpoint": env["checkpoint"], "checkpoint_txid": ids["checkpoint"]},
           "issuance_checkpoint_id": sl.object_id(env["checkpoint"]["payload"]), "batch_proof": paths[leaf],
           "status": {"proof": sl.smt_prove({}, key)}}
    return {"envelopes": env, "parties": parties, "executor": executor, "parent_proof": proofs[addr],
            "formation_chain": formation, "assent_proof": assent_paths[assent_addr],
            "opening": {"index": 0, "clause": clause, "salt": salt},
            "txids": ids, "raw_transactions": raw_txs, "observed_chain": chain, "log_ctx": log, "log_pin": log_pin}


def run_trace_10(cl: RegtestCluster) -> dict[str, Any]:
    """Mine one rolling lineage. Each judgment uses a fresh restricted reader on Node B."""
    name = "id/t10-continuity"
    network = "namecoin:regtest"
    genesis = cl.genesis_hash
    verifier = sv.Tier1Verifier(pinned_network=network, pinned_genesis=genesis,
                                enabled_profiles=frozenset({"seallink_v2"}))
    journal = sv.FencedJournal(sl.sha256(b"trace10-journal").hex(), chain_scope=(network, genesis))
    bundle: dict[str, Any] = {k: {} for k in ("controller_records", "detached_proofs", "role_policy_maps",
                                             "manifests", "credential_breaks")}
    verdicts: dict[str, str] = {}
    policies, signers = {}, {}
    for label in ("A", "B", "C", "R", "grant", "release", "manifest"):
        alg = "slh-dsa-sha2-192s" if label == "R" else "ml-dsa-65"
        seed = hashlib.shake_256(b"seallink/nc28/trace10/" + label.encode()).digest(72 if label == "R" else 32)
        parts = (seed[:24], seed[24:48], seed[48:]) if label == "R" else (seed,)
        public, secret = pqc.keygen(alg, *parts)
        policies[label] = {"alg": alg, "m": 1, "pks": [sl.base64url_nopad(public)]}
        signers[label] = secret
    pins = {k: sl.object_id(v) for k, v in policies.items()}
    roles = {role: pins[role] for role in ("grant", "release", "manifest")}
    bundle["role_policy_maps"][sl.object_id(roles)] = roles
    preimage = {"controller_policy_sha256": pins["A"], "created_at": 1765756800, "genesis": genesis,
                "genesis_nonce": sl.sha256(b"trace10-genesis").hex(), "network": network,
                "recovery_policy_sha256": pins["R"]}
    actor = sl.derive_actor_id_v2(preimage)
    common = {"actor_id": actor, "controller_epoch": 1, "network": network, "genesis": genesis}

    def sign(label: str, payload: dict[str, Any]) -> dict[str, Any]:
        return sl.sign_v2_envelope(payload, policies[label], {0: signers[label]})

    def record(signer: str, controller: str, *, epoch: int = 1, prev: str | None = None, end: bool = False) -> str:
        payload = {**preimage, **common, "type": "seallink-controller-record/2",
                   "controller_policy_sha256": pins[controller], "controller_epoch": epoch,
                   "role_policies_sha256": sl.object_id(roles)}
        if prev:
            payload["prev_ctrl_id"] = prev
        if end:
            payload["terminated"] = True
        ctrl = sl.object_id(payload)
        bundle["controller_records"][ctrl] = sign(signer, payload)
        if prev and not end:
            acceptance = sign(controller, payload)
            bundle["detached_proofs"][ctrl] = {"successor_acceptance": {k: acceptance[k] for k in ("policy", "sigs")}}
        return ctrl

    def compromise(role: str, label: str, signer: str, cutoff: int) -> bytes:
        payload = {**common, "type": "seallink-credential-break/2", "role": role,
                   "authorizing_policy_sha256": pins[signer], "broken_policy_sha256": pins[label],
                   "cutoff_height": cutoff}
        bid = sl.object_id(payload)
        bundle["credential_breaks"][bid] = sign(signer, payload)
        return sl.encode_opreturn(0x0B, bid, h_c=cutoff, version=2)

    def snapshot(*, standalone: bool = True) -> sv.ChainView:
        observer = cl.new_cold_observer(network=network)
        raw = observer.build_chain_view(extra_names=[name], extra_txids=bundle.get("break_txids") if standalone else [])
        assert _validate_chainview_snapshot(raw) is None
        chain = sv.ChainView(raw)
        assert chain.network == network and chain.genesis == genesis and chain.name_expiry_blocks == 30
        assert not raw["names"][name].get("history_truncated")
        return chain

    def resolve(label: str, chain: sv.ChainView, ctrl: str, epoch: int = 1, *,
                code: str | None = None, proofs: dict[str, Any] | None = None, **kwargs: Any) -> None:
        state, error = verifier.resolve_controller_v2(name, chain, proofs if proofs is not None else bundle,
                                                      journal=journal, **kwargs)
        assert error == code, (label, error, code)
        if code is None:
            assert (state["actor_id"], state["controller_epoch"], state["active_ctrl_id"]) == (actor, epoch, ctrl)
        verdicts[label] = error or "PASS"

    def check_role(label: str, role: str, chain: sv.ChainView, code: str | None = None, **kwargs: Any) -> None:
        proofs = copy.deepcopy(bundle)
        if not kwargs.pop("standalone", True):
            proofs.pop("break_txids")
        result = verifier.verify_v2_role_authority(envelopes[role], name, chain, proofs, role=role, **kwargs)
        assert result.refusal_code == code, (label, result.refusal_code, code)
        if code is None:
            assert result.verdict == "ADMIT" and result.details["controller_epoch"] == 1
        verdicts[label] = result.refusal_code or "PASS"

    def evidence(chain: sv.ChainView, txid: str, vout: int) -> dict[str, Any]:
        # No writer-provided transaction hex is accepted as Node B evidence.
        rpc = cl.new_cold_observer(network=network).read_rpc
        tx = rpc("getrawtransaction", txid, True)
        height = int(rpc("getblockheader", tx["blockhash"])["height"])
        assert chain.raw["blocks"][tx["blockhash"]] == height
        assert sl.parse_raw_tx(bytes.fromhex(tx["hex"]))["txid"] == txid
        return {"observation": "confirmed", "txid": txid, "vout": vout, "raw_tx_hex": tx["hex"],
                "block_height": height, "block_hash": tx["blockhash"]}

    # Path A binds the initial controller to a real self-funded FIRSTUPDATE.
    cr1 = record("A", "A")
    value = {"link": {"c": "r", "v": 2, "ctrl": cr1}}
    owner = kp("t10-0")
    rec = cl.register_names_batch([{"name": name, "owner_policy": {"kind": "key", "pk": owner["comp"]},
                                    "value_obj": value, "rand_label": name, "owner_kp": owner,
                                    "self_fund": True, "skip_auto_update": True}])[name]
    chain = snapshot()
    resolve("genesis", chain, cr1)
    assert chain.get_name(name)["updates"][0]["firstupdate_self_funded"]
    first_height = rec["height"]

    def renew(index: int, *, keep: bool = False, script: bytes | None = None) -> str:
        nonlocal owner
        nxt = owner if keep else kp(f"t10-{index}")
        txid, _ = cl.update_name_p2wpkh(rec, name, owner, value, new_owner_policy={"kind": "key", "pk": nxt["comp"]},
                                        extra_outputs=[(0, script)] if script else None)
        owner = nxt
        return txid

    renew(1)
    resolve("renew", snapshot(), cr1)
    renew(2, keep=True)
    resolve("same_script", snapshot(), cr1, code="NAME_WRITER_UNVERIFIED")
    assert not journal.closures
    renew(3)
    resolve("resume", snapshot(), cr1)

    manifest = sign("manifest", {**common, "type": "seallink-manifest/2", "role_policy_sha256": pins["manifest"],
                                 "seq": 1, "mirror_endpoints": [{"url": "https://mirror.example/trace10"}]})
    address = sl.content_addr(manifest)
    bundle["manifests"][address] = manifest
    value["m"] = {"h": address, "s": 1}
    renew(4)
    chain = snapshot()
    resolve("manifest", chain, cr1, require_manifest=True)
    tampered = copy.deepcopy(bundle)
    tampered["manifests"][address]["payload"]["seq"] = 2
    resolve("tampered", chain, cr1, proofs=tampered, code="MANIFEST_MISMATCH", require_manifest=True)

    cr2 = record("A", "B", prev=cr1)
    value["link"]["ctrl"] = cr2
    renew(5)
    chain = snapshot()
    rotation_height = chain.tip_height
    resolve("planned_rotation", chain, cr2, require_manifest=True)
    envelopes = {
        "grant": sign("grant", {**common, "type": "seallink-grant/2", "role_policy_sha256": pins["grant"],
                                "recipient": {"actor_id": sl.sha256(b"recipient").hex(), "controller_epoch": 1,
                                              "policy_sha256": pins["grant"]},
                                "capabilities": [{"action": "mail/read", "target": "mailbox/42"}],
                                "not_before_height": first_height, "not_after_height": first_height + 100,
                                "recent_block": chain.tip_hash, "revocation": rec["registration"]}),
        "release": sign("release", {**common, "type": "seallink-release/2", "role_policy_sha256": pins["release"],
                                    "artifact": {"scheme": "sha256", "digest": sl.sha256(b"test").hex()},
                                    "target_sha256": sl.sha256(b"target").hex(), "product": "trace10",
                                    "version": "1", "sequence": 1}),
    }
    check_role("release_before", "release", chain)

    # Prove standalone W inclusion first. Mine the same ID in name history
    # and verify it again without a txid hint or any journal state.
    coin = cl.split_funding(1, each_sat=3_000_000)[0]
    cutoff = cl.rpc(1, "getblockcount") + 1
    scoped = compromise("release", "release", "B", cutoff)
    tid, raw = build_signed_tx([coin], [(0, scoped), (coin["value_sat"] - FEE_SAT, cl.fund_key["p2wpkh_spk"])])
    assert cl.broadcast_and_wait_peer(raw) == tid
    cl.mine()
    bundle["break_txids"] = [tid]
    chain = snapshot()
    check_role("standalone", "release", chain, "CRED_ISSUER_CLOSED", eval_height=cutoff)
    check_role("before_cutoff", "release", chain, eval_height=cutoff - 1)
    evidence_w = evidence(chain, tid, 0)
    name_tid = renew(6, script=scoped)
    name_chain = snapshot(standalone=False)
    assert name_chain.get_tx(tid) is None
    check_role("name_history", "release", name_chain, "CRED_ISSUER_CLOSED", standalone=False)
    chain = snapshot()
    check_role("deduplicated_release", "release", chain, "CRED_ISSUER_CLOSED", journal=journal)
    check_role("unaffected_grant", "grant", chain, journal=journal)
    assert len(journal.closures) == 1
    evidence_name = evidence(chain, name_tid, 1)

    # The cold policy closes B and authorizes C in the same mined name update.
    cr3 = record("R", "C", epoch=2, prev=cr2)
    value["link"]["ctrl"] = cr3
    value.pop("m")
    control = compromise("control", "B", "R", chain.tip_height + 2)
    control_tid = renew(7, script=control)
    chain = snapshot()
    resolve("atomic_recovery", chain, cr3, epoch=2)
    check_role("old_grant", "grant", chain, "CONTROLLER_CONTINUITY_INVALID", journal=journal)
    evidence_control = evidence(chain, control_tid, 1)
    prior = copy.deepcopy(journal.closures)
    assert len(prior) == 2
    withheld = copy.deepcopy(bundle)
    del withheld["controller_records"][cr1]
    resolve("withheld", chain, cr3, proofs=withheld, code="CONTROLLER_PROOF_UNAVAILABLE")
    assert journal.closures == prior

    cr4 = record("R", "C", epoch=2, prev=cr3, end=True)
    value["link"]["ctrl"] = cr4
    term_txid = renew(8)
    chain = snapshot()
    resolve("retired", chain, cr4, code="SUBJECT_ENDED")
    resolve("historical", chain, cr2, eval_height=rotation_height, require_manifest=True)
    assert journal.closures[f"controller_ended:{actor}"] == {
        "actor_id": actor, "ctrl_id": cr4, "txid": term_txid, "effective_height": chain.tip_height}
    heights = [u["confirmed_height"] for u in chain.get_name(name)["updates"]]
    assert len(heights) == 9 and all(0 < b - a < 30 for a, b in zip(heights, heights[1:]))
    products = _mine_product_anchors(cl)
    products["verdicts"] = _check_product_anchors(products)
    return {"network": network, "name": name, "actor_id": actor, "name_expiry_blocks": chain.name_expiry_blocks,
            "product_anchors": products,
            "renewal_heights": heights, "rotation_height": rotation_height, "verdicts": verdicts,
            "controller_ids": [cr1, cr2, cr3, cr4], "proof_bundle": bundle, "role_envelopes": envelopes,
            "observed_chain": chain.raw, "closures": journal.closures,
            "break_provenance": {"release_standalone": evidence_w, "release_name": evidence_name,
                                 "control_name": evidence_control}}



def _check_trace_10(t: dict[str, Any], legacy: dict[str, Any]) -> None:
    """Independently re-decode both layouts and replay the recorded Node B view."""
    chain = sv.ChainView(t["observed_chain"])
    assert _validate_chainview_snapshot(chain.raw) is None
    assert t["network"] == chain.network == "namecoin:regtest"
    assert t["name_expiry_blocks"] == chain.name_expiry_blocks == 30
    products = t["product_anchors"]
    assert products["observed_chain"]["genesis"] == chain.genesis
    assert _check_product_anchors(products) == products["verdicts"]
    name, proofs, actor = t["name"], t["proof_bundle"], t["actor_id"]
    rows = chain.get_name(name)["updates"]
    heights = [u["confirmed_height"] for u in rows]
    assert len(heights) == 9 and heights == t["renewal_heights"]
    assert all(0 < b - a < 30 for a, b in zip(heights, heights[1:]))
    assert t["rotation_height"] == heights[5]
    scripts = [sl.parse_name_output_raw(bytes.fromhex(u["output_script_hex"])) for u in rows]
    assert [i for i in range(1, 9) if scripts[i]["trailing_script_pubkey"] == scripts[i-1]["trailing_script_pubkey"]] == [2]
    ctrl = t["controller_ids"]
    assert len(set(ctrl)) == 4
    assert [json.loads(rec["value_bytes"])["link"]["ctrl"] for rec in scripts] == [ctrl[0]] * 5 + [ctrl[1]] * 2 + ctrl[2:]
    assert [proofs["controller_records"][k]["policy"]["alg"] for k in ctrl] == [
        "ml-dsa-65", "ml-dsa-65", "slh-dsa-sha2-192s", "slh-dsa-sha2-192s"]
    raw = t["break_provenance"]
    assert set(raw) == {"release_standalone", "release_name", "control_name"}
    assert len({r["txid"] for r in [legacy, *raw.values()]}) == 4
    assert raw["release_name"]["txid"] == rows[6]["txid"]
    assert raw["control_name"]["txid"] == rows[7]["txid"]
    assert [raw["release_standalone"]["txid"]] == proofs["break_txids"]
    ids = {}
    for label, evidence in {"legacy": legacy, **raw}.items():
        tx = sl.parse_raw_tx(bytes.fromhex(evidence["raw_tx_hex"]))
        assert evidence["observation"] == "confirmed" and evidence["txid"] == tx["txid"]
        output = tx["vout"][evidence["vout"]]
        script = output["script_pubkey"]
        assert output["value_sat"] == 0 and len(script) == 50 and script[:8] == b"\x6a\x05SLNK\x0b\x2a"
        decoded = sl.decode_opreturn(script, allow_v2=label != "legacy")
        assert decoded["version"] == (1 if label == "legacy" else 2)
        if label == "legacy":
            continue
        observed = chain.get_tx(tx["txid"])
        assert observed["outputs"][str(evidence["vout"])]["script_pubkey_hex"] == script.hex()
        assert observed["block_hash"] == evidence["block_hash"]
        assert observed["confirmed_height"] == evidence["block_height"]
        assert chain.raw["blocks"][evidence["block_hash"]] == evidence["block_height"]
        ids[label] = decoded["commitment"]
        p = proofs["credential_breaks"][ids[label]]["payload"]
        assert p["role"] == label.split("_")[0] and sl.object_id(p) == ids[label]
        assert p["cutoff_height"] == decoded["h_c"]
    assert ids["release_name"] == ids["release_standalone"] != ids["control_name"]
    v = sv.Tier1Verifier(pinned_network=chain.network, pinned_genesis=chain.genesis,
                         enabled_profiles=frozenset({"seallink_v2"}))
    journal = sv.FencedJournal(sl.sha256(b"trace10-journal").hex(), chain_scope=(chain.network, chain.genesis))
    # A replay, including the same-script suspension, must derive the recorded outcome.
    for i, label in enumerate(("genesis", "renew", "same_script", "resume", "manifest", "planned_rotation",
                               "deduplicated_release", "atomic_recovery", "retired")):
        state, error = v.resolve_controller_v2(
            name, chain, proofs, at_height=heights[i], require_manifest=i in (4, 5),
            require_role="release" if i == 6 else None, journal=journal)
        expected = {2: "NAME_WRITER_UNVERIFIED", 6: "CRED_ISSUER_CLOSED", 8: "SUBJECT_ENDED"}.get(i)
        assert error == expected and t["verdicts"][label] == (error or "PASS")
        if state is not None:
            assert state["actor_id"] == actor and state["controller_epoch"] == (2 if i == 7 else 1)
    assert journal.closures == t["closures"] and len(journal.closures) == 3
    assert journal.closures[f"controller_ended:{actor}"]["effective_height"] == heights[-1]
    release_h = raw["release_standalone"]["block_height"]
    for label, role, height, want in (
        ("release_before", "release", heights[5], None),
        ("before_cutoff", "release", release_h - 1, None),
        ("standalone", "release", release_h, "CRED_ISSUER_CLOSED"),
        ("name_history", "release", heights[6], "CRED_ISSUER_CLOSED"),
        ("unaffected_grant", "grant", heights[6], None),
        ("old_grant", "grant", heights[7], "CONTROLLER_CONTINUITY_INVALID"),
    ):
        check = v.verify_v2_role_authority(t["role_envelopes"][role], name, chain, proofs, role=role,
                                           at_height=heights[7], eval_height=height, journal=journal)
        assert check.refusal_code == want and t["verdicts"][label] == (want or "PASS")
    historical, err = v.resolve_controller_v2(name, chain, proofs, eval_height=heights[5], require_manifest=True,
                                               journal=journal)
    assert not err and historical["active_ctrl_id"] == ctrl[1] and t["verdicts"]["historical"] == "PASS"
    for label, code in (("withheld", "CONTROLLER_PROOF_UNAVAILABLE"), ("tampered", "MANIFEST_MISMATCH")):
        trial = copy.deepcopy(proofs)
        if label == "withheld":
            del trial["controller_records"][ctrl[0]]
        else:
            next(iter(trial["manifests"].values()))["payload"]["seq"] += 1
        _, err = v.resolve_controller_v2(name, chain, trial, at_height=heights[7], journal=journal)
        assert err == t["verdicts"][label] == code and journal.closures == t["closures"]



TRACE11 = "trace_11_draft29_v2_curator_artifact_live_mined"
_T11_PACKAGE = {"scheme": "works.relux.curator/dir-tree-sha256",
                "digest": "82b44c753ec04b7b5b190fe60e094e6ae2bdb8d2696c79e34f050d93d183aa4d"}
_T11_TARGET = "3b94482f20c10578d806133b1824239dc4bc604da81bb1728db25132e22d3105"
_T11_KEY = "target:" + _T11_TARGET + "|*"
_T11_MODULES = ["core", "artifact-release-v1", "notarization-v1", "transparency-v1"]
_T11_ALGS = {"publisher": "ml-dsa-65", "north": "ml-dsa-65", "south": "slh-dsa-sha2-192s"}
# observation -> (independent journal, expected refusal, ordered record kinds)
_T11_CASES = {
    "direct": ("direct", None, []),
    "withheld": ("direct", None, ["item-withdrawal"]),
    "attributed": ("direct", None, ["item-withdrawal"]),
    "retry": ("direct", None, []),
    "strict": ("direct", "CRED_REVOKED_FOR_CAUSE", []),
    "batch": ("counter", None, ["log-head"]),
    "heartbeat": ("counter", None, ["log-head"]),
    "hardened": ("three", None, ["log-head"] * 3),
    "veto": ("three", "ARTIFACT_POLICY_DENIED", []),
    "reinstated": ("three", None, ["log-head"]),
    "freeze": ("three", "CRED_ISSUER_CLOSED", ["log-freeze"]),
    "retry-freeze": ("three", "CRED_ISSUER_CLOSED", []),
    "before-cutoff": ("three", None, []),
    "before-confirmation": ("three", None, []),
    "historical": ("three", None, []),
}


def _t11_hash(text: str) -> str:
    return sl.sha256(("trace11/" + text).encode()).hex()


def _t11_leaf(tag: int, env: dict[str, Any]) -> str:
    return sl.tagged_hash("seallink-log-entry/2", bytes([tag]) + bytes.fromhex(sl.content_addr(env))).hex()


def _t11_journal(j: sv.FencedJournalV2) -> dict[str, Any]:
    return copy.deepcopy(dict(journal_id=j.journal_id, entries=j.entries, witness=j.external_witness,
                              store_commitment=j.commitment))


def _t11_observe(label: str, view: dict[str, Any], request: dict[str, Any],
                 stores: dict[str, Any]) -> dict[str, Any]:
    """A fresh process could execute this step with just its request, cold snapshot and before image."""
    lane, refusal, kinds = _T11_CASES[label]
    scope = view["network"], view["genesis"]
    jid = _t11_hash(lane)
    if lane in stores:
        prefix = stores[lane]
        j = sv.FencedJournalV2.replay_persisted_entries(
            jid, [sl.jcs_encode(e) for e in prefix["entries"]], chain_scope=scope, enabled_modules=_T11_MODULES,
            store_commitment=prefix["store_commitment"], external_witness=copy.deepcopy(prefix["witness"]))
        assert _t11_journal(j) == prefix
    else:
        j = sv.FencedJournalV2(jid, chain_scope=scope, enabled_modules=_T11_MODULES)
    before = _t11_journal(j)
    v = sv.Tier1Verifier(*scope, enabled_profiles=frozenset({"seallink_v2"}), enabled_modules=_T11_MODULES)
    out = v.build_curator_artifact_evidence_v2(**request, chain=sv.ChainView(view), journal_v2=j)
    assert (out.verdict, out.refusal_code) == ("REFUSE" if refusal else "ADMIT", refusal), (
        label, out.verdict, out.refusal_code, out.details.get("diagnostics", {}).get("issues"))
    assert j.entries[:len(before["entries"])] == before["entries"]
    assert out.journal_writes == j.entries[len(before["entries"]):]
    assert [e["kind"] for e in out.journal_writes] == kinds, (label, [e["kind"] for e in out.journal_writes])
    assert (j.pos, j.commitment) == (j.external_witness["pos"], j.external_witness["commitment"])
    stores[lane] = _t11_journal(j)
    if not kinds:
        assert before == stores[lane]
    result = dict(operation="build_curator_artifact_evidence_v2", verdict=out.verdict,
                  journal_writes=out.journal_writes, **out.details)
    if refusal:
        result["refusal_code"] = refusal
    assert not sv.validate_against_schema("runner-contract.schema.json#/$defs/CuratorEvidenceV2Result", result)
    data = result["diagnostics" if refusal else "evidence"]
    point = data["observation_point"]
    for h, bh in (("block_height", "block_hash"), ("eval_height", "eval_block_hash")):
        assert view["blocks"][point[bh]] == point[h]
    assert (point["eval_height"], point["block_height"]) == (request["eval_height"], request["horizon_height"])
    assert request["eval_height"] <= request["horizon_height"] <= view["tip_height"]
    assert data["break_status"] == "none"
    acts = data["presented_acts"]
    if lane == "direct":
        if not refusal:
            assert data["evidence_mode"] == "seallink_direct_release" and data["veto_coverage"] == "presented_only"
        assert "per_authority_status" not in data
        statuses = {a["notary_name"]: (a["withdrawal_status"], a["cause_verified"]) for a in acts}
        status = {"direct": "none", "withheld": "seal_spent"}.get(label, "revoked_for_cause")
        assert statuses == {"id/t11-north": (status, status == "revoked_for_cause"), "id/t11-south": ("none", False)}
        if kinds:
            a = request["acts"][0]
            fact = out.journal_writes[0]["body"]
            assert fact["subject_id"] == sl.object_id(a["raw_or_env"]["payload"])
            assert fact["cause_verified"] == (label == "attributed")
            if label == "attributed":
                assert fact["withdrawal_content_addr"] == before["entries"][0]["body"]["cause_commitment"]
    else:
        rows = data["per_authority_status"]
        if not refusal:
            assert data["evidence_mode"] == "seallink_transparency"
            assert data["veto_coverage"] == ("none" if lane == "counter" else "complete")
            assert len(rows) == (1 if lane == "counter" else 3) and all(r["fresh"] for r in rows)
            assert len(acts) == (0 if lane == "counter" else 2)
        if label == "reinstated":
            assert any(s["key"] == _T11_KEY and s["status"] == "clear" and s.get("denial_state_seq") == 2
                       for r in rows for s in r["subjects"])
        if label == "veto":
            assert any(s["key"] == _T11_KEY and s["status"] == "vetoed" for r in rows for s in r["subjects"])
            assert not data.get("log_failures")
        if label in ("freeze", "retry-freeze"):
            assert data["veto_coverage"] == "incomplete" and data["log_failures"]
            assert len(acts) == 1 and acts[0]["notary_name"] == "id/t11-north"
            assert not any(s["status"] in ("revoked", "vetoed") for r in rows for s in r["subjects"])
    return dict(before=before, result=result, after=copy.deepcopy(stores[lane]))


class _Trace11Log:
    """Build real 0x14 successors and portable proofs. All txids come from broadcasts to Node A."""

    def __init__(self, name: str, genesis: dict[str, Any], issue: Any, anchor: Any) -> None:
        self.name = name
        self.who = "publisher" if name == "counter" else name
        self.role = "release" if self.who == "publisher" else "notary"
        self.log_id = _t11_hash("log/" + name)
        self.issue, self.anchor = issue, anchor
        self.genesis = genesis
        self.chain: list[dict[str, Any]] = []
        self.history: list[bytes] = []
        self.paths: list[dict[str, Any]] = []
        self.count = 0
        self.denials: dict[str, str] = {}
        self.status: dict[str, Any] = {}

    def append(self, issued: tuple = (), record: dict[str, Any] | None = None) -> None:
        seq = len(self.chain) + 1
        batch = [_t11_leaf(1, obj) for obj in issued]
        if record:
            tag = 2 if record["payload"]["type"] == "seallink-log-revocation/2" else 3
            batch.append(_t11_leaf(tag, record))
            self.denials[_T11_KEY] = sl.content_addr(record)
        root, paths = sl.build_log_batch_root(batch)
        link = {}
        prev = self.genesis
        if self.chain:
            tip = self.chain[-1]
            link["prev_checkpoint_id"] = sl.checkpoint_state_id(tip["checkpoint"]["payload"])
            prev = {"txid": tip["checkpoint_txid"], "vout": 1}
        self.count += len(batch)
        key = kp(f"t11-{self.name}-{seq}")
        env = self.issue(self.who, "log-checkpoint", role=self.role, log_id=self.log_id, seq=seq,
                         genesis_seal_outpoint=self.genesis, prev_log_outpoint=prev, terminal=False,
                         next_log_vout=1, next_log_policy={"kind": "key", "pk": key["comp"]},
                         batch_count=len(batch), cumulative_entries_count=self.count, batch_root=root,
                         denials_root=sl.smt_root(self.denials),
                         checkpoints_root=sl.rfc9162_mth(self.history).hex(), **link)
        txid = self.anchor(f"{self.name}-{seq}", 20, env, coin=self.name, successor=key)
        self.chain.append(dict(checkpoint=env, checkpoint_txid=txid))
        self.history.append(sl.ckpt_leaf(seq, sl.checkpoint_state_id(env["payload"])))
        self.paths.append(paths)
        if record:
            self.status = dict(checkpoint_id=sl.object_id(env["payload"]), record=record,
                               batch_proof=paths[batch[-1]])

    def packets(self, party: dict[str, Any], obj: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        # All issuance in this trace is in the first batch of each log.
        prefix = "rel:" if self.role == "release" else "act:"
        item_key = prefix + sl.object_id(obj["payload"]) + "|*"
        ctx = dict(head=self.chain[-1], predecessor_chain=self.chain[:-1])
        target = dict(proof=sl.smt_prove(self.denials, _T11_KEY), **self.status)
        item = dict(**party, raw_or_env=obj,
                    log_ctx=dict(**ctx, issuance_checkpoint_id=sl.object_id(self.chain[0]["checkpoint"]["payload"]),
                                 batch_proof=self.paths[0][_t11_leaf(1, obj)],
                                 status={"proof": sl.smt_prove(self.denials, item_key)}, target_status=target))
        veto = dict(**party, log_ctx=ctx, statuses={_T11_KEY: target})
        return item, veto


def run_trace_11(cl: RegtestCluster) -> dict[str, Any]:
    """Mine solely on A and execute every producer call on an unmodified, bracketed Node B view."""
    network = "namecoin:regtest"
    assert sl.artifact_target_id(_T11_PACKAGE) == _T11_TARGET
    entry_hash = cl.rpc(1, "getbestblockhash")
    names, parties, common, policies, keys = [], {}, {}, {}, {}

    def setup(who: str, role: str) -> str:
        alg = _T11_ALGS[who] if role == "notary" else "ml-dsa-65"
        seed = hashlib.shake_256(f"seallink/nc28/trace11/{who}/{role}".encode()).digest(72)
        parts = (seed[:24], seed[24:48], seed[48:]) if alg == "slh-dsa-sha2-192s" else (seed[:32],)
        pk, keys[who, role] = pqc.keygen(alg, *parts)
        policy = policies[who, role] = dict(alg=alg, m=1, pks=[sl.base64url_nopad(pk)])
        return sl.object_id(policy)

    def sign(who: str, authority: str, kind: str, **fields: Any) -> dict[str, Any]:
        payload = {**common[who], "type": f"seallink-{kind}/2", **fields}
        if authority != "control":
            payload["role_policy_sha256"] = sl.object_id(policies[who, authority])
        return sl.sign_v2_envelope(payload, policies[who, authority], {0: keys[who, authority]})

    def issue(who: str, kind: str, **fields: Any) -> dict[str, Any]:
        return sign(who, "release" if who == "publisher" else "notary", kind, **fields)

    for who in _T11_ALGS:
        name = "id/t11-" + who
        genesis = dict(network=network, genesis=cl.genesis_hash, created_at=1765756800,
                       controller_policy_sha256=setup(who, "control"), recovery_policy_sha256=setup(who, "recovery"),
                       genesis_nonce=_t11_hash(name))
        common[who] = dict(network=network, genesis=cl.genesis_hash, controller_epoch=1,
                           actor_id=sl.derive_actor_id_v2(genesis))
        role = "release" if who == "publisher" else "notary"
        roles = {role: setup(who, role)}
        record = sign(who, "control", "controller-record", **genesis, role_policies_sha256=sl.object_id(roles))
        ctrl = sl.object_id(record["payload"])
        bundle = dict(controller_records={ctrl: record}, role_policy_maps={sl.object_id(roles): roles},
                      manifests={}, credential_breaks={}, detached_proofs={})
        parties[who] = dict(name=name, proof_bundle=bundle)
        owner = kp(name)
        names.append(dict(name=name, owner_policy={"kind": "key", "pk": owner["comp"]}, owner_kp=owner,
                          value_obj={"link": {"c": "r", "v": 2, "ctrl": ctrl}}, rand_label=name,
                          self_fund=True, skip_auto_update=True))
    registered = cl.register_names_batch(names)
    # Signed seals name these existing outputs, never the future anchor transaction.
    labels = ("release", "review-north", "review-south", "withdraw", "other-seal", "counter",
              "publisher", "north", "south", "freeze")
    amount = 3_000_000
    fund = cl.split_funding(1, each_sat=amount * len(labels) + FEE_SAT)[0]
    signers = {k: kp("t11-coin-" + k) for k in labels}
    funding, raw = build_signed_tx([fund], [(amount, k["p2wpkh_spk"]) for k in signers.values()])
    assert cl.broadcast_and_wait_peer(raw) == funding
    blocks = [entry_hash, cl.mine()[0]]
    points = {k: dict(txid=funding, vout=i) for i, k in enumerate(labels)}
    coins = {k: dict(**points[k], kind="p2wpkh", signer=signers[k], value_sat=amount) for k in labels}
    outpoints = [(funding, i) for i in range(len(labels))]
    ids, envelopes, views, steps, stores = {}, {}, {}, [], {}

    def anchor(label: str, opcode: int, env: dict[str, Any], *,
               coin: str = "", successor: dict[str, Any] | None = None) -> str:
        if opcode == 11:
            frame = sl.encode_opreturn(11, sl.object_id(env["payload"]), h_c=env["payload"]["cutoff_height"], version=2)
        else:
            frame = sl.encode_opreturn(opcode, sl.content_addr(env))
        slot = coin or label
        remaining = coins[slot]["value_sat"] - FEE_SAT
        key = successor or cl.fund_key
        txid, signed = build_signed_tx([coins.pop(slot)], [(0, frame), (remaining, key["p2wpkh_spk"])])
        assert cl.broadcast_and_wait_peer(signed) == txid
        if successor:
            coins[slot] = dict(txid=txid, vout=1, value_sat=remaining, signer=key, kind="p2wpkh")
            outpoints.append((txid, 1))
        ids[label], envelopes[label] = txid, env
        return txid

    def snapshot(label: str) -> dict[str, Any]:
        blocks.append(cl.mine()[0])
        observer = cl.new_cold_observer(network=network)
        view = observer.build_chain_view(extra_names=list(registered), extra_block_hashes=blocks,
                                         extra_txids=[funding, *ids.values()], extra_outpoints=outpoints)
        assert view["tip_hash"] == blocks[-1] and _validate_chainview_snapshot(view) is None
        views[label] = view
        return view

    def observe(label: str, at: str, packet: dict[str, Any], *, evaluation: int | None = None,
                horizon: int | None = None) -> None:
        view = views[at]
        h = view["tip_height"] if horizon is None else horizon
        request = copy.deepcopy(dict(**packet, artifact_identity=_T11_PACKAGE, horizon_height=h,
                                     eval_height=h if evaluation is None else evaluation))
        steps.append(dict(id=label, view=at, request=request, **_t11_observe(label, view, request, stores)))

    publication = dict(artifact=_T11_PACKAGE, target_sha256=_T11_TARGET, product="curator", version="14B")
    review = dict(act_kind="artifact-review", target_sha256=_T11_TARGET, claims=["reproducible", "audited"])
    release = issue("publisher", "release", **publication, sequence=1, lifecycle="eternal")
    anchor("release", 9, release)
    direct = dict(**parties["publisher"], raw_or_env=release, anchor_txid=ids["release"], acts=[], verification="release")
    for who, slot in (("north", "withdraw"), ("south", "other-seal")):
        seal = {**points[slot], "script_policy": {"kind": "key", "pk": signers[slot]["comp"]}}
        act = issue(who, "notary", **review, lifecycle="revocable", notary_seal=seal)
        txid = anchor("review-" + who, 4, act)
        direct["acts"].append(dict(**parties[who], raw_or_env=act, anchor_txid=txid))
    first = snapshot("direct")
    observe("direct", "direct", direct)
    withdrawal = issue("north", "credential-withdrawal", target_kind="notary", reason_code="superseded",
                       withdrawn_id=sl.object_id(envelopes["review-north"]["payload"]), issued_at=first["tip_header_time"])
    anchor("withdraw", 5, withdrawal)
    snapshot("spend")
    observe("withheld", "spend", direct)
    direct["acts"][0]["withdrawal_doc"] = withdrawal
    observe("attributed", "spend", direct)
    observe("retry", "spend", direct)
    observe("strict", "spend", dict(direct, verification="notarized-release"))

    # Isolate the two counter measurements from the three-authority operation.
    logs = {k: _Trace11Log(k, points[k], issue, anchor) for k in ("counter", *_T11_ALGS)}
    counter = logs["counter"]
    issues = [issue("publisher", "release", **publication, sequence=i, lifecycle="log_tracked",
                    log_id=counter.log_id) for i in (2, 3)]
    for i, step in enumerate(("batch", "heartbeat")):
        counter.append(tuple(issues) if not i else ())
        snapshot(step)
        pkt, _ = counter.packets(parties["publisher"], issues[0])
        observe(step, step, dict(**pkt, expected_log_id=counter.log_id, verification="release", acts=[]))

    tracked = {}
    for who in _T11_ALGS:
        kind, fields = ("release", dict(publication, sequence=4)) if who == "publisher" else ("notary", review)
        tracked[who] = issue(who, kind, **fields, lifecycle="log_tracked", log_id=logs[who].log_id)
        logs[who].append((tracked[who],))

    def hardened() -> dict[str, Any]:
        pub, _ = logs["publisher"].packets(parties["publisher"], tracked["publisher"])
        packet = dict(**pub, expected_log_id=logs["publisher"].log_id, verification="hardened-gatekeeper",
                      allow_reinstatement=True, acts=[], required_veto_authorities=[], veto_evidence={}, log_pins={})
        for who in ("north", "south"):
            log = logs[who]
            act, veto = log.packets(parties[who], tracked[who])
            actor = common[who]["actor_id"]
            packet["acts"].append(act)
            packet["required_veto_authorities"].append(dict(log_id=log.log_id, authority_actor_id=actor, role="notary"))
            packet["veto_evidence"][log.log_id] = veto
            packet["log_pins"][actor] = log.log_id
        return copy.deepcopy(packet)

    approved = snapshot("hardened")
    observe("hardened", "hardened", hardened())
    key = dict(denial_key=_T11_KEY, log_id=logs["north"].log_id, role="notary", reason_code="superseded")
    ban = issue("north", "log-revocation", **key, state_seq=1, issued_at=approved["tip_header_time"])
    logs["north"].append(record=ban)
    adverse = snapshot("veto")
    observe("veto", "veto", hardened())
    # Resolve the veto on-chain before freezing the other log. Require a new positive control.
    lift = issue("north", "log-reinstatement", **key, prev_record_id=sl.content_addr(ban),
                 state_seq=2, issued_at=adverse["tip_header_time"])
    logs["north"].append(record=lift)
    prior = snapshot("reinstated")
    historical = hardened()
    observe("reinstated", "reinstated", historical)

    logs["publisher"].append()
    logs["south"].append()
    blocks.append(cl.mine()[0])
    cutoff = cl.rpc(1, "getblockheader", blocks[-1])["height"]
    freeze = sign("south", "control", "credential-break", log_id=logs["south"].log_id,
                  role="log_seal", affected_role="notary", cutoff_height=cutoff,
                  authorizing_policy_sha256=sl.object_id(policies["south", "control"]))
    txid = anchor("freeze", 11, freeze)
    proof = parties["south"]["proof_bundle"]
    proof.update(credential_breaks={sl.object_id(freeze["payload"]): freeze}, break_txids=[txid])
    snapshot("freeze")
    observe("freeze", "freeze", hardened())
    observe("retry-freeze", "freeze", hardened())
    # All historical calls reopen the same durable freeze. Vary H and E independently:
    # before C, at C but before B, and before C with B already visible.
    for packet in (historical["acts"][1], historical["veto_evidence"][logs["south"].log_id]):
        packet["proof_bundle"] = proof
    observe("before-cutoff", "freeze", historical, horizon=prior["tip_height"])
    observe("before-confirmation", "freeze", hardened(), horizon=cutoff)
    observe("historical", "freeze", historical, evaluation=prior["tip_height"])

    observer = cl.new_cold_observer(network=network)
    raw_ids = {"funding": funding, **ids}
    for name, row in registered.items():
        raw_ids[name + "/new"] = row["new_txid"]
        raw_ids[name + "/first"] = row["first_txid"]
    raw_txs = {k: observer.read_rpc("getrawtransaction", tx, False) for k, tx in raw_ids.items()}
    return dict(entry_hash=entry_hash, views=views, steps=steps, txids=raw_ids, raw_transactions=raw_txs, anchors=envelopes,
                counter_issues=issues, enabled_modules=_T11_MODULES, target=_T11_TARGET,
                final_tip_height=views["freeze"]["tip_height"])


def _t11_check_tx(view: dict[str, Any], final: dict[str, Any], key: str, raw: dict[str, Any]) -> None:
    """Bind each visible transaction to its bytes and stable confirmation, including both name operations."""
    txid = raw["txid"]
    expected = final["txs"][txid]
    registration = key.endswith(("/new", "/first"))
    if not registration and expected["confirmed_height"] > view["tip_height"]:
        assert txid not in view["txs"]
        return
    assert txid in view["txs"], f"missing transaction: {key}"
    tx = view["txs"][txid]
    if registration:
        # No further name spends occur in Trace 11, so both registration rows must stay identical.
        assert tx == expected, "registration across snapshots"
    h = tx["confirmed_height"]
    assert 0 < h <= view["tip_height"] and not tx["in_mempool"]
    assert all(tx[k] == expected[k] for k in ("block_hash", "confirmed_height", "block_time"))
    assert view["blocks"][tx["block_hash"]] == h and view["block_times"][str(h)] == tx["block_time"]
    assert tx["version"] == raw["version"]
    assert len(tx["outputs"]) == len(raw["vout"])
    for i, vout in enumerate(raw["vout"]):
        output = tx["outputs"][str(i)]
        assert (output["value_sat"], output["script_pubkey_hex"]) == (vout["value_sat"], vout["script_pubkey"].hex())
    assert len(raw["vin"]) == (2 if key.endswith("/first") else 1)
    if "inputs" not in tx:
        # The cold observer stops at NAME_NEW. Its funding parents aren't part of the export.
        assert key.endswith("/new") and raw["has_witness"]
        sig, pub = raw["vin"][0]["witness"]
        assert not raw["vin"][0]["script_sig"] and sig[-1:] == b"\x01" and len(pub) == 33
        return
    assert len(tx["inputs"]) == len(raw["vin"])
    for source, vin in zip(tx["inputs"], raw["vin"], strict=True):
        assert all(source[k] == vin[k] for k in ("prev_txid", "prev_vout", "sequence"))
        assert source["script_sig_hex"] == vin["script_sig"].hex()
        assert source["witness"] == [w.hex() for w in vin["witness"]]


def _t11_check_registration(name: str, txs: dict[str, Any], view: dict[str, Any], final: dict[str, Any]) -> None:
    """SPEC-02 §2. Check the Path A reveal against the committed name, exact prevout and active history."""
    new, first = txs[name + "/new"], txs[name + "/first"]
    assert new["version"] == first["version"] == NAMECOIN_TX_VERSION
    opened, registered = (view["txs"][tx["txid"]] for tx in (new, first))
    assert 12 <= registered["confirmed_height"] - opened["confirmed_height"] < 30, "firstupdate maturity"
    assert 0 <= view["tip_height"] - registered["confirmed_height"] < 30, "registration lifetime"
    history = view["names"][name]
    assert history == final["names"][name] and view["name_registrations"][name] == [history]
    row, = history["updates"]
    assert row["op"] == "NAME_FIRSTUPDATE" and row["firstupdate_self_funded"]
    assert all(row[k] == registered[k] for k in ("version", "confirmed_height", "block_hash", "block_time"))
    assert row["txid"] == first["txid"] and history["registration"] == {"txid": row["txid"], "vout": row["vout"]}
    link = row["prev_input"]
    vin = first["vin"][0]
    assert vin["prev_txid"] == link["txid"] == new["txid"] and vin["prev_vout"] == link["vout"], "registration outpoint"
    assert 0 <= link["vout"] < len(new["vout"]) and 0 <= row["vout"] < len(first["vout"])
    prev = new["vout"][link["vout"]]
    output = first["vout"][row["vout"]]
    assert prev["value_sat"] >= MIN_NAME_SAT and output["value_sat"] >= MIN_NAME_SAT
    assert output["script_pubkey"].hex() == row["output_script_hex"]
    commitment = sl.parse_name_output_raw(prev["script_pubkey"])
    reveal = sl.parse_name_output_raw(output["script_pubkey"])
    assert commitment and commitment["op"] == "NAME_NEW" and reveal and reveal["op"] == row["op"]
    assert reveal["name_bytes"] == name.encode()
    assert sl.hash160(reveal["rand_bytes"] + reveal["name_bytes"]).hex() == commitment["hash20"]
    assert commitment["trailing_script_pubkey"] == reveal["trailing_script_pubkey"]
    value = json.loads(reveal["value_bytes"])["link"]
    assert value["v"] == 2 and value["c"] == "r"
    if view is final:
        # All views bind to these same bytes. Verify the owner's actual SIGHASH_ALL spend once.
        sig, pub = vin["witness"]
        assert link["witness_policy"] == row["owner_policy"] == {"kind": "key", "pk": pub.hex()}
        assert link["sighash_bytes"] == [1] and commitment["trailing_script_pubkey"] == "0014" + sl.hash160(pub).hex()
        script = b"\x76\xa9\x14" + sl.hash160(pub) + b"\x88\xac"
        digest = sl.compute_bip143_sighash(first, 0, script, prev["value_sat"])
        assert sl.secp256k1_ecdsa_verify_bip66(digest, pub.hex(), sig) == (True, 1)


def _check_trace_11(t: dict[str, Any]) -> None:
    """Re-decode the chain evidence, validate proofs and reconstruct each journal, without RPC or secret keys."""
    assert t["target"] == _T11_TARGET == sl.artifact_target_id(_T11_PACKAGE)
    assert t["enabled_modules"] == _T11_MODULES
    ids, env, views = t["txids"], t["anchors"], t["views"]
    assert list(_T11_CASES) == [step["id"] for step in t["steps"]]
    assert set(views) == {"direct", "spend", "batch", "heartbeat", "hardened", "veto", "reinstated", "freeze"}
    names = {"id/t11-" + who for who in _T11_ALGS}
    counts = {"counter": 2, "publisher": 2, "north": 3, "south": 2}
    codes = {"release": 9, "review-north": 4, "review-south": 4, "withdraw": 5, "freeze": 11}
    codes.update({f"{lid}-{i}": 20 for lid, n in counts.items() for i in range(1, n + 1)})
    assert set(env) == set(codes)
    assert set(ids) == set(t["raw_transactions"]) == (
        set(codes) | {"funding"} | {name + suffix for name in names for suffix in ("/new", "/first")})
    txs = {k: sl.parse_raw_tx(bytes.fromhex(raw)) for k, raw in t["raw_transactions"].items()}
    assert len(set(ids.values())) == len(ids)
    assert ids == {key: tx["txid"] for key, tx in txs.items()}
    final = views["freeze"]
    tip = final["tip_height"]
    assert t["final_tip_height"] == tip
    assert final["blocks"][t["entry_hash"]] < views["direct"]["tip_height"]
    heights = [views[step["view"]]["tip_height"] for step in t["steps"]]
    assert heights == sorted(heights) and len(set(heights)) == len(views)
    assert [x["view"] for x in t["steps"]] == (
        ["direct"] + ["spend"] * 4 + ["batch", "heartbeat", "hardened", "veto", "reinstated"] + ["freeze"] * 5)
    for view in views.values():
        assert _validate_chainview_snapshot(view) is None
        chain = sv.ChainView(view)
        assert chain.network == "namecoin:regtest" and chain.genesis == final["genesis"]
        assert chain.name_expiry_blocks == 30 and final["blocks"][view["tip_hash"]] == view["tip_height"]
        assert view["blocks"][view["tip_hash"]] == view["tip_height"]
        bracket = view["observation_bracket"]
        assert bracket["consistent"] and all(
            (tip_info["hash"], tip_info["height"]) == (view["tip_hash"], view["tip_height"])
            for tip_info in (bracket["start"], bracket["end"], view["rebracket_tip"]))
        for key, raw in txs.items():
            _t11_check_tx(view, final, key, raw)
        for name in sorted(names):
            _t11_check_registration(name, txs, view, final)

    def height(label: str) -> int:
        return final["txs"][ids[label]]["confirmed_height"]

    by_id = {value: key for key, value in ids.items()}
    for key, code in codes.items():
        tx = txs[key]
        frame = sl.decode_opreturn(tx["vout"][0]["script_pubkey"], allow_v2=code == 11)
        assert frame["action"] == f"0x{code:02x}" and frame["version"] == (2 if code == 11 else 1)
        assert tx["vout"][0]["value_sat"] == 0
        expected = sl.object_id(env[key]["payload"]) if code == 11 else sl.content_addr(env[key])
        assert frame["commitment"] == expected
        # Check the SIGHASH_ALL signature on the actual prefunded coin or its 0x14 successor.
        vin = tx["vin"][0]
        parent = by_id[vin["prev_txid"]]
        assert height(parent) < height(key)
        prev = txs[parent]["vout"][vin["prev_vout"]]
        sig, pub = vin["witness"]
        assert prev["script_pubkey"] == b"\x00\x14" + sl.hash160(pub)
        script = b"\x76\xa9\x14" + sl.hash160(pub) + b"\x88\xac"
        digest = sl.compute_bip143_sighash(tx, 0, script, prev["value_sat"])
        assert sl.secp256k1_ecdsa_verify_bip66(digest, pub.hex(), sig) == (True, 1)
    for who, alg in _T11_ALGS.items():
        doc = env["release" if who == "publisher" else "review-" + who]
        assert doc["policy"]["alg"] == alg and doc["payload"]["target_sha256"] == _T11_TARGET
        assert doc["payload"]["lifecycle"] == ("eternal" if who == "publisher" else "revocable")
    seal = env["review-north"]["payload"]["notary_seal"]
    assert height("funding") < height("review-north") < height("withdraw")
    assert seal["txid"] == ids["funding"] and seal["vout"] == txs["withdraw"]["vin"][0]["prev_vout"]
    assert env["withdraw"]["payload"]["withdrawn_id"] == sl.object_id(env["review-north"]["payload"])
    issues = t["counter_issues"]
    assert len(issues) == 2 and issues[0] != issues[1]
    verifier = sv.Tier1Verifier(final["network"], final["genesis"], enabled_profiles=frozenset({"seallink_v2"}),
                                enabled_modules=_T11_MODULES)
    for doc in issues:
        assert verifier.verify_wire_v2(doc, expected_type="seallink-release/2")[0]
        assert doc["payload"]["target_sha256"] == _T11_TARGET
        assert doc["payload"]["log_id"] == _t11_hash("log/counter")
        assert doc["payload"]["actor_id"] == env["release"]["payload"]["actor_id"]
        assert doc["policy"] == env["release"]["policy"]
    first, second = (env[k]["payload"] for k in ("counter-1", "counter-2"))
    assert [(p["seq"], p["batch_count"], p["cumulative_entries_count"]) for p in (first, second)] == [
        (1, 2, 2), (2, 0, 2)]
    assert first["batch_root"] == sl.build_log_batch_root([_t11_leaf(1, obj) for obj in issues])[0]
    assert first["checkpoints_root"] == sl.EMPTY_CHECKPOINTS_ROOT
    assert second["checkpoints_root"] == sl.rfc9162_mth([sl.ckpt_leaf(1, sl.checkpoint_state_id(first))]).hex()
    assert second["batch_root"] == sl.EMPTY_BATCH_ROOT
    cutoff = env["freeze"]["payload"]["cutoff_height"]
    assert height("south-1") < cutoff == height("south-2") < height("freeze") == tip
    assert height("north-2") < height("north-3") < cutoff
    assert height("north-3") == views["reinstated"]["tip_height"] == cutoff - 1 == tip - 2
    assert env["freeze"]["payload"]["log_id"] == _t11_hash("log/south")
    assert sl.decode_opreturn(txs["freeze"]["vout"][0]["script_pubkey"], allow_v2=True)["h_c"] == cutoff
    results = {row["id"]: row["result"] for row in t["steps"]}
    assert results["withheld"]["journal_writes"][0]["body"]["cause_commitment"] == sl.content_addr(env["withdraw"])
    assert results["freeze"]["journal_writes"][0]["body"]["break_id"] == sl.object_id(env["freeze"]["payload"])
    stores: dict[str, Any] = {}
    for step in t["steps"]:
        label, request = step["id"], step["request"]
        view = views[step["view"]]
        lane = _T11_CASES[label][0]
        assert request["artifact_identity"] == _T11_PACKAGE
        at = {"before-cutoff": (cutoff-1, cutoff-1), "before-confirmation": (cutoff, tip-1),
              "historical": (cutoff-1, tip)}.get(label, (view["tip_height"], view["tip_height"]))
        assert (request["eval_height"], request["horizon_height"]) == at
        if lane == "direct":
            assert request["raw_or_env"] == env["release"] and request["anchor_txid"] == ids["release"]
            a, b = request["acts"]
            assert [a["raw_or_env"], b["raw_or_env"]] == [env["review-north"], env["review-south"]]
            if label in ("direct", "withheld"):
                assert "withdrawal_doc" not in a
            else:
                assert a["withdrawal_doc"] == env["withdraw"]
            assert request["verification"] == ("notarized-release" if label == "strict" else "release")
        elif lane == "counter":
            assert not request["acts"] and not request.get("required_veto_authorities")
            assert request["expected_log_id"] == _t11_hash("log/counter") and request["raw_or_env"] == issues[0]
            assert request["log_ctx"]["head"]["checkpoint"] == env["counter-1" if label == "batch" else "counter-2"]
        else:
            assert request["verification"] == "hardened-gatekeeper"
            assert request["expected_log_id"] == _t11_hash("log/publisher")
            assert set(request["veto_evidence"]) == {_t11_hash("log/north"), _t11_hash("log/south")}
            assert len(request["required_veto_authorities"]) == len(request["acts"]) == 2
            for item in [request, *request["acts"]]:
                ctx = item["log_ctx"]
                for rec in [*ctx["predecessor_chain"], ctx["head"]]:
                    assert env[by_id[rec["checkpoint_txid"]]] == rec["checkpoint"]
            if label in ("before-cutoff", "before-confirmation", "historical"):
                assert stores["three"]["entries"][-1]["kind"] == "log-freeze"
                north, south = request["acts"]
                assert north["log_ctx"]["head"]["checkpoint_txid"] == ids["north-3"]
                selected = "south-2" if label == "before-confirmation" else "south-1"
                assert south["log_ctx"]["head"]["checkpoint_txid"] == ids[selected]
        expected = _t11_observe(label, view, request, stores)
        assert all(sl.jcs_encode(step[k]) == sl.jcs_encode(v) for k, v in expected.items()), label


def _t11_registration_controls(doc: dict[str, Any]) -> None:
    """The public CLI must accept the untouched capture and distinguish both inconsistent-history controls."""
    with tempfile.TemporaryDirectory(prefix="seallink-t11-check-") as tmp:
        path = Path(tmp) / "capture.json"

        def replay(candidate: dict[str, Any], failure: str = "") -> None:
            path.write_text(json.dumps(candidate, separators=(",", ":")), encoding="utf-8")
            run = subprocess.run([sys.executable, "-IB", str(Path(__file__).resolve()), "--replay-trace-11", str(path)],
                                 capture_output=True, text=True, timeout=180)
            if failure:
                assert run.returncode == 1 and run.stderr.rstrip().endswith("AssertionError: " + failure), (
                    failure, run.returncode, run.stderr[-400:])
            else:
                assert run.returncode == 0 and "PASS: Trace 11 producer capture" in run.stdout, run.stderr[-400:]

        replay(doc)
        for one_view, failure in ((True, "registration across snapshots"), (False, "firstupdate maturity")):
            candidate = copy.deepcopy(doc)
            trace = candidate[TRACE11]
            ids = trace["txids"]
            # Change only the confirmation of NAME_NEW. All raw bytes and every expected decision stay fixed.
            for label, view in trace["views"].items():
                if one_view and label != "direct":
                    continue
                new = view["txs"][ids["id/t11-north/new"]]
                first = view["txs"][ids["id/t11-north/first"]]
                for key in ("block_hash", "confirmed_height", "block_time"):
                    new[key] = first[key]
            replay(candidate, failure)
    print("Trace 11 CLI: original accepted, inconsistent snapshots and immature registration rejected")


def _run_offline_self_check(*, skip_artifact_check: bool = False) -> int:
    """Offline AST + schema + verifier dry-run of Trace 01 Q5, 78B 0x0c, 82B 0x13, D17-B15 branch policy, Trace 08 constructors, and provenance checks without requiring namecoind."""
    import ast
    import re

    src_path = Path(__file__).resolve()
    src = src_path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    reg_codes = {c["code"] for c in json.loads((src_path.parents[2] / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))["codes"]}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            vname, attr = node.value.id, node.attr
            if vname == "sl" and not hasattr(sl, attr):
                raise AssertionError(f"Missing seallink_ref attribute sl.{attr} at line {node.lineno}")
            if vname == "sv" and not hasattr(sv, attr):
                raise AssertionError(f"Missing seallink_verifier attribute sv.{attr} at line {node.lineno}")
            if vname == "nca" and not hasattr(nca, attr):
                raise AssertionError(f"Missing nc_rpc_adapter attribute nca.{attr} at line {node.lineno}")
            if vname == "rc1_gate" and not hasattr(rc1_gate, attr):
                raise AssertionError(f"Missing verify_rc1_gate attribute rc1_gate.{attr} at line {node.lineno}")
    name_ops = {"NAME_NEW", "NAME_FIRSTUPDATE", "NAME_UPDATE"}
    ref_prefixes = (
        "WIRE_", "CHAIN_", "SEAL_", "NAME_", "MANIFEST_", "ORIGIN_", "GUARDIAN_", "WARD_",
        "SUBJECT_", "RECOVERY_", "CONTRACT_", "CRED_", "NOTARY_", "GRANT_", "INVOKE_",
        "QUOTA_", "JOURNAL_", "AUTH_", "DEVICE_", "SESSION_", "MIGRATION_", "FEDERATION_",
        "ACTION_", "TICKET_", "ARTIFACT_", "LOG_", "SERVICE_", "CONTROLLER_",
    )
    for ln_no, line in enumerate(src.splitlines(), 1):
        for m in re.finditer(r'"([A-Z][A-Z0-9_]{5,40})"', line):
            tok = m.group(1)
            if tok not in name_ops and not tok.endswith("_") and tok.startswith(ref_prefixes) and tok not in reg_codes:
                raise AssertionError(f"Unregistered refusal code literal {tok!r} at line {ln_no}")

    # Exercise 78B 0x0c frame (D20-DEC-8) and 82B 0x13 frame (D19-DEC-2A, u32 b2_reg_vout incl. > 65535), D17-B15 P2WSH branch owner_policy recovery, Trace 01 Q5, and Trace 08 constructors offline!
    op0c_sc = sl.encode_opreturn(
        0x0C,
        sl.sha256(b"sc-b1-cand").hex(),
        reg_txid_hex=sl.sha256(b"sc-b1-reg").hex(),
        reg_vout=70001,
    )
    assert len(op0c_sc) == 78, f"Expected 78-byte 0x0c scriptPubKey (D20-DEC-8), got {len(op0c_sc)}"
    dec0c_sc = sl.decode_opreturn(op0c_sc)
    assert dec0c_sc["action"] == "0x0c" and dec0c_sc["reg_vout"] == 70001
    op13_sc = sl.encode_opreturn(
        0x13,
        sl.sha256(b"sc-b2-cand").hex(),
        b2_reg_txid_hex=sl.sha256(b"sc-b2-reg").hex(),
        b2_reg_vout=70000,
        delay_blocks=144,
    )
    assert len(op13_sc) == 82, f"Expected 82-byte 0x13 scriptPubKey (D19-DEC-2A), got {len(op13_sc)}"
    dec13_sc = sl.decode_opreturn(op13_sc)
    assert dec13_sc["action"] == "0x13" and dec13_sc["delay_blocks"] == 144 and dec13_sc["b2_reg_vout"] == 70000

    bk1, bk2, bk3 = kp("sc-br1"), kp("sc-br2"), kp("sc-br3")
    bpol_sc = {
        "kind": "branch",
        "template": "either_of_2",
        "keys": sl.canonical_branch_pair(bk1["comp"], {"m": 2, "pks": sorted([bk2["comp"], bk3["comp"]])}),
    }
    _, bws_sc = sl.compile_script_policy(bpol_sc)
    assert bws_sc is not None and sl.parse_p2wsh_owner_policy(bws_sc) == bpol_sc

    reg_gen = sl.sha256(b"offline-regtest-genesis").hex()
    now0 = 1795220010
    tip_h = 200
    tip_hash = sl.sha256(b"offline-tip-200").hex()

    def _base_ch(names: dict[str, Any], txs: dict[str, Any], *, now_s: int = now0, blocks: dict[str, int] | None = None, tip_h_val: int = tip_h) -> dict[str, Any]:
        blks: dict[str, int] = dict(blocks or {tip_hash: tip_h_val})
        blks.setdefault(tip_hash, tip_h_val)
        for tx_v in txs.values():
            if isinstance(tx_v, dict) and isinstance(tx_v.get("confirmed_height"), int):
                bh_v = tx_v.get("block_hash")
                if not isinstance(bh_v, str):
                    bh_v = sl.sha256(f"sc-blk-{tx_v['confirmed_height']}".encode()).hex()
                    tx_v["block_hash"] = bh_v
                blks.setdefault(bh_v, int(tx_v["confirmed_height"]))
        for n_rec in names.values():
            for u_rec in (n_rec.get("updates", []) if isinstance(n_rec, dict) else []):
                if isinstance(u_rec, dict) and isinstance(u_rec.get("confirmed_height"), int):
                    bh_u = u_rec.get("block_hash")
                    if not isinstance(bh_u, str):
                        bh_u = sl.sha256(f"sc-blk-{u_rec['confirmed_height']}".encode()).hex()
                        u_rec["block_hash"] = bh_u
                    blks.setdefault(bh_u, int(u_rec["confirmed_height"]))
        return {
            "best_header_height": tip_h_val,
            "blocks": blks,
            "clock_watermark": now0 - 600,
            "comparison_peers": [{"hash_at_tip": tip_hash, "height": tip_h_val, "healthy": True, "id": "peer-1"}],
            "credible_utc_interval": [now_s - 60, now_s + 60],
            "genesis": reg_gen,
            "in_ibd": False,
            "names": names,
            "network": "regtest",
            "node_reachable": True,
            "now": now_s,
            "observation_bracket": {"consistent": True, "end": {"hash": tip_hash, "height": tip_h_val}, "start": {"hash": tip_hash, "height": tip_h_val}},
            "tip_first_sight": now_s - 10,
            "tip_hash": tip_hash,
            "tip_header_time": now_s - 20,
            "tip_height": tip_h_val,
            "tip_median_time_past": now_s - 60,
            "txindex": True,
            "txs": txs,
        }

    v_core = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=reg_gen, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])
    v_f2 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=reg_gen, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core", "webauthn-fido2"])
    v_d6 = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=reg_gen, operator_min_depth=6, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])

    # (1) Trace 08.1 CSV 65535 & 128 witnessScripts
    dk, ck, gk = kp("sc-disp"), kp("sc-chal"), kp("sc-guard")
    _, ws_65535 = sl.compile_script_policy({"delay_blocks": 65535, "keys": {"challenger": ck["comp"], "disposer": dk["comp"], "guardian": gk["comp"]}, "kind": "branch", "template": "guardian_slot_pending"})
    _, ws_128 = sl.compile_script_policy({"delay_blocks": 128, "keys": {"challenger": ck["comp"], "disposer": dk["comp"], "guardian": gk["comp"]}, "kind": "branch", "template": "guardian_slot_pending"})
    assert "03ffff00" in ws_65535.hex() and "028000" in ws_128.hex()

    # (2) Trace 08.2 B-08 iterative _verify_0x14_utxo_chain at seq=1005 (strict D18-DEC-4 confirmed funding prevout!)
    u_seal = kp("sc-useal")
    txs_1005: dict[str, Any] = {}
    f0_tx = sl.sha256(b"sc-iter-fund").hex()
    g0_tx = sl.sha256(b"sc-iter-gen").hex()
    prev_op = {"txid": g0_tx, "vout": 0}
    txs_1005[f0_tx] = {"confirmed_height": 1, "inputs": [], "outputs": {"0": {"script_pubkey_hex": u_seal["p2wpkh_spk"].hex()}}}
    txs_1005[g0_tx] = {"confirmed_height": 2, "inputs": [sv.make_segwit_input(f0_tx, 0, witness_extra=[u_seal["comp"]])], "outputs": {"0": {"script_pubkey_hex": u_seal["p2wpkh_spk"].hex()}}}
    for s_i in range(1, 1005):
        ct = sl.sha256(f"sc-iter-{s_i}".encode()).hex()
        op_h = op_return_spk(0x14, sl.sha256(f"sc-ca-{s_i}".encode()).hex()).hex()
        txs_1005[ct] = {"confirmed_height": 2 + s_i, "inputs": [sv.make_segwit_input(prev_op["txid"], prev_op["vout"], witness_extra=[u_seal["comp"]])], "opreturn_hex": op_h, "outputs": {"0": {"script_pubkey_hex": op_h, "value_sat": 0}, "1": {"script_pubkey_hex": u_seal["p2wpkh_spk"].hex(), "value_sat": 10000}}}
        prev_op = {"txid": ct, "vout": 1}
    assert v_core._verify_0x14_utxo_chain(1005, prev_op, sl.sha256(b"sc-ca-1004").hex(), {"txid": g0_tx, "vout": 0}, sv.ChainView(_base_ch({}, txs_1005, tip_h_val=2000))) is True

    # (3) Trace 01 Q5 + Trace 08.3 D=16/20/34 sparse sets, operator_min_depth=6 (SEAL_UNAVAILABLE -> ADMIT), CertEntryProof, H-09 dormant collision, mempool SEAL_SPENT
    org_o, org_g, org_d = kp("sc-org-o"), kp("sc-org-g"), kp("sc-org-d")
    oa_k, oa_s, om_s, oc_s = kp("sc-oa-k"), kp("sc-oa-s"), kp("sc-om-s"), kp("sc-oc-s")
    stu_o, na_o, na_r, na_k, na_s = kp("sc-stu-o"), kp("sc-na-o"), kp("sc-na-r"), kp("sc-na-k"), kp("sc-na-s")
    org_pol, stu_pol, na_pol = {"kind": "key", "pk": org_o["comp"]}, {"kind": "key", "pk": stu_o["comp"]}, {"kind": "key", "pk": na_o["comp"]}
    org_reg, stu_reg, na_reg = {"txid": sl.sha256(b"sc-org-reg").hex(), "vout": 0}, {"txid": sl.sha256(b"sc-stu-reg").hex(), "vout": 0}, {"txid": sl.sha256(b"sc-na-reg").hex(), "vout": 0}
    dorm_h = sl.sha256(sl.jcs_encode({"m": 1, "pks": [org_d["xonly"]]})).hex()
    s3_tx = sl.sha256(b"sc-s3-tx").hex()
    a_ok = {"key": oa_k["xonly"], "label": "org-auth-1", "network": "regtest", "owner": "id/t8-org", "salt": sl.sha256(b"sc-as1").hex(), "seal": {"script_policy": {"kind": "key", "pk": oa_s["comp"]}, "txid": s3_tx, "vout": 0}, "type": "seallink-auth-entry/1"}
    a_dm = {"key": org_d["xonly"], "label": "org-auth-dormant", "network": "regtest", "owner": "id/t8-org", "salt": sl.sha256(b"sc-as2").hex(), "seal": {"script_policy": {"kind": "key", "pk": oa_s["comp"]}, "txid": s3_tx, "vout": 0}, "type": "seallink-auth-entry/1"}
    ar, apfs = sl.build_salted_set_merkle([a_ok, a_dm], depth=16, mask_seed=sl.sha256(b"sc-ms16"))
    ah = {"merkle_root": ar, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "auth", "type": "seallink-set-head/1"}
    apf_ok, apf_dm = {"entry": a_ok, "head": ah, "proof": apfs[sl.signing_digest(a_ok).hex()]}, {"entry": a_dm, "head": ah, "proof": apfs[sl.signing_digest(a_dm).hex()]}
    me = {"name": "id/t8-student", "network": "regtest", "owner": "id/t8-org", "owner_policy": stu_pol, "registration": stu_reg, "roles": ["engineer"], "salt": sl.sha256(b"sc-ms").hex(), "seal": {"script_policy": {"kind": "key", "pk": om_s["comp"]}, "txid": s3_tx, "vout": 2}, "type": "seallink-member-entry/1"}
    mr, mpfs = sl.build_salted_set_merkle([me], depth=34, mask_seed=sl.sha256(b"sc-ms34"))
    mh = {"merkle_root": mr, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "members", "type": "seallink-set-head/1"}
    mpf = {"entry": me, "head": mh, "proof": mpfs[sl.signing_digest(me).hex()]}
    cstmt = sl.sign_envelope({"genesis": reg_gen, "issuer": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_reg}, "network": "regtest", "not_after": now0 + 86400, "not_before": now0 - 60, "seal": {"script_policy": {"kind": "key", "pk": oc_s["comp"]}, "txid": s3_tx, "vout": 1}, "seq": 1, "statement_kind": "transport-binding", "subject": {"endpoint": "ssh://t8.regtest.invalid:22", "key_alg": "ed25519", "key_hex": sl.ed25519_pubkey(sl.sha256(b"sc-ssh")), "transport": "ssh"}, "type": "seallink-statement/1"}, [org_g["sk"]])
    ce = {"network": "regtest", "owner": "id/t8-org", "salt": sl.sha256(b"sc-cs").hex(), "seq": 1, "statement_content_addr": sl.content_addr(cstmt), "statement_id": sl.object_id(cstmt["payload"]), "statement_kind": "transport-binding", "type": "seallink-cert-entry/1"}
    cr, cpfs = sl.build_salted_set_merkle([ce], depth=20, mask_seed=sl.sha256(b"sc-ms20"))
    ch_hd = {"merkle_root": cr, "network": "regtest", "owner": "id/t8-org", "seq": 1, "set_kind": "certs", "type": "seallink-set-head/1"}
    cpf = {"entry": ce, "head": ch_hd, "proof": cpfs[sl.signing_digest(ce).hex()]}
    na_man = {"network": "regtest", "owner": "id/t8-na-host", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://t8-na.regtest.invalid/seallink", "receipt_key": na_r["xonly"], "service_type": "mail", "tls_spki_sha256": sl.sha256(b"sc-tls").hex()}, "type": "seallink-manifest/1"}
    na_man_ca = sl.content_addr(na_man)
    org_man = {"network": "regtest", "owner": "id/t8-org", "providers": [{"label": "inbox", "provider": {"name": "id/t8-na-host", "owner_policy": na_pol, "registration": na_reg}, "service_type": "mail"}], "seq": 1, "sets": {"auth": {"seq": 1, "sha256": sl.content_addr(ah)}, "certs": {"seq": 1, "sha256": sl.content_addr(ch_hd)}, "members": {"seq": 1, "sha256": sl.content_addr(mh)}}, "type": "seallink-manifest/1"}
    org_man_ca = sl.content_addr(org_man)
    names_sc = {
        "id/t8-org": sv.make_name_history("id/t8-org", org_reg, org_pol, {"link": {"grant": org_g["xonly"], "notary": {"p": dorm_h}}, "m": {"h": org_man_ca, "s": 1}}, first_height=180, update_height=190),
        "id/t8-na-host": sv.make_name_history("id/t8-na-host", na_reg, na_pol, {"m": {"h": na_man_ca, "s": 1}}, first_height=180, update_height=190),
    }
    s3_fund_tx = sl.sha256(b"sc-s3-fund").hex()
    txs_d2 = {
        s3_fund_tx: {"confirmed_height": tip_h - 10, "inputs": [], "outputs": {"0": {"script_pubkey_hex": oa_s["p2wpkh_spk"].hex()}}},
        s3_tx: {"confirmed_height": tip_h - 1, "inputs": [sv.make_segwit_input(s3_fund_tx, 0, witness_extra=[oa_s["comp"]])], "outputs": {"0": {"script_pubkey_hex": oa_s["p2wpkh_spk"].hex()}, "1": {"script_pubkey_hex": oc_s["p2wpkh_spk"].hex()}, "2": {"script_pubkey_hex": om_s["p2wpkh_spk"].hex()}}},
    }
    r_d2 = v_d6.verify_set_entry(mpf, "members", "id/t8-org", sv.ChainView(_base_ch(names_sc, txs_d2)), owner_manifest=org_man)
    assert (r_d2.verdict, r_d2.refusal_code) == ("REFUSE", "SEAL_UNAVAILABLE"), r_d2
    txs_d6 = copy.deepcopy(txs_d2)
    txs_d6[s3_tx]["confirmed_height"] = tip_h - 5  # depth == 6
    txs_d6[s3_tx].pop("block_hash", None)
    ch_d6_sc = sv.ChainView(_base_ch(names_sc, txs_d6))
    assert v_d6.verify_set_entry(mpf, "members", "id/t8-org", ch_d6_sc, owner_manifest=org_man).verdict == "ADMIT"
    assert v_core.verify_set_entry(apf_ok, "auth", "id/t8-org", ch_d6_sc, owner_manifest=org_man).verdict == "ADMIT"
    assert v_core.verify_cert_entry_proof(cpf, cstmt, ch_d6_sc, owner_manifest=org_man).verdict == "ADMIT"
    r_h09 = v_core.verify_set_entry(apf_dm, "auth", "id/t8-org", ch_d6_sc, owner_manifest=org_man)
    assert (r_h09.verdict, r_h09.refusal_code) == ("REFUSE", "NAME_VALUE_INVALID"), r_h09
    txs_mem = copy.deepcopy(txs_d6)
    mem_rev = sl.sha256(b"sc-mem-rev").hex()
    txs_mem[s3_tx]["outputs"]["2"]["spent_by_txid"] = mem_rev
    # A reported spender closes the seal only when it really spends the outpoint (RT-B H-S2-06).
    txs_mem[mem_rev] = {"confirmed_height": None, "in_mempool": True, "outputs": {},
                        "inputs": [sv.make_segwit_input(s3_tx, 2, witness_extra=[om_s["comp"]])]}
    r_ms = v_core.verify_set_entry(mpf, "members", "id/t8-org", sv.ChainView(_base_ch(names_sc, txs_mem)), owner_manifest=org_man)
    assert (r_ms.verdict, r_ms.refusal_code) == ("REFUSE", "SEAL_SPENT"), r_ms

    # (4) Trace 08.4 ssh-keygen / ssh_ed25519 + webauthn-fido2 + H-04 grant.not_after_unix rebracket_tip
    sc_ssh_seed = sl.sha256(b"sc-ssh-seed")
    sc_ssh_dig = sl.sha256(b"sc-ssh-dig")
    assert sl.ssh_ed25519_verify(sc_ssh_dig, sl.ed25519_pubkey(sc_ssh_seed), sl.ssh_ed25519_sign(sc_ssh_dig, sc_ssh_seed))
    if shutil.which("ssh-keygen"):
        sc_td = Path(tempfile.mkdtemp(prefix="seallink-sc-ssh-"))
        try:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(sc_td / "k")], check=True)
            (sc_td / "m").write_bytes(sc_ssh_dig)
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(sc_td / "k"), "-n", "seallink-v1", str(sc_td / "m")], check=True)
            k_h, s_h = _parse_sshsig_armored((sc_td / "m.sig").read_text(encoding="utf-8"))
            assert sl.ssh_ed25519_verify(sc_ssh_dig, k_h, s_h)
        finally:
            shutil.rmtree(sc_td, ignore_errors=True)
    f2_sk = sl.sha256(b"sc-f2-sk")
    f2_pk = sl.p256_compressed_pubkey(f2_sk)
    f2_svc = "https://auth.t8.example"
    f2_p = {"auth_alg": "fido2-es256", "auth_pubkey": f2_pk, "expires_at": now0 + 60, "genesis": reg_gen, "issued_at": now0, "network": "regtest", "nonce": sl.sha256(b"sc-f2-n").hex(), "rp_id": "auth.t8.example", "service_id": f2_svc, "type": "seallink-auth-challenge/1"}
    f2_uv = sl.sign_envelope(f2_p, [f2_sk], alg="fido2-es256", rp_id="auth.t8.example", origin=f2_svc, fido2_flags=0x05)
    f2_n0 = sl.sha256(b"sc-f2-n0").hex()
    f2_up0 = sl.sign_envelope({**f2_p, "nonce": f2_n0}, [f2_sk], alg="fido2-es256", rp_id="auth.t8.example", origin=f2_svc, fido2_flags=0x00)
    jf2 = sv.FencedJournal(sl.sha256(b"sc-jf2").hex())
    jf2.auth_nonces[f2_p["nonce"]] = {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": f2_svc, "used": False}
    jf2.auth_nonces[f2_n0] = {"expires_at": now0 + 60, "issued_at": now0, "purpose": "auth-challenge", "service_id": f2_svc, "used": False}
    ch_f2_sc = sv.ChainView(_base_ch({}, {}))
    assert (v_core.verify_auth_challenge(f2_uv, ch_f2_sc, jf2, f2_svc, expected_rp_id="auth.t8.example").refusal_code) == "ACTION_UNSUPPORTED"
    assert (v_f2.verify_auth_challenge(f2_up0, ch_f2_sc, jf2, f2_svc, expected_rp_id="auth.t8.example").refusal_code) == "WIRE_SIGNATURE"
    assert v_f2.verify_auth_challenge(f2_uv, ch_f2_sc, jf2, f2_svc, expected_rp_id="auth.t8.example").verdict == "ADMIT"

    na_stx, na_itx, na_blk = sl.sha256(b"sc-na-stx").hex(), sl.sha256(b"sc-na-itx").hex(), sl.sha256(b"sc-na-blk").hex()
    na_gp = {"capabilities": [{"action": "mail/read", "target": "mailbox:id/t8-org:inbox", "where": {}}], "executor": {"key": na_r["xonly"], "name": "id/t8-na-host"}, "genesis": reg_gen, "issuer": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_reg, "role_policy": {"m": 1, "pks": [org_g["xonly"]]}}, "network": "regtest", "not_after_height": tip_h + 10, "not_after_unix": now0 + 120, "not_before_height": tip_h - 3, "recent_block": na_blk, "recipient": {"key": na_k["xonly"], "mode": "key"}, "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": na_s["comp"]}, "txid": na_stx, "vout": 0}}, "type": "seallink-grant/1"}
    na_ge = sl.sign_envelope(na_gp, [org_g["sk"]])
    na_gid = sl.object_id(na_gp)
    na_inv = sl.sign_envelope({"action": "mail/read", "arguments": {"folder": "Inbox", "message_id": "m1"}, "executor": {"key": na_r["xonly"], "name": "id/t8-na-host"}, "exp": now0 + 300, "genesis": reg_gen, "iat": now0 - 5, "network": "regtest", "nonce": sl.sha256(b"sc-na-inv").hex(), "proof_path": [{"grant_id": na_gid, "issuance_txid": na_itx}], "target": "mailbox:id/t8-org:inbox", "type": "seallink-invocation/1"}, [na_k["sk"]])
    na_fund_tx = sl.sha256(b"sc-na-fund").hex()
    na_itx_op = op_return_spk(0x01, sl.signing_digest({"genesis": reg_gen, "grant_content_addr": sl.content_addr(na_ge), "grant_id": na_gid, "type": "seallink-issuance/1"}).hex()).hex()
    na_txs = {
        na_fund_tx: {"confirmed_height": tip_h - 6, "inputs": [], "outputs": {"0": {"script_pubkey_hex": na_s["p2wpkh_spk"].hex(), "value_sat": 10000}}},
        na_stx: {"confirmed_height": tip_h - 4, "inputs": [sv.make_segwit_input(na_fund_tx, 0, witness_extra=[na_s["comp"]])], "outputs": {"0": {"script_pubkey_hex": na_s["p2wpkh_spk"].hex(), "value_sat": 10000}, "1": {"script_pubkey_hex": na_s["p2wpkh_spk"].hex(), "value_sat": 10000}}},
        na_itx: {"confirmed_height": tip_h - 2, "inputs": [sv.make_segwit_input(na_stx, 1, witness_extra=[na_s["comp"]])], "opreturn_hex": na_itx_op, "outputs": {"0": {"script_pubkey_hex": na_itx_op, "value_sat": 0}}},
    }
    ch_na_ok = _base_ch(names_sc, na_txs, blocks={na_blk: tip_h - 3, tip_hash: tip_h})
    na_ecfg = {
        "key": na_r["xonly"],
        "mailbox_bindings": {"mailbox:id/t8-org:inbox": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_reg}},
        "name": "id/t8-na-host",
        "pin": {"name": "id/t8-na-host", "owner_policy": na_pol, "registration": na_reg},
    }
    na_bun = {"grants": [na_ge], "manifests": {na_man_ca: na_man, org_man_ca: org_man}}
    r_na_ok = v_core.admit_and_reserve(na_inv, na_bun, sv.ChainView(ch_na_ok), sv.FencedJournal(sl.sha256(b"sc-na-j0").hex()), na_ecfg, actual_message_meta={"folder": "Inbox"})
    assert r_na_ok.verdict == "ADMIT", f"sc na_ok failed: {r_na_ok}"
    ch_na_rb = {**copy.deepcopy(ch_na_ok), "rebracket_tip": {"first_sight": ch_na_ok["tip_first_sight"], "hash": tip_hash, "header_time": ch_na_ok["tip_header_time"], "height": tip_h, "now": now0 + 125}}
    r_na_rb = v_core.admit_and_reserve(na_inv, na_bun, sv.ChainView(ch_na_rb), sv.FencedJournal(sl.sha256(b"sc-na-j1").hex()), na_ecfg, actual_message_meta={"folder": "Inbox"})
    assert (r_na_rb.verdict, r_na_rb.refusal_code) == ("REFUSE", "GRANT_WINDOW_CLOSED"), r_na_rb

    # (5) Trace 08.5 Tier-2 SPV mainnet h=0, parentBlock.IsAuxpow() positive+negative, nmc:main CHAIN_MISMATCH
    GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
    hdr0 = struct.pack("<I", 1) + (b"\x00" * 32) + bytes.fromhex("41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d")[::-1] + struct.pack("<III", 1303000001, 0x1C007FFF, 0xA21EA192)
    assert dsha256(hdr0)[::-1].hex() == GENESIS_MAIN
    v_spv = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
    pg0 = {"genesis": GENESIS_MAIN, "has_more": True, "headers": [{"header_hex": hdr0.hex(), "height": 0}], "limit": 1, "name": "id/t8-spv", "network": "main", "next_header_checkpoint": {"block_hash": GENESIS_MAIN, "epoch_start_time": 1303000001, "height": 0, "nbits_hex": "1c007fff", "recent_11_times": [1303000001]}, "registration": org_reg, "type": "seallink-tier2-name-history/1", "updates": []}
    assert v_spv.verify_tier2_name_history_page(pg0, org_pol, trusted_checkpoint=None, current_time=1700000000).refusal_code == "TICKET_PROOF_INVALID"
    nmc_hdr = struct.pack("<I32s32sIII", 0x00010104, b"\x00" * 32, b"\x22" * 32, 1700000000, 0x207FFFFF, 0)
    cb_s = b"\xfa\xbe\x6d\x6d" + dsha256(nmc_hdr)[::-1] + struct.pack("<II", 1, 0)
    cb_tx = struct.pack("<I", 1) + b"\x01" + (b"\x00" * 32) + struct.pack("<I", 0xFFFFFFFF) + bytes([len(cb_s)]) + cb_s + struct.pack("<I", 0xFFFFFFFF) + b"\x01" + struct.pack("<Q", 0) + b"\x00" + struct.pack("<I", 0)
    cb_m = dsha256(cb_tx)
    rt = sl.bits_to_target(0x207FFFFF)
    ok_ph = next(h for n in range(1000) if int.from_bytes(dsha256(h := struct.pack("<I32s32sIII", 0x20000000, b"\x00" * 32, cb_m, 1700000000, 0x207FFFFF, n)), "little") <= rt)
    bad_ph = next(h for n in range(1000) if int.from_bytes(dsha256(h := struct.pack("<I32s32sIII", 0x20000100, b"\x00" * 32, cb_m, 1700000000, 0x207FFFFF, n)), "little") <= rt)
    ab = {"chain_branch": [], "chain_merkle_nonce": 0, "chain_merkle_size": 1, "coinbase_branch": [], "parent_coinbase_hex": cb_tx.hex()}
    assert sl.verify_namecoin_auxpow(nmc_hdr.hex(), {**ab, "parent_header_hex": ok_ph.hex()}, height=20000, network="regtest") is True
    assert sl.verify_namecoin_auxpow(nmc_hdr.hex(), {**ab, "parent_header_hex": bad_ph.hex()}, height=20000, network="regtest") is False

    # (6) L4-27/L4-28: Verify SHA256SUMS & observed-traces.json artifact_sha256 against current working tree!
    if not skip_artifact_check:
        tr_dir = src_path.parent
        sums_path = tr_dir / "SHA256SUMS"
        obs_path = tr_dir / "observed-traces.json"
        assert sums_path.is_file(), f"Missing {sums_path}"
        assert obs_path.is_file(), f"Missing {obs_path}"
        # RT-B H-S6-08: the release gate's strict SHA256SUMS check (non-empty `sha256sum` text-mode lines, no CR,
        # tab, path, duplicate or unexpected name; both required entries; every listed file matches; every
        # trace-*.json fixture listed).
        sums_entries = rc1_gate._verify_trace_sums(REPO_ROOT)
        assert set(sums_entries) == {"observed-traces.json"} | {p.name for p in tr_dir.glob("trace-*.json")}, sorted(sums_entries)
        obs_doc = json.loads(obs_path.read_text(encoding="utf-8"))
        cur_ver = _read_current_spec_version()
        cur_tag = f"v{cur_ver}"
        obs_ver = obs_doc.get("spec_version")
        exp_art = _collect_artifact_hashes()
        exp_cart = _collect_artifact_content_hashes(cur_tag)
        exp_json = sorted(rel for rel in rc1_gate.PINNED_NORMATIVE_FILES if rel.endswith(".json"))
        assert len(exp_json) == 33 and sorted(k for k in exp_cart if not k.endswith(".py")) == exp_json, (
            f"Artifact digests must cover all 33 normative schemas and registries, got {sorted(exp_cart)}"
        )
        # Each provenance map must cover 5 scripts plus exactly 33 normative JSON files.
        assert len(exp_art) == len(exp_cart) == 38, "Expected 38 hashes in each provenance map"
        got_art = obs_doc.get("artifact_sha256")
        got_cart = obs_doc.get("artifact_content_sha256")
        assert isinstance(got_art, dict) and set(got_art.keys()) == set(exp_art.keys()), (
            f"observed-traces.json artifact_sha256 key mismatch: expected {sorted(exp_art)}, got {sorted(got_art or {})}"
        )
        assert isinstance(got_cart, dict) and set(got_cart.keys()) == set(exp_cart.keys()), (
            f"observed-traces.json artifact_content_sha256 key mismatch: expected {sorted(exp_cart)}, got {sorted(got_cart or {})}"
        )
        is_final_from_rc = bool(
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", cur_ver)
            and isinstance(obs_ver, str)
            and re.fullmatch(rf"{re.escape(cur_ver)}-rc\.?[0-9]+", obs_ver)
        )
        if obs_ver == cur_ver:
            assert got_art == exp_art, (
                f"Stale observed-traces.json artifact_sha256 (mismatched keys: "
                f"{sorted(k for k in exp_art if exp_art[k] != got_art.get(k))})"
            )
            assert got_cart == exp_cart, (
                f"Stale observed-traces.json artifact_content_sha256 (mismatched keys: "
                f"{sorted(k for k in exp_cart if exp_cart[k] != got_cart.get(k))})"
            )
        elif is_final_from_rc:
            # D23-FIX-15 (FORK #1 Option A / CAA-1 Trap #1): Byte-identical RC -> Final promotion verifies
            # exact raw bytes of all 5 Python scripts AND exact normalized content hashes of all 31 schemas/registries.
            py_keys = sorted(k for k in exp_art if k.endswith(".py"))
            assert len(py_keys) == 5, f"Expected 5 executable Python script hashes, found {py_keys}"
            bad_py = [k for k in py_keys if got_art.get(k) != exp_art[k]]
            assert not bad_py, f"RC->Final promotion forbids Python script changes in observed-traces.json: {bad_py}"
            bad_cart = sorted(k for k in exp_cart if exp_cart[k] != got_cart.get(k))
            assert not bad_cart, f"RC->Final promotion artifact_content_sha256 mismatch: {bad_cart}"
        else:
            raise AssertionError(
                f"Stale or incompatible spec_version in observed-traces.json: {obs_ver!r} (current spec={cur_ver!r})"
            )
        # D19-FIX-22: Cryptographically re-decode EVERY one of the 19/19 Node B raw txs recorded in live_opreturn_provenance!
        opret_reg_sc = json.loads((REPO_ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8"))
        exp_v1_sc = sorted(a["code"] for a in opret_reg_sc["actions"] if a.get("status") != "reserved")
        prov_sc = obs_doc.get("live_opreturn_provenance")
        assert isinstance(prov_sc, dict) and sorted(prov_sc.keys()) == exp_v1_sc and len(prov_sc) == 19, (
            f"live_opreturn_provenance must prove all 19/19 non-reserved actions, got {sorted((prov_sc or {}).keys())}"
        )
        for code_sc, rec_sc in prov_sc.items():
            raw_b = bytes.fromhex(rec_sc["raw_tx_hex"])
            ptx = sl.parse_raw_tx(raw_b)
            assert ptx["txid"] == rec_sc["txid"], f"Provenance txid mismatch for {code_sc}"
            vout_i = int(rec_sc["vout"])
            assert 0 <= vout_i < len(ptx["vout"]), f"Provenance vout OOB for {code_sc}"
            spk_b = ptx["vout"][vout_i]["script_pubkey"]
            assert sl.is_slnk_opreturn(spk_b), f"Provenance output {code_sc} is not SLNK OP_RETURN"
            dec_f = sl.decode_opreturn(spk_b)
            assert dec_f["action"] == code_sc, f"Provenance action mismatch: expected {code_sc}, got {dec_f['action']}"
            assert rec_sc.get("observation") in ("confirmed", "mempool"), f"Invalid observation tag for {code_sc}"
        assert obs_doc.get("live_opreturn_actions_covered") == exp_v1_sc and obs_doc.get("live_opreturn_actions_count") == 19
        traces = sorted(k[:8] for k in obs_doc if k.startswith("trace_"))
        assert traces == [f"trace_{n:02d}" for n in range(1, 12)] and obs_doc["stopped_all_owned_processes"]
        assert obs_doc["node_meta"]["version"] == 280000 and obs_doc["node_b_rpcwhitelist_enforced"]
        assert obs_doc["live_0x0b_versions"] == ["0x01", "0x02"]
        _check_trace_10(obs_doc[TRACE10], prov_sc["0x0b"])
        _check_trace_11(obs_doc[TRACE11])
        _t11_registration_controls(obs_doc)
        before = obs_doc[TRACE10]["product_anchors"]["observed_chain"]
        latest = obs_doc[TRACE11]["views"]["freeze"]
        assert latest["genesis"] == before["genesis"] == obs_doc["node_meta"]["regtest_genesis_hash"]
        assert obs_doc[TRACE11]["entry_hash"] == before["tip_hash"]
        assert latest["blocks"][before["tip_hash"]] == before["tip_height"]
        assert latest["tip_height"] == obs_doc["final_tip_height"]
        # D24-FIX-20 (R23-6 L-21): Verify persisted op_nop_raw_tx_hex CNameScript + txid provenance in Trace 09 §9.6!
        t9_v_sc = (obs_doc.get("trace_09_draft18_19of19_opcodes_stopcoin_handover_migration_aborted0x13") or {}).get("verdicts") or {}
        nop_rec_sc = t9_v_sc.get("d23_fix04_live_cnamescript_op_nop_only_standard")
        assert isinstance(nop_rec_sc, dict) and isinstance(nop_rec_sc.get("op_nop_raw_tx_hex"), str), (
            "Missing op_nop_raw_tx_hex in Trace 09 d23_fix04_live_cnamescript_op_nop_only_standard (D24-FIX-20 / L-21)"
        )
        ptx_nop_sc = sl.parse_raw_tx(bytes.fromhex(nop_rec_sc["op_nop_raw_tx_hex"]))
        assert ptx_nop_sc["txid"] == nop_rec_sc["op_nop_txid"], (
            f"Trace 09 op_nop_raw_tx_hex txid mismatch: {ptx_nop_sc['txid']} != {nop_rec_sc['op_nop_txid']}"
        )
        cn_nop_spk_sc = ptx_nop_sc["vout"][0]["script_pubkey"]
        parsed_nop_sc = sl.parse_name_output_raw(cn_nop_spk_sc)
        assert parsed_nop_sc is not None and parsed_nop_sc["op"] == "NAME_UPDATE" and parsed_nop_sc["name_bytes"] == b"id/t9-cnamescript", (
            f"Trace 09 op_nop_raw_tx_hex CNameScript parse failed: {parsed_nop_sc}"
        )
        assert 0x61 in cn_nop_spk_sc and parsed_nop_sc["trailing_script_pubkey"].startswith("0014"), (
            "Trace 09 op_nop_raw_tx_hex must carry OP_NOP (0x61) separator before native P2WPKH trailing script"
        )

    art_note = "artifact check skipped" if skip_artifact_check else "SHA256SUMS + 38/38 hashes per map + 11/11 traces + 13/13 Trace 10 product transactions + 15/15 Trace 11 observations + 19/19 actions + 2/2 0x0b layouts verified"
    print(f"run_traces_regtest offline --self-check PASS (AST sl/sv/nca + refusal-code registry + 82B 0x13 + D17-B15 branch + Trace 01/08 gates + {art_note})")
    return 0


def _scan_node_b_opreturn_provenance(cl: RegtestCluster) -> tuple[list[str], dict[str, int], dict[str, dict[str, Any]]]:
    """D19-FIX-22: Dynamically decode ALL confirmed blocks + mempool txs from Node B read-only RPC to prove 19/19 OP_RETURN coverage."""
    obs_rpc = nca.make_cli_rpc(
        cl.bin_dir,
        cl.dirs[1],
        cl.ports[1],
        regtest=True,
        rpcuser=cl.obs_user,
        rpcpassword=cl.obs_password,
    )
    tip_h = int(obs_rpc("getblockchaininfo")["blocks"])
    counts: dict[str, int] = {}
    provenance: dict[str, dict[str, Any]] = {}
    seen_txids: set[str] = set()

    def _inspect_raw_tx(raw_hex: str, *, observation: str, block_height: int | None, block_hash: str | None) -> None:
        ptx = sl.parse_raw_tx(bytes.fromhex(raw_hex))
        txid = ptx["txid"]
        if txid in seen_txids:
            return
        seen_txids.add(txid)
        for v_idx, out in enumerate(ptx["vout"]):
            spk = out["script_pubkey"]
            if not sl.is_slnk_opreturn(spk):
                continue
            try:
                dec = sl.decode_opreturn(spk, allow_v2=spk[6:9] == b"\x0b\x2a\x02")
            except ValueError:
                continue
            code = dec.get("action")
            if not isinstance(code, str):
                continue
            counts[code] = counts.get(code, 0) + 1
            if code not in provenance:
                rec: dict[str, Any] = {
                    "observation": observation,
                    "raw_tx_hex": raw_hex,
                    "txid": txid,
                    "vout": v_idx,
                }
                if block_height is not None:
                    rec["block_height"] = block_height
                if block_hash is not None:
                    rec["block_hash"] = block_hash
                provenance[code] = rec

    # Scan every confirmed block on Node B's active chain (verbosity=2 includes tx.hex)
    for h in range(1, tip_h + 1):
        bh = obs_rpc("getblockhash", h)
        blk = obs_rpc("getblock", bh, 2)
        for tx_obj in blk.get("tx", []):
            raw_hex = tx_obj.get("hex")
            if isinstance(raw_hex, str) and raw_hex:
                _inspect_raw_tx(raw_hex, observation="confirmed", block_height=h, block_hash=bh)

    # Also inspect Node B's current mempool (e.g., mempool-only revocation spends)
    mempool_txids = set(obs_rpc("getrawmempool"))
    for m_txid in sorted(mempool_txids):
        if m_txid in seen_txids:
            continue
        raw_hex = obs_rpc("getrawtransaction", m_txid, False)
        if isinstance(raw_hex, str) and raw_hex:
            _inspect_raw_tx(raw_hex, observation="mempool", block_height=None, block_hash=None)

    # Finally inspect any broadcast txid still indexed on Node B if still missing an action (R19-3: never mislabel historical txindex fallback as "mempool"!)
    for o_txid in cl.observed_txids:
        if o_txid in seen_txids:
            continue
        try:
            tx_v = obs_rpc("getrawtransaction", o_txid, True)
        except Exception:
            continue
        raw_hex = tx_v.get("hex") if isinstance(tx_v, dict) else None
        if isinstance(raw_hex, str) and raw_hex:
            bh_o = tx_v.get("blockhash") if isinstance(tx_v, dict) else None
            if isinstance(bh_o, str) and bh_o:
                try:
                    h_o = int(obs_rpc("getblockheader", bh_o)["height"])
                except Exception:
                    h_o = None
                _inspect_raw_tx(raw_hex, observation="confirmed", block_height=h_o, block_hash=bh_o)
            elif o_txid in mempool_txids:
                _inspect_raw_tx(raw_hex, observation="mempool", block_height=None, block_hash=None)

    covered = sorted(provenance.keys())
    return covered, dict(sorted(counts.items())), dict(sorted(provenance.items()))


def main() -> int:
    ap = argparse.ArgumentParser(description="Execute all 11 SealLink traces live on two Namecoin Core nc28.0 regtest nodes via ColdNamecoinObserver.")
    ap.add_argument("--self-check", action="store_true", help="Run offline AST, refusal-code, schema, Trace 01/08 verifier, and provenance self-check without requiring namecoind")
    ap.add_argument("--skip-artifact-check", action="store_true", help="With --self-check, skip SHA256SUMS and observed-traces.json artifact_sha256 verification (for pre-regeneration dry-runs)")
    ap.add_argument("--bin-dir", type=Path, help="Directory containing nc28.0 namecoind and namecoin-cli")
    ap.add_argument("--output-json", type=Path, help="Output JSON file path for observed-traces.json")
    ap.add_argument("--spv-fixture-out", type=Path, default=None, help="Optional path to export offline Trace 07 real mined Tier-2 SPV fixture JSON")
    ap.add_argument("--trace-11-only", action="store_true", help="Mine only the standalone producer trace")
    ap.add_argument("--replay-trace-11", type=Path, help="Recheck Trace 11 in a standalone or complete capture offline")
    args = ap.parse_args()
    if not __debug__:
        ap.error("run with assertions enabled")
    if sum(map(bool, (args.self_check, args.trace_11_only, args.replay_trace_11))) > 1:
        ap.error("choose one of --self-check, --trace-11-only or --replay-trace-11")
    if args.replay_trace_11:
        doc = json.loads(args.replay_trace_11.read_bytes())
        assert doc["node_meta"]["version"] == 280000 and doc["node_b_rpcwhitelist_enforced"]
        assert doc["node_meta"]["regtest_genesis_hash"] == doc[TRACE11]["views"]["freeze"]["genesis"]
        assert doc["stopped_all_owned_processes"] and doc["chain"] == "regtest"
        _check_trace_11(doc[TRACE11])
        print("PASS: Trace 11 producer capture, 15 observations (offline)")
        return 0
    if args.self_check:
        return _run_offline_self_check(skip_artifact_check=args.skip_artifact_check)
    if not args.bin_dir or not args.output_json:
        ap.error("--bin-dir and --output-json are required unless --self-check is passed")

    if args.trace_11_only:
        if args.output_json.resolve() == Path(__file__).with_name("observed-traces.json").resolve():
            ap.error("a standalone run requires its own output file")
        with tempfile.TemporaryDirectory(prefix="seallink-t11-") as root:
            cl = RegtestCluster(args.bin_dir, Path(root))
            try:
                meta = cl.start()
                assert meta["version"] == 280000
                trace = run_trace_11(cl)
            finally:
                stopped = cl.stop()
            assert stopped
        _check_trace_11(trace)
        capture = {TRACE11: trace, "node_meta": meta, "chain": "regtest", "stopped_all_owned_processes": stopped,
                   "node_b_rpcwhitelist_enforced": True, "node_b_rpcwhitelist": cl.obs_whitelist.split(",")}
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(capture, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"PASS: standalone Trace 11 on nc28.0, both nodes stopped -> {args.output_json}")
        return 0

    work_dir = Path(tempfile.mkdtemp(prefix="seallink-traces-regtest-")).resolve()
    cl = RegtestCluster(args.bin_dir, work_dir)
    t0 = time.monotonic()
    try:
        meta = cl.start()
        t1 = run_trace_01(cl)
        t2 = run_trace_02(cl)
        t3 = run_trace_03(cl)
        t4 = run_trace_04(cl)
        t5 = run_trace_05(cl)
        t6 = run_trace_06(cl)
        spv_out = args.spv_fixture_out or (args.output_json.parent / "trace-07-tier2-spv-fixture.json")
        t7 = run_trace_07(cl, spv_fixture_out=spv_out)
        t8 = run_trace_08(cl)
        t9 = run_trace_09(cl)
        t10 = run_trace_10(cl)
        t11 = run_trace_11(cl)
        assert t11["entry_hash"] == t10["product_anchors"]["observed_chain"]["tip_hash"]
        _check_trace_11(t11)
        elapsed = round(time.monotonic() - t0, 2)
        opret_reg = json.loads((REPO_ROOT / "registry" / "opreturn-actions.json").read_text(encoding="utf-8"))
        expected_v1_actions = sorted(a["code"] for a in opret_reg["actions"] if a.get("status") != "reserved")
        live_actions_covered, live_action_counts, live_action_provenance = _scan_node_b_opreturn_provenance(cl)
        assert live_actions_covered == expected_v1_actions and len(live_actions_covered) == 19, (
            f"Expected 19/19 dynamically decoded non-reserved OP_RETURN actions from Node B, got {live_actions_covered} vs {expected_v1_actions}"
        )
        assert meta["version"] == 280000
        _check_trace_10(t10, live_action_provenance["0x0b"])
        cur_ver = _read_current_spec_version()
        cur_tag = f"v{cur_ver}"
        report = {
            "suite": "seallink-nc28-live-traces-regtest",
            "spec_version": cur_ver,
            "artifact_sha256": _collect_artifact_hashes(),
            "artifact_content_sha256": _collect_artifact_content_hashes(cur_tag),
            "live_opreturn_actions_covered": live_actions_covered,
            "live_opreturn_actions_count": len(live_actions_covered),
            "live_opreturn_action_counts": live_action_counts,
            "live_opreturn_provenance": live_action_provenance,
            "chain": "regtest",
            "policy": "standard (-acceptnonstdtxn=0 -txindex=1 -namehistory=1), two loopback-only nodes (node A writer outbound -> node B read-only cold observer with -disablewallet=1 and -rpcwhitelistdefault=0)",
            "node_b_rpcwhitelist": cl.obs_whitelist.split(","),
            "node_b_rpcwhitelist_enforced": True,
            "observer_adapter": "tools/nc_rpc_adapter.py:ColdNamecoinObserver",
            "node_meta": meta,
            "final_tip_height": cl.rpc(1, "getblockcount"),
            "elapsed_seconds": elapsed,
            "trace_01_mail_read_executor_ref_offline_revoke": t1,
            "trace_02_guardian_succession_p2wsh_csv": t2,
            "trace_03_delegation_depth2_restart_single_use_p2a": t3,
            "trace_04_ward_agent_intake": t4,
            "trace_05_historical_diploma_expiry_reregistration": t5,
            "trace_06_voluntary_rebind_0x13_and_alien_p2pkh_hijack": t6,
            "trace_07_transparency_log_0x14_gatekeeper_and_real_mined_spv": t7,
            "trace_08_draft17_csv65535_cred0x14_0x0b_sets_fido2_spv": t8,
            "trace_09_draft18_19of19_opcodes_stopcoin_handover_migration_aborted0x13": t9,
            TRACE10: t10,
            TRACE11: t11,
            "live_0x0b_versions": ["0x01", "0x02"],
        }
    finally:
        stopped = cl.stop()
        shutil.rmtree(work_dir, ignore_errors=True)

    report["stopped_all_owned_processes"] = stopped
    assert stopped, "Failed to stop all regtest namecoind processes cleanly"
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS: All 11 SealLink traces (19/19 OP_RETURN actions + 2/2 0x0b layouts + 240-sat P2A) verified live via ColdNamecoinObserver on Namecoin Core {meta['subversion']} regtest in {elapsed}s -> {args.output_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
