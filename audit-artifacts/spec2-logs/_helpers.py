"""Shared cryptographic & ledger fixture helpers for SealLink v1.0.0-draft.16 spec2-logs audit PoCs."""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_NOW = 1750000000
BASE_TIP = 750000


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(label)
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "comp": sl.compressed_pubkey(sk),
    }


def spk_hex(policy: dict[str, Any]) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def make_chain(tip_height: int = BASE_TIP, now: int = BASE_NOW) -> dict[str, Any]:
    tip_hash = h32(f"block-{tip_height}")
    blocks = {tip_hash: tip_height}
    block_times = {str(tip_height): now - 60}
    return {
        "best_header_height": tip_height,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 10,
        "comparison_peers": [
            {"hash_at_tip": tip_hash, "healthy": True, "height": tip_height, "id": "peer-1"}
        ],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "name_registrations": {},
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_height},
            "start": {"hash": tip_hash, "height": tip_height},
        },
        "tip_first_sight": now - 30,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_height": tip_height,
        "tip_median_time_past": now - 120,
        "txindex": True,
        "txs": {},
    }


def add_block(chain_dict: dict[str, Any], height: int, *, block_hash: str | None = None, block_time: int | None = None) -> str:
    bh = block_hash or h32(f"block-{height}")
    chain_dict["blocks"][bh] = height
    chain_dict["block_times"][str(height)] = block_time if block_time is not None else BASE_NOW - 600 + height
    return bh


def set_tip(chain_dict: dict[str, Any], tip_height: int, now: int | None = None) -> str:
    bh = add_block(chain_dict, tip_height)
    cur_now = now if now is not None else chain_dict["now"]
    chain_dict["tip_height"] = tip_height
    chain_dict["best_header_height"] = tip_height
    chain_dict["tip_hash"] = bh
    chain_dict["now"] = cur_now
    chain_dict["tip_header_time"] = cur_now - 60
    chain_dict["tip_first_sight"] = cur_now - 30
    chain_dict["tip_median_time_past"] = cur_now - 120
    chain_dict["observation_bracket"] = {
        "consistent": True,
        "end": {"hash": bh, "height": tip_height},
        "start": {"hash": bh, "height": tip_height},
    }
    chain_dict["comparison_peers"] = [
        {"hash_at_tip": bh, "healthy": True, "height": tip_height, "id": "peer-1"}
    ]
    return bh


def register_actor(
    chain_dict: dict[str, Any],
    name: str,
    owner_label: str,
    role_keys: dict[str, dict[str, Any]],
    *,
    first_height: int = 749000,
    update_height: int = 749010,
    extra_updates: list[dict[str, Any]] | None = None,
    firstupdate_self_funded: bool = True,
    initial_value_override: dict[str, Any] | str | None = None,
) -> dict[str, Any]:
    """Register an actor name with FIRSTUPDATE + clean SIGHASH_ALL NAME_UPDATE setting link roles."""
    owner = kp(owner_label)
    owner_pol = {"kind": "key", "pk": owner["comp"]}
    link_map = {r: k["xonly"] for r, k in role_keys.items()}
    val_obj: dict[str, Any] | str = initial_value_override if initial_value_override is not None else {"link": link_map}
    fu_tx = h32(f"{name}-fu")
    up_tx = h32(f"{name}-up1")
    reg = {"txid": fu_tx, "vout": 0}
    lineage = sv.make_name_history(
        name,
        reg,
        owner_pol,
        val_obj,
        first_height=first_height,
        update_height=update_height,
        update_txid=up_tx,
        firstupdate_self_funded=firstupdate_self_funded,
        extra_updates=extra_updates,
    )
    chain_dict["names"][name] = lineage
    chain_dict["name_registrations"].setdefault(name, []).append(lineage)
    pins: dict[str, dict[str, Any]] = {}
    for r, k in role_keys.items():
        pins[r] = {
            "name": name,
            "owner_policy": owner_pol,
            "registration": reg,
            "role_policy": {"m": 1, "pks": [k["xonly"]]},
        }
    return {
        "name": name,
        "owner": owner,
        "owner_policy": owner_pol,
        "registration": reg,
        "role_keys": role_keys,
        "role_pins": pins,
        "name_pin": {"name": name, "owner_policy": owner_pol, "registration": reg},
        "lineage": lineage,
    }


def make_verifier(*, max_total_0x14_steps: int = 16384, operator_min_depth: int = 1) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=GENESIS_MAIN,
        operator_min_depth=operator_min_depth,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=frozenset({"core", "artifact-notarization", "webauthn-fido2", "service-migration", "federated-screening"}),
        max_total_0x14_steps=max_total_0x14_steps,
    )


def make_journal(label: str = "audit-journal") -> sv.FencedJournal:
    return sv.FencedJournal(h32(label), chain_scope=("main", GENESIS_MAIN))


class LogBuilder:
    """Builds cryptographically valid, confirmed 0x14 transparency/denial logs on ChainView."""

    def __init__(
        self,
        chain_dict: dict[str, Any],
        actor: dict[str, Any],
        role: str,
        *,
        label: str = "log1",
        gen_height: int = 749100,
        predecessor_log_id: str | None = None,
        predecessor_terminal_denials_root: str | None = None,
        genesis_seal_outpoint: dict[str, Any] | None = None,
        genesis_seal_policy: dict[str, Any] | None = None,
    ) -> None:
        self.chain = chain_dict
        self.actor = actor
        self.role = role
        self.label = label
        self.predecessor_log_id = predecessor_log_id
        self.predecessor_terminal_denials_root = predecessor_terminal_denials_root
        if genesis_seal_outpoint is None:
            self.seal_kp = kp(f"{label}-seal-0")
            self.cur_seal_pol = {"kind": "key", "pk": self.seal_kp["comp"]}
            gen_txid = h32(f"{label}-gen-tx")
            bh = add_block(chain_dict, gen_height)
            chain_dict["txs"][gen_txid] = {
                "block_hash": bh,
                "confirmed_height": gen_height,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": spk_hex(self.cur_seal_pol)}},
            }
            self.gen_op = {"txid": gen_txid, "vout": 0}
        else:
            self.gen_op = copy.deepcopy(genesis_seal_outpoint)
            self.cur_seal_pol = copy.deepcopy(genesis_seal_policy)
        self.cur_outpoint = copy.deepcopy(self.gen_op)
        self.log_id = sl.compute_log_id(
            "main",
            GENESIS_MAIN,
            role,
            actor["name"],
            actor["registration"],
            self.gen_op,
            predecessor_log_id=predecessor_log_id,
            predecessor_terminal_denials_root=predecessor_terminal_denials_root,
        )
        self.seq = 0
        self.cumulative = 0
        self.ckpt_leaves: list[bytes] = []
        self.cps: list[dict[str, Any]] = []
        self.txids: list[str] = []
        self.denials_kv: dict[str, str] = {}
        self.prev_cp_oid: str | None = None

    def append_checkpoint(
        self,
        *,
        height: int,
        batch_entries: list[tuple[int, dict[str, Any]]] | None = None,
        denials_kv_override: dict[str, str] | None = None,
        denials_root_override: str | None = None,
        terminal: bool = False,
        handover: bool = False,
        signing_sk: bytes | None = None,
        issuer_pin_override: dict[str, Any] | None = None,
        prev_checkpoint_id_override: str | None = None,
        checkpoints_root_override: str | None = None,
        tx_label: str | None = None,
        spend_prev: bool = True,
        prev_log_outpoint_override: dict[str, Any] | None = None,
        cumulative_override: int | None = None,
        pred_term_dr_override: str | None = None,
    ) -> tuple[dict[str, Any], str, dict[str, dict[str, Any]]]:
        self.seq += 1
        entries = batch_entries or []
        digests = [sl.log_entry_digest(k, sl.content_addr(obj)) for k, obj in entries]
        batch_root, batch_proofs = sl.build_log_batch_root(digests)
        if denials_kv_override is not None:
            self.denials_kv = dict(denials_kv_override)
        denials_root = denials_root_override if denials_root_override is not None else sl.smt_root(self.denials_kv)
        self.cumulative += len(entries)
        cum_val = cumulative_override if cumulative_override is not None else self.cumulative
        ck_root = (
            checkpoints_root_override
            if checkpoints_root_override is not None
            else (sl.EMPTY_CHECKPOINTS_ROOT if self.seq == 1 else sl.rfc9162_mth(self.ckpt_leaves).hex())
        )
        next_pol = {"kind": "key", "pk": kp(f"{self.label}-seal-{self.seq}")["comp"]}
        prev_op = copy.deepcopy(prev_log_outpoint_override) if prev_log_outpoint_override is not None else copy.deepcopy(self.cur_outpoint)
        iss_pin = issuer_pin_override or self.actor["role_pins"][self.role]
        payload: dict[str, Any] = {
            "batch_count": len(entries),
            "batch_root": batch_root,
            "checkpoints_root": ck_root,
            "cumulative_entries_count": cum_val,
            "denials_root": denials_root,
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": copy.deepcopy(self.gen_op),
            "issuer": copy.deepcopy(iss_pin),
            "log_id": self.log_id,
            "network": "main",
            "prev_log_outpoint": prev_op,
            "role": self.role,
            "seq": self.seq,
            "terminal": terminal,
            "type": "seallink-log-checkpoint/1",
        }
        if self.seq >= 2:
            payload["prev_checkpoint_id"] = (
                prev_checkpoint_id_override if prev_checkpoint_id_override is not None else self.prev_cp_oid
            )
        if self.predecessor_log_id is not None:
            payload["predecessor_log_id"] = self.predecessor_log_id
            if self.seq == 1:
                payload["predecessor_terminal_denials_root"] = (
                    pred_term_dr_override if pred_term_dr_override is not None else self.predecessor_terminal_denials_root
                )
        if not terminal:
            payload["next_log_vout"] = 1
            payload["next_log_policy"] = next_pol
        elif handover:
            payload["handover_next_vout"] = 1
            payload["handover_next_policy"] = next_pol

        sk = signing_sk if signing_sk is not None else self.actor["role_keys"][self.role]["sk"]
        cp_env = sl.sign_envelope(payload, [sk])
        caddr = sl.content_addr(cp_env)
        opret_hex = sl.encode_opreturn(0x14, caddr).hex()
        txid = h32(tx_label or f"{self.label}-cp-{self.seq}")
        bh = add_block(self.chain, height)
        outputs: dict[str, Any] = {
            "0": {"script_pubkey_hex": opret_hex, "value_sat": 0},
        }
        if (not terminal) or handover:
            outputs["1"] = {"script_pubkey_hex": spk_hex(next_pol)}
        tx_rec: dict[str, Any] = {
            "block_hash": bh,
            "confirmed_height": height,
            "inputs": [{"prev_txid": prev_op["txid"], "prev_vout": prev_op["vout"]}] if spend_prev else [],
            "opreturns": [{"script_pubkey_hex": opret_hex, "value_sat": 0, "vout": 0}],
            "outputs": outputs,
        }
        self.chain["txs"][txid] = tx_rec
        if spend_prev:
            prev_tx = self.chain["txs"].get(prev_op["txid"])
            if prev_tx and str(prev_op["vout"]) in prev_tx.get("outputs", {}):
                prev_tx["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid

        oid = sl.object_id(payload)
        self.prev_cp_oid = oid
        self.ckpt_leaves.append(sl.ckpt_leaf(self.seq, oid))
        self.cps.append(cp_env)
        self.txids.append(txid)
        if (not terminal) or handover:
            self.cur_outpoint = {"txid": txid, "vout": 1}
            self.cur_seal_pol = next_pol
        return cp_env, txid, batch_proofs

    def make_revocation(
        self,
        denial_key: str,
        state_seq: int = 1,
        *,
        prev_record_id: str | None = None,
        reason_code: str = "policy.revoked",
        issued_at: int = BASE_NOW - 500,
        signing_sk: bytes | None = None,
        issuer_pin_override: dict[str, Any] | None = None,
        log_id_override: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "denial_key": denial_key,
            "genesis": GENESIS_MAIN,
            "issued_at": issued_at,
            "issuer": copy.deepcopy(issuer_pin_override or self.actor["role_pins"][self.role]),
            "log_id": log_id_override or self.log_id,
            "network": "main",
            "reason_code": reason_code,
            "role": self.role,
            "state_seq": state_seq,
            "type": "seallink-log-revocation/1",
        }
        if prev_record_id is not None:
            payload["prev_record_id"] = prev_record_id
        sk = signing_sk if signing_sk is not None else self.actor["role_keys"][self.role]["sk"]
        return sl.sign_envelope(payload, [sk])

    def make_reinstatement(
        self,
        denial_key: str,
        state_seq: int,
        prev_record_id: str,
        *,
        reason_code: str = "false.alarm",
        issued_at: int = BASE_NOW - 400,
        signing_sk: bytes | None = None,
        issuer_pin_override: dict[str, Any] | None = None,
        log_id_override: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "denial_key": denial_key,
            "genesis": GENESIS_MAIN,
            "issued_at": issued_at,
            "issuer": copy.deepcopy(issuer_pin_override or self.actor["role_pins"][self.role]),
            "log_id": log_id_override or self.log_id,
            "network": "main",
            "prev_record_id": prev_record_id,
            "reason_code": reason_code,
            "role": self.role,
            "state_seq": state_seq,
            "type": "seallink-log-reinstatement/1",
        }
        sk = signing_sk if signing_sk is not None else self.actor["role_keys"][self.role]["sk"]
        return sl.sign_envelope(payload, [sk])


def make_notary_act(
    actor: dict[str, Any],
    *,
    artifact_digest: str,
    claims: list[dict[str, Any]],
    lifecycle: str = "log_tracked",
    log_id: str | None = None,
    notary_seal: dict[str, Any] | None = None,
    tip_height: int = 749100,
    attested_at: int = BASE_NOW - 1000,
) -> dict[str, Any]:
    art_id = {"digest": artifact_digest, "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)
    payload: dict[str, Any] = {
        "act_kind": "artifact-notarization",
        "attested_at": attested_at,
        "details": {
            "artifact_identity": art_id,
            "claims": claims,
            "kind": "artifact-notarization",
        },
        "genesis": GENESIS_MAIN,
        "lifecycle": lifecycle,
        "network": "main",
        "notary": copy.deepcopy(actor["role_pins"]["notary"]),
        "target_sha256": tid,
        "tip_hash": h32(f"block-{tip_height}"),
        "tip_height": tip_height,
        "type": "seallink-notary/1",
    }
    if lifecycle == "log_tracked":
        assert log_id is not None
        payload["log_id"] = log_id
    elif lifecycle == "revocable":
        assert notary_seal is not None
        payload["notary_seal"] = notary_seal
    return sl.sign_envelope(payload, [actor["role_keys"]["notary"]["sk"]])


def make_credential(
    issuer: dict[str, Any],
    subject: dict[str, Any],
    *,
    lifecycle: str = "log_tracked",
    log_id: str | None = None,
    revocation_seal: dict[str, Any] | None = None,
    not_before_height: int = 749000,
    not_after_height: int | None = 760000,
    issued_at: int = BASE_NOW - 1000,
    claims: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "claims": claims if claims is not None else {"degree": "BSc"},
        "credential_kind": "diploma/v1",
        "genesis": GENESIS_MAIN,
        "issued_at": issued_at,
        "issuer": copy.deepcopy(issuer["role_pins"]["cred"]),
        "lifecycle": lifecycle,
        "network": "main",
        "not_before_height": not_before_height,
        "subject": copy.deepcopy(subject),
        "type": "seallink-credential/1",
    }
    if not_after_height is not None:
        payload["not_after_height"] = not_after_height
    if lifecycle == "log_tracked":
        assert log_id is not None
        payload["log_id"] = log_id
    elif lifecycle == "revocable":
        assert revocation_seal is not None
        payload["revocation_seal"] = revocation_seal
    return sl.sign_envelope(payload, [issuer["role_keys"]["cred"]["sk"]])


def make_release(
    issuer: dict[str, Any],
    *,
    product_id: str,
    release_seq: int,
    artifact_digest: str,
    lifecycle: str = "log_tracked",
    log_id: str | None = None,
    version_str: str = "1.0.0",
    released_at: int = BASE_NOW - 1000,
) -> dict[str, Any]:
    art_id = {"digest": artifact_digest, "scheme": "sha256"}
    tid = sl.artifact_target_id(art_id)
    payload: dict[str, Any] = {
        "artifact_identity": art_id,
        "genesis": GENESIS_MAIN,
        "issuer": copy.deepcopy(issuer["role_pins"]["release"]),
        "lifecycle": lifecycle,
        "network": "main",
        "product_id": product_id,
        "release_seq": release_seq,
        "released_at": released_at,
        "target_sha256": tid,
        "type": "seallink-release/1",
        "version_str": version_str,
    }
    if lifecycle == "log_tracked":
        assert log_id is not None
        payload["log_id"] = log_id
    return sl.sign_envelope(payload, [issuer["role_keys"]["release"]["sk"]])
