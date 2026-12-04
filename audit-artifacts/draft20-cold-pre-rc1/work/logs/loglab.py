#!/usr/bin/env python3
"""loglab — tiny offline harness shared by the `logs` slice PoCs (draft.20 cold pre-rc1 review).

It builds physically consistent `ChainView` fixtures containing `0x14` transparency/denial logs
(genesis seal, checkpoint spine, handovers, state records, name history incl. `0x0b` frames) using ONLY
the tag's reference primitives (`tools/seallink_ref.py`) and then drives the real reference verifier
(`tools/seallink_verifier.py`, class `Tier1Verifier`).

Read-only with respect to the repository: nothing is written anywhere; no bytecode is produced.
The base `ChainView` (tip/observation fields) is taken from an existing vector of the tag so that the
chain-observation gate is satisfied exactly as in the conformance suite.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from typing import Any

sys.dont_write_bytecode = True

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
P2A_SPK_HEX = "51024e73"
_BASE_CASE_ID = "d11-fraud-mode4-seq1-honest-not-fraud-refuse"
_BLOCK_TIME = 1795220000


def find_repo(start: str | None = None) -> str:
    cur = os.path.abspath(start or os.path.dirname(os.path.abspath(__file__)))
    while True:
        if os.path.isfile(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("cannot locate repo root (tools/seallink_verifier.py); pass --repo PATH")
        cur = nxt


def parse_repo_arg(argv: list[str] | None = None) -> str:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--repo", default=None, help="path to the seallink-spec checkout (default: walk up from this file)")
    ns, _ = ap.parse_known_args(argv)
    return os.path.abspath(ns.repo) if ns.repo else find_repo()


_MODS: dict[str, Any] = {}


def load_ref(repo: str) -> tuple[Any, Any]:
    """Import the tag's reference (`seallink_ref` as sl, `seallink_verifier` as sv) without writing bytecode."""
    if "sl" not in _MODS:
        tools = os.path.join(repo, "tools")
        if tools not in sys.path:
            sys.path.insert(0, tools)
        import seallink_ref as sl  # type: ignore
        import seallink_verifier as sv  # type: ignore

        _MODS["sl"], _MODS["sv"] = sl, sv
    return _MODS["sl"], _MODS["sv"]


_SUITE_CACHE: dict[str, Any] = {}


def load_security_suite(repo: str) -> dict[str, Any]:
    if repo not in _SUITE_CACHE:
        with open(os.path.join(repo, "vectors", "security-conformance.json"), "r", encoding="utf-8") as fh:
            _SUITE_CACHE[repo] = json.load(fh)
    return _SUITE_CACHE[repo]


def vector_case(repo: str, case_id: str) -> dict[str, Any]:
    for c in load_security_suite(repo)["cases"]:
        if c["id"] == case_id:
            return copy.deepcopy(c)
    raise SystemExit(f"vector case not found in tag: {case_id}")


class Issuer:
    def __init__(self, lab: "Lab", label: str, roles: tuple[str, ...]) -> None:
        sl = lab.sl
        self.lab = lab
        self.label = label
        self.name = f"id/d20poc-{label}"
        self.own = lab.kp(f"{label}-own")
        self.pol = {"kind": "key", "pk": self.own["comp"]}
        self.reg = {"txid": lab.h32(f"{label}-reg"), "vout": 0}
        self.role_kp: dict[str, dict[str, Any]] = {r: lab.kp(f"{label}-role-{r}") for r in roles}
        self.link: dict[str, str] = {r: self.role_kp[r]["xonly"] for r in roles}
        self.reg_pin = {"name": self.name, "registration": copy.deepcopy(self.reg)}
        _ = sl

    def pin(self, role: str, kp: dict[str, Any] | None = None) -> dict[str, Any]:
        k = kp or self.role_kp[role]
        return {
            "name": self.name,
            "owner_policy": copy.deepcopy(self.pol),
            "registration": copy.deepcopy(self.reg),
            "role_policy": {"m": 1, "pks": [k["xonly"]]},
        }


class Cp:
    """One confirmed checkpoint of a log (envelope + tx coordinates + per-checkpoint proof material)."""

    def __init__(self, env: dict[str, Any], txid: str, height: int, block_hash: str, kv: dict[str, str], batch_proofs: dict[str, Any], leaves_before: list[bytes]) -> None:
        self.env = env
        self.p = env["payload"]
        self.txid = txid
        self.h = height
        self.block_hash = block_hash
        self.kv = dict(kv)
        self.batch_proofs = batch_proofs
        self.leaves_before = list(leaves_before)

    @property
    def seq(self) -> int:
        return int(self.p["seq"])


class Log:
    def __init__(self, lab: "Lab", iss: Issuer, role: str, label: str, *, gen_op: dict[str, Any], seal_kp: dict[str, Any], pred: "Log | None" = None, role_kp: dict[str, Any] | None = None) -> None:
        sl = lab.sl
        self.lab, self.iss, self.role, self.label = lab, iss, role, label
        self.seal_kp = seal_kp
        self.seal_pol = {"kind": "key", "pk": seal_kp["comp"]}
        self.gen_op = copy.deepcopy(gen_op)
        self.pred = pred
        self.role_kp = role_kp or iss.role_kp[role]
        self.cps: list[Cp] = []
        self.kv: dict[str, str] = dict(pred.kv) if pred is not None else {}
        self.cum = 0
        self.pred_lid = pred.log_id if pred is not None else None
        self.pred_dr = pred.cps[-1].p["denials_root"] if pred is not None else None
        self.log_id = sl.compute_log_id(
            "main", GENESIS_MAIN, role, iss.name, iss.reg, self.gen_op,
            predecessor_log_id=self.pred_lid, predecessor_terminal_denials_root=self.pred_dr,
        )

    # ---- construction -------------------------------------------------
    def _leaves(self) -> list[bytes]:
        sl = self.lab.sl
        return [sl.ckpt_leaf(c.seq, sl.checkpoint_state_id(c.p)) for c in self.cps]

    def checkpoint(
        self,
        height: int,
        *,
        entries: list[str] | None = None,
        set_kv: dict[str, str] | None = None,
        terminal: bool = False,
        handover: bool = False,
        eol_p2a: bool = False,
        role_kp: dict[str, Any] | None = None,
        payload_patch: dict[str, Any] | None = None,
        raw_bytes: bytes | None = None,
        next_seal_kp: dict[str, Any] | None = None,
    ) -> Cp:
        """Append the next checkpoint (confirmed at `height`) spending the previous seal output."""
        lab, sl = self.lab, self.lab.sl
        seq = len(self.cps) + 1
        ents = list(entries or [])
        if set_kv:
            self.kv.update(set_kv)
        b_root, b_proofs = sl.build_log_batch_root(ents)
        self.cum += len(ents)
        leaves = self._leaves()
        prev_op = self.gen_op if seq == 1 else {"txid": self.cps[-1].txid, "vout": 1}
        nsk = next_seal_kp or self.seal_kp
        nspol = {"kind": "key", "pk": nsk["comp"]}
        rk = role_kp or self.role_kp
        p: dict[str, Any] = {
            "batch_count": len(ents),
            "batch_root": b_root,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex(),
            "cumulative_entries_count": self.cum,
            "denials_root": sl.smt_root(self.kv),
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": copy.deepcopy(self.gen_op),
            "issuer": self.iss.pin(self.role, rk),
            "log_id": self.log_id,
            "network": "main",
            "prev_log_outpoint": copy.deepcopy(prev_op),
            "role": self.role,
            "seq": seq,
            "terminal": terminal,
            "type": "seallink-log-checkpoint/1",
        }
        if seq >= 2:
            p["prev_checkpoint_id"] = sl.checkpoint_state_id(self.cps[-1].p)
        if self.pred_lid is not None:
            p["predecessor_log_id"] = self.pred_lid
            if seq == 1:
                p["predecessor_terminal_denials_root"] = self.pred_dr
        if not terminal:
            p["next_log_policy"] = nspol
            p["next_log_vout"] = 1
        elif handover:
            p["handover_next_policy"] = nspol
            p["handover_next_vout"] = 1
        if payload_patch:
            for k, v in payload_patch.items():
                if v is None:
                    p.pop(k, None)
                else:
                    p[k] = v
        env = sl.sign_envelope(p, [rk["sk"]])
        txid = lab.h32(f"{self.label}-cp{seq}-tx-h{height}")
        bh = lab.block(height)
        caddr = sl.sha256(raw_bytes).hex() if raw_bytes is not None else sl.content_addr(env)
        prev_spol = self.seal_pol if seq == 1 or self.cps[-1].p.get("next_log_policy") is None else self.cps[-1].p["next_log_policy"]
        if seq == 1 and self.pred is not None:
            prev_spol = self.pred.cps[-1].p["handover_next_policy"]
        outs: dict[str, Any] = {}
        if not terminal or handover:
            outs["1"] = {"script_pubkey_hex": sl.compile_script_policy(nspol)[0].hex()}
        elif eol_p2a:
            outs["1"] = {"script_pubkey_hex": P2A_SPK_HEX}
        lab.ch["txs"][txid] = {
            "block_hash": bh,
            "block_time": _BLOCK_TIME,
            "confirmed_height": height,
            "inputs": [lab.policy_input(prev_op["txid"], prev_op["vout"], prev_spol)],
            "opreturn_hex": sl.encode_opreturn(0x14, caddr).hex(),
            "outputs": outs,
        }
        lab.ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid
        cp = Cp(env, txid, height, bh, self.kv, b_proofs, leaves)
        self.cps.append(cp)
        return cp

    def successor(self, label: str, *, seal_kp: dict[str, Any] | None = None) -> "Log":
        last = self.cps[-1]
        assert last.p["terminal"] is True and "handover_next_policy" in last.p, "predecessor must end with a handover-terminal checkpoint"
        nk = seal_kp or self.seal_kp
        return Log(self.lab, self.iss, self.role, label, gen_op={"txid": last.txid, "vout": 1}, seal_kp=nk, pred=self, role_kp=self.role_kp)

    # ---- proof material ----------------------------------------------
    def smt_proof(self, cp: Cp, key: str) -> dict[str, Any]:
        return self.lab.sl.smt_prove(cp.kv, key)

    def ckpt_proof(self, anc: Cp, desc: Cp) -> dict[str, Any]:
        """RFC 9162 inclusion of C(anc) in desc.checkpoints_root (same log)."""
        return self.lab.sl.rfc9162_inclusion_proof(desc.leaves_before, anc.seq - 1)

    def pred_entry(self) -> dict[str, Any]:
        last = self.cps[-1]
        return {"checkpoint": copy.deepcopy(last.env), "checkpoint_txid": last.txid}

    def predecessor_chain(self) -> list[dict[str, Any]]:
        """Newest-to-oldest PredecessorTerminalCheckpoint list for THIS log (i.e. its ancestors)."""
        out: list[dict[str, Any]] = []
        cur = self.pred
        while cur is not None:
            out.append(cur.pred_entry())
            cur = cur.pred
        return out

    def trusted_epoch_anchor(self, cp: Cp, *, root: "Log | None" = None) -> dict[str, Any]:
        sl = self.lab.sl
        r = root
        if r is None:
            r = self
            while r.pred is not None:
                r = r.pred
        tea: dict[str, Any] = {
            "checkpoint_state_id": sl.checkpoint_state_id(cp.p),
            "checkpoint_txid": cp.txid,
            "denials_root": cp.p["denials_root"],
            "genesis_seal_outpoint": copy.deepcopy(self.gen_op),
            "issuer_name": self.iss.name,
            "issuer_registration": copy.deepcopy(self.iss.reg),
            "log_id": self.log_id,
            "root_log_id": r.log_id,
            "seq": cp.seq,
            "terminal": bool(cp.p["terminal"]),
        }
        if self.pred_lid is not None:
            tea["predecessor_log_id"] = self.pred_lid
            tea["predecessor_terminal_denials_root"] = self.pred_dr
        if cp.p["terminal"] is False:
            tea["next_log_policy"] = copy.deepcopy(cp.p["next_log_policy"])
            tea["next_log_vout"] = 1
        elif "handover_next_policy" in cp.p:
            tea["handover_next_policy"] = copy.deepcopy(cp.p["handover_next_policy"])
            tea["handover_next_vout"] = 1
        return tea


class Lab:
    def __init__(self, repo: str | None = None) -> None:
        self.repo = repo or find_repo()
        self.sl, self.sv = load_ref(self.repo)
        base = vector_case(self.repo, _BASE_CASE_ID)["inputs"]["chain"]
        # keep ONLY the observation/tip skeleton of the vector chain; all names/txs below are built here
        self.ch: dict[str, Any] = {k: v for k, v in base.items() if k not in ("names", "txs", "manifests", "blocks")}
        self.ch["names"] = {}
        self.ch["txs"] = {}
        self.ch["manifests"] = {}
        self.ch["blocks"] = {self.ch["tip_hash"]: self.ch["tip_height"]}
        self.tip = int(self.ch["tip_height"])

    # ---- primitives ---------------------------------------------------
    def h32(self, label: str) -> str:
        return hashlib.sha256(f"seallink-d20-logs-poc:{label}".encode("utf-8")).hexdigest()

    def kp(self, label: str) -> dict[str, Any]:
        sk = self.sl.deterministic_privkey(f"d20-logs-poc:{label}")
        return {"sk": sk, "xonly": self.sl.xonly_pubkey(sk), "comp": self.sl.compressed_pubkey(sk)}

    def block(self, height: int) -> str:
        assert height <= self.tip, f"height {height} above tip {self.tip}"
        for bh, hh in self.ch["blocks"].items():
            if hh == height:
                return bh
        bh = self.h32(f"blk-h{height}")
        self.ch["blocks"][bh] = height
        return bh

    def policy_input(self, prev_txid: str, prev_vout: int, policy: dict[str, Any]) -> dict[str, Any]:
        """Profile-W P2WPKH input for a {"kind": "key"} ScriptPolicy (same shape the vectors use)."""
        spk, _ws = self.sl.compile_script_policy(policy)
        sig_hex = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"
        return {
            "prev_txid": prev_txid,
            "prev_vout": prev_vout,
            "prevout_script_pubkey_hex": spk.hex(),
            "script_sig_hex": "",
            "witness": [sig_hex, policy["pk"]],
        }

    def funding_tx(self, label: str, height: int, policy: dict[str, Any]) -> dict[str, Any]:
        """A confirmed tx with one output (vout 0) locked to `policy`; returns its outpoint."""
        txid = self.h32(f"fund-{label}")
        src = self.h32(f"fund-src-{label}")
        src_pk = self.kp(f"fund-src-key-{label}")
        self.ch["txs"][txid] = {
            "block_hash": self.block(height),
            "block_time": _BLOCK_TIME,
            "confirmed_height": height,
            "inputs": [self.policy_input(src, 0, {"kind": "key", "pk": src_pk["comp"]})],
            "outputs": {"0": {"script_pubkey_hex": self.sl.compile_script_policy(policy)[0].hex()}},
        }
        return {"txid": txid, "vout": 0}

    # ---- names --------------------------------------------------------
    def issuer(self, label: str, roles: tuple[str, ...] = ("notary",), *, first_height: int = 748000, update_height: int = 749000) -> Issuer:
        iss = Issuer(self, label, roles)
        rec = self.sv.make_name_history(iss.name, iss.reg, iss.pol, {"link": dict(iss.link)}, first_height=first_height, update_height=update_height)
        for u in rec["updates"]:
            u["block_hash"] = self.block(int(u["confirmed_height"]))
            u["block_time"] = _BLOCK_TIME
        self.ch["names"][iss.name] = rec
        return iss

    def name_update(self, iss: Issuer, height: int, *, link: dict[str, str] | None = None, opreturn_hex: str | None = None, tag: str = "u") -> dict[str, Any]:
        """Append an owner-authored (new_spk == prev_spk, SIGHASH_ALL) NAME_UPDATE at `height`."""
        sl = self.sl
        ups = self.ch["names"][iss.name]["updates"]
        prev = ups[-1]
        assert height > int(prev["confirmed_height"]), "name updates must be appended in height order"
        if link is not None:
            iss.link = dict(link)
        spk, _ = sl.compile_script_policy(iss.pol)
        s_upd = sl.encode_name_output("NAME_UPDATE", spk, name=iss.name.encode("utf-8"), value=sl.jcs_encode({"link": dict(iss.link)}))
        txid = self.h32(f"{iss.label}-nameupd-{tag}-h{height}")
        u: dict[str, Any] = {
            "block_hash": self.block(height),
            "block_time": _BLOCK_TIME,
            "confirmed_height": height,
            "op": "NAME_UPDATE",
            "output_script_hex": s_upd.hex(),
            "owner_policy": copy.deepcopy(iss.pol),
            "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(iss.pol)},
            "txid": txid,
            "vout": 0,
        }
        if opreturn_hex is not None:
            u["opreturn_hex"] = opreturn_hex
            self.ch["txs"][txid] = {
                "block_hash": u["block_hash"], "block_time": _BLOCK_TIME, "confirmed_height": height,
                "opreturn_hex": opreturn_hex, "outputs": {},
            }
        ups.append(u)
        return u

    def break_frame(self, iss: Issuer, role: str, h_c: int, *, compromised_policy: dict[str, Any] | None = None, log_id: str | None = None) -> str:
        """0x0b frame committing typed_digest(seallink-credential-break/1) reconstructed exactly as the verifier does."""
        sl = self.sl
        prev = self.ch["names"][iss.name]["updates"][-1]
        brk: dict[str, Any] = {
            "genesis": GENESIS_MAIN,
            "h_c": h_c,
            "issuer": {"name": iss.name, "registration": copy.deepcopy(iss.reg)},
            "name_input": {"txid": prev["txid"], "vout": prev["vout"]},
            "role": role,
            "type": "seallink-credential-break/1",
        }
        if role == "log_seal":
            if log_id is not None:
                brk["log_id"] = log_id
        else:
            assert compromised_policy is not None
            brk["compromised_policy"] = {"m": compromised_policy["m"], "pks": list(compromised_policy["pks"])}
        return sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()

    def publish_role_break(self, iss: Issuer, role: str, policy: dict[str, Any], *, h_c: int, confirm_h: int) -> dict[str, Any]:
        return self.name_update(iss, confirm_h, opreturn_hex=self.break_frame(iss, role, h_c, compromised_policy=policy), tag=f"0b-{role}")

    def publish_log_seal_freeze(self, iss: Issuer, *, h_c: int, confirm_h: int, log_id: str | None = None) -> dict[str, Any]:
        return self.name_update(iss, confirm_h, opreturn_hex=self.break_frame(iss, "log_seal", h_c, log_id=log_id), tag="0b-logseal")

    # ---- logs ---------------------------------------------------------
    def new_log(self, iss: Issuer, role: str, label: str, *, gen_height: int) -> Log:
        seal = self.kp(f"{label}-seal")
        gen_op = self.funding_tx(f"{label}-genseal", gen_height, {"kind": "key", "pk": seal["comp"]})
        return Log(self, iss, role, label, gen_op=gen_op, seal_kp=seal)

    # ---- items & state records ---------------------------------------
    def notary_act(self, log: Log, label: str, *, role_kp: dict[str, Any] | None = None) -> dict[str, Any]:
        sl = self.sl
        art = {"digest": self.h32(f"art-{label}"), "scheme": "sha256"}
        tid = sl.artifact_target_id(art)
        rk = role_kp or log.role_kp
        p = {
            "act_kind": "artifact-notarization",
            "attested_at": 1795219000,
            "details": {
                "artifact_identity": art,
                "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}],
                "kind": "artifact-notarization",
            },
            "genesis": GENESIS_MAIN,
            "lifecycle": "log_tracked",
            "log_id": log.log_id,
            "network": "main",
            "notary": log.iss.pin("notary", rk),
            "target_sha256": tid,
            "tip_hash": self.ch["tip_hash"],
            "tip_height": self.ch["tip_height"],
            "type": "seallink-notary/1",
        }
        env = sl.sign_envelope(p, [rk["sk"]])
        aid = sl.object_id(p)
        return {"env": env, "id": aid, "dk": f"act:{aid}|*", "leaf": sl.log_entry_digest(0x01, sl.content_addr(env)), "art": art, "tid": tid}

    def revocation(self, log: Log, dk: str, *, state_seq: int = 1, prev_record_id: str | None = None, role_kp: dict[str, Any] | None = None, log_id: str | None = None) -> dict[str, Any]:
        sl = self.sl
        rk = role_kp or log.role_kp
        p: dict[str, Any] = {
            "denial_key": dk,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219100 + state_seq,
            "issuer": log.iss.pin(log.role, rk),
            "log_id": log_id or log.log_id,
            "network": "main",
            "reason_code": "recalled",
            "role": log.role,
            "state_seq": state_seq,
            "type": "seallink-log-revocation/1",
        }
        if prev_record_id is not None:
            p["prev_record_id"] = prev_record_id
        env = sl.sign_envelope(p, [rk["sk"]])
        ca = sl.content_addr(env)
        return {"env": env, "ca": ca, "leaf": sl.log_entry_digest(0x02, ca)}

    def reinstatement(self, log: Log, dk: str, *, state_seq: int, prev_record_id: str, role_kp: dict[str, Any] | None = None) -> dict[str, Any]:
        sl = self.sl
        rk = role_kp or log.role_kp
        p = {
            "denial_key": dk,
            "genesis": GENESIS_MAIN,
            "issued_at": 1795219100 + state_seq,
            "issuer": log.iss.pin(log.role, rk),
            "log_id": log.log_id,
            "network": "main",
            "prev_record_id": prev_record_id,
            "reason_code": "cleared",
            "role": log.role,
            "state_seq": state_seq,
            "type": "seallink-log-reinstatement/1",
        }
        env = sl.sign_envelope(p, [rk["sk"]])
        ca = sl.content_addr(env)
        return {"env": env, "ca": ca, "leaf": sl.log_entry_digest(0x03, ca)}

    # ---- verifier plumbing -------------------------------------------
    def verifier(self, **kw: Any) -> Any:
        kw.setdefault("operator_min_depth", 1)
        return self.sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, **kw)

    def chain(self, *, upto_height: int | None = None) -> Any:
        """ChainView of the lab chain. `upto_height` gives the view an observer had when the tip was at that height
        (later txs / name updates / spends are hidden and the tip is moved down consistently)."""
        raw = copy.deepcopy(self.ch)
        if upto_height is not None and upto_height < self.tip:
            raw["txs"] = {t: x for t, x in raw["txs"].items() if int(x["confirmed_height"]) <= upto_height}
            for tx in raw["txs"].values():
                for o in tx.get("outputs", {}).values():
                    if o.get("spent_by_txid") and o["spent_by_txid"] not in raw["txs"]:
                        o.pop("spent_by_txid")
            for rec in raw["names"].values():
                rec["updates"] = [u for u in rec["updates"] if int(u["confirmed_height"]) <= upto_height]
            raw["blocks"] = {bh: h for bh, h in raw["blocks"].items() if h <= upto_height}
            tip_bh = next((bh for bh, h in raw["blocks"].items() if h == upto_height), None)
            if tip_bh is None:
                tip_bh = self.h32(f"blk-h{upto_height}")
                raw["blocks"][tip_bh] = upto_height
            raw["tip_height"] = upto_height
            raw["best_header_height"] = upto_height
            raw["tip_hash"] = tip_bh
            for peer in raw.get("comparison_peers", []):
                peer["height"] = upto_height
                peer["hash_at_tip"] = tip_bh
            ob = raw.get("observation_bracket")
            if isinstance(ob, dict):
                for side in ("start", "end"):
                    ob[side] = {"hash": tip_bh, "height": upto_height}
        return self.sv.ChainView(raw)

    def journal(self, label: str = "j") -> Any:
        return self.sv.FencedJournal.from_dict({"chain_scope": ["main", GENESIS_MAIN], "journal_id": self.h32(f"journal-{label}")})

    def fraud_base(self, log: Log, mode: str) -> dict[str, Any]:
        f: dict[str, Any] = {
            "fraud_mode": mode,
            "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": copy.deepcopy(log.gen_op),
            "log_id": log.log_id,
            "network": "main",
            "role": log.role,
            "type": "seallink-log-fraud/1",
        }
        if log.pred_lid is not None:
            f["predecessor_log_id"] = log.pred_lid
        return f

    def item_log_ctx(self, log: Log, item: dict[str, Any], cp_item: Cp, head_log: Log, head: Cp, *, state_record: dict[str, Any] | None = None) -> dict[str, Any]:
        """Presenter-side LogCtx for an `act:` item batched in `cp_item` (of `log`) verified against `head` (of `head_log`)."""
        ctx: dict[str, Any] = {
            "batch_proof": copy.deepcopy(cp_item.batch_proofs[item["leaf"]]),
            "checkpoint": copy.deepcopy(cp_item.env),
            "checkpoint_txid": cp_item.txid,
            "smt_proof": head_log.smt_proof(head, item["dk"]),
        }
        if not (head is cp_item):
            ctx["head_checkpoint"] = copy.deepcopy(head.env)
            ctx["head_checkpoint_txid"] = head.txid
            if head_log is log and head.seq > cp_item.seq:
                ctx["checkpoints_proof"] = log.ckpt_proof(cp_item, head)
        pc = head_log.predecessor_chain()
        if pc:
            ctx["predecessor_chain"] = pc
        if state_record is not None:
            ctx["state_record"] = copy.deepcopy(state_record)
        return ctx


def res_str(res: Any) -> str:
    return f"{res.verdict}" + (f" {res.refusal_code}" if getattr(res, "refusal_code", None) else "")


def finish(confirmed: bool, sentence: str) -> None:
    if confirmed:
        print(f"CONFIRMED: {sentence}")
        sys.exit(0)
    print(f"NOT REPRODUCED: {sentence}")
    sys.exit(1)
