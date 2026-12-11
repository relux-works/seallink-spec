#!/usr/bin/env python3
"""Independent ChainView / JournalSeed fixture-coherence checker for SealLink v1.0.0-draft.27 (audit slice A).

Written cold from the normative text only (vectors/RUNNERS.md §2.2/§2.3, SPEC-02 §2.2, SPEC-06 §2.2/§5/§6,
conformance/schemas/chainview.schema.json).  It does NOT import, copy or call tools/speclint.py.

Usage:
    python -I check_coherence_d27.py [--vectors DIR] [--json-out PATH] [--list N]

Walks every case / snapshot / journal seed of the 11 pinned vector suites and reports, per release invariant
(D27-FIX-01 (1)..(6)) and per RUNNERS §2.3 global invariant, the number of violations with case ids and file
line numbers, under explicitly named exemption interpretations:

  * ChainView exemption (RUNNERS §2.3): a snapshot is EXEMPT iff its case carries allow_malformed_chain == true
    AND neither the case-level nor the step-level expected verdict is positive (ADMIT*/UNCERTAIN).
  * "POS" = snapshot evaluated with a positive (ADMIT*/UNCERTAIN) verdict at case or step level.
  * Journal-seed invariants (3,4,6): interpretation A = same allow_malformed_chain exemption;
    interpretation B = A plus journal fault-injection runners / JOURNAL_LOST-expected cases
    (the normative text defines no journal-seed exemption, so both are reported).
"""
from __future__ import annotations

import argparse
import bisect
import collections
import copy
import hashlib
import json
import os
import re
import sys
from json.decoder import scanstring
from typing import Any

DEFAULT_VECTORS = "/home/agent/seallink-spec-d27-cold-ced2a8-a/vectors"
SUITES = [
    "wire-jcs-and-hashes.json",
    "ledger-scripts-and-opreturn.json",
    "constraints-and-schemas.json",
    "trace-01-mail-offline-revoke.json",
    "trace-02-guardian-succession-assent.json",
    "trace-03-delegation-pool-single-use.json",
    "trace-04-agent-guardian-intake.json",
    "refusal-coverage-matrix.json",
    "security-conformance-01-wire-identity-origin.json",
    "security-conformance-02-logs-contracts-spv.json",
    "security-conformance-03-grants-sessions-modules.json",
]
SHORT = {
    "security-conformance-01-wire-identity-origin.json": "S1",
    "security-conformance-02-logs-contracts-spv.json": "S2",
    "security-conformance-03-grants-sessions-modules.json": "S3",
    "refusal-coverage-matrix.json": "MX",
    "trace-01-mail-offline-revoke.json": "T1",
    "trace-02-guardian-succession-assent.json": "T2",
    "trace-03-delegation-pool-single-use.json": "T3",
    "trace-04-agent-guardian-intake.json": "T4",
    "constraints-and-schemas.json": "CS",
    "wire-jcs-and-hashes.json": "WJ",
    "ledger-scripts-and-opreturn.json": "LS",
}
JOURNAL_FAULT_RUNNERS = {"replay_journal_tamper", "journal_cas_fence", "continuity", "journal_entry_wire", "restart_recovery"}
S_FUTURE = 600  # RUNNERS §2 fixed verifier config S
MISSING = object()


def is_pos(v: Any) -> bool:
    return isinstance(v, str) and (v.startswith("ADMIT") or v == "UNCERTAIN")


def is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def jcs(o: Any) -> bytes:
    # Sufficient JCS for integer/ASCII-string payloads (cross-checked against seallink_ref.object_id in the PoC).
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def oid(payload: dict) -> str:
    return hashlib.sha256(jcs(payload)).hexdigest()


# --------------------------------------------------------------------------------------------------------------
# Line mapping
# --------------------------------------------------------------------------------------------------------------
_WS = re.compile(r"[ \t\n\r]*")
_NUM = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def build_line_map(text: str) -> dict[tuple, int]:
    """Position-tracking JSON walk: path tuple -> 1-based line of the value start (small files only)."""
    nl = [m.start() for m in re.finditer("\n", text)]
    lines: dict[tuple, int] = {}
    sys.setrecursionlimit(20000)

    def lo(pos: int) -> int:
        return bisect.bisect_left(nl, pos) + 1

    def val(pos: int, path: tuple) -> int:
        pos = _WS.match(text, pos).end()
        lines[path] = lo(pos)
        c = text[pos]
        if c == "{":
            pos = _WS.match(text, pos + 1).end()
            if text[pos] == "}":
                return pos + 1
            while True:
                pos = _WS.match(text, pos).end()
                key, pos = scanstring(text, pos + 1)
                pos = _WS.match(text, pos).end()
                pos = val(pos + 1, path + (key,))
                pos = _WS.match(text, pos).end()
                if text[pos] == ",":
                    pos += 1
                    continue
                return pos + 1
        if c == "[":
            pos = _WS.match(text, pos + 1).end()
            if text[pos] == "]":
                return pos + 1
            i = 0
            while True:
                pos = val(pos, path + (i,))
                i += 1
                pos = _WS.match(text, pos).end()
                if text[pos] == ",":
                    pos += 1
                    continue
                return pos + 1
        if c == '"':
            _, pos = scanstring(text, pos + 1)
            return pos
        m = _NUM.match(text, pos)
        if m and m.end() > pos:
            return m.end()
        for lit in ("true", "false", "null"):
            if text.startswith(lit, pos):
                return pos + len(lit)
        raise ValueError(f"bad JSON at {pos}")

    val(0, ())
    return lines


class LineResolver:
    def __init__(self, fname: str, text: str | None, shard_first_line: int | None):
        self.fname = fname
        self.shard_first_line = shard_first_line
        self.map = build_line_map(text) if text is not None else None

    def line(self, path: tuple) -> int | None:
        if self.shard_first_line is not None:
            if len(path) >= 2 and path[0] == "cases" and isinstance(path[1], int):
                return self.shard_first_line + path[1]
            return None
        p = tuple(path)
        while p:
            if p in self.map:
                return self.map[p]
            p = p[:-1]
        return 1


def fmt_path(path: tuple) -> str:
    out = ""
    for p in path:
        if isinstance(p, int):
            out += f"[{p}]"
        else:
            out += ("." if out else "") + str(p)
    return out


# --------------------------------------------------------------------------------------------------------------
# Script helpers
# --------------------------------------------------------------------------------------------------------------
def is_slnk(spk: str) -> bool:
    s = spk.lower() if isinstance(spk, str) else ""
    if not s.startswith("6a"):
        return False
    return "534c4e4b" in s[2:14]


def parse_pushes(b: bytes, i: int, n: int) -> int | None:
    for _ in range(n):
        if i >= len(b):
            return None
        op = b[i]
        i += 1
        if op <= 0x4B:
            ln = op
        elif op == 0x4C:
            if i + 1 > len(b):
                return None
            ln = b[i]
            i += 1
        elif op == 0x4D:
            if i + 2 > len(b):
                return None
            ln = int.from_bytes(b[i:i + 2], "little")
            i += 2
        elif op == 0x4E:
            if i + 4 > len(b):
                return None
            ln = int.from_bytes(b[i:i + 4], "little")
            i += 4
        else:
            return None
        i += ln
        if i > len(b):
            return None
    return i


def name_trailing_spk(spk_hex: str) -> tuple[str | None, str | None]:
    """Return (op, trailing_spk_hex) for a Namecoin CNameScript, or (None, None)."""
    try:
        b = bytes.fromhex(spk_hex)
    except (ValueError, TypeError):
        return None, None
    if not b:
        return None, None
    ops = {0x51: ("NAME_NEW", 1), 0x52: ("NAME_FIRSTUPDATE", 3), 0x53: ("NAME_UPDATE", 2)}
    if b[0] not in ops:
        return None, None
    op, n = ops[b[0]]
    i = parse_pushes(b, 1, n)
    if i is None:
        return op, None
    j = i
    while j < len(b) and b[j] in (0x75, 0x6D, 0x61):
        j += 1
    if j == i:
        return op, None
    return op, b[j:].hex()


# --------------------------------------------------------------------------------------------------------------
# Fixture enumeration
# --------------------------------------------------------------------------------------------------------------
class Fixture:
    def __init__(self, suite: str, idx: Any, case_id: str, path: tuple, case: dict | None, kind: str):
        self.suite = suite
        self.idx = idx
        self.case_id = case_id
        self.path = path
        self.case = case or {}
        self.kind = kind
        self.runner = self.case.get("runner")
        self.verdict = self.case.get("expected_verdict")
        self.refusal = self.case.get("expected_refusal")
        self.amc = self.case.get("allow_malformed_chain") is True
        self.snapshots: list[Snapshot] = []
        self.journal_seeds: list[tuple[tuple, dict]] = []  # (path, JournalSeed-like dict)
        self.entry_lists: list[tuple[tuple, list]] = []  # (path, list of entries)
        self.grants: dict[str, dict] = {}
        self.line = None

    @property
    def case_pos(self) -> bool:
        return is_pos(self.verdict)


class Snapshot:
    def __init__(self, fx: Fixture, path: tuple, chain: dict, step_verdict: Any, role: str, alt_paths: list[tuple] | None = None):
        self.fx = fx
        self.path = path
        self.chain = chain
        self.step_verdict = step_verdict
        self.role = role
        self.alt_paths = alt_paths or []

    @property
    def pos(self) -> bool:
        return is_pos(self.step_verdict) or (self.role == "top" and self.fx.case_pos) or getattr(self, "used_by_pos", False)

    @property
    def exempt(self) -> bool:
        return self.fx.amc and not self.pos and not self.fx.case_pos


def merge_patch(target: Any, patch: Any) -> Any:
    if not isinstance(patch, dict):
        return copy.deepcopy(patch)
    if not isinstance(target, dict):
        target = {}
    else:
        target = dict(target)
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        elif isinstance(v, dict):
            target[k] = merge_patch(target.get(k) if isinstance(target.get(k), dict) else {}, v)
        else:
            target[k] = copy.deepcopy(v)
    return target


def collect_grants(o: Any, out: dict[str, dict]) -> None:
    if isinstance(o, dict):
        p = o.get("payload")
        if isinstance(p, dict) and p.get("type") == "seallink-grant/1":
            try:
                out[oid(p)] = p
            except (TypeError, ValueError):
                pass
        ob = o.get("object")
        if isinstance(ob, dict) and isinstance(ob.get("payload"), dict) and ob["payload"].get("type") == "seallink-grant/1":
            out[oid(ob["payload"])] = ob["payload"]
        for v in o.values():
            collect_grants(v, out)
    elif isinstance(o, list):
        for v in o:
            collect_grants(v, out)
    elif isinstance(o, str) and o.startswith('{"payload":') and '"seallink-grant/1"' in o:
        try:
            d = json.loads(o)
            if isinstance(d, dict) and isinstance(d.get("payload"), dict):
                out[oid(d["payload"])] = d["payload"]
        except ValueError:
            pass


def enumerate_runner_cases(suite: str, doc: dict) -> list[Fixture]:
    fxs = []
    for i, c in enumerate(doc.get("cases", [])):
        cid = c.get("id") or f"{c.get('code')}#{i}"
        fx = Fixture(suite, i, cid, ("cases", i), c, "case")
        inp = c.get("inputs") if isinstance(c.get("inputs"), dict) else {}
        steps_all = []
        for sk in ("steps", "pre_restart_steps", "post_restart_steps"):
            st = inp.get(sk)
            if isinstance(st, list):
                for j, s in enumerate(st):
                    if isinstance(s, dict):
                        steps_all.append((sk, j, s))
        top = inp.get("chain")
        if isinstance(top, dict):
            sn = Snapshot(fx, ("cases", i, "inputs", "chain"), top, fx.verdict, "top")
            # top chain also used by any step without its own chain
            sn.used_by_pos = any(is_pos(s.get("want_verdict")) for (_, _, s) in steps_all if "chain" not in s)
            fx.snapshots.append(sn)
        for sk, j, s in steps_all:
            ch = s.get("chain")
            if isinstance(ch, dict):
                sv = s.get("want_verdict", s.get("expected_verdict", fx.verdict))
                fx.snapshots.append(Snapshot(fx, ("cases", i, "inputs", sk, j, "chain"), ch, sv, f"{sk}[{j}]"))
        j = inp.get("journal")
        if isinstance(j, dict):
            fx.journal_seeds.append((("cases", i, "inputs", "journal"), j))
            if isinstance(j.get("initial_entries"), list):
                fx.entry_lists.append((("cases", i, "inputs", "journal", "initial_entries"), j["initial_entries"]))
        for k in ("initial_entries", "entries"):
            if isinstance(inp.get(k), list):
                fx.entry_lists.append((("cases", i, "inputs", k), inp[k]))
        collect_grants(inp, fx.grants)
        fxs.append(fx)
    return fxs


def enumerate_traces(suite: str, doc: dict) -> list[Fixture]:
    fxs = []
    if suite.startswith("trace-01") or suite.startswith("trace-04"):
        fx = Fixture(suite, 0, suite.split(".")[0], (), {"runner": "trace", "expected_verdict": None}, "trace")
        state = doc["initial_chain_state"]
        patches: list[tuple] = []
        verdicts_on_initial = []
        cur_path = ("initial_chain_state",)
        sn0 = Snapshot(fx, cur_path, state, None, "initial")
        fx.snapshots.append(sn0)
        cur_sn = sn0
        for k, s in enumerate(doc["steps"]):
            sv = s.get("expected_verdict", "REFUSE" if s.get("expected_seal_refusal") else None)
            if isinstance(s.get("chain_patch"), dict):
                state = merge_patch(state, s["chain_patch"])
                patches = [("steps", k, "chain_patch")] + patches
                cur_sn = Snapshot(fx, ("steps", k, "chain_patch"), state, sv, f"step-{k+1}", alt_paths=patches[1:] + [("initial_chain_state",)])
                fx.snapshots.append(cur_sn)
            else:
                if is_pos(sv):
                    cur_sn.used_by_pos = True
        collect_grants(doc, fx.grants)
        fxs.append(fx)
    elif suite.startswith("trace-02"):
        fx = Fixture(suite, 0, "trace-02", (), {"runner": "trace"}, "trace")
        sn = Snapshot(fx, ("chain_state",), doc["chain_state"], "ADMIT", "chain_state")
        fx.snapshots.append(sn)
        for br in ("branch_a_timely_0x10_cancel_restores_b1", "branch_b_post_delay_recovery_promotes_b3"):
            b = doc["name_recovery_positive_traces"][br]
            fx.snapshots.append(Snapshot(fx, ("name_recovery_positive_traces", br, "chain_state"), b["chain_state"], b.get("expected_verdict", "ADMIT_WARD"), br))
        collect_grants(doc, fx.grants)
        fxs.append(fx)
    elif suite.startswith("trace-03"):
        fx = Fixture(suite, 0, "trace-03", (), {"runner": "trace"}, "trace")
        s0 = doc["initial_chain_state"]
        fx.snapshots.append(Snapshot(fx, ("initial_chain_state",), s0, "REFUSE", "step-1(initial)"))
        s1 = merge_patch(s0, doc["confirm_use_tx_patch"])
        fx.snapshots.append(Snapshot(fx, ("confirm_use_tx_patch",), s1, "ADMIT", "steps-2..5,7..9(confirmed)", alt_paths=[("initial_chain_state",)]))
        stf = doc["child_1_trace"]["step_f_new_nonce_replay"]
        if isinstance(stf.get("chain_patch"), dict):
            s2 = merge_patch(s1, stf["chain_patch"])
            fx.snapshots.append(Snapshot(fx, ("child_1_trace", "step_f_new_nonce_replay", "chain_patch"), s2, "REFUSE", "step-6",
                                         alt_paths=[("confirm_use_tx_patch",), ("initial_chain_state",)]))
        collect_grants(doc, fx.grants)
        fxs.append(fx)
    # expected journal outputs in traces (informational J4 input)
    seqs: dict[str, list] = collections.defaultdict(list)

    def walk(o: Any, path: tuple) -> None:
        if isinstance(o, dict):
            if isinstance(o.get("kind"), str) and isinstance(o.get("body"), dict) and o.get("type") == "seallink-journal-entry/1":
                seqs[o.get("journal_id", "?")].append((path, o))
                return
            for k, v in o.items():
                walk(v, path + (k,))
        elif isinstance(o, list):
            for k, v in enumerate(o):
                walk(v, path + (k,))
    walk(doc, ())
    if fxs:
        for jid, lst in seqs.items():
            lst.sort(key=lambda t: t[1].get("pos", 0))
            fxs[0].entry_lists.append((("<expected-writes>", jid), [e for _, e in lst]))
    return fxs


def enumerate_direct(suite: str, doc: dict) -> list[Fixture]:
    fxs = []
    if suite.startswith("constraints"):
        for i, f in enumerate(doc.get("negative_chainview_schema_fixtures", [])):
            fx = Fixture(suite, i, f.get("id", f"ncv#{i}"), ("negative_chainview_schema_fixtures", i),
                         {"runner": "chainview_schema", "expected_verdict": "REFUSE", "expected_refusal": f.get("expected_refusal")}, "direct")
            if isinstance(f.get("object"), dict):
                fx.snapshots.append(Snapshot(fx, ("negative_chainview_schema_fixtures", i, "object"), f["object"], "REFUSE", "direct-negative"))
            fxs.append(fx)
    return fxs


# --------------------------------------------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------------------------------------------
class Report:
    def __init__(self) -> None:
        self.viol: list[dict] = []

    def add(self, inv: str, sub: str, sn_or_fx: Any, subpath: tuple, detail: str, **kw: Any) -> None:
        absolute = kw.pop("subpath_abs", False)
        if isinstance(sn_or_fx, Snapshot):
            fx = sn_or_fx.fx
            base = sn_or_fx.path
            pos = sn_or_fx.pos
            exempt = sn_or_fx.exempt
        else:
            fx = sn_or_fx
            base = fx.path
            pos = fx.case_pos or any(s.pos for s in fx.snapshots)
            exempt = fx.amc and not pos
        if absolute:
            base = ()
        rec = {
            "inv": inv, "sub": sub, "suite": SHORT[fx.suite], "file": fx.suite, "case": fx.case_id, "case_index": fx.idx,
            "runner": fx.runner, "verdict": fx.verdict, "refusal": fx.refusal, "amc": fx.amc,
            "pos": pos, "exempt": exempt, "path": fmt_path(base + subpath), "_abs": base + subpath, "detail": detail,
        }
        if isinstance(sn_or_fx, Snapshot):
            rec["role"] = sn_or_fx.role
            rec["step_verdict"] = sn_or_fx.step_verdict
            rec["_alt"] = [a + subpath for a in sn_or_fx.alt_paths]
        rec.update(kw)
        self.viol.append(rec)


def tx_frames(tx: dict) -> dict[str, Any]:
    outs = tx.get("outputs", MISSING)
    six_a = []
    if isinstance(outs, dict):
        for k, o in outs.items():
            if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str) and o["script_pubkey_hex"].lower().startswith("6a"):
                six_a.append((k, o["script_pubkey_hex"].lower(), o.get("value_sat", MISSING)))
    oprets = []
    if isinstance(tx.get("opreturns"), list):
        for it in tx["opreturns"]:
            if isinstance(it, dict) and isinstance(it.get("script_pubkey_hex"), str):
                oprets.append((it.get("vout"), it["script_pubkey_hex"].lower(), it.get("value_sat", MISSING)))
    oh = tx.get("opreturn_hex")
    oh = oh.lower() if isinstance(oh, str) and oh else None
    # precedence rule (RUNNERS §2.3 / chainview schema): opreturns[] > 6a outputs{} > opreturn_hex
    if oprets:
        prec = [s for _, s, _ in oprets]
    elif six_a:
        prec = [s for _, s, _ in six_a]
    elif oh:
        prec = [oh]
    else:
        prec = []
    # merge rule (SPEC-02 §2.2): union with dedup
    merge = []
    for _, s, _ in oprets:
        merge.append(s)
    for _, s, _ in six_a:
        if s not in merge:
            merge.append(s)
    merge_guarded = list(merge)
    if oh and oh not in merge:
        merge.append(oh)
        if outs != {}:
            merge_guarded.append(oh)
    return {"outs": outs, "six_a": six_a, "oprets": oprets, "oh": oh, "prec": prec, "merge": merge, "merge_guarded": merge_guarded}


def iter_name_updates(chain: dict):
    names = chain.get("names")
    if isinstance(names, dict):
        for n, lin in names.items():
            if isinstance(lin, dict):
                for key in ("updates", "mempool_updates"):
                    ups = lin.get(key)
                    if isinstance(ups, list):
                        for k, u in enumerate(ups):
                            if isinstance(u, dict):
                                yield ("names", n, key, k), u, key == "mempool_updates"
    nr = chain.get("name_registrations")
    if isinstance(nr, dict):
        for n, lins in nr.items():
            if isinstance(lins, list):
                for li, lin in enumerate(lins):
                    if isinstance(lin, dict):
                        for key in ("updates", "mempool_updates"):
                            ups = lin.get(key)
                            if isinstance(ups, list):
                                for k, u in enumerate(ups):
                                    if isinstance(u, dict):
                                        yield ("name_registrations", n, li, key, k), u, key == "mempool_updates"


def check_snapshot(sn: Snapshot, R: Report, stats: collections.Counter) -> None:
    ch = sn.chain
    stats["snapshots"] += 1
    stats["snapshots_pos" if sn.pos else "snapshots_neg"] += 1
    if sn.exempt:
        stats["snapshots_exempt"] += 1
    txs = ch.get("txs") if isinstance(ch.get("txs"), dict) else {}
    blocks = ch.get("blocks") if isinstance(ch.get("blocks"), dict) else {}
    tip_h = ch.get("tip_height")
    tip_hash = ch.get("tip_hash")
    now = ch.get("now")

    # ---------------- INV1 / INV2 on txs ----------------
    for txid, tx in txs.items():
        if not isinstance(tx, dict):
            continue
        stats["txs"] += 1
        fr = tx_frames(tx)
        oh, outs = fr["oh"], fr["outs"]
        raw_oh = tx.get("opreturn_hex")
        if isinstance(raw_oh, str) and raw_oh:
            outs_sl = tx.get("outputs") if isinstance(tx.get("outputs"), dict) else {}
            if not any(isinstance(o, dict) and o.get("script_pubkey_hex") == raw_oh and o.get("value_sat") == 0 for o in outs_sl.values()):
                R.add("INV1-speclint-eq", "S1:no-exact-zero-value-match", sn, ("txs", txid), "")
            if outs_sl and not any(isinstance(o, dict) and o.get("script_pubkey_hex") == raw_oh for o in outs_sl.values()):
                R.add("INV2-speclint-eq", "S2:non-empty-outputs-lack-opreturn_hex", sn, ("txs", txid), "")
        if oh:
            stats["txs_with_opreturn_hex"] += 1
            if outs is MISSING:
                R.add("INV1", "1b-opreturn_hex-no-outputs-key", sn, ("txs", txid), f"opreturn_hex={oh[:24]}.. slnk={is_slnk(oh)} outputs-key-absent")
            elif outs == {}:
                R.add("INV1", "1a-opreturn_hex-empty-outputs", sn, ("txs", txid), f"opreturn_hex={oh[:24]}.. slnk={is_slnk(oh)} outputs={{}}")
            elif isinstance(outs, dict):
                exact = [k for k, o in outs.items() if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str)
                         and o["script_pubkey_hex"].lower() == oh and is_int(o.get("value_sat")) and o.get("value_sat") == 0]
                if not exact:
                    spk_only = [k for k, o in outs.items() if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str) and o["script_pubkey_hex"].lower() == oh]
                    sub = "1c-matching-spk-but-value_sat-not-explicit-0" if spk_only else "1c-no-matching-zero-value-output"
                    R.add("INV1", sub, sn, ("txs", txid), f"opreturn_hex={oh[:24]}.. slnk={is_slnk(oh)} outputs_keys={sorted(outs)}")
        # opreturns[] SLNK not materialized in outputs{}
        for vo, s, v in fr["oprets"]:
            if is_slnk(s):
                mat = isinstance(outs, dict) and any(isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str) and o["script_pubkey_hex"].lower() == s for o in outs.values())
                if not mat:
                    R.add("INV1", "1d-opreturns-slnk-not-materialized-in-outputs", sn, ("txs", txid), f"opreturns vout={vo} spk={s[:24]}..")
        # INV2 conflicts
        six_set = {s for _, s, _ in fr["six_a"]}
        if oh and six_set and oh not in six_set:
            R.add("INV2", "2a-opreturn_hex-vs-outputs", sn, ("txs", txid), f"opreturn_hex={oh[:24]}.. outputs6a={[s[:24] for s in six_set]}")
        if isinstance(outs, dict):
            for vo, s, v in fr["oprets"]:
                if is_int(vo) and str(vo) in outs and isinstance(outs[str(vo)], dict):
                    os_ = outs[str(vo)].get("script_pubkey_hex")
                    if isinstance(os_, str) and os_.lower() != s:
                        R.add("INV2", "2b-opreturns-vs-outputs-same-vout", sn, ("txs", txid), f"vout={vo} opreturns={s[:24]} outputs={os_[:24]}")
                elif vo is None and six_set and s not in six_set:
                    R.add("INV2", "2b-opreturns(no-vout)-vs-outputs", sn, ("txs", txid), f"opreturns={s[:24]} outputs6a={[x[:24] for x in six_set]}")
        if oh and fr["oprets"] and oh not in {s for _, s, _ in fr["oprets"]}:
            R.add("INV2", "2c-opreturn_hex-vs-opreturns", sn, ("txs", txid), f"opreturn_hex={oh[:24]}..")
        # extraction-rule divergence (precedence vs merge), SLNK only
        prec_s = sorted(s for s in fr["prec"] if is_slnk(s))
        merge_s = sorted(s for s in fr["merge_guarded"] if is_slnk(s))
        if prec_s != merge_s:
            R.add("XRULE", "precedence-vs-merge-SLNK-divergence", sn, ("txs", txid), f"prec={len(prec_s)} merge={len(merge_s)}")
        # vout collision with OP_RETURN through opreturns vout pointing at non-6a output
        if isinstance(outs, dict):
            for vo, s, v in fr["oprets"]:
                if is_int(vo) and str(vo) in outs and isinstance(outs[str(vo)], dict):
                    os_ = outs[str(vo)].get("script_pubkey_hex")
                    if isinstance(os_, str) and not os_.lower().startswith("6a"):
                        R.add("G6", "opreturns-vout-collides-non-opreturn-output", sn, ("txs", txid), f"vout={vo}")

    # ---------------- INV5 / G1 / G2 spends ----------------
    spenders: dict[tuple, set] = collections.defaultdict(set)
    for b_txid, btx in txs.items():
        if isinstance(btx, dict) and isinstance(btx.get("inputs"), list):
            for inp in btx["inputs"]:
                if isinstance(inp, dict) and isinstance(inp.get("prev_txid"), str) and is_int(inp.get("prev_vout")):
                    spenders[(inp["prev_txid"], inp["prev_vout"])].add(b_txid)
    for a_txid, atx in txs.items():
        if not isinstance(atx, dict) or not isinstance(atx.get("outputs"), dict):
            continue
        for vk, o in atx["outputs"].items():
            if not isinstance(o, dict):
                continue
            try:
                v_int = int(vk)
            except (TypeError, ValueError):
                continue
            sb = o.get("spent_by_txid")
            if isinstance(sb, str):
                stats["spent_by_txid_refs"] += 1
                if sb in txs and isinstance(txs[sb], dict):
                    if isinstance(txs[sb].get("inputs"), list):
                        stats["spent_by_txid_spender_with_inputs_list"] += 1
                        if (a_txid, v_int) not in {(i.get("prev_txid"), i.get("prev_vout")) for i in txs[sb]["inputs"] if isinstance(i, dict)}:
                            R.add("INV5", "5a-spender-inputs-lack-outpoint" + ("(inputs=[])" if txs[sb]["inputs"] == [] else ""), sn, ("txs", a_txid, "outputs", vk), f"spent_by_txid={sb[:16]}.. inputs_n={len(txs[sb]['inputs'])}")
                    else:
                        R.add("INV5-info", "5b-spender-has-no-inputs-key", sn, ("txs", a_txid, "outputs", vk), f"spent_by_txid={sb[:16]}..")
                else:
                    R.add("INV5-info", "5c-spender-not-materialized", sn, ("txs", a_txid, "outputs", vk), f"spent_by_txid={sb[:16]}..")
            for b in spenders.get((a_txid, v_int), ()):
                if sb is None:
                    if o.get("absent_from_utxo") is True:
                        continue
                    R.add("INV5-rev", "5d-materialized-spend-without-spent_by_txid", sn, ("txs", a_txid, "outputs", vk), f"spender={b[:16]}.. spender_confirmed={'confirmed_height' in (txs.get(b) or {})}")
                elif sb != b:
                    R.add("INV5-rev", "5e-spent_by_txid-names-other-tx", sn, ("txs", a_txid, "outputs", vk), f"spent_by={sb[:16]}.. other_spender={b[:16]}..")
    for (pt, pv), bs in spenders.items():
        conf = sorted(b for b in bs if isinstance(txs.get(b), dict) and is_int(txs[b].get("confirmed_height")))
        if len(conf) > 1:
            R.add("G1", "competing-confirmed-spends", sn, ("txs", conf[0]), f"outpoint={pt[:16]}..:{pv} spenders={[c[:12] for c in conf]}")
        for b in bs:
            btx = txs.get(b)
            if not isinstance(btx, dict) or not is_int(btx.get("confirmed_height")):
                continue
            atx = txs.get(pt)
            if isinstance(atx, dict):
                if is_int(atx.get("confirmed_height")):
                    if atx["confirmed_height"] > btx["confirmed_height"]:
                        R.add("G2", "parent-height-gt-spender", sn, ("txs", b), f"parent={pt[:16]}..@{atx['confirmed_height']} spender@{btx['confirmed_height']}")
                else:
                    R.add("G2", "confirmed-spender-of-unconfirmed-parent", sn, ("txs", b), f"parent={pt[:16]}.. in_mempool={atx.get('in_mempool')}")

    # ---------------- G3 active chain ----------------
    heights = collections.defaultdict(list)
    for bh, h in blocks.items():
        if is_int(h):
            heights[h].append(bh)
            if is_int(tip_h) and h > tip_h:
                R.add("G3", "blocks-height-gt-tip", sn, ("blocks", bh), f"h={h} tip={tip_h}")
    for h, bhs in heights.items():
        if len(bhs) > 1:
            R.add("G3", "blocks-duplicate-height", sn, ("blocks",), f"h={h} n={len(bhs)}")
    if isinstance(tip_hash, str) and blocks and blocks.get(tip_hash) != tip_h:
        R.add("G3", "tip_hash-not-mapped-to-tip_height", sn, ("blocks",), f"blocks[tip_hash]={blocks.get(tip_hash)} tip={tip_h}")
    for txid, tx in txs.items():
        if not isinstance(tx, dict) or "confirmed_height" not in tx:
            continue
        h = tx.get("confirmed_height")
        bh = tx.get("block_hash")
        if not isinstance(bh, str):
            R.add("G3", "confirmed-tx-without-block_hash", sn, ("txs", txid), f"h={h}")
        elif blocks.get(bh) != h:
            R.add("G3", "confirmed-tx-not-on-active-block", sn, ("txs", txid), f"h={h} blocks[bh]={blocks.get(bh)}")
        if is_int(h) and is_int(tip_h) and h > tip_h:
            R.add("G3", "confirmed-tx-above-tip", sn, ("txs", txid), f"h={h} tip={tip_h}")
    for p, u, mem in iter_name_updates(ch):
        if mem or "confirmed_height" not in u:
            continue
        h = u.get("confirmed_height")
        bh = u.get("block_hash")
        if not isinstance(bh, str) or blocks.get(bh) != h:
            R.add("G3", "confirmed-name-update-not-on-active-block", sn, p, f"h={h} blocks[bh]={blocks.get(bh) if isinstance(bh, str) else None}")
        if is_int(h) and is_int(tip_h) and h > tip_h:
            R.add("G3", "confirmed-name-update-above-tip", sn, p, f"h={h} tip={tip_h}")
        # G4 lineage-vs-tx parity
        t = txs.get(u.get("txid"))
        if isinstance(t, dict):
            if t.get("in_mempool") is True or "confirmed_height" not in t:
                R.add("G4", "confirmed-update-but-tx-unconfirmed", sn, p, f"txid={str(u.get('txid'))[:16]}..")
            elif t.get("confirmed_height") != h or t.get("block_hash") != bh:
                R.add("G4", "update-vs-tx-confirmation-mismatch", sn, p, f"upd=({h},{str(bh)[:8]}) tx=({t.get('confirmed_height')},{str(t.get('block_hash'))[:8]})")
    for p, u, mem in iter_name_updates(ch):
        if not mem:
            continue
        t = txs.get(u.get("txid"))
        if isinstance(t, dict) and is_int(t.get("confirmed_height")):
            R.add("G4", "mempool-update-but-tx-confirmed", sn, p, f"txid={str(u.get('txid'))[:16]}..")

    # ---------------- name-update OP_RETURN coherence (INV1/INV2 analogues) & G6 & G7 ----------------
    for p, u, mem in iter_name_updates(ch):
        ufr = tx_frames({k: u[k] for k in ("opreturns", "opreturn_hex") if k in u})
        u_slnk = sorted(set(s for s in ufr["merge"] if is_slnk(s)))
        t = txs.get(u.get("txid"))
        if u_slnk:
            if isinstance(t, dict):
                tfr = tx_frames(t)
                t_slnk = sorted(set(s for s in tfr["merge_guarded"] if is_slnk(s)))
                if t_slnk and t_slnk != u_slnk:
                    R.add("INV2", "2d-name-update-frame-vs-tx-frame", sn, p, f"upd={[s[:20] for s in u_slnk]} tx={[s[:20] for s in t_slnk]}")
                if not t_slnk:
                    sub = "1e-name-update-frame-but-tx-bare(outputs={})" if (tfr["oh"] and tfr["outs"] == {}) else "1e-name-update-frame-but-tx-lacks-it"
                    R.add("INV1-name", sub, sn, p, f"txid={str(u.get('txid'))[:16]}.. tx_outputs={'MISSING' if tfr['outs'] is MISSING else sorted(tfr['outs']) if isinstance(tfr['outs'], dict) else tfr['outs']}")
            else:
                R.add("INV1-name-info", "1f-name-update-frame-tx-not-materialized", sn, p, f"txid={str(u.get('txid'))[:16]}..")
        if isinstance(t, dict) and isinstance(t.get("outputs"), dict) and is_int(u.get("vout")):
            o = t["outputs"].get(str(u["vout"]))
            if isinstance(o, dict) and isinstance(o.get("script_pubkey_hex"), str) and o["script_pubkey_hex"].lower().startswith("6a"):
                R.add("G6", "name-vout-is-opreturn-output", sn, p, f"vout={u['vout']}")
        for it in (u.get("opreturns") or []):
            if isinstance(it, dict) and is_int(it.get("vout")) and it.get("vout") == u.get("vout"):
                R.add("G6", "name-vout-equals-opreturns-vout", sn, p, f"vout={u['vout']}")
        # G7: exact NAME_NEW == FIRSTUPDATE trailing SPK on firstupdate_self_funded == true (NAME_NEW located via the
        # FIRSTUPDATE tx inputs' prevout scripts; prev_input on the update is SPEC-02 §2.2 adapter metadata)
        if u.get("op") == "NAME_FIRSTUPDATE" and u.get("firstupdate_self_funded") is True:
            stats["firstupdate_self_funded"] += 1
            if not isinstance(u.get("prev_input"), dict):
                stats["firstupdate_self_funded_without_prev_input"] += 1
            fu_op, fu_tr = name_trailing_spk(u.get("output_script_hex", ""))
            if not isinstance(t, dict):
                stats["firstupdate_self_funded_tx_not_materialized"] += 1
                if sn.pos:
                    R.add("G7", "self-funded-FIRSTUPDATE-tx-not-materialized(positive)", sn, p, f"txid={str(u.get('txid'))[:16]}..")
                continue
            nn_found, nn_match = False, False
            for inp in (t.get("inputs") or []):
                if not isinstance(inp, dict):
                    continue
                pspk = inp.get("prevout_script_pubkey_hex")
                if not isinstance(pspk, str):
                    ptx = txs.get(inp.get("prev_txid"))
                    if isinstance(ptx, dict) and isinstance(ptx.get("outputs"), dict):
                        o = ptx["outputs"].get(str(inp.get("prev_vout")))
                        pspk = o.get("script_pubkey_hex") if isinstance(o, dict) else None
                if isinstance(pspk, str):
                    nn_op, nn_tr = name_trailing_spk(pspk)
                    if nn_op == "NAME_NEW":
                        nn_found = True
                        nn_match = (nn_tr is not None and nn_tr == fu_tr)
                        break
            if not nn_found:
                R.add("G7", "self-funded-FIRSTUPDATE-without-spent-NAME_NEW-input", sn, p, f"txid={str(u.get('txid'))[:16]}..")
            elif not nn_match:
                R.add("G7", "NAME_NEW-vs-FIRSTUPDATE-trailing-spk-mismatch", sn, p, f"txid={str(u.get('txid'))[:16]}..")
            else:
                stats["firstupdate_self_funded_NAME_NEW_verified"] += 1

    # ---------------- G5 observation bracket ----------------
    ob = ch.get("observation_bracket")
    if not isinstance(ob, dict):
        R.add("G5", "observation_bracket-missing", sn, (), "")
    else:
        st, en = ob.get("start"), ob.get("end")
        tip = {"hash": tip_hash, "height": tip_h}

        def tr(x: Any) -> Any:
            return {"hash": x.get("hash"), "height": x.get("height")} if isinstance(x, dict) else x
        if ob.get("consistent") is not True or tr(st) != tip or tr(en) != tip:
            R.add("G5", "observation_bracket-not-tip-matched", sn, ("observation_bracket",), f"consistent={ob.get('consistent')} start={tr(st)} end={tr(en)} tip=({tip_h})")
    rb = ch.get("rebracket_tip")
    if isinstance(rb, dict) and (rb.get("hash") != tip_hash or rb.get("height") != tip_h):
        R.add("G5-info", "rebracket_tip-not-tip-matched", sn, ("rebracket_tip",), f"rb=({rb.get('height')}) tip=({tip_h})")

    # ---------------- G8 MTP chronology & plateaus ----------------
    samples: dict[int, set] = collections.defaultdict(set)
    bt = ch.get("block_times")
    if isinstance(bt, dict):
        for k, v in bt.items():
            if not (isinstance(k, str) and re.fullmatch(r"(0|[1-9][0-9]*)", k)):
                R.add("G8", "block_times-non-height-key", sn, ("block_times", k), f"key={k[:20]}")
                continue
            if not is_int(v) or v < 0:
                R.add("G8", "block_times-non-integer-value", sn, ("block_times", k), f"v={v!r}")
                continue
            samples[int(k)].add(("bt", v))
            if is_int(ch.get("tip_median_time_past")) and v > ch["tip_median_time_past"]:
                R.add("G8", "block_time-gt-tip_median_time_past", sn, ("block_times", k), f"v={v} tmtp={ch['tip_median_time_past']}")
            if is_int(now) and v > now + S_FUTURE:
                R.add("G8", "block_time-gt-now+S", sn, ("block_times", k), f"v={v} now={now}")
    for txid, tx in txs.items():
        if isinstance(tx, dict) and is_int(tx.get("confirmed_height")) and is_int(tx.get("block_time")):
            samples[tx["confirmed_height"]].add(("tx", tx["block_time"]))
    for p, u, mem in iter_name_updates(ch):
        if not mem and is_int(u.get("confirmed_height")) and is_int(u.get("block_time")):
            samples[u["confirmed_height"]].add(("upd", u["block_time"]))
    if is_int(tip_h) and is_int(ch.get("tip_median_time_past")):
        samples[tip_h].add(("tip", ch["tip_median_time_past"]))
    hs = sorted(samples)
    vals = {}
    for h in hs:
        vs = {v for _, v in samples[h]}
        if len(vs) > 1:
            R.add("G8", "conflicting-MTP-samples-same-height", sn, (), f"h={h} sources={sorted(samples[h])[:4]}")
        vals[h] = min(vs)
    for a, b in zip(hs, hs[1:]):
        if vals[a] > vals[b]:
            R.add("G8", "MTP-decreasing", sn, (), f"MTP({a})={vals[a]} > MTP({b})={vals[b]}")
    # physical realizability: MTP(h2) - MTP(h1) >= floor((h2 - h1) / 6) (consensus: MTP must rise within any 6 new blocks)
    _hit = False
    for i_a in range(len(hs)):
        for i_b in range(i_a + 1, len(hs)):
            ha, hb = hs[i_a], hs[i_b]
            if vals[hb] - vals[ha] < (hb - ha) // 6:
                R.add("G8r", "MTP-growth-physically-unrealizable", sn, (), f"h={ha}->{hb} dt={vals[hb]-vals[ha]} < {(hb-ha)//6}")
                _hit = True
                break
        if _hit:
            break
    # plateau runs over sorted sampled heights (block_times only and combined)
    def runs(m: dict[int, int]) -> list[tuple[int, int, int, int]]:
        hs_ = sorted(m)
        out, i = [], 0
        while i < len(hs_):
            j = i
            while j + 1 < len(hs_) and m[hs_[j + 1]] == m[hs_[i]]:
                j += 1
            out.append((hs_[i], hs_[j], j - i + 1, m[hs_[i]]))
            i = j + 1
        return out
    btm = {int(k): v for k, v in bt.items() if isinstance(k, str) and k.isdigit() and is_int(v)} if isinstance(bt, dict) else {}
    for label, m in (("block_times", btm), ("combined", vals)):
        for (h0, h1, n, v) in runs(m):
            span = h1 - h0
            consecutive = (n == span + 1)
            if consecutive and n >= 11:
                R.add("G8p", f"plateau-11-consecutive-heights[{label}]", sn, (), f"h={h0}..{h1} n={n} mtp={v}")
            if span >= 10:
                R.add("G8p", f"plateau-span>=10[{label}]", sn, (), f"h={h0}..{h1} sampled={n} mtp={v}")
            if span >= 6:
                R.add("G8p6", f"plateau-span>=6-physically-impossible[{label}]", sn, (), f"h={h0}..{h1} sampled={n} mtp={v}")
            stats[f"max_plateau_span[{label}]"] = max(stats[f"max_plateau_span[{label}]"], span)


def check_journals(fx: Fixture, R: Report, stats: collections.Counter) -> None:
    snaps = fx.snapshots

    def tip_of(sn: Snapshot) -> Any:
        return sn.chain.get("tip_height")

    # ---- INV3: seeded session-state root_recent_height ----
    sessions = []
    for jp, j in fx.journal_seeds:
        if isinstance(j.get("sessions"), dict):
            for tk, s in j["sessions"].items():
                if isinstance(s, dict):
                    sessions.append((jp + ("sessions", tk), s))
    for lp, lst in fx.entry_lists:
        for k, e in enumerate(lst):
            if isinstance(e, dict) and e.get("kind") == "session-state" and isinstance(e.get("body"), dict):
                sessions.append((lp + (k, "body"), e["body"]))
    for sp, s in sessions:
        stats["seeded_sessions"] += 1
        if "root_recent_height" not in s:
            stats["seeded_sessions_without_rrh"] += 1
            continue
        stats["seeded_sessions_with_rrh"] += 1
        rrh = s["root_recent_height"]
        g = fx.grants.get(s.get("grant_id"))
        if g is None:
            R.add("INV3-info", "3c-backing-grant-not-found-in-case", fx, sp, f"grant_id={str(s.get('grant_id'))[:16]}..", subpath_abs=True)
            continue
        root = g
        if isinstance(g.get("parent"), dict):
            root = fx.grants.get(g["parent"].get("grant_id"))
            if root is None:
                R.add("INV3-info", "3c-root-parent-grant-not-found", fx, sp, "", subpath_abs=True)
                continue
        rb = root.get("recent_block")
        checked = 0
        for sn in snaps:
            bl = sn.chain.get("blocks") if isinstance(sn.chain.get("blocks"), dict) else {}
            if rb in bl:
                checked += 1
                if bl[rb] != rrh:
                    R.add("INV3", "3a-root_recent_height!=blocks[root.recent_block]", fx, sp, f"rrh={rrh} blocks[recent]={bl[rb]} on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))
            else:
                R.add("INV3-escape", "3b-root.recent_block-absent-from-snapshot-blocks", fx, sp, f"rrh={rrh} on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))
        if checked == 0 and not snaps:
            R.add("INV3-escape", "3b-no-snapshot-in-case", fx, sp, f"rrh={rrh}", subpath_abs=True)

    # ---- INV4: reservation <-> settlement 1-to-1 ----
    for lp, lst in fx.entry_lists:
        resv: dict[str, dict] = {}
        for k, e in enumerate(lst):
            if not isinstance(e, dict) or not isinstance(e.get("body"), dict):
                continue
            kind, b = e.get("kind"), e["body"]
            if kind == "reservation":
                stats["reservation_entries"] += 1
                if b.get("invocation_id") in resv:
                    R.add("INV4", "4x-duplicate-reservation-for-invocation", fx, lp + (k,), "", subpath_abs=True)
                resv[b.get("invocation_id")] = b
            elif kind == "settlement":
                stats["settlement_entries"] += 1
                r = resv.get(b.get("invocation_id"))
                if r is None:
                    R.add("INV4", "4a-settlement-without-prior-reservation", fx, lp + (k,), f"inv={str(b.get('invocation_id'))[:16]}..", subpath_abs=True)
                    continue
                rl = r.get("reservations") if isinstance(r.get("reservations"), list) else []
                sl_ = b.get("settlements") if isinstance(b.get("settlements"), list) else []
                zero_lines = [x for x in rl if isinstance(x, dict) and str(x.get("amount")) == "0"]

                def key(x: dict, amt: bool = False) -> tuple:
                    return (x.get("account"), x.get("row_ordinal"), x.get("grant_id"), x.get("quota_kind", x.get("kind")), x.get("resource"), x.get("unit"), x.get("window"), x.get("bucket_id"))
                if len(rl) != len(sl_):
                    sub = "4b-settlements-length-mismatch" + ("(empty-settlements-vs-zero-halt-line)" if (not sl_ and zero_lines) else "")
                    R.add("INV4", sub, fx, lp + (k,), f"reservations={len(rl)} settlements={len(sl_)} zero_lines={len(zero_lines)} outcome={b.get('outcome')}", subpath_abs=True)
                    continue
                rk = collections.Counter(key(x) for x in rl if isinstance(x, dict))
                sk = collections.Counter(key(x) for x in sl_ if isinstance(x, dict))
                if rk != sk or max(sk.values() or [1]) > 1:
                    R.add("INV4", "4c-settlement-keys-not-bijective", fx, lp + (k,), f"outcome={b.get('outcome')}", subpath_abs=True)
                    continue
                rmap = {key(x): x for x in rl if isinstance(x, dict)}
                for x in sl_:
                    if not isinstance(x, dict):
                        continue
                    r_ = rmap.get(key(x))
                    try:
                        amt = int(r_.get("amount"))
                        st_, rel = int(x.get("settled")), int(x.get("released"))
                    except (TypeError, ValueError, AttributeError):
                        R.add("INV4", "4d-non-integer-amounts", fx, lp + (k,), "", subpath_abs=True)
                        continue
                    if st_ + rel != amt:
                        R.add("INV4", "4d-settled+released!=amount", fx, lp + (k,), f"amt={amt} settled={st_} released={rel}", subpath_abs=True)
                    if b.get("outcome") == "uncertain" and rel != 0:
                        R.add("INV4", "4d-uncertain-with-release", fx, lp + (k,), "", subpath_abs=True)

    # ---- INV6: cached log-heads vs active chain ----
    lheads = []
    for jp, j in fx.journal_seeds:
        if isinstance(j.get("log_heads"), dict):
            for lid, lh in j["log_heads"].items():
                lheads.append((jp + ("log_heads", lid), lh))
    for lp, lst in fx.entry_lists:
        for k, e in enumerate(lst):
            if isinstance(e, dict) and e.get("kind") == "log-head" and isinstance(e.get("body"), dict):
                lheads.append((lp + (k, "body"), e["body"]))
    for lp_, lh in lheads:
        stats["cached_log_heads"] += 1
        if not isinstance(lh, dict) or "block_hash" not in lh:
            stats["cached_log_heads_corrupt_or_no_bh"] += 1
            continue
        bh, ch_h = lh.get("block_hash"), lh.get("confirmed_height")
        for sn in snaps:
            bl = sn.chain.get("blocks") if isinstance(sn.chain.get("blocks"), dict) else {}
            if bh in bl:
                if bl[bh] != ch_h:
                    R.add("INV6", "6a-log-head-height!=blocks[block_hash]", fx, lp_, f"lh=({ch_h}) blocks[bh]={bl[bh]} on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))
            else:
                other = [h for h in bl.values() if h == ch_h]
                kind = "stale-fork(height-occupied-by-other-hash)" if other else "unknown-height"
                R.add("INV6-escape", f"6b-log-head-block_hash-absent[{kind}]", fx, lp_, f"lh_h={ch_h} tip={tip_of(sn)} cp_in_txs={lh.get('checkpoint_txid') in (sn.chain.get('txs') or {})} on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))
            t = (sn.chain.get("txs") or {}).get(lh.get("checkpoint_txid"))
            if (isinstance(t, dict) and is_int(t.get("confirmed_height")) and isinstance(t.get("block_hash"), str)
                    and bl.get(t["block_hash"]) == t["confirmed_height"] and bh in bl
                    and (t["confirmed_height"] != ch_h or t["block_hash"] != bh)):
                R.add("INV6-speclint-eq", "S6:cp-tx-active-and-lh-bh-in-blocks-but-disagree", fx, lp_, f"on {sn.role}", subpath_abs=True)
            if not isinstance(t, dict) and bh in bl:
                stats["INV6_heads_with_bh_in_blocks_but_cp_tx_not_materialized(speclint-unchecked)"] += 1
            if isinstance(t, dict) and "confirmed_height" in t and (t.get("confirmed_height") != ch_h or t.get("block_hash") != bh):
                R.add("INV6-xfield", "6c-log-head-vs-checkpoint-tx-confirmation", fx, lp_, f"lh=({ch_h},{str(bh)[:8]}) tx=({t.get('confirmed_height')},{str(t.get('block_hash'))[:8]}) on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))
            if is_int(ch_h) and is_int(tip_of(sn)) and ch_h > tip_of(sn):
                R.add("INV6-xfield", "6d-log-head-confirmed_height-above-tip", fx, lp_, f"lh_h={ch_h} tip={tip_of(sn)} on {sn.role}", subpath_abs=True, snapshot=fmt_path(sn.path))

    # ---- other cached heights (analogues) ----
    for lp, lst in fx.entry_lists:
        for k, e in enumerate(lst):
            if not isinstance(e, dict) or not isinstance(e.get("body"), dict):
                continue
            b = e["body"]
            if e.get("kind") == "boundary":
                for sn in snaps:
                    bl = sn.chain.get("blocks") or {}
                    if b.get("block_hash") in bl:
                        if bl[b["block_hash"]] != b.get("block_height"):
                            R.add("XCACHE", "boundary-entry-height!=blocks[block_hash]", fx, lp + (k,), f"{b.get('block_height')} vs {bl[b['block_hash']]} on {sn.role}", subpath_abs=True)
                    else:
                        R.add("XCACHE-escape", "boundary-entry-block_hash-absent", fx, lp + (k,), f"h={b.get('block_height')} tip={tip_of(sn)} on {sn.role}", subpath_abs=True)
            if e.get("kind") == "recovery":
                for sn in snaps:
                    if is_int(b.get("boundary_height")) and is_int(tip_of(sn)) and b["boundary_height"] > tip_of(sn):
                        R.add("XCACHE", "recovery-boundary_height-above-tip", fx, lp + (k,), f"{b['boundary_height']} > tip {tip_of(sn)} on {sn.role}", subpath_abs=True)
            if e.get("kind") == "closure":
                for sn in snaps:
                    if is_int(b.get("observed_height")) and is_int(tip_of(sn)) and b["observed_height"] > tip_of(sn):
                        R.add("XCACHE", "closure-observed_height-above-tip", fx, lp + (k,), f"{b['observed_height']} > tip {tip_of(sn)} on {sn.role}", subpath_abs=True)
            if e.get("kind") == "session-state":
                for sn in snaps:
                    now = sn.chain.get("now")
                    if is_int(b.get("recorded_at")) and is_int(now) and b["recorded_at"] > now + S_FUTURE:
                        R.add("XCACHE", "session-state-recorded_at-in-future", fx, lp + (k,), f"{b['recorded_at']} now={now}", subpath_abs=True)
    for jp, j in fx.journal_seeds:
        if isinstance(j.get("closures"), dict):
            for ck, cv in j["closures"].items():
                if isinstance(cv, dict) and is_int(cv.get("observed_height")):
                    for sn in snaps:
                        if is_int(tip_of(sn)) and cv["observed_height"] > tip_of(sn):
                            R.add("XCACHE", "closure-seed-observed_height-above-tip", fx, jp + ("closures", ck), f"{cv['observed_height']} > tip {tip_of(sn)} on {sn.role}", subpath_abs=True)
        rec = j.get("recovery_epoch_cutoff")
        if isinstance(rec, dict) and is_int(rec.get("boundary_height")):
            for sn in snaps:
                if is_int(tip_of(sn)) and rec["boundary_height"] > tip_of(sn):
                    R.add("XCACHE", "recovery_epoch_cutoff-boundary_height-above-tip", fx, jp + ("recovery_epoch_cutoff",), f"{rec['boundary_height']} > tip {tip_of(sn)}", subpath_abs=True)


def check_cross_snapshot(fx: Fixture, R: Report, stats: collections.Counter) -> None:
    """Not in RUNNERS §2.3 ("within each snapshot"): a block hash commits to its height, so within one case the
    same block hash can never appear at two different heights in two snapshots (steps / trace states)."""
    if len(fx.snapshots) < 2:
        return
    seen: dict[str, tuple[int, str]] = {}
    for sn in fx.snapshots:
        bl = sn.chain.get("blocks") if isinstance(sn.chain.get("blocks"), dict) else {}
        for bh, h in bl.items():
            if not is_int(h):
                continue
            if bh in seen and seen[bh][0] != h:
                stats["cross_snapshot_hash_height_shift"] += 1
                R.add("XSNAP", "same-block-hash-at-different-heights-across-snapshots", sn, ("blocks", bh),
                      f"{bh[:12]}: {seen[bh][0]} on {seen[bh][1]} vs {h} on {sn.role}")
            else:
                seen.setdefault(bh, (h, sn.role))


def check_contract_assents(fx: Fixture, R: Report, stats: collections.Counter) -> None:
    """RUNNERS §2.3: contract/framework seal MTP <= assent issued_at (per snapshot)."""
    contracts: dict[str, dict] = {}
    assents: list[tuple[tuple, dict]] = []

    def walk(o: Any, path: tuple) -> None:
        if isinstance(o, dict):
            p = o.get("payload") if isinstance(o.get("payload"), dict) else o
            if isinstance(p, dict) and "clause_commitments" in p and "parties" in p and isinstance(p.get("seal"), dict):
                try:
                    contracts[oid(p)] = p
                except (TypeError, ValueError):
                    pass
            if isinstance(p, dict) and p.get("type") == "seallink-assent/1" and is_int(p.get("issued_at")):
                assents.append((path, p))
            for k, v in o.items():
                walk(v, path + (k,))
        elif isinstance(o, list):
            for k, v in enumerate(o):
                walk(v, path + (k,))
    walk(fx.case.get("inputs", {}) if fx.kind == "case" else {}, fx.path + ("inputs",))
    if not contracts or not assents:
        return
    for sn in fx.snapshots:
        txs = sn.chain.get("txs") or {}
        bt = sn.chain.get("block_times") or {}
        for cid, cp in contracts.items():
            t = txs.get(cp["seal"].get("txid"))
            if not isinstance(t, dict) or not is_int(t.get("confirmed_height")):
                continue
            mtp = t.get("block_time") if is_int(t.get("block_time")) else bt.get(str(t["confirmed_height"]))
            if not is_int(mtp):
                continue
            for ap, a in assents:
                if a.get("target_id") != cid:
                    continue
                stats["contract_seal_vs_assent_pairs_checked"] += 1
                if mtp > a["issued_at"]:
                    R.add("G9", "contract-seal-MTP-gt-assent-issued_at", sn, (), f"seal_mtp={mtp} issued_at={a['issued_at']} party={a.get('party_id')}")


# --------------------------------------------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", default=DEFAULT_VECTORS)
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--list", type=int, default=12)
    args = ap.parse_args()

    R = Report()
    stats: collections.Counter = collections.Counter()
    resolvers: dict[str, LineResolver] = {}
    sizes = {}
    all_fx: list[Fixture] = []
    amc_pos: list[tuple] = []
    for suite in SUITES:
        fp = os.path.join(args.vectors, suite)
        raw = open(fp, "rb").read()
        sizes[suite] = len(raw)
        text = raw.decode("utf-8")
        doc = json.loads(text)
        if suite.startswith("security-conformance-"):
            lines = text.split("\n")
            first = next(i for i, ln in enumerate(lines) if ln.strip() == '"cases": [') + 2
            for i, c in enumerate(doc["cases"]):
                if f'"id":{json.dumps(c["id"])}' not in lines[first - 1 + i]:
                    raise SystemExit(f"line mapping failure {suite} case {i}")
            resolvers[suite] = LineResolver(suite, None, first)
            del lines
            fxs = enumerate_runner_cases(suite, doc)
        else:
            resolvers[suite] = LineResolver(suite, text, None)
            if suite.startswith("refusal-coverage"):
                fxs = enumerate_runner_cases(suite, doc)
            elif suite.startswith("trace-"):
                fxs = enumerate_traces(suite, doc)
            else:
                fxs = enumerate_direct(suite, doc)
        for fx in fxs:
            stats[f"fixtures[{SHORT[suite]}]"] += 1
            if fx.amc:
                stats["amc_true"] += 1
                if is_pos(fx.verdict) or any(is_pos(s.step_verdict) for s in fx.snapshots):
                    amc_pos.append((SHORT[suite], fx.case_id, resolvers[suite].line(fx.path), fx.verdict))
            for sn in fx.snapshots:
                check_snapshot(sn, R, stats)
            check_journals(fx, R, stats)
            check_contract_assents(fx, R, stats)
            check_cross_snapshot(fx, R, stats)
        all_fx.extend(fxs)
        del doc, text, raw

    # resolve line numbers
    for v in R.viol:
        res = resolvers[v["file"]]
        ln = None
        for p in [v["_abs"]] + v.get("_alt", []):
            if res.map is not None and p in res.map:
                ln = res.map[p]
                break
        if ln is None:
            ln = res.line(v["_abs"])
        v["line"] = ln

    # ------------- summary -------------
    MiB = 1024 * 1024
    print("=" * 100)
    print("SealLink v1.0.0-draft.27 independent coherence checker (audit slice A)")
    print("=" * 100)
    print("Suites:", len(SUITES))
    for s in SUITES:
        print(f"  {SHORT[s]:3s} {s:58s} {sizes[s]:>10d} B = {sizes[s]/MiB:8.4f} MiB (2-dp {sizes[s]/MiB:.2f})")
    print("Stats:", dict(sorted(stats.items())))
    print(f"allow_malformed_chain==true cases: {stats['amc_true']}; on positive/UNCERTAIN verdicts: {len(amc_pos)} {amc_pos[:10]}")

    def bucket(v: dict) -> str:
        if v["suite"] == "CS":
            return "DIRECT-SCHEMA-NEG"
        return "POS" if v["pos"] else ("NEG-exempt" if v["exempt"] else "NEG-nonexempt")
    groups: dict[tuple, list] = collections.defaultdict(list)
    for v in R.viol:
        groups[(v["inv"], v["sub"])].append(v)
    print("\nPer-invariant counts (records; unique cases) by bucket POS / NEG-nonexempt / NEG-exempt:")
    for (inv, sub) in sorted(groups):
        lst = groups[(inv, sub)]
        c = collections.Counter(bucket(v) for v in lst)
        uc = collections.defaultdict(set)
        for v in lst:
            uc[bucket(v)].add((v["suite"], v["case"]))
        print(f"  {inv:16s} {sub:72s} POS={c['POS']}({len(uc['POS'])}) NE={c['NEG-nonexempt']}({len(uc['NEG-nonexempt'])}) EX={c['NEG-exempt']}({len(uc['NEG-exempt'])}) CS={c['DIRECT-SCHEMA-NEG']}({len(uc['DIRECT-SCHEMA-NEG'])})")
    print("\nSamples (non-exempt first):")
    for (inv, sub) in sorted(groups):
        lst = sorted(groups[(inv, sub)], key=lambda v: (v["exempt"], not v["pos"], v["suite"], v["line"] or 0))
        print(f"--- {inv} {sub}: {len(lst)}")
        for v in lst[: args.list]:
            print(f"    {v['suite']}:{v['line']} [{bucket(v)}] {v['case']} runner={v['runner']} verdict={v['verdict']}/{v['refusal']} amc={v['amc']} path={v['path'][:110]} :: {v['detail'][:160]}")
    if args.json_out:
        out = [{k: val for k, val in v.items() if not k.startswith("_")} for v in R.viol]
        with open(args.json_out, "w") as f:
            json.dump({"sizes": sizes, "stats": stats, "amc_pos": amc_pos, "violations": out}, f, indent=1, sort_keys=True, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main())
