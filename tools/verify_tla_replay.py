#!/usr/bin/env python3
"""Check the ordered, non-stuttering projection of real Suite 13–16 calls with TLC."""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import copy
from collections import Counter
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

# Isolated mode deliberately excludes the checkout. Do not leave bytecode, TLA
# modules, state dumps or failure traces there, even on the negative controls.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_tla as runner
import seallink_ref as sl
import seallink_verifier as sv
import build_controller_continuity_v2_suite as controller
import build_core_authority_v2_suite as core
import build_product_modules_v2_suite as products
import build_curator_interop_v2_suite as curator

J = dict[str, Any]
SUITES = {13: "controller-continuity", 14: "core-authority", 15: "product-modules", 16: "curator-interop"}
MINIMUM = {"ControllerContinuity": (5, 11), "FencedJournal": (6, 35),
           "LogHandover": (6, 33), "GrantAffiliation": (6, 26)}


def digest(obj: Any) -> str:
    return hashlib.sha256(core.encoded(obj)).hexdigest()


@lru_cache(maxsize=4)
def suite(number: int) -> J:
    data = json.loads((runner.ROOT / "vectors" / (SUITES[number] + "-v2.json")).read_bytes())
    data["by_id"] = {row["id"]: row for row in data["cases"]}
    assert len(data["by_id"]) == len(data["cases"])
    return data


def tla(value: Any) -> str:
    """Encode only finite, typed observations. Do not pass arbitrary wire text as a TLA expression."""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int) and 0 <= value < 2**31:
        return str(value)
    if isinstance(value, str) and value.isascii() and value.isprintable():
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "<<" + ",".join(map(tla, value)) + ">>"
    if isinstance(value, dict) and value and all(re.fullmatch("[A-Za-z][a-zA-Z0-9_]*", k) for k in value):
        return "[" + ",".join(f"{k} |-> {tla(value[k])}" for k in sorted(value)) + "]"
    raise ValueError(f"unsupported projection {str(value)[:90]}")


def series(values: list[J]) -> str:
    return "<<\n" + ",\n".join(tla(v) for v in values) + "\n>>"


class Replay:
    """The schedule is sealed before dispatch. No result fields are copied into the model's inputs."""

    def __init__(self, model: str) -> None:
        self.model = model
        self.schedule: list[J] = []
        self.observed: list[J] = []
        self.steps: dict[tuple[str, int], int] = {}

    def start(self, cid: str, call: int, operation: str, args: J, clock: list[int], *,
              legacy: bool = False, destination: bool = False, effect: bool = False,
              disk: list | None = None, pending: int = 0, token: int = 1, **facts: Any) -> None:
        assert (cid, call) not in self.steps and len(self.schedule) == len(self.observed)
        self.steps[cid, call] = len(self.schedule)
        self.schedule.append(copy.deepcopy(dict(trace=cid, call=call, first=call == 0, operation=operation,
                                                input=digest(args), clock=clock, legacy=legacy, effect=effect,
                                                destination=destination, disk=disk or [], restore=disk is not None,
                                                pending=pending, token=token, **facts)))

    def finish(self, cid: str, call: int, operation: str, args: J, clock: list[int], before: J, after: J,
               witness: list, wal: list, result: sv.VerifierResult, writes: list, value: list,
               effects: int = 0) -> None:
        # A post-state and its witness may share Python references. Isolate the
        # serialized fields so a one-field negative plant changes exactly that field.
        self.observed.append(json.loads(core.encoded(dict(
            idx=len(self.observed), trace=cid, call=call, input=digest(args), operation=operation,
            time_or_horizon=clock, pre_state=before, verdict=result.verdict, exact_refusal_code=result.refusal_code or "",
            ordered_writes=writes, wal_state=wal, witness_state=witness, effect_count=effects,
            post_state=dict(store=after, value=value)))))

    def verify(self, jar: Path, controls: list[tuple[str, str, int, str, Any]]) -> None:
        n = len(self.schedule)
        traces = sum(x["first"] for x in self.schedule)
        mt, mc = MINIMUM[self.model]
        assert traces >= mt and n >= mc and len(self.observed) == n
        assert len({x["trace"] for x in self.schedule}) == traces
        for i, step in enumerate(self.schedule):
            if not step["first"]:
                assert i and step["trace"] == self.schedule[i-1]["trace"] and step["call"] == self.schedule[i-1]["call"] + 1
        name = self.model + "_Trace"
        template = (runner.MODELS / "Replay.tla.in").read_text().replace("@NAME@", self.model)
        template = template.replace("@PLAN@", series(self.schedule))
        cfg = name + ".cfg"
        (jar.parent / cfg).write_text("INIT TraceInit\nNEXT TraceNext\nINVARIANTS TraceMatches CompletePrefix\n")

        def run(observations: list[J], failure: str = "") -> tuple[str, str]:
            (jar.parent / (name + ".tla")).write_text(template.replace("@MEASURED@", series(observations)))
            return runner.tlc(jar, name, cfg, failure)

        report, dump = run(self.observed)
        distinct, transitions, initial = runner.statistics(report)
        visited = [int(v) for v in re.findall(r"^/\\ idx = (\d+)$", dump, re.M)]
        assert initial == 1 and distinct == transitions == n + 1 and visited == list(range(n + 1)), (
            name, distinct, transitions, visited[-4:])
        print(f"{self.model} traces={traces} calls={n} terminal={visited[-1]} "
              f"projection={digest(self.observed)}", flush=True)
        for label, cid, call, why, change in controls:
            rows = copy.deepcopy(self.observed)
            if why == "incomplete":
                assert rows[-1]["verdict"] == "ADMIT"
                rows.pop()
                i = n - 1
                cid, call = self.schedule[i]["trace"], self.schedule[i]["call"]
                report, _ = run(rows, "CompletePrefix")
                expected = i
            else:
                i = self.steps[cid, call]
                change(rows[i])
                assert rows[i] != self.observed[i]
                if label == "mismatch code only":
                    assert rows[i] == dict(self.observed[i], exact_refusal_code="SEAL_UNAVAILABLE")
                report, _ = run(rows, "TraceMatches")
                expected = i + 1
            last = re.split(r"^State \d+:", report, flags=re.M)[-1]
            if not re.search(rf"^/\\ idx = {expected}$", last, re.M) or (
                    why != "incomplete" and not re.search(rf'^/\\ reason = "{why}"$', last, re.M)):
                raise RuntimeError(f"{label}: wrong counterexample at {cid}/{call}\n{last[-700:]}")
            print(f"  REJECT {label} {cid}[{call}] index={i} reason={why}", flush=True)


def break_fact(p: J, ident: str, b: int, txid: str) -> J:
    return dict(actor=p["actor_id"], role=p.get("role", "ended"), policy=p.get("broken_policy_sha256", ""),
                c=p.get("cutoff_height", b), b=b, id=ident, tx=txid)


def frames(chain: J, opcode: int):
    for txid, tx in sorted(chain["txs"].items()):
        for out in tx["outputs"].values():
            raw = bytes.fromhex(out["script_pubkey_hex"])
            if sl.is_slnk_opreturn(raw) and raw[6] == opcode:
                yield txid, tx.get("confirmed_height", 0), sl.decode_opreturn(raw, allow_v2=opcode == 11)


def controller_input(q: J) -> J:
    """Read proposed key changes, adjacent scripts, disclosure gaps and confirmation heights from the request."""
    ch, bundle = q["chain"], q["proof_bundle"]
    h = q.get("at_height", ch["tip_height"])
    e = q.get("eval_height", h)
    rows = [r for r in ch["names"][q["name"]]["updates"] if r["confirmed_height"] <= h]
    scripts = [sl.parse_name_output_raw(bytes.fromhex(r["output_script_hex"])) for r in rows]
    links = [json.loads(x["value_bytes"]) for x in scripts]
    first, last = links[0]["link"]["ctrl"], links[-1]["link"]["ctrl"]
    records = bundle["controller_records"]
    prev = records[first]["payload"]
    env = records.get(last, records[first])
    p = env["payload"]
    signatures = bundle["detached_proofs"].get(last, {})
    role = q.get("require_role", q.get("role", "control"))
    policy = p["controller_policy_sha256"] if role == "control" else bundle["role_policy_maps"][
        p["role_policies_sha256"]][role]
    fact = break_fact(prev, "", 0, "")
    for txid, b, frame in frames(ch, 11):
        bid = frame["commitment"]
        if bid in bundle["credential_breaks"]:
            fact = break_fact(bundle["credential_breaks"][bid]["payload"], bid, b, txid)
    def keys(doc: J) -> J:
        return dict(actor=doc["actor_id"], hot=doc["controller_policy_sha256"], cold=doc["recovery_policy_sha256"],
                    epoch=doc["controller_epoch"], roles=doc["role_policies_sha256"])
    selected = [r for r in rows if r["confirmed_height"] <= e]
    pins = [dict(seq=x.get("m", {}).get("s", 0), hash=x.get("m", {}).get("h", "")) for x in links[:len(selected)]]
    rolling = len(selected) == 1 or scripts[len(selected)-1]["trailing_script_pubkey"] != scripts[
        len(selected)-2]["trailing_script_pubkey"]
    at = rows[-1]["confirmed_height"]
    return dict(base=keys(prev), candidate=keys(p), gap=last not in records, rolled=rolling,
                terminal=p.get("terminated", False), acceptance="successor_acceptance" in signatures,
                consent="recovery_consent" in signatures, byCold=digest(env["policy"]) == prev["recovery_policy_sha256"],
                changeAt=at, publication=fact, retirement=break_fact(p, last, at, rows[-1]["txid"]),
                role=role, policy=policy, h=h, e=e, pins=pins)


def controller_traces(r: Replay) -> None:
    data = suite(13)
    # Distinct changes and their closest missing-authorization or time-boundary controls.
    cases = ("1a", "2-renew", "2-suspended", "2-resumed", "3-publish", "3-carry", "3-clear", "3-reappear",
             "4-rotate", "4-replace-cold", "5-rotate", "6-horizon-125", "6-unrelated-name",
             "7a-internal", "7a-no-acceptance", "7b-transfer", "7b-missing-consent", "8-recover-earlier",
             "8-recover-atomic", "8-no-control-break", "8-later-control-break", "9-controller", "10-hot",
             "10-historical")
    for suffix in cases:
        cid = "B-ml-dsa-65-" + suffix
        reads = [data["by_id"][cid]]
        while "prior" in reads[-1]:
            reads.append(reads[-1]["prior"])
        witness: J = {}
        prefix: list = []
        for i, call in enumerate(reversed(reads)):
            q = controller.unpack(call, data)
            op = "verify_v2_role_authority" if "envelope" in q else "resolve_controller_v2"
            fields = controller_input(q)
            clock = [fields["e"], fields["h"]]
            r.start(cid, i, op, q, clock, legacy=True, **fields)
            code, state, facts = controller.observe(q, witness)
            # Suite 13 stores controller evidence in the trusted side partition, never a /1 entry.
            assert witness["pos"] == 0 and witness["active_write_token"] == 1
            assert witness["commitment"] == sl.journal_commit_init(witness["journal_id"], *core.SCOPE)
            assert facts == witness.get("controller_closures_v2", {})
            values = [break_fact(f, f.get("break_id", f.get("ctrl_id")), f.get("confirmation_height",
                      f.get("effective_height")), f["txid"]) for f in facts.values()]
            result = sv.VerifierResult("REFUSE" if code else "ADMIT", code or None)
            summary = [] if not state else [state["actor_id"], state["controller_epoch"],
                       state["controller_policy_sha256"], state["recovery_policy_sha256"],
                       digest(state["role_policies"]), state["max_manifest_seq"]]
            w = [0, [], 1, 0, [], 1]
            r.finish(cid, i, op, q, clock, dict(src=prefix, dst=[]), dict(src=values, dst=[]),
                     [w, w], [0, 0], result, values[len(prefix):], summary)
            assert values[:len(prefix)] == prefix
            prefix = values


# Entries use closed, kind-specific projections. Concrete JCS, chain links,
# write order and both stores are checked before the abstraction is emitted.
def account(line: J) -> tuple:
    return (line.get("account", "own"), line.get("parent_grant_id", ""), line.get("row_ordinal", 0),
            line.get("session_id", ""), *(line[k] for k in ("scope", "kind", "resource", "unit", "window")))


def projected(kind: str, b: J) -> list:
    if kind == "reservation":
        debits = [[account(l), l["bucket_id"], int(l["amount"])] for l in b["debits"]]
        return [kind, b["invocation_id"], b["grant_id"], debits, b["invocation_content_addr"]]
    if kind == "settlement":
        lines = [[account(l), int(l["reserved"]), int(l["settled"]), int(l["released"])] for l in b["settlements"]]
        return [kind, b["invocation_id"], b["grant_id"], b["verdict"], lines, b["receipt_content_addr"], b["terminal"]]
    if kind == "grant-closure":
        return [kind, b["grant_id"], b["reason"], b["effective_height"], b["evidence_txid"]]
    if kind == "statement-head":
        return [kind, b["object_id"], b["actor_id"], b["seq"]]
    if kind == "session-state":
        return [kind, b["session_id"], b["grant_id"], b["status"], b["seq"], b["expires_at"], b["recorded_at"]]
    if kind == "session-use":
        return [kind, b["session_id"], b["grant_id"], b["use_nonce"]]
    if kind == "migration-fenced":
        return [kind, b["migration_id"], b["fence_object_id"], b["source_journal_pos"], b["fence_content_addr"],
                b["outstanding_ids"], b["source_journal_commitment"]]
    if kind == "migration-applied":
        return [kind, b["migration_id"], b["fence_object_id"]]
    if kind == "recovery":
        return [kind, b["boundary_height"], b["new_write_token"]]
    if kind == "log-head":
        return [kind, b["log_id"], b["max_seq"], b["checkpoint_state_id"], b["checkpoint_txid"]]
    if kind == "log-freeze":
        return [kind, b["break_id"], b["log_id"], b["actor_id"], b["affected_role"],
                b["confirmation_height"], b["cutoff_height"], b["txid"]]
    if kind == "item-withdrawal":
        return [kind, b["subject_id"], b["chain_effective_height"], b["cause_verified"],
                b.get("spend_txid", ""), b.get("withdrawal_content_addr", "")]
    if kind == "controller-closure":
        return [kind, [[x["break_id"], x["confirmation_height"], x["cutoff_height"]] for x in b["closures"]]]
    if kind == "log-compromised":
        return [kind, b["log_id"], b["reason"]]
    if kind in ("auth-nonce", "manifest-head"):
        return [kind, digest(b)]
    raise ValueError(kind)


def rows(entries: list[J]) -> list:
    return [projected(e["kind"], e["body"]) for e in entries]


def chain_hash(jid: str, entries: list[J]) -> str:
    seed = dict(journal_id=jid, network=core.SCOPE[0], genesis=core.SCOPE[1])
    last = core.tag_hash("seallink-journal-init/2", core.encoded(seed))
    for pos, e in enumerate(entries, 1):
        assert e["pos"] == pos and e["journal_id"] == jid and e["prev_commitment"] == last
        assert e["type"] == "seallink-journal-entry/2" and len(core.encoded(e)) <= 65536
        last = core.step_commitment(last, e)
    return last


def check_charges(j: sv.FencedJournalV2) -> None:
    """Independently account for each original bucket, including untouched sibling rows."""
    charges: Counter = Counter()
    holds = {}
    final = set()
    for e in j.entries:
        b = e["body"]
        if e["kind"] == "reservation":
            for line in b["debits"]:
                a, parent, ordinal, sid, *key = account(line)
                extra = {"own": [], "row": [a, parent, str(ordinal)], "session": [a, sid]}[a]
                k = (parent or b["grant_id"], *key, *extra, line["bucket_id"])
                hold = b["invocation_id"], account(line)
                assert hold not in holds
                holds[hold] = k, int(line["amount"])
                charges[k] += int(line["amount"])
        if e["kind"] == "settlement":
            ident = b["invocation_id"]
            assert ident not in final
            assert {account(x) for x in b["settlements"]} == {a for i, a in holds if i == ident}
            for line in b["settlements"]:
                k, reserved = holds[ident, account(line)]
                assert int(line["settled"]) + int(line["released"]) == int(line["reserved"]) == reserved
                if b["terminal"]:
                    charges[k] -= int(line["released"])
                else:
                    assert line["released"] == "0" and b["verdict"] == "UNCERTAIN"
            if b["terminal"]:
                final.add(ident)
    assert dict(charges) == j.state.charges


def snapshot(stores: J) -> tuple[J, list]:
    state = {}
    witnesses = []
    for lane, field in (("primary", "src"), ("destination", "dst")):
        j = stores.get(lane)
        if j is None:
            state[field] = []
            witnesses.extend([0, [], 1])
            continue
        w = j.external_witness
        assert j.staged_entry is None and j.pos == w["pos"] == len(j.entries)
        assert w["commitment"] == chain_hash(j.journal_id, j.entries) == j.commitment
        assert (w["network"], w["genesis"]) == core.SCOPE and w["journal_id"] == j.journal_id
        check_charges(j)
        state[field] = rows(j.entries)
        witnesses.extend([w["pos"], state[field], w["active_write_token"]])
    return state, witnesses


def spend(chain: J, seal: J) -> tuple[str, J]:
    coin = chain["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
    txid = coin.get("spent_by_txid", "")
    return txid, chain["txs"].get(txid, {})


def quota_lines(data: J) -> list:
    """Inputs for the selected count-meter calls. Match both limits and supplement by row/session."""
    g, invocation = data["grant"]["payload"], data["invocation"]["payload"]
    pres = data["presentation"]
    cap = next(c for c in g["capabilities"] if c["action"] == invocation["action"]
               and c["target"] == invocation["target"]
               and all(invocation["arguments"][k] == v["eq"] for k, v in c.get("where", {}).items()))
    limits = [dict(q, scope=scope) for scope, selected in (("grant", g), ("capability", cap))
              for q in selected.get("quotas", [])]
    if "parent" in g:
        parent = pres["delegation_proof"]["parent_grant"]["payload"]
        index = g["parent"]["row_ordinal"]
        if index <= len(parent["delegate"]["rows"]):
            limits.extend(dict(q, scope="grant", account="row", parent_grant_id=digest(parent), row_ordinal=index)
                          for q in parent["delegate"]["rows"][index-1]["quotas"])
    if "session_limits" in pres:
        limits.extend(dict(q, scope="grant", account="session", session_id=invocation["session_id"])
                      for q in pres["session_limits"]["quotas"])
    requested = {account(l): int(l["amount"]) for l in invocation.get("requested_debits", [])}
    records = []
    for q in sorted(limits, key=lambda q: q["scope"], reverse=True):
        assert q["kind"] == "seallink/count"
        window, _, length = q["window"].partition(":")
        bucket = "term"
        if window == "seconds":
            now = data["chain"]["now"]
            bucket = f"sec:{now // int(length) * int(length)}"
        elif window == "blocks":
            tip = data["chain"]["tip_height"]
            bucket = f"blk:{tip - (tip - g['not_before_height']) % int(length)}"
        records.append([account(q), bucket, requested.get(account(q), 1)])
    return records


def reservation(data: J) -> J:
    g, i, chain = data["grant"]["payload"], data["invocation"], data["chain"]
    txid, tx = spend(chain, g["revocation"]["seal"])
    return dict(iid=digest(i["payload"]), gid=digest(g), content=digest(i), lines=quota_lines(data),
                spentBy=txid, spentAt=tx.get("confirmed_height") or 0)


def receipt(data: J) -> J:
    doc = data["receipt"]
    p = doc["payload"]
    return dict(iid=p["invocation_id"], gid=p["grant_id"], verdict=p["verdict"], content=digest(doc),
                lines=[[account(l), int(l["reserved"]), int(l["settled"]), int(l["released"])]
                       for l in p.get("settlements", [])])


def replay_prefix(r: Replay, cid: str, index: int, call: J, data: J) -> sv.FencedJournalV2 | None:
    """Actual one-entry completion and failure atomicity, including a wrong link and a two-entry gap."""
    entries, witness = copy.deepcopy((data["entries"], data["witness"]))
    args = dict(entries=entries, witness=data["witness"], commitment=call["store_commitment"],
                writer=call.get("token", 1))
    old = copy.deepcopy(witness)
    pos = old["pos"]
    token = old["active_write_token"]
    pending = len(entries) - pos
    prefix = rows(entries)
    assert old["commitment"] == chain_hash(core.JOURNAL_ID, entries[:pos])
    valid = True
    head = core.initial_commitment()
    for n, row in enumerate(entries, 1):
        valid &= row["pos"] == n and row["journal_id"] == core.JOURNAL_ID and row["prev_commitment"] == head
        head = core.step_commitment(head, row)
    r.start(cid, index, "replay", args, [], disk=prefix, pending=pending, token=token, writer=args["writer"],
            valid=valid, matches=head == args["commitment"])
    result = sv.VerifierResult("ADMIT")
    out = None
    try:
        out = sv.FencedJournalV2.replay_persisted_entries(core.JOURNAL_ID, entries, chain_scope=core.SCOPE,
                   write_token=args["writer"], external_witness=witness, store_commitment=args["commitment"])
    except ValueError as e:
        assert witness == old
        result = sv.VerifierResult("REFUSE", str(e))
    if out is not None:
        assert out.entries == entries and out.staged_entry is None
        snapshot({"primary": out})
    assert data["entries"] == entries
    before = dict(src=prefix, dst=[])
    r.finish(cid, index, "replay", args, [], before, before,
             [[w["pos"], prefix[:w["pos"]], w["active_write_token"], 0, [], 1] for w in (old, witness)],
             [pending, len(entries) - witness["pos"]], result, [], [])
    return out


def session_input(data: J) -> J:
    p = data["raw_or_env"]["payload"]
    now = data["chain"]["now"]
    if p["type"] == "seallink-session-open/2":
        return dict(command=p["action"], sid=p["session_id"], gid=p["grant_id"], seq=p["seq"],
                    expires=p["expires_at"], now=now)
    return dict(command="use", sid=p["session_id"], gid=p["grant_id"], nonce=p["nonce"], now=now)


def fenced_input(op: str, data: J, modules: list, source: sv.FencedJournalV2) -> J:
    if op == "admit_and_reserve_v2":
        return dict(**reservation(data), actor=data["invocation"]["payload"]["actor_id"],
                    recipient=data["grant"]["payload"]["recipient"]["actor_id"])
    if op == "settle_invocation_v2":
        return receipt(data)
    if op in ("append", "replay-tail"):
        kind, body = data["kind"], data["body"]
        owner = {"log-head": "transparency-v1", "item-withdrawal": "notarization-v1", "auth-nonce": "devices-auth-v1",
                 "session-state": "agent-rental-v1", "session-use": "agent-rental-v1",
                 "migration-applied": "mail-v1"}[kind]
        return dict(candidate=projected(kind, body), malformed="extra" in body, enabled=owner in modules)
    if op in ("verify_session_open_v2", "verify_session_use_v2"):
        return dict(**session_input(data), enabled="agent-rental-v1" in modules)
    if op == "verify_migration_v2":
        m = data["raw_or_env"]["payload"]
        if data["mode"] == "stage":
            return dict(mode="stage")
        doc = data["fence"]
        p = doc["payload"]["subject"]
        mid = digest(m)
        link = data.get("accept", {}).get("payload", {}).get("subject", {}).get("fence_object_id", "")
        return dict(mode=data["mode"], mid=mid, fid=digest(doc["payload"]), address=digest(doc), link=link,
                    consistent=(p["migration_id"] == mid and all(p[k] == m[k] for k in p if k != "migration_id")),
                    bound=p["source_journal_commitment"] == source.commitment,
                    pos=p["source_journal_pos"], outstanding=p["outstanding_ids"], root=p["source_journal_commitment"])
    if op == "recover_fence":
        return dict(mid=data["migration_id"])
    if op != "restart":
        raise ValueError(op)
    return {}


def store_trace(r: Replay, number: int, cid: str, project: Any) -> None:
    """Reuse only the suites' request decoders and real call dispatchers, with a fresh witness per trace."""
    cases = suite(number)
    stores: J = {}
    for index, call in enumerate(cases["by_id"][cid]["steps"]):
        key = call.get("journal", "primary")
        modules = call.get("modules", ["core"])
        if key not in stores:
            jid = core.JOURNAL_ID if number == 14 else (products.JID if key == "primary" else products.h(key))
            stores[key] = sv.FencedJournalV2(jid, chain_scope=core.SCOPE,
                                            enabled_modules=call.get("journal_modules", modules))
        j = stores[key]
        j.external_witness.update(call.get("witness_patch", {}))
        profiles = frozenset({"seallink_v1" if call.get("disabled") else "seallink_v2"})
        v = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=profiles, enabled_modules=modules,
                             operator_min_depth=call.get("operator_min_depth", call.get("depth", 1)))
        op = core.OPERATIONS.get(call["operation"], call["operation"])
        data = core.unpack(call, cases) if number == 14 else products.unpack(call["request"], cases["objects"])
        if op == "replay":
            restored = replay_prefix(r, cid, index, call, data)
            if restored is not None:
                stores[key] = restored
            continue
        wire = core.request_fields(call, data) if number == 14 else data
        if op == "recover_fence":
            wire = {k: data[k] for k in ("holder_actor_id", "migration_id")}
        args = dict(inputs=wire, profiles=sorted(profiles), modules=modules, journal=key, source=call.get("source", ""),
                    operatorDepth=call.get("operator_min_depth", call.get("depth", 1)),
                    kind=call.get("kind", ""), witnessPatch=call.get("witness_patch", {}))
        pre, w0 = snapshot(stores)
        start = j.pos
        old = copy.deepcopy((j.external_witness, j.entries, j.state, j.retained_envelopes))
        chain = data.get("chain", {})
        now = data.get("now_unix", data.get("body", {}).get("recorded_at", chain.get("now", 0)))
        clock = [chain.get("tip_height", 0), call.get("now_unix", now)]
        facts = project(op, data, modules, stores.get("primary", j))
        facts.update(depthNeeded=args["operatorDepth"], profile="seallink_v2" in profiles)
        effect = op in ("admit_and_reserve_v2", "verify_session_use_v2")
        r.start(cid, index, op, args, clock, destination=key == "destination", effect=effect,
                token=call.get("witness_patch", {}).get("active_write_token", 1), **facts)
        if op == "restart":
            stores[key] = j = products._reopen(j, modules)
            result = sv.VerifierResult("ADMIT")
        elif op == "recover_fence":
            try:
                raw = j.recover_fence(wire["holder_actor_id"], wire["migration_id"])
            except ValueError as exc:
                result = sv.VerifierResult("REFUSE", str(exc))
            else:
                assert raw == core.encoded(data["expected_envelope"])
                result = sv.VerifierResult("ADMIT", details={"published": hashlib.sha256(raw).hexdigest()})
        elif number == 14 and op == "append":
            entry = j.append(call["kind"], data["body"], chain=sv.ChainView(data["chain"]))
            result = sv.VerifierResult("ADMIT", journal_writes=[entry] if entry else [])
        elif number == 14:
            result = core._live(call, data, v, j)
        else:
            request = copy.deepcopy(data)
            if "source" in call:
                request["source_journal"] = stores[call["source"]]
            result = products._invoke(v, j, op, request)
        post, w1 = snapshot(stores)
        assert result.journal_writes == j.entries[start:] and j.entries[:start] == old[1], (cid, index)
        if j.pos == start:
            assert old == (j.external_witness, j.entries, j.state, j.retained_envelopes), (cid, index)
        if op == "verify_migration_v2" and data["mode"] == "fence" and result.verdict == "ADMIT":
            assert j.retained_envelopes[facts["address"]] == core.encoded(data["fence"])
        summary = []
        if op == "recover_fence" and result.verdict == "ADMIT":
            summary = [result.details["published"]]
        if op == "verify_statement_v2" and result.verdict == "ADMIT":
            summary = result.details["bilateral_roles"]
        # Instrument the authorization boundary only. No external operation is executed by these fixtures.
        count = int(effect and result.verdict == "ADMIT")
        r.finish(cid, index, op, args, clock, pre, post, [w0, w1], [0, int(j.staged_entry is not None)],
                 result, rows(result.journal_writes), summary, count)


def fenced_traces(r: Replay) -> None:
    # Compare the same WAL with an aligned witness and a one-entry lag. Bad links, gaps and writers fail closed.
    for cid in ("E-replay-clean", "E-replay-pending", "E-replay-gap", "E-replay-other-writer",
                "E-replay-two-ahead", "E-replay-bad-store", "E-cas-fenced", "E-original-hold",
                "E-uncertain-admission", "E-window-final-blocks-ADMIT", "E-window-final-seconds-REFUSE",
                "E-uncertain", "E-uncertain-release", "E-uncertain-conflict", "E-uncertain-after-final",
                "E-disabled-reserve", "E-disabled-settle", "E-request-caller"):
        store_trace(r, 14, cid, fenced_input)
    # Separate row 1 and row 2, original session limits, before/at expiry and two independently reopened stores.
    for cid in ("E-two-row-reconcile", "E-session-reserve", "E-session-lifecycle", "E-journal-extension-at-expiry",
                "E-journal-extension-last-second", "E-migration-stage", "E-migration-wrong-fence",
                "E-migration-source-crash", "E-migration-prefix", "E-migration-no-fence", "E-migration-wrong-accept",
                "E-journal-mismatched-fence", "E-journal-lost-fence", "E-cutover-before-and-after",
                "E-disabled-append-session-state", "E-disabled-append-log-head",
                "E-disabled-append-item-withdrawal", "E-disabled-append-auth-nonce"):
        store_trace(r, 15, cid, fenced_input)


def set_pin(chain: J, party: J, kind: str) -> J:
    updates = chain["names"][party["name"]]["updates"]
    raw = sl.parse_name_output_raw(bytes.fromhex(updates[-1]["output_script_hex"]))
    active = json.loads(raw["value_bytes"]).get("m", {}).get("h")
    env = party["proof_bundle"]["manifests"].get(active, {})
    return env.get("payload", {}).get("sets", {}).get(kind, {})


def cert_facts(chain: J, party: J, proof: J, signed: J) -> J:
    pin = set_pin(chain, party, "certs")
    if not pin or not proof:
        return dict(present=False, current=False, selected=False)
    head, path, entry = proof["head"], proof["proof"], proof.get("entry")
    selected = bool(entry and path["state"] == "included" and sl.smt_verify_proof(path)
                    and path["key_str"] == "cert:" + entry["scope_key"] and path["root"] == head["merkle_root"]
                    and path["value"] == core.tag_hash("seallink-cert-entry/2", core.encoded(entry))
                    and entry["record_object_id"] == digest(signed["payload"])
                    and entry["record_content_addr"] == digest(signed))
    return dict(present=True, current=pin == dict(seq=head["seq"], root_sha256=digest(head)), selected=selected)


def affiliation(chain: J, grant: J, pres: J) -> J:
    ref = grant.get("affiliation_ref")
    if not ref:
        return dict(required=False)
    subject = grant["recipient"]
    packet, stmt = pres.get("member_entry_proof"), pres.get("reciprocal_statement")
    if not all((packet, stmt, pres.get("organization"), pres.get("recipient"))):
        return dict(required=True, supplied=False)
    entry, head, proof = packet["entry"], packet["head"], packet["proof"]
    link = stmt["payload"]["subject"]
    cert = cert_facts(chain, pres["recipient"], pres.get("cert_proof"), stmt)
    pin = set_pin(chain, pres["organization"], "members")
    member = (pin == dict(seq=head["seq"], root_sha256=digest(head))
              and proof["root"] == head["merkle_root"] and len(proof["steps"]) == 34
              and proof["leaf_digest"] == core.tag_hash("seallink-member-entry/2", core.encoded(entry))
              and sl.verify_merkle_proof(proof, max_steps=34))
    same = (entry["member_actor_id"] == subject["actor_id"] == stmt["payload"]["actor_id"]
            and entry["member_controller_epoch"] == subject["controller_epoch"] == stmt["payload"]["controller_epoch"]
            and entry["org_actor_id"] == ref["org_actor_id"] == link["peer_actor_id"]
            and entry["org_controller_epoch"] == ref["org_controller_epoch"] == link["peer_controller_epoch"])
    valid, _ = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=frozenset({"seallink_v2"})).verify_wire_v2(
        stmt, expected_type="seallink-statement/2")
    txid, tx = spend(chain, entry["seal"])
    if not txid and "seal" in stmt["payload"]:
        txid, tx = spend(chain, stmt["payload"]["seal"])
    return dict(required=True, supplied=True, gid=digest(grant), member=member, signature=valid, same=same,
                cert=cert, expectedMember=ref["member_entry_id"], actualMember=digest(entry),
                linkedMember=link.get("member_entry_id", ""), expectedStatement=ref["reciprocal_statement_id"],
                actualStatement=digest(stmt["payload"]), orgRoles=entry.get("roles", []),
                personalRoles=link.get("roles", []), requiredRoles=ref["required_roles"],
                spentAt=tx.get("confirmed_height") or 0, spentBy=txid)


def delegation(data: J) -> J:
    p, chain = data["grant"]["payload"], data["chain"]
    parent = p.get("parent")
    if not parent:
        return dict(delegated=False, parent=dict(required=False))
    packet = data["presentation"]["delegation_proof"]
    g = packet["parent_grant"]["payload"]
    rows_ = g["delegate"]["rows"]
    pool, = g["delegate"]["pools"]
    # R8.5 fixtures have one shared meter. Identify it before summing the two disjoint rows.
    assert all(account(dict(q, scope="grant")) == account(dict(pool, scope="grant"))
               for row in rows_ for q in row["quotas"])
    limits = [int(row["quotas"][0]["max"]) for row in rows_]
    coins = [g["revocation"]["seal"]] + [row[key] for row in rows_ for key in ("row_coin", "stop_coin")]
    n = parent["row_ordinal"]
    chosen = rows_[n - 1]
    tx = chain["txs"][packet["row_txid"]]
    frame = sl.decode_opreturn(bytes.fromhex(tx["outputs"]["0"]["script_pubkey_hex"]))
    txid, _ = spend(chain, chosen["row_coin"])
    stop_id, _ = spend(chain, chosen["stop_coin"])
    return dict(delegated=True, parent=affiliation(chain, g, packet["presentation"]), ordinal=n,
                coins=[f"{c['txid']}:{c['vout']}" for c in coins], amounts=limits, pool=int(pool["max"]),
                anchor=int(frame["action"], 16), binds=frame["commitment"] == digest(data["grant"]),
                correctCoin=(txid == packet["row_txid"] and parent["grant_id"] == digest(g)), stopped=bool(stop_id))


def managed(data: J) -> J:
    chain, party = data["chain"], data["manager"]
    a, b = data["env"]["payload"], party["statement"]["payload"]
    left, right = a["subject"], b["subject"]
    return dict(subject=left["direction_role"], manager=right["direction_role"],
                reverse=(left["peer_actor_id"] == b["actor_id"] and right["peer_actor_id"] == a["actor_id"]),
                link=right["managed_statement_id"], actor=a["actor_id"], peer=b["actor_id"],
                firstId=digest(a), secondId=digest(b), firstSeq=a["seq"], secondSeq=b["seq"],
                left=left["roles"], right=right["roles"],
                firstProof=cert_facts(chain, data, data.get("cert_proof"), data["env"]),
                secondProof=cert_facts(chain, party, party.get("cert_proof"), party["statement"]))


def grant_input(op: str, data: J, modules: list, source: sv.FencedJournalV2) -> J:
    if op == "verify_statement_v2":
        return managed(data)
    if op == "append":
        return dict(boundary=data["body"]["boundary_height"], newToken=data["body"]["new_write_token"])
    if op == "settle_invocation_v2":
        return receipt(data)
    if op == "restart":
        return {}
    g, chain = data["grant"]["payload"], data["chain"]
    if op in ("verify_session_open_v2", "verify_session_use_v2"):
        return dict(**session_input(data), member=affiliation(chain, g, data["presentation"]))
    assert op == "admit_and_reserve_v2"
    facts = reservation(data)
    if g["revocation"]["kind"] == "single_use":
        txid, tx = spend(chain, g["revocation"]["seal"])
        witness = tx.get("inputs", [{}])[0].get("witness", [])
        raw = tx.get("outputs", {}).get("0", {}).get("script_pubkey_hex", "")
        valid = bool(re.fullmatch(r"6a05534c4e4b112201[0-9a-f]{64}00", raw))
        return dict(**facts, single=True, spent=bool(txid), selector=len(witness) == 3,
                    issuer=len(witness) == 3 and witness[1] == "01", validFrame=valid,
                    same=raw[18:-2] == facts["content"], minimum=g.get("min_depth", 1), tip=chain["tip_height"])
    return dict(**facts, single=False, member=affiliation(chain, g, data["presentation"]), **delegation(data))


def grant_traces(r: Replay) -> None:
    # Refresh changes the Merkle path. A replacement enrollment changes the bound IDs.
    for case in ("D-refresh-after-restart", "D-reenrollment-clean", "D-reenrollment-closed", "D-spent-members",
                 "D-missing-member-entry-proof", "D-invalid-required-roles", "D-bad-reciprocal-signature",
                 "D-cert-auto", "D-cert-missing-pin", "D-cert-absent", "D-cert-different-record", "D-cert-stale",
                 "B-managed-two", "B-managed-removed", "B-managed-reverse", "B-managed-unbound",
                 "B-managed-missing-manager", "E-single-unspent", "E-single-unattributed", "E-single-missing-spender",
                 "E-single-issuer-retry", "E-single-missing", "E-single-malformed", "E-single-payload-id",
                 "E-single-grantee", "E-single-shallow-grantee", "E-single-boundary-108", "E-single-boundary-109",
                 "E-single-other-pending", "E-single-other-uncertain", "E-held-single-retry"):
        store_trace(r, 14, case, grant_input)
    # Parent and child membership are independent. A withheld proof cannot revoke a grant.
    for case in ("E-delegation", "E-R8-5", "E-R8-6", "E-wrong-ordinal", "E-child-batch", "E-stop-spend",
                 "E-cross-affiliation-members", "E-cross-affiliation-child-members", "E-session-membership-recheck"):
        store_trace(r, 15, case, grant_input)


def audit_case(cid: str) -> tuple[int, int, int, Counter]:
    """Validate the concrete, unprojected writes of one isolated Suite 16 history."""
    corpus = suite(16)
    case = corpus["by_id"][cid]
    recorded: dict[tuple[str, str], J] = {}
    result = curator.execute_case(case, corpus, recorded=recorded)
    assert result == (case["expected_verdict"], case["expected_refusal"])
    refused = durable = 0
    kinds = Counter()
    for step in case["steps"]:
        out = recorded[cid, step["id"]]
        writes = out["journal_writes"]
        if out["verdict"] != "REFUSE":
            continue
        refused += 1
        durable += bool(writes)
        if writes:
            assert not step.get("disabled")
            q = products.unpack(step["request"], corpus["objects"])["inputs"]
            tip = q["chain"]["tip_height"]
            assert q.get("horizon_height", tip) == q.get("eval_height", tip) == tip
            kinds.update(w["kind"] for w in writes)
            expected = products.unpack(step["expect"], corpus["objects"])["result"]
            assert core.encoded(writes) == core.encoded(expected["journal_writes"])
    return len(recorded), refused, durable, kinds


def refusal_inventory(totals: list[tuple[int, int, int, Counter]]) -> None:
    """Account for every call, including histories outside the smaller TLC projection."""
    observations, refusals, changes, counts = zip(*totals, strict=True)
    count, refused, durable = sum(observations), sum(refusals), sum(changes)
    kinds = sum(counts, Counter())
    assert (count, refused, durable, sum(kinds.values())) == (470, 304, 66, 73)
    assert kinds == {"log-freeze": 43, "controller-closure": 17, "item-withdrawal": 12, "log-compromised": 1}
    print(f"Suite 16: {durable}/{refused} refusals wrote {sum(kinds.values())} durable entries {dict(sorted(kinds.items()))}",
          flush=True)


def status(ctx: J, which: str) -> str:
    packet = ctx.get(which)
    if not packet:
        return "missing"
    proof = packet["proof"]
    assert sl.smt_verify_proof(proof)
    assert ctx["head"]["checkpoint"]["payload"]["denials_root"] == proof["root"]
    if proof["state"] == "absent":
        return "clear"
    assert proof["value"] == digest(packet["record"])
    return {"seallink-log-revocation/2": "revoked",
            "seallink-log-reinstatement/2": "reinstated"}[packet["record"]["payload"]["type"]]


def log_input(request: J, ranks: list[str]) -> J:
    """Extract candidate facts from signed inputs. Absence of a second copy cannot erase a first proof."""
    q = curator.dispatch(request["inputs"], unwrap=True)
    chain = q.pop("chain").raw
    horizon = q.get("horizon_height", chain["tip_height"])
    evaluation = q.get("eval_height", horizon)
    acts = sorted(q.get("acts", []), key=lambda item: digest(item["raw_or_env"]["payload"]))
    priors = [dict(**a["prior_proof"], raw_or_env=a["prior_act"]) for a in acts if "prior_proof" in a]
    veto = list(q.get("veto_evidence", {}).values())
    packets = [q, *acts, *priors, *veto]
    ordered, paths, statuses = {}, [], {}
    records = {}
    for packet in packets:
        records.update(packet["proof_bundle"]["credential_breaks"])
        ctx = packet.get("log_ctx")
        if not ctx:
            continue
        rid = ctx["head"]["checkpoint_txid"]
        if rid not in ordered:
            ordered[rid] = ctx
        if "raw_or_env" in packet:
            ident = digest(packet["raw_or_env"]["payload"])
            if ctx.get("status"):
                statuses[ident, rid] = status(ctx, "status")

    # Keep transaction provenance for equal-height ties. The rank domain is fixed across the trace.
    freezes, breaks = {}, {}
    for txid, b, frame in frames(chain, 11):
        bid = frame["commitment"]
        if bid not in records:
            continue
        doc = records[bid]["payload"]
        assert digest(doc) == bid and doc["cutoff_height"] == frame["h_c"]
        f = break_fact(doc, bid, b, txid)
        if doc["role"] == "log_seal":
            f.update(log=doc["log_id"], role=doc["affected_role"], rank=ranks.index(txid)+1)
            freezes[bid, txid] = f
        else:
            breaks[bid, txid] = f

    for ctx in ordered.values():
        path = []
        for cp in [*ctx.get("predecessor_chain", []), ctx["head"]]:
            env, txid = cp["checkpoint"], cp["checkpoint_txid"]
            p = env["payload"]
            tx = chain["txs"][txid]
            path.append(dict(log=p["log_id"], actor=p["actor_id"], role=p["role"], at=tx["confirmed_height"],
                             seq=p["seq"], batch=p["batch_count"], count=p["cumulative_entries_count"],
                             terminal=p["terminal"], tx=txid, sid=sl.checkpoint_state_id(p), ident=digest(p),
                             prevTx=p["prev_log_outpoint"]["txid"], prevId=p.get("prev_checkpoint_id", ""),
                             predecessor=p.get("predecessor_log_id", ""), link=p.get("predecessor_terminal_checkpoint", ""),
                             denial=p["denials_root"], priorRoot=p.get("predecessor_terminal_denials_root", "")))
        paths.append(path)

    items = []
    for a in acts:
        doc = a["raw_or_env"]["payload"]
        oid = digest(doc)
        ctx = a.get("log_ctx")
        if ctx:
            rid = ctx["head"]["checkpoint_txid"]
            own = status(ctx, "status")
            merged = statuses.get((oid, rid), "missing")
        else:
            rid, own, merged = "", "clear", "clear"
        items.append(dict(id=oid, tx=rid, raw=own, merged=merged))

    spend_info = dict(at=0, id="", tx="", document="", commitment="", subject="")
    for a in acts:
        doc = a["raw_or_env"]["payload"]
        if "notary_seal" not in doc:
            continue
        txid, tx = spend(chain, doc["notary_seal"])
        if txid:
            withdrawal = a.get("withdrawal_doc")
            frame = sl.decode_opreturn(bytes.fromhex(tx["outputs"]["0"]["script_pubkey_hex"]))
            assert frame["action"] == "0x05"
            spend_info = dict(at=tx["confirmed_height"], id=digest(doc), tx=txid,
                              document=digest(withdrawal) if withdrawal else "", commitment=frame["commitment"],
                              subject=withdrawal["payload"]["withdrawn_id"] if withdrawal else "")

    allow = q.get("allow_reinstatement", False)
    targets = [status(a["log_ctx"], "target_status") for a in packets if a.get("log_ctx", {}).get("target_status")]
    for v in veto:
        if curator.TARGET_KEY in v["statuses"]:
            targets.append(status(dict(v["log_ctx"], target_status=v["statuses"][curator.TARGET_KEY]), "target_status"))
    pub = q["raw_or_env"]["payload"]
    tea = q.get("trusted_epoch_anchor")
    anchor = [tea["log_id"], tea["seq"], tea["checkpoint_txid"], tea["checkpoint_state_id"]] if tea else []
    order = sorted(range(1, len(paths)+1),
                   key=lambda i: tuple(paths[i-1][-1][k] for k in ("actor", "role", "log")))
    return dict(clock=[evaluation, horizon], tip=chain["tip_height"], paths=paths, tea=anchor, order=order,
                ranks=ranks,
                freezes=[freezes[k] for k in sorted(freezes)], roles=[breaks[k] for k in sorted(breaks)],
                releaseActor=pub["actor_id"], releasePolicy=pub["role_policy_sha256"],
                releaseAt=chain["txs"][q["anchor_txid"]]["confirmed_height"] if "anchor_txid" in q else 0,
                rel=status(q["log_ctx"], "status") if q.get("log_ctx") else "clear",
                items=items, spend=spend_info, targets=targets, strict=q["verification"] != "release",
                required=len(q.get("required_veto_authorities", [])), allow=allow, transparent=bool(q.get("log_ctx")),
                enabled=not ordered or "transparency-v1" in request["enabled_modules"])


def log_traces(r: Replay) -> None:
    # Include proof placement, split publications, improvement, unlinked
    # handover, the reversible status path, and a permanently withdrawn act.
    corpus = suite(16)
    for cid in ("B1-hardened", "B3-tea", "B3-handover", "B3-proven-fraud",
                "B2-local-veto-gap", "B2-local-veto-revoked", "B2-local-clear-gap", "B2-local-clear-revoked",
                "C1-status-revoked-via-prior", "C2-upgrade", "C3-reinstatement", "D1-release-105", "D2-log-freeze",
                "D2-distributed-hardened-gatekeeper-first", "D2-distributed-hardened-gatekeeper-second",
                "D2-distributed-veto-second", "D2-retain-together", "D2-retain-cross-height",
                "D2-provenance-improvement", "D2-provenance-tie", "D2-provenance-name",
                "D2-retain-handover-linked", "D2-retain-handover-unlinked", "B1-batch-2-to-0"):
        steps = corpus["by_id"][cid]["steps"]
        requests = [products.unpack(c["request"], corpus["objects"]) for c in steps]
        names = {u["txid"] for q in requests for name in q["inputs"]["chain"]["names"].values()
                 for u in name["updates"]}
        ranks = sorted({tx for q in requests for tx in q["inputs"]["chain"]["txs"]}, key=lambda t: (t not in names, t))
        j = None
        for i, (step, q) in enumerate(zip(steps, requests, strict=True)):
            modules = q["enabled_modules"]
            if j is None:
                j = sv.FencedJournalV2(curator.JID, chain_scope=core.SCOPE, enabled_modules=modules)
            if step.get("restart"):
                j = products._reopen(j, modules)
            assert products.store_projection(j) == q["journal_v2"]
            v = sv.Tier1Verifier(*core.SCOPE, enabled_profiles=frozenset({"seallink_v2"}), enabled_modules=modules)
            fields = log_input(q, ranks)
            clock = fields.pop("clock")
            r.start(cid, i, q["operation"], q, clock, **fields)
            start = j.pos
            pre, w0 = snapshot({"primary": j})
            result = v.build_curator_artifact_evidence_v2(**curator.dispatch(q["inputs"]), journal_v2=j)
            post, w1 = snapshot({"primary": j})
            assert j.entries[start:] == result.journal_writes
            b = result.details.get("diagnostics", result.details.get("evidence", {}))
            acts = [[a["act_id"], a["withdrawal_status"], a["cause_verified"]] for a in b.get("presented_acts", [])]
            heads = [[a["log_id"], a["head"]["seq"], a["head"]["batch_count"],
                      a["head"]["cumulative_entries_count"], a["head"]["block_height"], a["fresh"]]
                     for a in b.get("per_authority_status", [])]
            summary = [b.get("veto_coverage", ""), acts, heads]
            r.finish(cid, i, q["operation"], q, clock, pre, post, [w0, w1], [0, int(j.staged_entry is not None)],
                     result, rows(result.journal_writes), summary)


def controls() -> dict[str, list[tuple]]:
    """Each plant changes a single semantic claim about an otherwise authentic observation."""
    def bump(row: J) -> None:
        assert row["post_state"]["value"][1] == 2
        row["post_state"]["value"][1] += 1

    def horizon(row: J) -> None:
        assert row["time_or_horizon"] == [105, 125]
        row["time_or_horizon"][1] = 115

    def advance(row: J) -> None:
        assert row["exact_refusal_code"] == "JOURNAL_FENCED" and not row["ordered_writes"]
        row["witness_state"][1][0] += 1

    def admit(row: J) -> None:
        assert row["verdict"] == "REFUSE"
        row.update(verdict="ADMIT", exact_refusal_code="")

    def pair(row: J) -> None:
        a, b = row["ordered_writes"]
        assert (a[5:7], b[5:7]) == ([108, 105], [109, 104])
        a[6] = b[6]

    def original_bucket(row: J) -> None:
        original = row["post_state"]["store"]["src"][0]
        assert original[0] == "reservation" and original[3][0][1] == "blk:110"
        original[3][0][1] = "blk:112"

    def counter(row: J) -> None:
        publisher, = row["post_state"]["value"][2]
        assert publisher[1:4] == [2, 0, 2]
        publisher[3] = 0

    def wrong_code(row: J) -> None:
        assert row["exact_refusal_code"] == "CHAIN_FRAME_INVALID" and not row["ordered_writes"]
        assert row["pre_state"] == row["post_state"]["store"] and row["witness_state"][0] == row["witness_state"][1]
        row["exact_refusal_code"] = "SEAL_UNAVAILABLE"

    def second_effect(row: J) -> None:
        assert row["verdict"] == "UNCERTAIN" and row["effect_count"] == 0
        row["effect_count"] = 1

    return {
        "ControllerContinuity": [
            ("epoch bump", "B-ml-dsa-65-7b-transfer", 0, "value", bump),
            ("changed horizon", "B-ml-dsa-65-6-horizon-125", 2, "input", horizon),
        ],
        "FencedJournal": [
            ("unfenced advance", "E-cas-fenced", 0, "witness_state", advance),
            ("wrong bucket", "E-window-final-blocks-ADMIT", 6, "post_state", original_bucket),
            ("repeat effect", "E-uncertain-admission", 3, "effect_count", second_effect),
            ("missing WAL", "E-replay-pending", 0, "wal_state", lambda row: row.update(wal_state=[0, 0])),
            ("lost fence bytes", "E-migration-source-crash", 3, "value", lambda row: row["post_state"].update(value=[])),
        ],
        "LogHandover": [
            ("masked veto", "B2-local-veto-gap", 0, "verdict", admit),
            ("crossed B/C", "D2-retain-cross-height", 0, "ordered_writes", pair),
            ("reversed writes", "D2-retain-cross-height", 0, "ordered_writes", lambda row: row["ordered_writes"].reverse()),
            ("reset cumulative count", "B1-batch-2-to-0", 1, "value", counter),
            ("mismatch code only", "C2-upgrade", 1, "exact_refusal_code", wrong_code),
            ("dropped final step", "", 0, "incomplete", None),
        ],
        "GrantAffiliation": [("revived grant", "D-reenrollment-closed", 2, "verdict", admit)],
    }


def main() -> None:
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    args = runner.options(__doc__)
    tests = controls()
    counts = Counter()
    projection = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="seallink-replay-") as tmp:
        jar = runner.prepare(Path(tmp).resolve(), args.tla2tools_jar)
        # Histories never share journals. Audit the concrete corpus concurrently
        # with the indexed projections, starting the two largest histories first.
        cases = sorted(suite(16)["by_id"], key=lambda cid: not cid.startswith("A4-96-"))
        with ProcessPoolExecutor(max_workers=max(1, min(3, (os.cpu_count() or 1)-1))) as pool:
            audited = pool.map(audit_case, cases)
            for name, collect in (("ControllerContinuity", controller_traces), ("FencedJournal", fenced_traces),
                                  ("LogHandover", log_traces), ("GrantAffiliation", grant_traces)):
                r = Replay(name)
                collect(r)
                r.verify(jar, tests[name])
                projection.update(core.encoded(r.observed))
                counts.update(traces=sum(x["first"] for x in r.schedule), calls=len(r.schedule), rejects=len(tests[name]))
                suite.cache_clear()
            refusal_inventory(list(audited))
    assert counts["traces"] >= 23 and counts["calls"] >= 105 and counts["rejects"] >= 6
    print(f"PASS {counts['traces']} traces, {counts['calls']} calls, {counts['rejects']} negative controls rejected, "
          f"SHA-256 {projection.hexdigest()}")


if __name__ == "__main__":
    main()
