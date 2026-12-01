#!/usr/bin/env python3
"""B1 (quota-key injectivity) and H2 (cumulative 0x14 cold-walk budget) probes for SealLink draft.17.

Offline and deterministic. Exercises the reference verifier of the checkout given by --repo
through its public phases (admit_and_reserve -> commit_result -> replay_persisted_entries,
verify_session_open -> verify_bearer_session) and observes the journal state it derives.

B1 witness (draft.16 review): two optional one-unit `seallink/count` term quotas on one permitted
`mail/read`, with the legal (resource, unit) pairs ("book|volume", "pages") and ("book", "volume|pages").
"""
from __future__ import annotations

import copy
import inspect
import json
import sys
from typing import Any

from _common import GENESIS_MAIN, Repo, h32, main_for, result

A = ("book|volume", "pages")
B = ("book", "volume|pages")
C = ("book", "illustrations")
SCOPE = ("main", GENESIS_MAIN)


def _qkeys(journal) -> list[list]:
    """Materialized quota counters as sorted JSON-friendly rows [scope, kind, resource, unit, window, bucket, used]."""
    return sorted([[s, *qk, b, u] for (s, qk, b), u in journal.quotas_used.items()])


def _wm(journal) -> list[list]:
    return sorted([[*k, v] for k, v in journal.quota_watermarks.items()])


def _fixture(r: Repo, labels, *, window: str = "term", qmax: str = "1") -> dict:
    """Base fixture with the root grant's capability re-signed to carry `labels` quotas, then re-anchored."""
    rm = r.mod("build_refusal_matrix")
    fx = rm._base_invocation_fixture()
    p = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    p["capabilities"][0]["quotas"] = [
        {"kind": "seallink/count", "max": qmax, "resource": res, "unit": unit, "window": window} for res, unit in labels
    ]
    rm._reanchor_grant(fx, p)  # re-signs grant, re-anchors 0x01 issuance digest, rewrites invocation proof_path
    return fx


def _inv(r: Repo, fx: dict, nonce_label: str, message_id: str) -> dict:
    p = copy.deepcopy(fx["invocation"]["payload"])
    p["nonce"] = h32(nonce_label)
    p["arguments"] = {**p["arguments"], "message_id": message_id}
    return r.sl.sign_envelope(p, [fx["_keys"]["agent_req"]["sk"]])


def _receipt(r: Repo, fx: dict, p1, labels, *, window: str = "term", settled: str = "1") -> dict:
    sl = r.sl
    rel = str(1 - int(settled))
    return sl.sign_envelope(
        {
            "action": "mail/read",
            "executor_name": fx["executor_cfg"]["name"],
            "genesis": GENESIS_MAIN,
            "grant_id": p1.details["grant_id"],
            "invocation_id": p1.details["invocation_id"],
            "network": "main",
            "outcome": "executed",
            "recorded_at": int(fx["chain"]["now"]),
            "result_sha256": h32("b1-result"),
            "settlements": [
                {"account": "own", "kind": "seallink/count", "released": rel, "reserved": "1", "resource": res,
                 "settled": settled, "unit": unit, "window": window}
                for res, unit in labels
            ],
            "tip_hash": fx["chain"]["tip_hash"],
            "tip_height": fx["chain"]["tip_height"],
            "type": "seallink-receipt/1",
        },
        [fx["_keys"]["host_rcpt"]["sk"]],
    )


def _wire_ok(r: Repo, v, env: dict) -> bool:
    ok, _ = v.verify_wire_bytes(r.sl.jcs_encode(env))
    return bool(ok)


def _admit(r: Repo, labels, *, window: str = "term") -> dict:
    sv = r.sv
    fx = _fixture(r, labels, window=window)
    v = sv.Tier1Verifier()
    j = sv.FencedJournal(h32("b1-admit-j"), chain_scope=SCOPE)
    z = v.admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j, fx["executor_cfg"],
                            actual_message_meta=fx.get("actual_message_meta"))
    lines = [] if z.verdict != "ADMIT" else j.entries[-1]["body"]["reservations"]
    return {
        **result(z),
        "labels": [list(x) for x in labels],
        "grant_and_invocation_wire_valid": _wire_ok(r, v, fx["bundle"]["grants"][0]) and _wire_ok(r, v, fx["invocation"]),
        "journal_entries": len(j.entries),
        "reservation_lines": [[ln["account"], ln["quota_kind"], ln["resource"], ln["unit"], ln["window"], ln["bucket_id"], ln["amount"]] for ln in lines],
        "quotas_used": _qkeys(j),
    }


def b1_admission(r: Repo) -> dict:
    """Each quota alone, the two 'colliding-looking' quotas together, and an ordinary two-quota control."""
    out = {k: _admit(r, q) for k, q in [("a", [A]), ("b", [B]), ("ab", [A, B]), ("ac", [A, C])]}
    ab = out["ab"]
    out["ab_two_distinct_reservation_lines"] = len({tuple(x[1:5]) for x in ab["reservation_lines"]}) == 2
    out["ab_two_distinct_counters"] = len({tuple(x[1:5]) for x in ab["quotas_used"]}) == 2
    return out


def _lifecycle(r: Repo, labels, *, window: str = "term", tag: str = "b1") -> dict:
    """admit -> signed receipt -> commit_result -> replay -> second invocation (exhaustion); all on one journal."""
    sv = r.sv
    fx = _fixture(r, labels, window=window)
    v = sv.Tier1Verifier()
    ext: dict[str, Any] = {}
    jid = h32(f"{tag}-lifecycle-j")
    j = sv.FencedJournal(jid, chain_scope=SCOPE, external_witness=ext, write_token=1)
    ch = sv.ChainView(fx["chain"])
    p1 = v.admit_and_reserve(fx["invocation"], fx["bundle"], ch, j, fx["executor_cfg"], actual_message_meta=fx.get("actual_message_meta"))
    out: dict[str, Any] = {"admit": result(p1), "after_admit": _qkeys(j)}
    rc = _receipt(r, fx, p1, labels, window=window)
    p2 = v.commit_result(rc, j, fx["executor_cfg"], invocation_id=p1.details["invocation_id"], grant_id=p1.details["grant_id"])
    out["settle"] = result(p2)
    set_entry = j.entries[-1]
    out["settlement_kind"] = set_entry["kind"]
    out["settlement_lines"] = [
        [ln["account"], ln["quota_kind"], ln["resource"], ln["unit"], ln["window"], ln["bucket_id"], ln["settled"], ln["released"]]
        for ln in set_entry["body"].get("settlements", [])
    ]
    out["after_settle"] = _qkeys(j)
    out["watermarks_after_settle"] = _wm(j)

    # Restart: persisted entries (JSON round trip) + receipt store + external CAS witness.
    persisted = json.loads(json.dumps(j.entries))
    store = json.loads(json.dumps(j.receipt_store))
    rj = sv.FencedJournal.replay_persisted_entries(jid, persisted, receipt_store=store, external_witness=ext, write_token=1)
    out["replay"] = {
        "chain_scope": list(rj.chain_scope) if rj.chain_scope else None,
        "continuity": rj.check_continuity(),
        "pos": rj.pos,
        "commitment_equal": rj.commitment == j.commitment,
        "quotas_used_equal": rj.quotas_used == j.quotas_used,
        "watermarks_equal": rj.quota_watermarks == j.quota_watermarks,
        "quotas_used": _qkeys(rj),
    }

    # Exhaustion on the replayed journal: a fresh nonce for the same permitted read.
    inv2 = _inv(r, fx, f"{tag}-second-nonce", "msg-2")
    n0 = len(rj.entries)
    z2 = v.admit_and_reserve(inv2, fx["bundle"], ch, rj, fx["executor_cfg"], actual_message_meta=fx.get("actual_message_meta"))
    out["second_invocation"] = {**result(z2), "writes": len(rj.entries) - n0}
    return out


def b1_lifecycle(r: Repo) -> dict:
    out = {"ab_term": _lifecycle(r, [A, B], tag="b1-ab")}
    ab = out["ab_term"]
    out["ab_term_two_distinct_settled_counters"] = len({tuple(x[1:5]) for x in ab["after_settle"]}) == 2 and all(
        x[-1] == 1 for x in ab["after_settle"]
    )
    return out


def b1_partial_exhaustion(r: Repo) -> dict:
    """Controls on ONE grant carrying both witness quotas with unequal maxima.

    A1_B2 / A2_B1: the second read must refuse QUOTA_EXCEEDED with zero writes (the exhausted quota is the
    one with max 1). A2_B2: the second read must ADMIT; a merged (non-injective) counter would already hold 2
    after the first read and would refuse it.
    """
    sv, sl, rm = r.sv, r.sl, r.mod("build_refusal_matrix")
    fx = rm._base_invocation_fixture()
    p = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    p["capabilities"][0]["quotas"] = [
        {"kind": "seallink/count", "max": "1", "resource": A[0], "unit": A[1], "window": "term"},
        {"kind": "seallink/count", "max": "2", "resource": B[0], "unit": B[1], "window": "term"},
    ]
    rm._reanchor_grant(fx, p)
    v = sv.Tier1Verifier()
    j = sv.FencedJournal(h32("b1-partial-j"), chain_scope=SCOPE)
    ch = sv.ChainView(fx["chain"])
    z1 = v.admit_and_reserve(fx["invocation"], fx["bundle"], ch, j, fx["executor_cfg"], actual_message_meta=fx.get("actual_message_meta"))
    after1 = _qkeys(j)
    n1 = len(j.entries)
    z2 = v.admit_and_reserve(_inv(r, fx, "b1-partial-2", "msg-2"), fx["bundle"], ch, j, fx["executor_cfg"], actual_message_meta=fx.get("actual_message_meta"))
    # Swap maxima: A=2, B=1 -> the refusal must now be attributed to B.
    fx2 = rm._base_invocation_fixture()
    p2 = copy.deepcopy(fx2["bundle"]["grants"][0]["payload"])
    p2["capabilities"][0]["quotas"] = [
        {"kind": "seallink/count", "max": "2", "resource": A[0], "unit": A[1], "window": "term"},
        {"kind": "seallink/count", "max": "1", "resource": B[0], "unit": B[1], "window": "term"},
    ]
    rm._reanchor_grant(fx2, p2)
    j2 = sv.FencedJournal(h32("b1-partial-j2"), chain_scope=SCOPE)
    ch2 = sv.ChainView(fx2["chain"])
    y1 = v.admit_and_reserve(fx2["invocation"], fx2["bundle"], ch2, j2, fx2["executor_cfg"], actual_message_meta=fx2.get("actual_message_meta"))
    m1 = len(j2.entries)
    y2 = v.admit_and_reserve(_inv(r, fx2, "b1-partial-2b", "msg-2"), fx2["bundle"], ch2, j2, fx2["executor_cfg"], actual_message_meta=fx2.get("actual_message_meta"))
    # Third control: max A=2, B=2 -> second read admits (no merged counter would reach 2 before both are spent twice).
    fx3 = rm._base_invocation_fixture()
    p3 = copy.deepcopy(fx3["bundle"]["grants"][0]["payload"])
    p3["capabilities"][0]["quotas"] = [
        {"kind": "seallink/count", "max": "2", "resource": A[0], "unit": A[1], "window": "term"},
        {"kind": "seallink/count", "max": "2", "resource": B[0], "unit": B[1], "window": "term"},
    ]
    rm._reanchor_grant(fx3, p3)
    j3 = sv.FencedJournal(h32("b1-partial-j3"), chain_scope=SCOPE)
    ch3 = sv.ChainView(fx3["chain"])
    x1 = v.admit_and_reserve(fx3["invocation"], fx3["bundle"], ch3, j3, fx3["executor_cfg"], actual_message_meta=fx3.get("actual_message_meta"))
    x2 = v.admit_and_reserve(_inv(r, fx3, "b1-partial-2c", "msg-2"), fx3["bundle"], ch3, j3, fx3["executor_cfg"], actual_message_meta=fx3.get("actual_message_meta"))
    return {
        "A1_B2": {"first": result(z1), "after_first": after1, "second": result(z2), "second_writes": len(j.entries) - n1},
        "A2_B1": {"first": result(y1), "second": result(y2), "second_writes": len(j2.entries) - m1},
        "A2_B2": {"first": result(x1), "second": result(x2), "after_second": _qkeys(j3)},
    }



def _bearer(r: Repo, grant_labels, session_labels, *, window: str = "term", tag: str = "b1-bearer") -> dict:
    """Open a bearer session on a grant carrying `grant_labels`, with session quotas `session_labels`; use it twice; replay."""
    sv, sl = r.sv, r.sl
    fx = _fixture(r, grant_labels, window=window)
    g = fx["bundle"]["grants"][0]
    gid = sl.object_id(g["payload"])
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    now0 = fx["chain"]["now"]
    so = sl.sign_envelope({
        "executor": fx["invocation"]["payload"]["executor"], "exp": now0 + 600, "genesis": GENESIS_MAIN, "iat": now0,
        "network": "main", "nonce": h32(f"{tag}-so"), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
        "quotas": [{"kind": "seallink/count", "max": "1", "resource": res, "unit": unit, "window": window} for res, unit in session_labels],
        "slot_binding": f"slot:{tag}", "type": "seallink-session-open/1",
    }, [fx["_keys"]["agent_req"]["sk"]])
    v = sv.Tier1Verifier(enabled_modules=["core", "bearer-sessions"])
    ext: dict[str, Any] = {}
    jid = h32(f"{tag}-j")
    j = sv.FencedJournal(jid, chain_scope=SCOPE, external_witness=ext, write_token=1)
    ch = sv.ChainView(fx["chain"])
    tok = h32(f"{tag}-token")
    o = v.verify_session_open(so, fx["bundle"], ch, j, fx["executor_cfg"], bearer_token=tok)

    def use(jj, msg):
        n0 = len(jj.entries)
        z = v.verify_bearer_session(
            tok, f"slot:{tag}", ch, jj, grant_env=g, presented_manifests=fx["bundle"]["manifests"],
            action="mail/read", target="mailbox:id/alice:work",
            arguments={"folder": "Invoices", "message_id": msg}, actual_message_meta={"folder": "Invoices"},
            executor_cfg=fx["executor_cfg"],
        )
        debits = jj.entries[-1]["body"].get("debits", []) if len(jj.entries) > n0 else []
        return {**result(z), "writes": len(jj.entries) - n0,
                "debits": [[d["account"], d["quota_kind"], d["resource"], d["unit"], d["window"], d["bucket_id"], d["amount"]] for d in debits]}

    u1 = use(j, "m1")
    after1 = _qkeys(j)
    wm1 = _wm(j)
    rj = sv.FencedJournal.replay_persisted_entries(jid, json.loads(json.dumps(j.entries)), external_witness=ext, write_token=1)
    u2 = use(rj, "m2")
    counters = {tuple(x[:5]) for x in after1}
    return {
        "open": result(o),
        "use1": u1,
        "counters_after_use1": after1,
        "watermarks_after_use1": wm1,
        "distinct_counter_accounts": len(counters),
        "replay": {"continuity": rj.check_continuity(), "quotas_equal": rj.quotas_used == j.quotas_used,
                   "watermarks_equal": rj.quota_watermarks == j.quota_watermarks,
                   "chain_scope": list(rj.chain_scope) if rj.chain_scope else None},
        "use2_after_replay": u2,
    }


def b1_bearer(r: Repo) -> dict:
    out = {
        "session_ab_grant_ab": _bearer(r, [A, B], [A, B], tag="b1-bear-ab"),
        "session_a_grant_ab": _bearer(r, [A, B], [A], tag="b1-bear-a"),
    }
    ab = out["session_ab_grant_ab"]
    out["session_ab_expect_4_counters"] = ab["distinct_counter_accounts"] == 4
    return out


def b1_seconds_window(r: Repo) -> dict:
    """Same witness with window seconds:3600 (exercises quota_watermarks through admission/settlement/replay/bearer)."""
    w = "seconds:3600"
    lc = _lifecycle(r, [A, B], window=w, tag="b1-sec")
    br = _bearer(r, [A, B], [A, B], window=w, tag="b1-bear-sec")
    return {
        "lifecycle": lc,
        "lifecycle_two_watermarks": len(lc["watermarks_after_settle"]) == 2,
        "bearer": br,
        "bearer_two_watermarks": len(br["watermarks_after_use1"]) == 2,
    }


def b1_residual_string_qkeys(r: Repo) -> dict:
    """Ambiguous `kind|resource|unit|window` strings that remain in the harness seed / executor-meter interfaces."""
    sv, sl, rm = r.sv, r.sl, r.mod("build_refusal_matrix")
    w = "seconds:3600"
    sa = "|".join(("seallink/count", *A, w))
    sb = "|".join(("seallink/count", *B, w))
    out: dict[str, Any] = {
        "string_form_A": sa,
        "string_form_B": sb,
        "string_forms_identical": sa == sb,
        "normalize_qkey_of_string": list(sv._normalize_qkey(sa)),
        "normalize_qkey_of_list_B": list(sv._normalize_qkey(["seallink/count", *B, w])),
    }

    # (1) JournalSeed.quota_watermarks (JSON object keys => strings only): a watermark meant for quota B.
    def run_only(labels, seed_extra, tag):
        fx = _fixture(r, labels, window=w)
        now = fx["chain"]["now"]
        seed = {"journal_id": h32(tag), "network": "main", "genesis": GENESIS_MAIN, **seed_extra(now, fx)}
        j = sv.FencedJournal.from_dict(seed)
        v = sv.Tier1Verifier()
        z = v.admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j, fx["executor_cfg"],
                                actual_message_meta=fx.get("actual_message_meta"))
        return {**result(z), "seeded_watermarks": _wm(j) if z.verdict != "ADMIT" else None}

    wm_for_b = lambda now, fx: {"quota_watermarks": {sb: now + 60}}
    out["seed_watermark_intended_for_B"] = {
        "grant_with_only_B": run_only([B], wm_for_b, "b1-res-wm-b"),   # intended: QUOTA_CLOCK_REGRESSION
        "grant_with_only_A": run_only([A], wm_for_b, "b1-res-wm-a"),   # intended: ADMIT (no watermark for A)
    }
    # Control with an unambiguous quota (no '|' in resource/unit).
    out["seed_watermark_control_C"] = run_only([C], lambda now, fx: {"quota_watermarks": {"|".join(("seallink/count", *C, w)): now + 60}}, "b1-res-wm-c")

    # (2) JournalSeed.quotas_used[].quota_key string: a spent unit of B on the grant (own scope), term window.
    def run_used(labels, tag):
        fx = _fixture(r, labels, window="term")
        gid = sl.object_id(fx["bundle"]["grants"][0]["payload"])
        seed = {"journal_id": h32(tag), "network": "main", "genesis": GENESIS_MAIN,
                "quotas_used": [{"scope": f"own:{gid}", "quota_key": "|".join(("seallink/count", *B, "term")), "bucket_id": "term", "used": 1}]}
        j = sv.FencedJournal.from_dict(seed)
        v = sv.Tier1Verifier()
        z = v.admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j, fx["executor_cfg"],
                                actual_message_meta=fx.get("actual_message_meta"))
        return {**result(z), "seeded_counter": sorted([[s, *qk, b, u] for (s, qk, b), u in sv.FencedJournal.from_dict(seed).quotas_used.items()])}

    out["seed_quotas_used_B_spent"] = {
        "grant_with_only_B": run_used([B], "b1-res-used-b"),   # intended: QUOTA_EXCEEDED
        "grant_with_only_A": run_used([A], "b1-res-used-a"),   # intended: ADMIT
    }
    # Same seed expressed with the injective list form accepted by _normalize_qkey.
    fx = _fixture(r, [B], window="term")
    gid = sl.object_id(fx["bundle"]["grants"][0]["payload"])
    j = sv.FencedJournal.from_dict({"journal_id": h32("b1-res-used-list"), "network": "main", "genesis": GENESIS_MAIN,
                                    "quotas_used": [{"scope": f"own:{gid}", "quota_key": ["seallink/count", *B, "term"], "bucket_id": "term", "used": 1}]})
    z = sv.Tier1Verifier().admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j, fx["executor_cfg"],
                                             actual_message_meta=fx.get("actual_message_meta"))
    out["seed_quotas_used_B_spent_list_form"] = result(z)

    # (3) commit_result(actual_quota_usage=...) executor-meter keys.
    def settle(labels, aqu, tag):
        fx = _fixture(r, labels)
        v = sv.Tier1Verifier()
        j = sv.FencedJournal(h32(tag), chain_scope=SCOPE)
        p1 = v.admit_and_reserve(fx["invocation"], fx["bundle"], sv.ChainView(fx["chain"]), j, fx["executor_cfg"],
                                 actual_message_meta=fx.get("actual_message_meta"))
        rc = _receipt(r, fx, p1, labels)
        n0 = len(j.entries)
        p2 = v.commit_result(rc, j, fx["executor_cfg"], invocation_id=p1.details["invocation_id"],
                             grant_id=p1.details["grant_id"], actual_quota_usage=aqu)
        return {**result(p2), "writes": len(j.entries) - n0}

    sA = "|".join(("seallink/count", *A, "term"))
    sB = "|".join(("seallink/count", *B, "term"))
    out["actual_quota_usage"] = {
        "ab_tuple_keys": settle([A, B], {("seallink/count", *A, "term"): 1, ("seallink/count", *B, "term"): 1}, "b1-aqu-1"),
        "ab_string_key": settle([A, B], {sA: 1}, "b1-aqu-2"),
        "b_only_string_key": settle([B], {sB: 1}, "b1-aqu-3"),
        "a_only_string_key": settle([A], {sA: 1}, "b1-aqu-4"),
    }
    return out


def b1_journal_seed_abi(r: Repo) -> dict:
    """runner-contract.schema.json#/$defs/JournalSeed vs the journal seeds actually published in the vectors."""
    import jsonschema  # noqa: F401
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    sch = json.loads((r.root / "schemas/runner-contract.schema.json").read_text())
    reg = Registry().with_resource(sch["$id"], Resource.from_contents(sch))
    val = Draft202012Validator({"$ref": sch["$id"] + "#/$defs/JournalSeed"}, registry=reg)
    refs = 0
    for p in sorted((r.root).glob("**/*")):
        if p.is_file() and p.suffix in (".json", ".py", ".md") and "audit-artifacts" not in p.parts and ".git" not in p.parts:
            t = p.read_text(errors="ignore")
            refs += t.count("#/$defs/JournalSeed")
    bad: dict[str, int] = {}
    total = 0
    for c in r.security_cases.values():
        seed = c["inputs"].get("journal")
        if not isinstance(seed, dict):
            continue
        total += 1
        for e in val.iter_errors(seed):
            key = "/".join(str(x) for x in e.path) or e.validator
            bad[key] = bad.get(key, 0) + 1
    return {"schema_refs_to_JournalSeed": refs, "security_case_journal_seeds": total, "violations_by_path": dict(sorted(bad.items()))}




def b1_row_accounts(r: Repo) -> dict:
    """Depth-2 delegation (own + row accounts): the published sibling-row fixture generator, with the two
    witness quotas added beside the required `calls` quota at every quota site (parent cap, pool, row template,
    child). Only the fixture generator text is transformed; the code under test is not touched."""
    import re as _re

    sv = r.sv
    bb = r.mod("build_branch_suite")
    src = inspect.getsource(bb._build_delegation_base)
    pat = r'"max": str\((\w+)\), "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"\}\]'
    new_src, n = _re.subn(pat, r'"max": str(\1), "resource": "station:id/station-a:tools", "unit": "calls", "window": "term"}] + _EXTRA_Q(\1)', src)
    ns = dict(vars(bb))
    ns["_EXTRA_Q"] = lambda m: [
        {"kind": "seallink/count", "max": str(m), "resource": res, "unit": unit, "window": "term"} for res, unit in (A, B)
    ]
    exec(compile(new_src, "<b1_row_accounts>", "exec"), ns)
    db = ns["_build_delegation_base"](pool_calls=10, row_cap_calls=2, c1_max_calls=1, c2_max_calls=2)
    r.mod("build_refusal_matrix").normalize_chain_fixture(db["chain"])  # as the published suite does for every case
    v = sv.Tier1Verifier()
    j = sv.FencedJournal(db["journal"]["journal_id"], chain_scope=SCOPE)
    ch = sv.ChainView(db["chain"])
    steps = [
        ("row1-call1", db["c1_id"], db["c1_itx"], db["c1_env"]),
        ("row2-call1", db["c2_id"], db["c2_itx"], db["c2_env"]),
        ("row1-call2", db["c1_id"], db["c1_itx"], db["c1_env"]),
    ]
    runs = {}
    for label, cid, itx, cenv in steps:
        inv = db["make_inv"](cid, itx, db["keys"]["w1_k"], f"b1-row-{label}")
        n0 = len(j.entries)
        z = v.verify_invocation(inv, {"grants": [db["parent_env"], cenv]}, ch, j, db["executor_cfg"])
        runs[label] = {**result(z), "writes": len(j.entries) - n0}
    rep = sv.FencedJournal.replay_persisted_entries(j.journal_id, copy.deepcopy(j.entries), chain_scope=SCOPE,
                                                    witness_pos=j.pos, witness_commitment=j.commitment)
    rows = _qkeys(j)
    wit = [x for x in rows if (x[2], x[3]) in (A, B)]
    return {
        "quota_sites_transformed": n,
        "runs": runs,
        "witness_counters": wit,
        "distinct_witness_counters": len({tuple(x[:5]) for x in wit}),
        "accounts": sorted({x[0].split(":")[0] for x in wit}),
        "replay_quotas_equal": rep.quotas_used == j.quotas_used,
        "replay_continuity": rep.check_continuity(),
    }


# ---------------------------------------------------------------------------------------------
# H2: cumulative cold-walk budget (max_total_0x14_steps = 16384) across hops of ONE verification
# ---------------------------------------------------------------------------------------------
H2_CASE = "d14-b07-log-handover-2hop-iterative-admit"


def _trace_walks(r: Repo, case: dict) -> tuple[tuple[str, str | None], list[dict]]:
    """Run one security case; record every _verify_0x14_utxo_chain walk and its budget visits (single debit site)."""
    sv = r.sv
    sec = r.mod("build_security_suite")
    fn = sv.Tier1Verifier._verify_0x14_utxo_chain
    src, start = inspect.getsourcelines(fn)
    debit = [start + i for i, ln in enumerate(src) if "budget[0] -= 1" in ln]
    assert len(debit) == 1, debit
    debit_line = debit[0]
    frames: dict[int, dict] = {}
    walks: list[dict] = []
    budget_ids: dict[int, int] = {}

    def tracer(frame, event, arg):
        if frame.f_code is not fn.__code__:
            return None
        if event == "call":
            w = {"seq": frame.f_locals.get("seq"), "passed_budget": frame.f_locals.get("_step_budget") is not None,
                 "visits": 0, "start_budget": None, "end_budget": None, "budget_obj": None, "returned": None}
            walks.append(w)
            frames[id(frame)] = w
        elif event == "line" and frame.f_lineno == debit_line:
            w = frames[id(frame)]
            b = frame.f_locals["budget"]
            if w["visits"] == 0:
                w["start_budget"] = b[0]
                w["budget_obj"] = budget_ids.setdefault(id(b), len(budget_ids))
            w["visits"] += 1
        elif event == "return":
            w = frames.pop(id(frame), None)
            if w is not None:
                b = frame.f_locals.get("budget")
                w["end_budget"] = b[0] if b is not None else None
                w["returned"] = arg
        return tracer

    prior = sys.gettrace()
    sys.settrace(tracer)
    try:
        verdict = sec.execute_security_case({k: v for k, v in case.items() if not k.startswith("expected")})
    finally:
        sys.settrace(prior)
    return verdict, walks


def h2_budget_trace(r: Repo) -> dict:
    case = copy.deepcopy(r.security_cases[H2_CASE])
    (verdict, code), walks = _trace_walks(r, case)
    chained = all(
        walks[k + 1]["start_budget"] == walks[k]["start_budget"] - walks[k]["visits"]
        for k in range(len(walks) - 1)
        if walks[k]["budget_obj"] == walks[k + 1]["budget_obj"]
    )
    return {
        "case": H2_CASE,
        "verdict": verdict,
        "code": code,
        "walks": walks,
        "distinct_budget_objects": len({w["budget_obj"] for w in walks}),
        "total_visits": sum(w["visits"] for w in walks),
        "each_walk_starts_where_previous_ended": chained,
    }


def h2_budget_cutoff(r: Repo) -> dict:
    """Pick limits where every single walk would fit but the cumulative total would not."""
    base = copy.deepcopy(r.security_cases[H2_CASE])
    (_, _), walks = _trace_walks(r, base)
    total = sum(w["visits"] for w in walks)
    largest = max(w["visits"] for w in walks)
    out: dict[str, Any] = {"total_visits_at_default": total, "largest_single_walk": largest, "runs": {}}
    sec = r.mod("build_security_suite")
    for lim in sorted({largest, total - 1, total, total + 1, 16384}):
        c = copy.deepcopy(base)
        c["inputs"]["max_total_0x14_steps"] = lim
        v_c = sec.execute_security_case({k: v for k, v in c.items() if not k.startswith("expected")})
        out["runs"][str(lim)] = {"verdict": v_c[0], "code": v_c[1]}
    out["single_walk_fits_but_total_refused"] = (
        largest <= total - 1 and out["runs"][str(total - 1)]["verdict"] == "REFUSE" and out["runs"][str(total)]["verdict"] == "ADMIT"
    )
    return out


def h2_fresh_meter_callgraph(r: Repo) -> dict:
    """AST call graph of Tier1Verifier: which public entry points reach a 0x14 walk, and through which meter."""
    import ast

    src = (r.root / "tools/seallink_verifier.py").read_text()
    tree = ast.parse(src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Tier1Verifier")
    methods = {n.name: n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    def calls(fn_node):
        out = []
        for n in ast.walk(fn_node):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                    and n.func.value.id in ("self", "Tier1Verifier") and n.func.attr in methods:
                kw = {k.arg: ast.unparse(k.value) for k in n.keywords if k.arg}
                out.append((n.func.attr, n.lineno, kw.get("_step_budget")))
        return out

    graph = {m: calls(n) for m, n in methods.items()}
    WALK = "_verify_0x14_utxo_chain"
    reach_walk: set[str] = {WALK}
    changed = True
    while changed:
        changed = False
        for m, cs in graph.items():
            if m not in reach_walk and any(c[0] in reach_walk for c in cs):
                reach_walk.add(m)
                changed = True
    # call sites into the walk-capable set that do NOT forward an existing meter
    fresh_sites = []
    for m, cs in graph.items():
        for callee, ln, b in cs:
            if callee in reach_walk and callee != m and (b is None or b.startswith("[")):
                fresh_sites.append({"caller": m, "callee": callee, "line": ln, "meter_arg": b})

    def reachable(entry):
        seen, stack = set(), [entry]
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            stack.extend(c[0] for c in graph.get(x, []))
        return seen

    entries = ["admit_and_reserve", "verify_invocation", "verify_session_open", "verify_bearer_session", "commit_result"]
    per_entry = {}
    for e in entries:
        rs = reachable(e)
        per_entry[e] = sorted(
            {f"{s['caller']}->{s['callee']}@{s['line']}({s['meter_arg']})" for s in fresh_sites if s["caller"] in rs}
        )
    return {"walk_capable_methods": sorted(reach_walk), "fresh_or_unforwarded_sites": fresh_sites, "per_entry_point": per_entry}


if __name__ == "__main__":
    main_for({
        "b1_admission": b1_admission,
        "b1_lifecycle": b1_lifecycle,
        "b1_partial_exhaustion": b1_partial_exhaustion,
        "b1_bearer": b1_bearer,
        "b1_seconds_window": b1_seconds_window,
        "b1_residual_string_qkeys": b1_residual_string_qkeys,
        "b1_journal_seed_abi": b1_journal_seed_abi,
        "b1_row_accounts": b1_row_accounts,
        "h2_budget_trace": h2_budget_trace,
        "h2_budget_cutoff": h2_budget_cutoff,
        "h2_fresh_meter_callgraph": h2_fresh_meter_callgraph,
    }, __doc__)
