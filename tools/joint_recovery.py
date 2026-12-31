"""F7. Run the independent Go executable from new processes on serialized cut copies."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import build_core_authority_v2_suite as core
import build_product_modules_v2_suite as product
import seallink_ref as sl
import seallink_verifier as sv
from joint_authority import admission, bilateral, blocked, verifier
from joint_broker import REPLAY, complete
from joint_common import (
    Results,
    changes,
    decision,
    digest,
    encoded,
    equal,
    image,
    local,
    observed,
    read,
    require,
    sha,
    upstream,
    write,
)
from joint_exchange import (
    BLOCKS,
    EFFECTS,
    JOURNAL,
    OP,
    RETAINED,
    SETTLE_AT,
    STATE,
    WAL,
    WITNESS,
    credits,
    cut,
    invocation_inputs,
    new_bundle,
    publish,
    recovered,
    reopen,
    retain,
    settle,
    snapshot,
    transition,
)
from joint_host import Host

PENDING = "pending_reconciliation"
HELD = "uncertain_held"
LOST = "JOURNAL_LOST"
FENCED = "JOURNAL_FENCED"
INTEGRITY = "RECOVERY_INTEGRITY_FAILED"
CONFLICT = "INVOKE_REPLAY"
PUBLISH = [STATE, JOURNAL, WITNESS]


class Reader:
    def __init__(self, host: Host, results: Results):
        self.host, self.results = host, results

    def check(
        self,
        name: str,
        folder: Path,
        counts,
        *,
        mode="inspect",
        code="",
        status=None,
        receipt=None,
        apply=False,
        wal=False,
        files=(),
        writes=0,
        retry=False,
        refunds=(),
        loaded=True,
        op=OP,
        when=SETTLE_AT,
        extra=(),
    ):
        expected = decision(
            "REFUSE" if code else "ADMIT",
            code or None,
            writes,
            counters=list(counts),
            status=status,
            wal_completed=wal,
            idempotent_replay=retry,
            allow_resubmit=False,
            quota_buckets_delta=list(refunds),
            closures_preserved=loaded,
        )
        options = ["--bundle", folder, *extra]
        if mode == "reconcile":
            options += ["--operation-id", op, "--now-unix", str(when)]
        if receipt is not None:
            path = self.host.work / ("receipt-" + digest(receipt) + ".json")
            path.write_bytes(sl.jcs_encode(receipt))
            options += ["--receipt", path]
        if apply:
            options.append("--apply")
        before = image(folder)
        answer = self.host.go(mode, *options)
        after = image(folder)
        delta = changes(before, after)
        equal(delta, sorted(files), name + " file delta")
        require(EFFECTS not in delta, name + " rewrote executor effects")
        if loaded:
            witness = read(folder / WITNESS)
            equal(
                [answer["journal_pos"], answer["journal_commitment"]],
                [witness["pos"], witness["commitment"]],
                name + " published witness",
            )
        else:
            equal([answer["journal_pos"], answer["journal_commitment"]], [0, ""], name + " untrusted witness")
        if STATE in delta:
            state = snapshot(folder)
            (row,) = (r for r in state["operations"] if r["operation_id"] == op)
            equal(
                [row[k] for k in ("dispatch_count", "effect_count", "settlement_count")], counts, name + " counters"
            )
            equal(row["recorded_at_unix"], core.NOW, name + " broker time")
        measured = decision(
            answer["verdict"],
            answer.get("refusal_code"),
            answer["new_journal_writes"],
            counters=[answer[k] for k in ("dispatch_count", "effect_count", "settlement_count")],
            status=answer.get("status"),
            **{
                k: answer[k]
                for k in (
                    "wal_completed",
                    "idempotent_replay",
                    "allow_resubmit",
                    "quota_buckets_delta",
                    "closures_preserved",
                )
            },
        )
        self.results.add(
            "F7",
            name,
            dict(C=expected),
            dict(C=measured),
            mode=mode,
            apply=apply,
            operation_id=op if mode == "reconcile" else None,
            selectors=list(extra),
            receipt_sha256=digest(receipt) if receipt else None,
            now_unix=when if mode == "reconcile" else None,
            before=before,
            after=after,
            changed=delta,
            journal_pos=answer["journal_pos"],
            journal_commitment=answer["journal_commitment"],
            result_sha256=digest(answer),
        )
        return answer

    def reconcile(self, name, folder, counts, receipt=None, *, apply=True, **options):
        return self.check(name, folder, counts, mode="reconcile", apply=apply, receipt=receipt, **options)


def _compare(reader, name, left, right):
    a, b = image(left), image(right)
    equal(sorted(a), sorted(b), name + " file set")
    for key in a:
        require((left / key).read_bytes() == (right / key).read_bytes(), name + " different " + key)
    reader.results.add(
        "F7",
        name,
        dict(comparison="byte_equal"),
        dict(comparison="byte_equal" if a == b else "different"),
        python_and_curator=a,
        go=b,
    )


def _losses(reader, q, args, base, l1, l2, ack, uncertain, refusal, approved):
    before = cut(l1, "L1-reference")
    reader.check("L1/inspect", l1, (1, 0, 0), status=PENDING)
    reader.reconcile("L1/no-reply", l1, (1, 0, 0), status=PENDING)
    bad = copy.deepcopy(uncertain)
    raw = bad["sigs"][0]["sig"]
    bad["sigs"][0]["sig"] = ("A" if raw[0] != "A" else "B") + raw[1:]
    reader.reconcile("L1/bad-signature", l1, (1, 0, 0), bad, code="WIRE_SIGNATURE")
    hold = recovered(before, args)
    require(
        all(d["released"] == "0" and d["reserved"] == d["settled"] for d in uncertain["payload"]["settlements"]),
        "uncertain credit",
    )
    reader.reconcile("L1/uncertain", l1, (1, 0, 0), uncertain, writes=1, status=HELD, files=PUBLISH)
    complete(reader.host, before, args, uncertain, q)
    _compare(reader, "L1/held-images", before, l1)
    reader.check("L1/held-restart", l1, (1, 0, 0), status=HELD)
    reader.reconcile("L1/held-retry", l1, (1, 0, 0), uncertain, status=HELD, retry=True)
    refund, _ = credits(hold, refusal)
    reader.reconcile("L1/terminal-refusal", l1, (1, 0, 1), refusal, writes=1, refunds=refund, files=PUBLISH)
    complete(reader.host, before, args, refusal, q)
    _compare(reader, "L1/terminal-images", before, l1)
    reader.reconcile("L1/terminal-retry", l1, (1, 0, 1), refusal, retry=True)
    equal(snapshot(l1)["operations"][0]["state"], "settled_refuse", "accepted executor refusal")
    equal(sorted(reopen(l1).state.charges.values()), [0, 0], "unreleased L1 hold")

    reader.check("L2/inspect", l2, (1, 1, 0), status=PENDING)
    reader.reconcile("L2/no-reply", l2, (1, 1, 0), status=PENDING)
    reader.reconcile("L2/preview", l2, (1, 1, 0), approved, status=PENDING, apply=False)
    reader.reconcile("L2/regression", l2, (1, 1, 0), approved, code="QUOTA_CLOCK_REGRESSION", when=core.NOW - 1)
    refund, _ = credits(hold, approved)
    equal(
        [(r["bucket_id"], r["released"]) for r in refund],
        [("blk:110", "6"), ("sec:1765756800", "5")],
        "original windows and reversed receipt",
    )
    reader.reconcile("L2/settle", l2, (1, 1, 1), approved, writes=1, refunds=refund, files=PUBLISH)
    _compare(reader, "L2/settled-images", base, l2)
    equal(
        sorted((k[-1], v) for k, v in reopen(l2).state.charges.items()),
        [("blk:110", 4), ("sec:1765756800", 3)],
        "L2 residual debit",
    )
    reader.reconcile("L2/retry", l2, (1, 1, 1), approved, retry=True)
    reader.reconcile("L2/conflict", l2, (1, 1, 1), refusal, code=CONFLICT)
    for name, receipt, a, b in (("retry", approved, "", local()), ("conflict", refusal, CONFLICT, blocked(REPLAY))):
        expected = dict(A=upstream(a), B=b)
        original = image(base)
        result = settle(base, receipt, q["chain"])
        reply = transition(
            reader.host, base, args, "settle_invocation_v2", b, reservation=recovered(base, args), receipt=receipt
        )
        if not a:
            equal(reply["outputs"]["released"], "0", "double credit")
        equal(image(base), original, "retry or conflict wrote state")
        reader.results.add(
            "F7",
            "reference/" + name,
            expected,
            dict(A=decision(result.verdict, result.refusal_code, len(result.journal_writes)), B=observed(reply)),
            before=original,
            after=image(base),
            receipt_sha256=digest(receipt),
        )
    reader.check("ack/inspect", ack, (1, 1, 1))
    equal(changes(image(base), image(ack)), [STATE], "acknowledgement loss cut")
    reader.reconcile("ack/repair", ack, (1, 1, 1), approved, retry=True, files=[STATE])
    _compare(reader, "ack/repaired-images", base, ack)
    reader.reconcile("ack/retry", ack, (1, 1, 1), approved, retry=True)


def _tail(folder, entry, *, flushed=False):
    witness = read(folder / WITNESS)
    commitment = core.step_commitment(witness["commitment"], entry)
    write(folder / WAL, encoded(dict(entry=entry, store_commitment=commitment)))
    if flushed:
        write(folder / JOURNAL, (folder / JOURNAL).read_bytes() + encoded(entry) + b"\n")
    return commitment


def _wal(reader, base, l2, receipt):
    entry = reopen(base).entries[-1]
    for flushed in (False, True):
        label = "wal/flushed" if flushed else "wal/staged"
        work = cut(l2, label.replace("/", "-"))
        commitment = _tail(work, entry, flushed=flushed)
        equal(commitment, read(base / WITNESS)["commitment"], "WAL commitment")
        reader.check(label + "/inspect", work, (1, 1, 0), status=PENDING)
        files = [WAL, WITNESS] if flushed else [WAL, WITNESS, JOURNAL]
        reader.check(label + "/complete", work, (1, 1, 1), apply=True, wal=True, files=files)
        reader.check(label + "/restart", work, (1, 1, 1), apply=True)
        reader.reconcile(label + "/ack", work, (1, 1, 1), receipt, retry=True, files=[STATE])
        _compare(reader, label + "/images", base, work)

    # Every rejected tail starts with the same authenticated reservation and external effect.
    for label, code in (
        ("missing-journal", LOST),
        ("missing-witness", LOST),
        ("missing-curator", INTEGRITY),
        ("missing-effects", INTEGRITY),
        ("bad-witness", LOST),
        ("stale-writer", FENCED),
        ("inconsistent-digest", INTEGRITY),
        ("retained-bytes", INTEGRITY),
        ("bad-commitment", LOST),
        ("skipped-position", LOST),
        ("different-flush", LOST),
        ("lost-wal", LOST),
        ("incomplete-broker", INTEGRITY),
    ):
        work = cut(l2, "bad-" + label)
        tail = copy.deepcopy(entry)
        if label == "skipped-position":
            tail["pos"] += 1
        _tail(work, tail, flushed=label in ("different-flush", "lost-wal"))
        flags = ()
        if label.startswith("missing-"):
            (
                work
                / {
                    "missing-curator": STATE,
                    "missing-effects": EFFECTS,
                    "missing-witness": WITNESS,
                    "missing-journal": JOURNAL,
                }[label]
            ).unlink()
        elif label == "bad-witness":
            write(work / WITNESS, encoded(dict(read(work / WITNESS), commitment="0" * 64)))
        elif label == "stale-writer":
            flags = ("--write-token", "2")
        elif label in ("inconsistent-digest", "incomplete-broker"):
            state = snapshot(work)
            if label == "inconsistent-digest":
                state["operations"][0]["invocation_content_addr"] = "1" * 64
            else:
                state["operations"] = []
            write(work / STATE, encoded(state))
        elif label == "retained-bytes":
            write(work / RETAINED / (digest(receipt) + ".json"), b"{}")
        elif label == "bad-commitment":
            write(work / WAL, encoded(dict(read(work / WAL), store_commitment="1" * 64)))
        elif label == "different-flush":
            tail["body"]["recorded_at"] += 1
            write(work / JOURNAL, (l2 / JOURNAL).read_bytes() + encoded(tail) + b"\n")
        elif label == "lost-wal":
            (work / WAL).unlink()
        require(image(work) != image(l2), "absent WAL fault plant")
        reader.check("wal/reject-" + label, work, (0, 0, 0), code=code, apply=True, loaded=False, extra=flags)
        reader.reconcile(
            "reconcile/reject-" + label, work, (0, 0, 0), receipt, code=code, loaded=False, extra=flags
        )
    work = cut(l2, "blocks-missing")
    (work / BLOCKS).unlink()
    reader.reconcile("L2/missing-block-map", work, (1, 1, 0), receipt, code="CHAIN_MISMATCH")


def _recovery(height, header, old=0, **fields):
    return dict(
        fenced_at=core.NOW,
        prev_write_token=old,
        new_write_token=old + 1,
        boundary_height=height,
        boundary_header_time=header,
        block_hash=core.cv.h(f"block{height}"),
        **fields,
    )


def _stage(folder, kind, body, *, token=1):
    w = read(folder / WITNESS)
    if token != w["active_write_token"]:
        write(folder / WITNESS, encoded(dict(w, active_write_token=token)))
    entry = core.record(kind, body, w["pos"] + 1, w["commitment"])
    return _tail(folder, entry)


def waiting(reader, view):
    folder = reader.host.work / "waiting"
    new_bundle(folder, sv.FencedJournalV2(core.JOURNAL_ID, chain_scope=core.SCOPE), view)
    counts = (0, 0, 0)
    # A token above zero with no preceding activity needs an explicit store-loss marker.
    absent = cut(folder, "no-activity")
    _stage(absent, "recovery", _recovery(108, core.NOW, 1), token=2)
    reader.check("recovery/absent-prior", absent, counts, code=LOST, apply=True, loaded=False)
    lost = cut(folder, "prior-loss")
    # LOW-1 is intentionally asymmetric. C accepts the unchanged history with a single loss marker.
    for i in (1, 2):
        body = _recovery(107 + i, core.NOW + 7300 + i, i, **({"prior_store_lost": True} if i == 1 else {}))
        _stage(lost, "recovery", body, token=i + 1)
        reader.check(f"LOW-1/in-place-{i}", lost, counts, apply=True, wal=True, files=[WAL, JOURNAL, WITNESS])
    records = [json.loads(raw)["body"] for raw in (lost / JOURNAL).read_bytes().splitlines()]
    require(
        records[0]["prior_store_lost"] is True and "prior_store_lost" not in records[1], "rewritten loss marker"
    )
    reader.check("LOW-1/preserved", lost, counts)

    for key, kind, body in (
        ("initial", "recovery", _recovery(108, core.NOW)),
        (
            "at-7200",
            "boundary",
            dict(block_height=109, block_hash=core.cv.h("block109"), header_time=core.NOW + 7200),
        ),
        (
            "after-7200",
            "boundary",
            dict(block_height=110, block_hash=core.cv.h("block110"), header_time=core.NOW + 7201),
        ),
    ):
        commitment = _stage(folder, kind, body)
        wait = key != "after-7200"
        code = FENCED if wait else ""
        if wait:
            reader.reconcile("wait/" + key + "-no-publication", folder, counts, code=FENCED)
        reader.check("wait/" + key + "-preview", folder, counts, code=code)
        reader.check(
            "wait/" + key + "-publish",
            folder,
            counts,
            code=code,
            apply=True,
            wal=True,
            files=[JOURNAL, WITNESS, WAL],
        )
        equal(read(folder / WITNESS)["commitment"], commitment, "authenticated boundary publication")
        reader.check("wait/" + key + "-restart", folder, counts, code=code, apply=True)


def _control(v, data, journal):
    return v.verify_session_open_v2(**dict(data, chain=sv.ChainView(data["chain"])), journal_v2=journal)


def revoked(reader, kind, *, seconds=None):
    """Use real product admission for both delegation-pool and rental-session meters."""
    session = kind == "session"
    f = core.Fixture()
    if seconds is not None:
        require(session and seconds > 0, "timed rental fixture")
        kind = f"session-{seconds}s"
        q, limits = product.rental(f, affiliated=True, quotas=[dict(core.QUOTA, window=f"seconds:{seconds}")])
    else:
        q, limits = product.rental(f, affiliated=True) if session else product.delegated(affiliated=True)
    modules = ("core", product.C, product.A) if session else ("core", product.P)
    v = verifier(modules)
    j = sv.FencedJournalV2(core.JOURNAL_ID, chain_scope=core.SCOPE, enabled_modules=modules)
    if session:
        opening = _control(v, product.control(f, q, limits), j)
        equal([opening.verdict, j.pos], ["ADMIT", 1], "session open")
        prior = reader.host.work / ("prior-" + kind)
        prefix = "LOW-1/session-" if seconds is None else kind + "/prior-"
        new_bundle(prior, j, q["chain"])
        _stage(prior, "recovery", _recovery(110, core.NOW + 7201, 1), token=2)
        reader.check(prefix + "activity", prior, (0, 0, 0), apply=True, wal=True, files=[JOURNAL, WITNESS, WAL])
        reader.check(prefix + "restart", prior, (0, 0, 0))
    folder = reader.host.work / kind
    new_bundle(folder, j, q["chain"])
    op = sha(kind.encode())[:32]
    args = invocation_inputs(q, operation_id=op, **bilateral(q))
    for phase in ("prepare", "admit_and_reserve_v2"):
        transition(reader.host, folder, args, phase, local(writes=1))
    reservation = admission(q, j, modules)
    equal([reservation.verdict, len(reservation.journal_writes)], ["ADMIT", 1], kind + " Phase 1")
    publish(folder, j)
    retain(folder, q["invocation"])
    hold = recovered(folder, args, modules)
    equal(
        [d["account"] for d in hold["buckets"]], ["own", "session" if session else "row"], kind + " debit accounts"
    )
    secondary = hold["buckets"][1]
    if session:
        equal(secondary["session_id"], limits["session_id"], "session ID")
        if seconds is not None:
            start = core.NOW // seconds * seconds
            equal(
                [secondary["window"], secondary["bucket_id"], secondary["amount"]],
                [f"seconds:{seconds}", f"sec:{start}", "1"],
                "timed session reservation",
            )
            require(SETTLE_AT >= start + seconds, "session window did not roll over")
    else:
        parent = q["grant"]["payload"]["parent"]
        equal(
            [secondary["parent_grant_id"], secondary["row_ordinal"], secondary["bucket_id"]],
            [parent["grant_id"], parent["row_ordinal"], "sec:1765756800"],
            "row provenance",
        )
    reader.check(
        kind + "/open",
        folder,
        (1, 0, 0),
        status=PENDING,
        mode="check-post-revocation",
        extra=["--action", "new_use", "--grant-id", args["grant_id"]],
    )
    # Advance the ledger and spend either the enrollment or the exact grant.
    revoked_q = copy.deepcopy(q)
    chain = revoked_q["chain"]
    chain["blocks"][core.cv.h("block111")] = 111
    core.matrix.sync_chain_tip(chain, 111, core.cv.h("block111"))
    cause = "members" if session else "child-grant-1"
    spent = core.spend(chain, cause, height=111)
    close = admission(revoked_q, j, modules)
    equal(
        [close.verdict, close.refusal_code, len(close.journal_writes)],
        ["REFUSE", "SEAL_SPENT", 1],
        kind + " closure",
    )
    fact = close.journal_writes[0]["body"]
    equal(
        [fact["grant_id"], fact["reason"], fact["evidence_txid"]],
        [args["grant_id"], "affiliation_revoked" if session else "grant_seal_spent", spent],
        "closure provenance",
    )
    publish(folder, j)
    state = snapshot(folder)
    state["closed_grants"] = [{k: fact[k] for k in ("grant_id", "reason", "effective_height")}]
    write(folder / STATE, encoded(state))
    reader.check(
        kind + "/revoked",
        folder,
        (1, 0, 0),
        code="GRANT_CLOSED",
        mode="check-post-revocation",
        extra=["--action", "new_use", "--grant-id", args["grant_id"]],
    )
    j = reopen(folder, modules)
    sealed = copy.deepcopy(j.external_witness)
    again = admission(q, j, modules)
    equal(
        [again.refusal_code, again.journal_writes, j.external_witness],
        ["GRANT_CLOSED", [], sealed],
        kind + " reopened new use",
    )
    denied = transition(reader.host, folder, args, "prepare", blocked("delegation_revoked"))
    reader.results.add(
        "F7",
        kind + "/reopened",
        dict(A=upstream("GRANT_CLOSED"), B=blocked("delegation_revoked")),
        dict(A=decision(again.verdict, again.refusal_code, len(again.journal_writes)), B=observed(denied)),
        grant_id=args["grant_id"],
        closure=fact,
        hold=hold,
        before=sealed,
        after=j.external_witness,
    )
    if session:
        selectors = [
            "--action",
            "session_close",
            "--grant-id",
            args["grant_id"],
            "--session-id",
            limits["session_id"],
        ]
        reader.check(
            kind + "/no-proof",
            folder,
            (1, 0, 0),
            mode="check-post-revocation",
            code="WIRE_SIGNATURE",
            extra=selectors,
        )
        closing = product.control(f, revoked_q, limits, "close", 2)
        retain(folder, closing["raw_or_env"])
        reader.check(
            kind + "/authorized", folder, (1, 0, 0), mode="check-post-revocation", status=PENDING, extra=selectors
        )
        reader.check(
            kind + "/wrong-selector",
            folder,
            (1, 0, 0),
            mode="check-post-revocation",
            code="SESSION_INVALID",
            extra=selectors[:-1] + ["2" * 64],
        )
        before = image(folder)
        signed = _control(v, closing, j)
        equal([signed.verdict, j.entries[-1]["body"]["status"]], ["ADMIT", "closed"], "actual close")
        publish(folder, j)
        allowed = transition(reader.host, folder, args, "session_close", local(), session_authenticated=True)
        require(allowed["outputs"]["close_authorized"] is True, "Curator close")
        reader.results.add(
            "F7",
            kind + "/signed-close",
            dict(A=upstream(writes=1), B=local()),
            dict(A=decision(signed.verdict, signed.refusal_code, len(signed.journal_writes)), B=observed(allowed)),
            before=before,
            after=image(folder),
            close_sha256=digest(closing["raw_or_env"]),
        )
        reader.check(
            kind + "/closed", folder, (1, 0, 0), mode="check-post-revocation", status=PENDING, extra=selectors
        )
    # The refusal releases both original debits. Only the row and timed rental cross a window.
    lines = [
        dict(core.without(d, "amount", "bucket_id"), reserved=d["amount"], settled="0", released=d["amount"])
        for d in reversed(hold["buckets"])
    ]
    receipt = f.receipt(q["invocation"], settlements=lines, verdict="REFUSE", refusal_code="ACTION_UNSUPPORTED")
    retain(folder, receipt)
    expected, _ = credits(hold, receipt)
    ref = cut(folder, kind + "-ref")
    complete(reader.host, ref, args, receipt, q, modules=modules)
    invalid = cut(folder, kind + "-invalid-wal")
    _tail(invalid, reopen(ref, modules).entries[-1])
    write(invalid / WAL, encoded(dict(read(invalid / WAL), store_commitment="0" * 64)))
    reader.reconcile(kind + "/invalid-closed-tail", invalid, (0, 0, 0), receipt, op=op, code=LOST, loaded=False)
    reader.reconcile(
        kind + "/post-close", folder, (1, 0, 1), receipt, op=op, files=PUBLISH, writes=1, refunds=expected
    )
    _compare(reader, kind + "/post-close-images", ref, folder)
    reader.reconcile(kind + "/retry", folder, (1, 0, 1), receipt, op=op, retry=True)
    equal(snapshot(folder)["closed_grants"], state["closed_grants"], "erased closure")
    equal(sorted(reopen(folder, modules).state.charges.values()), [0, 0], "residual hold after refusal")


def run(host, results, exchange):
    reader = Reader(host, results)
    q, _, base, _, l2, _, _, _, receipt = exchange
    executor_rotation(reader, l2, q, exchange[1], receipt)
    _wal(reader, base, l2, receipt)
    _losses(reader, *exchange)
    waiting(reader, q["chain"])
    revoked(reader, "row")
    revoked(reader, "session")
    revoked(reader, "session", seconds=60)


def executor_rotation(reader, folder, q, args, approved):
    """Even a valid signature by a newly configured executor cannot settle an old reservation."""
    prior = recovered(folder, args)
    control = cut(folder, "executor-change")
    f = core.Fixture()
    replacement = f.receipt(
        q["invocation"],
        settlements=approved["payload"]["settlements"],
        result_sha256=approved["payload"]["result_sha256"],
    )
    ok, _ = verifier().verify_wire_v2(sl.jcs_encode(replacement), expected_type="seallink-receipt/2")
    require(
        ok and digest(replacement["policy"]) != prior["executor_ref"]["role_policy_sha256"],
        "valid alternate executor control",
    )
    reader.reconcile("L2/replacement-executor", control, (1, 1, 0), replacement, code="GRANT_EXECUTOR_MISMATCH")
    expected = dict(A=upstream("GRANT_EXECUTOR_MISMATCH"), B=blocked("receipt_executor_mismatch"))
    moved = dict(args["executor_ref"], role_policy_sha256=digest(replacement["policy"]))
    # The host cannot substitute the new policy when presenting an authenticated old hold.
    changed = transition(
        reader.host,
        control,
        args,
        "recover",
        blocked("f7_recovery_incomplete"),
        executor_ref=moved,
        reservation=prior,
    )
    transition(reader.host, control, args, "recover", local(writes=1), reservation=prior)
    before = image(control)
    rejection = settle(control, replacement, q["chain"])
    reply = transition(
        reader.host, control, args, "settle_invocation_v2", expected["B"], reservation=prior, receipt=replacement
    )
    equal(image(control), before, "replacement executor wrote a settlement")
    reader.results.add(
        "F6",
        "reserved-executor",
        expected,
        dict(
            A=decision(rejection.verdict, rejection.refusal_code, len(rejection.journal_writes)), B=observed(reply)
        ),
        before=before,
        after=image(control),
        reserved=args["executor_ref"],
        rotated=moved,
        recover_refusal=observed(changed),
        alternate_content_addr=digest(replacement),
    )
