"""F6/F7 file protocol. Curator, executor and journal have independent writers."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import build_core_authority_v2_suite as core
import seallink_ref as sl
import seallink_verifier as sv
from joint_authority import MODULES, actor_ref, principal, verifier
from joint_common import J, changes, digest, encoded, equal, image, observed, read, require, sha, write

STATE = "curator/seallink-invocations.json"
JOURNAL = "seallink/journal.ndjson"
WITNESS = "seallink/witness.json"
RETAINED = "seallink/retained-envelopes"
BLOCKS = "seallink/chain-blocks.json"
WAL = "seallink/wal.json"
EFFECTS = "executor/effects.json"
SETTLE_AT = core.NOW + 120
OP = sha(b"SealLink joint qualification / local broker / one use")[:32]


def new_bundle(folder: Path, journal, view: J):
    folder.mkdir(mode=0o700)
    state = dict(
        type="curator-seallink-invocation-state/2",
        **core.COMMON,
        journal_id=journal.journal_id,
        operations=[],
        closed_grants=[],
        controller_closures=[],
    )
    write(folder / STATE, encoded(state))
    write(folder / EFFECTS, encoded({"effects": []}))
    write(folder / BLOCKS, encoded(dict(blocks=view["blocks"])))
    publish(folder, journal)


def publish(folder: Path, journal):
    write(folder / JOURNAL, b"".join(sl.jcs_encode(e) + b"\n" for e in journal.entries))
    write(folder / WITNESS, sl.jcs_encode(journal.external_witness))


def retain(folder, env):
    raw = sl.jcs_encode(env)
    write(folder / RETAINED / (sha(raw) + ".json"), raw)


def reopen(folder, modules=("core",)):
    w = read(folder / WITNESS)
    equal((w["network"], w["genesis"]), core.SCOPE, "journal chain scope")
    lines = (folder / JOURNAL).read_bytes().splitlines(keepends=True)
    require(all(line.endswith(b"\n") for line in lines), "journal framing")
    j = sv.FencedJournalV2.replay_persisted_entries(
        w["journal_id"],
        [line[:-1] for line in lines],
        chain_scope=core.SCOPE,
        store_commitment=w["commitment"],
        external_witness=copy.deepcopy(w),
        write_token=w["active_write_token"],
        enabled_modules=modules,
    )
    equal(j.external_witness, w, "reader advanced witness")
    require(lines == [sl.jcs_encode(row) + b"\n" for row in j.entries], "noncanonical journal")
    return j


def snapshot(folder):
    state = read(folder / STATE)
    data = (folder / STATE).read_bytes()
    require(len(data) <= 524288 and data == encoded(state), "Curator state framing")
    for key, order in (("operations", "operation_id"), ("closed_grants", "grant_id")):
        ids = [v[order] for v in state[key]]
        equal(ids, sorted(set(ids)), "Curator state ordering")
    return state


def cut(folder, label):
    target = folder.parent / label
    shutil.copytree(folder, target)
    equal(image(target), image(folder), label + " copy")
    return target


def transition(host, folder, inputs, phase, expected, **edits):
    state = folder / STATE
    before = image(folder)
    query = dict({**inputs, "phase": phase}, **edits)
    answer = host.cli("eval-authority-v2", query, "--state-file", state)
    equal(observed(answer), expected, phase + " decision")
    equal(changes(before, image(folder)), [STATE] if expected["writes"] else [], phase + " file write")
    outputs = answer["outputs"]
    if "state" in outputs:
        equal(outputs["state"], snapshot(folder), phase + " persisted Curator state")
    equal(
        outputs.get("dispatch", False),
        phase == "admit_and_reserve_v2" and expected["writes"] == 1,
        "dispatch outside successful reserve",
    )
    return answer


def invocation_inputs(q, *, operation_id=OP, **proofs):
    env, grant = q["invocation"], q["grant"]["payload"]
    args = dict(
        action="v2_invoke_reconcile",
        enabled_modules=MODULES,
        journal_id=core.JOURNAL_ID,
        operation_id=operation_id,
        invocation=env,
        caller_actor=principal(grant["recipient"]),
        current_ref=actor_ref(grant["recipient"]),
        role="invocation",
        executor_ref=actor_ref(grant["executor"]),
        grant_id=digest(grant),
        now_utc=q["chain"]["now"],
        proof_verified=True,
        locally_authorized=True,
    )
    args.update(proofs)
    return args


def recovered(folder: Path, args: J, modules=("core",)):
    """Derive the authenticated reservation from disk, never from the dispatch reply."""
    journal = reopen(folder, modules)
    iid = digest(args["invocation"]["payload"])
    (hold,) = (
        e["body"] for e in journal.entries if e["kind"] == "reservation" and e["body"]["invocation_id"] == iid
    )
    (operation,) = (o for o in snapshot(folder)["operations"] if o["operation_id"] == args["operation_id"])
    facts = dict(
        journal_id=journal.journal_id,
        operation_id=operation["operation_id"],
        invocation_id=iid,
        invocation_content_addr=hold["invocation_content_addr"],
        grant_id=hold["grant_id"],
        caller_actor=dict(actor_id=hold["caller_actor_id"], controller_epoch=hold["caller_controller_epoch"]),
        executor_ref=dict(
            actor_id=hold["executor_actor_id"],
            controller_epoch=hold["executor_controller_epoch"],
            role_policy_sha256=hold["executor_policy_sha256"],
        ),
    )
    if "affiliation_ref" in args:
        facts["affiliation_ref"] = args["affiliation_ref"]
    for key, value in facts.items():
        if key != "journal_id":
            equal(operation[key], value, "independent reservation " + key)
    equal(facts["invocation_content_addr"], digest(args["invocation"]), "retained invocation identity")
    equal(facts["executor_ref"], args["executor_ref"], "executor at reservation")
    equal(operation["recorded_at_unix"], args["now_utc"], "original broker time")
    effects = read(folder / EFFECTS)["effects"]
    require(len(effects) <= 1, "duplicate effect")
    if effects:
        equal(
            [effects[0][k] for k in ("operation_id", "invocation_id", "effect_seq")],
            [operation["operation_id"], iid, 1],
            "effect binding",
        )
    return dict(facts, authenticated=True, effect_count=len(effects), buckets=hold["debits"])


def settle(folder, receipt, chain, *, modules=("core",), when=SETTLE_AT):
    j = reopen(folder, modules)
    before = image(folder)
    answer = verifier(modules).settle_invocation_v2(
        sl.jcs_encode(receipt), j, now_unix=when, chain=sv.ChainView(chain)
    )
    if answer.journal_writes:
        equal(answer.journal_writes, [j.entries[-1]], "single settlement")
        publish(folder, j)
    equal(
        changes(before, image(folder)), [JOURNAL, WITNESS] if answer.journal_writes else [], "settlement file scope"
    )
    return answer


def credits(hold, receipt: J):
    """A full account and meter identify the debit. Its window is pinned at reservation."""

    def key(line):
        return encoded(
            {k: v for k, v in line.items() if k not in ("reserved", "settled", "released", "amount", "bucket_id")}
        )

    rows = receipt["payload"]["settlements"]
    by_key = {key(r): r for r in rows}
    require(len(by_key) == len(rows) == len(hold["buckets"]), "settlement bijection")
    refunds, applied = [], []
    for debit in hold["buckets"]:
        line = by_key.pop(key(debit))
        equal(line["reserved"], debit["amount"], "reservation quantity")
        equal(int(line["settled"]) + int(line["released"]), int(debit["amount"]), "line conservation")
        applied.append(dict(line, bucket_id=debit["bucket_id"]))
        if int(line["released"]):
            refunds.append(
                dict(core.without(debit, "amount"), grant_id=hold["grant_id"], released=line["released"])
            )
    require(not by_key, "unmatched settlement lines")
    return refunds, applied
