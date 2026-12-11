#!/usr/bin/env python3
"""C-21 — Persisted log-head schemas disagree with the prose.  CLASS II (LOW).

Prose (SPEC-05:196) makes `checkpoint_id`, `checkpoints_peaks`, `cumulative_entries_count`
mandatory on every persisted log-head and SPEC-05:180 fixes `next_log_vout` to const 1; but
  - runner-contract.schema.json#/$defs/LogHeadSeed requires none of checkpoint_id,
    checkpoints_peaks, cumulative_entries_count, terminal, issuer_*, denials_root,
    checkpoints_root, log_id, and allows confirmed_height = 0;
  - invocation.schema.json JournalEntry log-head allows next_log_outpoint.vout in {0, 1}.
Published conformance vectors rely on this (seeds omitting checkpoint_id / log_id / issuer_name /
terminal / cumulative_entries_count), and the reference silently defaults the gaps (e.g. missing
`terminal` -> False at tools/seallink_verifier.py:13145): the same jump that ADMITs with a full
seed also ADMITs with a seed stripped of the prose-mandatory fields, while a prose-literal
implementation must refuse the malformed seed -> conformance outcomes diverge.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, h32, run, sl  # noqa: E402
import build_draft22_suite as bd22  # noqa: E402

R = H.Result("C-21")
REPO = H.REPO
rc = json.load(open(os.path.join(REPO, "schemas", "runner-contract.schema.json")))
inv = json.load(open(os.path.join(REPO, "schemas", "invocation.schema.json")))
seed_req = set(rc["$defs"]["LogHeadSeed"]["required"])
PROSE_MANDATORY = {"checkpoint_id", "checkpoints_peaks", "cumulative_entries_count", "terminal"}
R.check("LogHeadSeed leaves prose-mandatory fields optional", sorted(PROSE_MANDATORY - seed_req), sorted(PROSE_MANDATORY))
lh_body = next(o["properties"]["body"] for o in inv["$defs"]["JournalEntry"]["oneOf"]
               if isinstance(o, dict) and "max_seq" in o.get("properties", {}).get("body", {}).get("properties", {}))
R.check("JournalEntry log-head next_log_outpoint.vout allows 0 (prose: const 1)", lh_body["properties"]["next_log_outpoint"]["properties"]["vout"].get("minimum"), 0)

relying = set()
for cid, (_s, c) in H._index().items():
    inp = c.get("inputs")
    j = inp.get("journal") if isinstance(inp, dict) else None
    if isinstance(j, dict) and isinstance(j.get("log_heads"), dict):
        for lh in j["log_heads"].values():
            if isinstance(lh, dict) and (PROSE_MANDATORY | {"log_id", "issuer_name"}) - set(lh):
                relying.add(cid)
R.check("published vectors seed log heads that omit prose-mandatory fields", len(relying) > 0, True)
R.note(f"{len(relying)} vectors, e.g. {sorted(relying)[:3]}")

log4 = bd22._mk_4cp_log("c21poc", "notary", None)
full = copy.deepcopy(log4["lh_cp2"])
TOLERATED = {"terminal", "cumulative_entries_count", "checkpoint_id", "checkpoints_peaks", "denials_root"}
stripped = {k: v for k, v in full.items() if k not in TOLERATED}


def jseed(seed: dict, tag: str) -> dict:
    return {"chain_scope": ["main", GEN], "journal_id": h32(f"c21-{tag}"), "log_heads": {log4["log_id"]: seed}}


def jump(seed: dict, tag: str):
    return run("log_checkpoint", {"chain": copy.deepcopy(log4["chain"]), "checkpoint": log4["cps"][3], "checkpoint_txid": log4["cp_txs"][3],
                                  "head_consistency_proof": log4["cons_2_to_4"], "head_inclusion_proof": log4["inc_2_in_4"], "journal": jseed(seed, tag)})


R.check("reference: jump 2->4 from a FULL seed admits", jump(full, "full"), ("ADMIT", None))
R.check("reference silently admits the same jump from a seed missing terminal/cumulative/checkpoint_id/peaks/denials_root", jump(stripped, "stripped"), ("ADMIT", None))
R.check("...but refuses (different codes) when log_id / checkpoints_root are missing",
        (jump({k: v for k, v in full.items() if k != "log_id"}, "nolid")[1], jump({k: v for k, v in full.items() if k != "checkpoints_root"}, "nocr")[1]),
        ("CHAIN_FRAME_INVALID", "JOURNAL_LOST"))
# concrete consequence: SPEC-05 Mode-4d stateful count check silently skipped
p3 = copy.deepcopy(log4["cps"][2]["payload"])
p3["cumulative_entries_count"] += 5
cp3b = sl.sign_envelope(p3, [log4["iss_role"]["sk"]])
ch = copy.deepcopy(log4["chain"])
t3 = ch["txs"][log4["cp_txs"][2]]
spk3 = sl.encode_opreturn(0x14, sl.content_addr(cp3b)).hex()
t3["opreturn_hex"] = spk3
for o in t3.get("outputs", {}).values():
    if o.get("script_pubkey_hex", "").startswith("6a"):
        o["script_pubkey_hex"] = spk3


def seq3(seed: dict, tag: str):
    return run("log_checkpoint", {"chain": copy.deepcopy(ch), "checkpoint": cp3b, "checkpoint_txid": log4["cp_txs"][2], "is_head": False, "journal": jseed(seed, tag)})


R.check("CONTROL: full seed + successor with forged cumulative_entries_count -> LOG_COMPROMISED", seq3(full, "c-full"), ("REFUSE", "LOG_COMPROMISED"))
R.check("CLASS II: schema-valid seed without cumulative_entries_count -> same forged successor ADMITTED", seq3({k: v for k, v in full.items() if k != "cumulative_entries_count"}, "c-strip"), ("ADMIT", None))
R.note("spec: SPEC-05:180 (next_log_vout const 1), :196 (mandatory persisted fields); schemas: runner-contract LogHeadSeed, invocation JournalEntry log-head")
R.note("code: tools/seallink_verifier.py:1358-1361 (seed copied verbatim, peaks-only validation), 13145 (ex_head.get('terminal', False))")
R.finish("CLASS II LOW CONFIRMED")
