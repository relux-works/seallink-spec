"""D2 PoC (RUNNERS.md:269 journal_cas_fence contract): the reference runner silently performs a 'Default legacy two-replica
fencing takeover' (Replica B with write_token=2 appends a recovery entry) whenever `external_witness` and `append_kind` are
both absent; neither RUNNERS.md:269 nor schemas/runner-contract.schema.json documents it. Only
S3 d19-mc1-cas-closure-bad-schema reaches it; its pinned WIRE_MEMBER is unchanged with or without the takeover
(because the reference validates before checking the CAS token -- see poc_s6_sbug030_append_order.py).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402

runners = d2lib.text_line("vectors/RUNNERS.md", 269)
d2lib.assert_text("vectors/RUNNERS.md", 269, "optionally executes `replica_b_advance` (`{new_write_token, append_kind, append_body}`) advancing the shared external witness")
src = open(os.path.join(d2lib.WT, "tools", "build_security_suite.py"), encoding="utf-8").read()
hidden = 'elif "external_witness" not in inp and "append_kind" not in inp and ext is not None:' in src and "Default legacy two-replica fencing takeover" in src
schema_txt = open(os.path.join(d2lib.WT, "schemas", "runner-contract.schema.json"), encoding="utf-8").read()
documented = any(w in runners.lower() for w in ("takeover", "legacy", "write_token=2", "write_token = 2")) or "takeover" in schema_txt.lower()
reach = []
for c in d2lib.shard(3)["cases"]:
    if c["runner"] == "journal_cas_fence":
        i = c["inputs"]
        if "external_witness" not in i and "append_kind" not in i and "replica_b_advance" not in i:
            reach.append(c["id"])
print("hidden takeover in reference runner:", hidden, "| documented:", documented, "| rows reaching it:", reach)
row = d2lib.case(3, "d19-mc1-cas-closure-bad-schema")
blind = copy.deepcopy(row)
jid = blind["inputs"]["journal_id"]
g = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
blind["inputs"]["external_witness"] = {"journal_id": jid, "network": "main", "genesis": g, "pos": 0,
                                       "commitment": sl.journal_commit_init(jid, "main", g), "active_write_token": 1}
print("pinned", d2lib.pinned(row), "| reference (with hidden takeover):", d2lib.run(row), "| blind runner per RUNNERS.md:269 (no takeover):", d2lib.run(blind))
d2lib.verdict(hidden and not documented, "undocumented runner behaviour; no pinned outcome depends on it")
