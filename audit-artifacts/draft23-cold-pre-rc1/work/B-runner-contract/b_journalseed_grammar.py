#!/usr/bin/env python3
"""Task 4 (draft.23): JournalSeed harness-grammar conformance of the vector data against RUNNERS §2.2 prose:
closure keys (canonical colon-delimited forms or bare shorthands disambiguated by cause), ClosureSeed cause/reason,
nonces keys (leaf_grant_id | "auth" | "owner-command"), quota scope / quota_key / bucket_id, sessions slot_binding,
statement_heads scope_key, manifest_heads reg_key. Clean-room: RUNNERS + schemas + vectors.
Writes b_journalseed_grammar.json.
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
H = r"[0-9a-f]{64}"
N = r"(0|[1-9][0-9]*)"
CANON = {
    "grant": re.compile(r"^grant:%s$" % H), "contract": re.compile(r"^contract:%s$" % H),
    "credential": re.compile(r"^credential:%s$" % H), "origin": re.compile(r"^origin:%s$" % H),
    "seal": re.compile(r"^seal:%s:%s$" % (H, N)), "row": re.compile(r"^row:%s:%s$" % (H, N)),
    "guardian_slot": re.compile(r"^guardian_slot:%s:%s:%s$" % (H, H, N)),
    "role": re.compile(r"^role:[A-Z_]+:[^:]+:%s:%s:[a-z_]+:(%s|\*|None|null)$" % (H, N, H)),
    "log_seal": re.compile(r"^log_seal:[A-Z_]+:[^:]+:%s:%s:(%s|\*)$" % (H, N, H)),
    "log": re.compile(r"^log:%s$" % H),
}
SHORT_PAIR = re.compile(r"^%s:%s$" % (H, N))
SHORT_GRANT = re.compile(r"^%s$" % H)


def seeds(cases):
    for c in cases:
        inp = c["inputs"]
        cid = c.get("id") or c.get("code")
        if isinstance(inp.get("journal"), dict):
            yield cid, c, "journal", inp["journal"]
        for k in ("steps", "pre_restart_steps", "post_restart_steps"):
            for i, s in enumerate(inp.get(k) or []):
                if isinstance(s, dict) and isinstance(s.get("journal"), dict):
                    yield cid, c, "%s[%d].journal" % (k, i), s["journal"]


def main():
    rep = collections.defaultdict(list)
    counts = collections.Counter()
    for path in (B.MAT, B.SEC):
        for cid, c, loc, j in seeds(B.load(path)["cases"]):
            counts["seeds"] += 1
            for key, cs in (j.get("closures") or {}).items():
                counts["closure_keys"] += 1
                form = next((k for k, rx in CANON.items() if rx.match(key)), None)
                cause = cs.get("cause"), cs.get("reason")
                if cs.get("cause") and cs.get("reason") and cs["cause"] != cs["reason"]:
                    rep["cause_reason_conflict"].append((cid, key, cause))
                if "reason" in cs and "cause" not in cs:
                    rep["reason_only"].append((cid, key[:40], cs["reason"]))
                if form:
                    counts["closure_canonical_" + form] += 1
                    continue
                eff = cs.get("cause") or cs.get("reason")
                if SHORT_PAIR.match(key):
                    counts["closure_short_pair"] += 1
                    if "subject" not in cs and eff not in ("SEAL_SPENT", "GRANT_ROW_STOPPED"):
                        rep["short_pair_undisambiguated"].append((cid, key[:20] + "...", eff))
                elif SHORT_GRANT.match(key):
                    counts["closure_short_grant"] += 1
                else:
                    rep["closure_key_undocumented_form"].append((cid, key, eff, cs.get("subject_kind") or (cs.get("subject") or {}).get("subject_kind")))
            for key in (j.get("nonces") or {}):
                counts["nonce_keys"] += 1
                if not (re.fullmatch(H, key) or key in ("auth", "owner-command")):
                    rep["nonce_key_undocumented"].append((cid, key))
            for q in j.get("quotas_used") or []:
                counts["quotas_used"] += 1
                rep["quota_key_values"].append((cid, q["scope"].split(":")[0], q["quota_key"], q["bucket_id"]))
            for tok, s in (j.get("sessions") or {}).items():
                counts["sessions"] += 1
                rep["slot_binding_values"].append((cid, s["slot_binding"]))
            for sh in j.get("statement_heads") or []:
                counts["statement_heads"] += 1
                rep["statement_head_scope_keys"].append((cid, sh["statement_kind"], sh["scope_key"][:80]))
    out = {"counts": dict(counts), **{k: v for k, v in rep.items()}}
    with open(os.path.join(HERE, "b_journalseed_grammar.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print("counts:", json.dumps(dict(sorted(counts.items()))))
    for k in ("closure_key_undocumented_form", "short_pair_undisambiguated", "cause_reason_conflict", "reason_only",
              "nonce_key_undocumented"):
        print("%s (%d): %s" % (k, len(rep.get(k, [])), rep.get(k, [])[:8]))
    print("slot_binding values:", sorted({v for _, v in rep.get("slot_binding_values", [])})[:10])
    print("quota_key values:", rep.get("quota_key_values", [])[:6])
    print("statement_head scope_keys:", rep.get("statement_head_scope_keys", [])[:4])


if __name__ == "__main__":
    main()
