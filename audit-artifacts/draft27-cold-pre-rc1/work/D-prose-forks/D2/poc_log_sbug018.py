"""D2 PoC SBUG-018: `:mrh=<min_log_root_height>` suffix on log_seal closure seed keys.

Anchors: vectors/RUNNERS.md:102 (JournalSeed.closures grammar "log_seal:<cause>:<name>:<txid>:<vout>:<log_id_or_*>"
+ optional ":mrh=<min_log_root_height>"), SPEC-05:117 item (a) and SPEC-05:118 (index tuple
(cause, "log_seal", name, registration, log_id or "*", min_log_root_height?)), schemas/invocation.schema.json
ClosureSubject(log_seal).min_log_root_height.
Checks (independent re-implementation of the RUNNERS grammar, compared with the reference key derivation):
  (1) every seeded log_seal closure in the 3 security shards is keyed exactly per the RUNNERS grammar;
  (2) the closure written live by the reference for a post-custody-break 0x0b(log_seal) (S2 row
      d23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse + fresh journal) carries
      min_log_root_height and is keyed with the :mrh= suffix per the grammar;
  (3) two-condition: a broad pre-break closure (no mrh) and a narrow post-break closure (mrh) on the same
      (name, registration, log_id) coexist as two distinct keys; tightening one never drops/overwrites the other.
RESULT: CONFIRMED iff any check fails (prose/code divergence); REFUTED (= verified clean) otherwise.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

d2lib.assert_text("vectors/RUNNERS.md", 102, '`"log_seal:<cause>:<name>:<txid>:<vout>:<log_id_or_*>"` [with optional `":mrh=<min_log_root_height>"` suffix when `min_log_root_height` is present, `D27-FIX-06` / `SBUG-018`]')
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 118, 'with optional suffix `":mrh=<min_log_root_height>"` when `min_log_root_height` is present')
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 117, "indexed by `(cause, \"log_seal\", name, registration, log_id or \"*\", min_log_root_height?)`")


def runners_key(subject: dict, cause: str) -> str:
    """Independent implementation of the RUNNERS.md:102 grammar."""
    reg = subject["registration"]
    k = f"log_seal:{cause}:{subject['name']}:{reg['txid']}:{reg['vout']}:{subject.get('log_id') or '*'}"
    if subject.get("min_log_root_height") is not None:
        k += f":mrh={subject['min_log_root_height']}"
    return k


fails = []
# (1) seeded closures
n_seed = 0
for n in (1, 2, 3):
    for c in d2lib.shard(n)["cases"]:
        stack = [c.get("inputs", {})]
        while stack:
            o = stack.pop()
            if isinstance(o, dict):
                cl = o.get("closures")
                if isinstance(cl, dict):
                    for k, v in cl.items():
                        if isinstance(v, dict) and isinstance(v.get("subject"), dict) and v["subject"].get("subject_kind") == "log_seal":
                            n_seed += 1
                            if k != runners_key(v["subject"], v.get("cause")) or k != sv._closure_subject_key(v["subject"], v.get("cause")):
                                fails.append(("seed", c["id"], k))
                stack.extend(o.values())
            elif isinstance(o, list):
                stack.extend(o)
print(f"(1) seeded log_seal closures checked: {n_seed}, grammar mismatches: {len([f for f in fails if f[0] == 'seed'])}")

# (2) live write via the reference verifier (mirrors execute_security_case's generic verifier construction)
case = copy.deepcopy(d2lib.case(2, "d23-fix07b-post-theft-0x0b-log-seal-exact-hseg-root-freezes-refuse"))
inp = case["inputs"]
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, operator_min_depth=1, enforce_schemas=True,
                     require_jsonschema=True, require_observation_bracket=inp.get("require_observation_bracket", True))
j = sv.FencedJournal.from_dict({"journal_id": "d2" * 32}, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
res = v.verify_log_checkpoint(inp["checkpoint"], inp["checkpoint_txid"], sv.ChainView(inp["chain"]), genesis_seal=inp.get("genesis_seal"),
                              journal=j, require_custody_chain=inp.get("require_custody_chain", True))
ls = [(k, e) for k, e in j.closures.items() if e.get("subject", {}).get("subject_kind") == "log_seal"]
print(f"(2) verdict={res.verdict}/{res.refusal_code}; written log_seal closures: {[k for k, _ in ls]}")
if res.refusal_code != "CRED_ISSUER_CLOSED" or not ls:
    fails.append(("live", "no closure written", res.refusal_code))
for k, e in ls:
    if e["subject"].get("min_log_root_height") is None or k != runners_key(e["subject"], e["cause"]) or ":mrh=" not in k:
        fails.append(("live", k))

# (3) coexistence of broad (no mrh) and narrow (mrh) closures + per-key monotonic tightening
j3 = sv.FencedJournal.from_dict({"journal_id": "d3" * 32}, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
subj = {"name": "id/d2-mrh", "registration": {"txid": "aa" * 32, "vout": 0}, "subject_kind": "log_seal", "log_id": "bb" * 32}
broad = {**subj, "cutoff_height": 749300}
narrow = {**subj, "cutoff_height": 749250, "min_log_root_height": 749200}
for s_ in (broad, narrow, {**narrow, "cutoff_height": 749240}, {**broad, "cutoff_height": 749310}):
    sv._record_closure_checked(j3, s_, "CRED_ISSUER_CLOSED", observed_at=1795220000, observed_height=749400)
keys3 = sorted(k for k in j3.closures)
exp3 = sorted([runners_key(broad, "CRED_ISSUER_CLOSED"), runners_key(narrow, "CRED_ISSUER_CLOSED")])
cut3 = {k: j3.closures[k]["subject"]["cutoff_height"] for k in keys3}
print(f"(3) keys={keys3 == exp3} cutoffs={cut3} entries={len(j3.entries)}")
if keys3 != exp3 or cut3[exp3[0]] != 749300 or cut3[exp3[1]] != 749240:
    fails.append(("coexist", keys3, cut3))

for f in fails:
    print("FAIL:", f)
d2lib.verdict(bool(fails), "closure-key grammar diverges" if fails else "RUNNERS.md:102 / SPEC-05:117-118 grammar == reference keys (seeded + live) and broad/narrow scopes coexist")
