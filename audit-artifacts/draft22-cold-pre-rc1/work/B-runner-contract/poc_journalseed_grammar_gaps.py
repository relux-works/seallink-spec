#!/usr/bin/env python3
"""PoC B: harness string grammars inside JournalSeed / balance assertions that RUNNERS §2.2 and the closed schema
leave undefined (draft.21 H-1 / E3-03 asked for "closure-key, scope and reg_key grammars"; draft.22 rewrote the
JournalSeed member list but did not define these).

Checks, mechanically over refusal-coverage-matrix.json + security-conformance.json:
 G1 quota account `scope` strings (JournalSeed.quotas_used[].scope, sibling_rows_replay BalanceAssertion.scope):
    schema = bare `minLength: 1` string; RUNNERS shows `{scope, quota_key, bucket_id, used}` without a grammar;
    vectors use "own:<grant_id>", "row:<grant_id>:<row_ordinal>", "session:<session_id>".
 G2 ManifestHeadSeed.reg_key: schema `minLength: 1` (StatementHeadSeed.reg_key has pattern ^[0-9a-f]{64}:[0-9]+$);
    vectors use "<txid>:<vout>"; no grammar in RUNNERS.
 G3 closures: RUNNERS documents the canonical key as "<subject_kind>|<id_fields>" (pipe); vectors use ':'-joined keys;
    the shorthands "<txid>:<vout>" and "<grant_id>:<row_ord>" are syntactically identical; "role-..." is elided;
    the canonical key is delegated to an undefined implementation symbol `_closure_subject_key(subject, cause)`;
    ClosureSeed `cause` vs `reason` (anyOf) has no stated difference.
 G4 nonces: RUNNERS `{ "<scope>": Hex64 }` (e.g. `{ "<grant_id>": ... }`) vs SPEC-06 nonce scope enum
    {"invocation","auth","assent","owner-command","session-open"} keyed by (scope, nonce).
 G5 ExecutorCfg.action_profiles ("local SLIP overrides"): schema bare object; no normative shape; vectors use partial
    profiles, inline `args_schema` objects and a `target_regex` member that registry/actions.json entries do not have.
 G6 replay_journal_tamper `session_token_map` (schema: map -> Hex64): RUNNERS only lists the name; key/value meaning and
    the remapping rule the vectors pin (JOURNAL_LOST) are stated nowhere.
CONFIRMED iff outcome-relevant vectors use >= 1 grammar that no normative text defines.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

H = re.compile(r"[0-9a-f]{64}")


def shape(s):
    return H.sub("<H64>", s)


def balance_assertions(o):
    """every BalanceAssertion-shaped object ({scope, qkey, bucket_id, expected}) anywhere in a case's inputs"""
    if isinstance(o, dict):
        if isinstance(o.get("scope"), str) and "qkey" in o and "bucket_id" in o and "expected" in o:
            yield o
        for v in o.values():
            yield from balance_assertions(v)
    elif isinstance(o, list):
        for v in o:
            yield from balance_assertions(v)


def main():
    try:
        L = B.runners_lines()
        rc = B.load(B.RC_SCHEMA)
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
        corpus = sorted(glob.glob("spec/SPEC-0*.md")) + ["vectors/RUNNERS.md"] + sorted(glob.glob("profiles/PROFILE-*-v1.md"))
        text = "\n".join(open(p, encoding="utf-8").read() for p in corpus)
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    d = rc["$defs"]
    print("schema QuotaUsedEntry.scope=%s BalanceAssertion.scope=%s" % (d["QuotaUsedEntry"]["properties"]["scope"],
                                                                        d["BalanceAssertion"]["properties"]["scope"]))
    print("schema ManifestHeadSeed.reg_key=%s StatementHeadSeed.reg_key=%s" % (d["ManifestHeadSeed"]["properties"]["reg_key"],
                                                                               d["StatementHeadSeed"]["properties"]["reg_key"]))
    lq = B.find_line("- `quotas_used`: **array** of `QuotaUsedEntry`", L)
    lm = B.find_line("- `manifest_heads`: **array** of `ManifestHeadSeed`", L)
    lc = B.find_line("- `closures`: map keyed by canonical closure key", L)
    ln = B.find_line("- `nonces`: map", L)
    print("RUNNERS.md:%d %s" % (lq, L[lq - 1].strip()[:140]))
    print("RUNNERS.md:%d %s" % (lm, L[lm - 1].strip()[:170]))
    print("RUNNERS.md:%d %s" % (lc, L[lc - 1].strip()[:330]))
    print("RUNNERS.md:%d %s" % (ln, L[ln - 1].strip()[:140]))
    g1 = collections.Counter()
    g1_cases = collections.defaultdict(set)
    g2 = collections.Counter()
    g2_cases = set()
    g3 = collections.Counter()
    g3_cases = set()
    g4 = []
    for suite, cases in (("security", sec), ("matrix", mat)):
        for c in cases:
            cid = c.get("id") or c.get("code")
            inp = c["inputs"]
            j = inp.get("journal") if isinstance(inp.get("journal"), dict) else {}
            for q in j.get("quotas_used", []):
                g1[("JournalSeed.quotas_used", shape(q["scope"]).split(":")[0] + ":" + ":".join(["…"] * (shape(q["scope"]).count(":"))))] += 1
                g1_cases["quotas_used"].add((cid, c["expected_refusal"]))
            if c["runner"] != "raw_wire":  # raw_wire objects are wire payloads under test, not harness ABI
                for b in balance_assertions(inp):
                    g1[("BalanceAssertion", shape(b["scope"]).split(":")[0] + ":" + ":".join(["…"] * shape(b["scope"]).count(":")))] += 1
                    g1_cases["check_balances"].add((cid, c["expected_refusal"]))
            for m in j.get("manifest_heads", []):
                g2[shape(m["reg_key"])] += 1
                g2_cases.add((cid, c["expected_refusal"]))
            for k, v in (j.get("closures") or {}).items():
                ks = shape(k)
                form = ("pipe-canonical" if "|" in k else "colon '<kind>:…'" if re.match(r"^[a-z_]+:", k) else
                        "bare <H64>" if ks == "<H64>" else "<H64>:<n>" if re.fullmatch(r"<H64>:\d+", ks) else "other '%s'" % ks)
                g3[(form, "subject" in v, "cause" in v, "reason" in v)] += 1
                g3_cases.add((cid, c["expected_refusal"]))
            if "nonces" in j:
                g4.append((cid, {shape(a): shape(b) for a, b in j["nonces"].items()}, c["expected_refusal"]))
    print("\nG1 quota scope grammar used by vectors: %s" % dict(g1))
    print("   outcome-bearing cases: quotas_used=%s balance-assertion cases=%s" % (sorted(g1_cases["quotas_used"]), sorted(g1_cases["check_balances"])))
    print("   prose defines 'own:'/'row:'/'session:' scope strings: %s" % bool(re.search(r"`\"?(own|row|session):<", text)))
    print("G2 manifest_heads reg_key forms: %s cases=%s" % (dict(g2), sorted(g2_cases)))
    print("   prose defines manifest_heads reg_key grammar: %s" % bool(re.search(r"reg_key`?\s*(=|:|\()\s*`?\"?<txid>", text)))
    print("G3 closure seeds (form, has_subject, has_cause, has_reason): %s" % dict(g3))
    print("   prose canonical form uses '|': %s ; vectors using '|': %d ; '_closure_subject_key' defined anywhere: %s"
          % ('"<subject_kind>|<id_fields>"' in L[lc - 1], sum(v for k, v in g3.items() if k[0] == "pipe-canonical"),
             bool(re.search(r"_closure_subject_key\s*(\(|=)[^`]*\)\s*(=|:=|is defined)", text))))
    print("   shorthand ambiguity: RUNNERS lists both \"<txid>:<vout>\" and \"<grant_id>:<row_ord>\": %s"
          % ('"<txid>:<vout>"' in L[lc - 1] and '"<grant_id>:<row_ord>"' in L[lc - 1]))
    print("   'reason' vs 'cause' semantics stated: %s" % bool(re.search(r"`reason`[^.]{0,80}(alias|same as|equivalent|deprecated)", text)))
    s06 = open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
    print("G4 nonces seeds: %s ; SPEC-06 keys nonces by (scope, nonce): %s ; JournalEntry nonce scope enum: %s"
          % (g4, "nonces are keyed by `(scope, nonce)`" in s06,
             B.load("schemas/invocation.schema.json")["$defs"]["JournalEntry"]["oneOf"][3]["properties"]["body"]["properties"]["scope"]["enum"]))
    reg_fields = set().union(*(set(a) for a in B.load("registry/actions.json")["actions"]))
    g5 = []
    for c in sec:
        for holder in [c["inputs"].get("executor_cfg")] + [st.get("executor_cfg") for st in c["inputs"].get("steps") or []
                                                           if isinstance(st, dict)]:
            if isinstance(holder, dict) and isinstance(holder.get("action_profiles"), dict):
                for act, prof in holder["action_profiles"].items():
                    g5.append((c["id"], c["expected_verdict"], c["expected_refusal"], act, len(prof),
                               sorted(set(prof) - reg_fields), isinstance(prof.get("args_schema"), dict)))
    print("G5 action_profiles uses (case, verdict, code, action, #fields, fields-not-in-registry, inline args_schema): %s" % g5)
    print("   registry/actions.json entry field count: %d ; prose shape for action_profiles: %s"
          % (len(reg_fields), bool(re.search(r"`action_profiles`\s*\(`\{", text))))
    g6 = [(c["id"], c["expected_refusal"]) for c in sec if "session_token_map" in c["inputs"]]
    g6_prose = len(re.findall(r"session_token_map", text))
    print("G6 session_token_map uses: %s ; mentions in RUNNERS+SPEC+PROFILE prose: %d (RUNNERS §4.6 optional-key list only)"
          % (g6, g6_prose))
    undefined = []
    if g6 and g6_prose <= 1:
        undefined.append("session_token_map semantics (%d outcome-bearing vectors)" % len(g6))
    if g5:
        undefined.append("action_profiles shape (%d outcome-bearing vectors)" % len({x[0] for x in g5}))
    if g1 and not re.search(r"`\"?(own|row|session):<", text):
        undefined.append("quota scope strings (%d uses)" % sum(g1.values()))
    if g2:
        undefined.append("manifest_heads reg_key (%d uses)" % sum(g2.values()))
    if sum(v for k, v in g3.items() if k[0] == "colon '<kind>:…'"):
        undefined.append("closure key grammar (prose '|' vs data ':')")
    if undefined:
        print("RESULT: CONFIRMED outcome-relevant JournalSeed/BalanceAssertion grammars undefined in RUNNERS+schema: %s" % undefined)
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
