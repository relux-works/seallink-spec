#!/usr/bin/env python3
"""Slice G (draft.23): ADR Decision-section contradictions that survive draft.23, plus regression pins for the
seven draft.22 contradictions (G-D01..G-D07). Quote-pinned: every check reads the exact ADR / corpus text.

G-A1  ADR-021:33 (Decision, untouched by draft.23) still requires "enforcing `link.origin == origin_id` on subsequent
      post-activation `B_2` owner-authored updates". draft.23 (D23-FIX-12) rewrote SPEC-04:256 to "MAY omit
      `link.origin`" (draft.22 text: "MUST maintain consistent `link.origin == origin_id`"), and vector
      `d23-fix12-s3-inert-non-sighash-all-same-block-admit` admits (ADMIT_AUTONOMOUS) a clean SIGHASH_ALL
      post-activation `{}` self-update.
G-A2  ADR-037:31 (Decision) "**110** live cold-observed ... verdicts" vs observed-traces.json (111) and README/CHANGELOG.
G-A3  ADR-037:30 (Decision, untouched by draft.23) "`absent_from_utxo` >255-block spend reporting" vs draft.23 SPEC-02:68
      "failing closed **`CHAIN_UNHEALTHY`** when an unhinted cold UTXO spend scan exceeds `256` blocks" (draft.22 SPEC-02:68:
      "emitting `absent_from_utxo = true` ... (including when cold spend scan exceeds 255 blocks ...)").
Regression: G-D01..G-D07 (draft.22 slice G) re-checked against the current ADR text.
Run from repo root with the venv python. Read-only (git show for the draft.22 text). One RESULT line;
exit 0 if at least one current Decision-section contradiction (G-A1..G-A3) is confirmed, 1 if none, 2 on error.
"""
import json, re, subprocess, sys


def L(path, n):
    return open(path, encoding="utf-8").read().split("\n")[n - 1]


def adr(num):
    import glob
    return glob.glob(f"decisions/ADR-{num}-*.md")[0]


def main():
    found, reg = [], []
    # ---------------- G-A1
    a21 = L(adr("021"), 33)
    q_adr = "enforcing `link.origin == origin_id` on subsequent post-activation `B_2` owner-authored updates"
    s256 = L("spec/SPEC-04-origin-and-guardianship.md", 256)
    q_new = "Subsequent post-activation owner-authored updates on `b2_reg` MAY omit `link.origin`"
    s62 = L("spec/SPEC-04-origin-and-guardianship.md", 62)
    q62 = "omitting `link.origin` in a later update (such as `{}`) NEVER unbinds an already confirmed registration"
    old = subprocess.run(["git", "show", "20750ef:spec/SPEC-04-origin-and-guardianship.md"], capture_output=True, text=True, check=True).stdout
    q_old = "Subsequent post-activation owner-authored updates on `b2_reg` MUST maintain consistent `link.origin == origin_id`"
    adr_changed = subprocess.run(["git", "diff", "-U0", "20750ef", "945e99c", "--", adr("021")], capture_output=True, text=True, check=True).stdout
    line33_changed = bool(re.search(r"^@@ -33[ ,]", adr_changed, re.M))
    vec = None
    with open("vectors/security-conformance.json", encoding="utf-8") as fh:
        for line in fh:
            if '"d23-fix12-s3-inert-non-sighash-all-same-block-admit"' in line:
                vec = json.loads(line.strip().rstrip(","))
                break
    ok_vec = False
    if vec:
        ups = vec["inputs"]["chain"]["names"]["id/alice-v2"]["updates"]
        def val(u):
            s = bytes.fromhex(u["output_script_hex"]).decode("latin1"); j, k = s.find("{"), s.rfind("}")
            return s[j:k + 1]
        act = [u for u in ups if '"origin"' in val(u) and (u.get("prev_input") or {}).get("sighash_bytes") == [1]]
        later = [u for u in ups if act and u["confirmed_height"] > act[0]["confirmed_height"] and val(u) == "{}"
                 and (u.get("prev_input") or {}).get("sighash_bytes") == [1]]
        ok_vec = bool(act and later and vec.get("expected_verdict") == "ADMIT_AUTONOMOUS")
        print(f"G-A1 vector {vec['id']}: activation h={act[0]['confirmed_height'] if act else None} (SIGHASH_ALL, link.origin); "
              f"later clean SIGHASH_ALL '{{}}' updates at h={[u['confirmed_height'] for u in later]}; expected {vec.get('expected_verdict')}")
    c1 = q_adr in a21 and q_new in s256 and q62 in s62 and q_old in old and not line33_changed and ok_vec
    print(f"G-A1 ADR-021:33 quote present={q_adr in a21}; SPEC-04:256 'MAY omit'={q_new in s256}; SPEC-04:62 never-unbinds={q62 in s62}; "
          f"draft.22 SPEC-04 had 'MUST maintain consistent'={q_old in old}; ADR line 33 edited in draft.23={line33_changed}; vector supports={ok_vec}")
    if c1:
        found.append("ADR-021:33 link.origin==origin_id on post-activation B_2 updates vs SPEC-04:256 'MAY omit' (D23-FIX-12) + vector d23-fix12-s3")
    # ---------------- G-A2
    a37 = L(adr("037"), 31)
    tr = json.load(open("conformance/traces-regtest/observed-traces.json"))
    live = sum(len(v["verdicts"]) for k, v in tr.items() if k.startswith("trace_") and isinstance(v, dict) and isinstance(v.get("verdicts"), dict))
    m = re.search(r"\*\*(\d+)\*\* live cold-observed", a37)
    print(f"G-A2 ADR-037:31 claims {m.group(1) if m else None} live verdicts; observed-traces.json has {live}; README.md:66 says 111: {'**`111` live cold-observed' in L('README.md', 66)}")
    if m and int(m.group(1)) != live:
        found.append(f"ADR-037:31 '{m.group(1)} live verdicts' vs evidence {live}")
    # ---------------- G-A3
    a37b = L(adr("037"), 30)
    q37 = "`absent_from_utxo` >255-block spend reporting"
    s68 = L("spec/SPEC-02-ledger-and-names.md", 68)
    q68 = "failing closed **`CHAIN_UNHEALTHY`** when an unhinted cold UTXO spend scan exceeds `256` blocks"
    old02 = subprocess.run(["git", "show", "20750ef:spec/SPEC-02-ledger-and-names.md"], capture_output=True, text=True, check=True).stdout
    q68old = "(including when cold spend scan exceeds 255 blocks with both `gettxout` modes `null`)"
    d37 = subprocess.run(["git", "diff", "--stat", "20750ef", "945e99c", "--", adr("037")], capture_output=True, text=True, check=True).stdout.strip()
    c3 = q37 in a37b and q68 in s68 and q68old in old02 and q68old not in s68 and not d37
    print(f"G-A3 ADR-037:30 quote={q37 in a37b}; SPEC-02:68 d23 fail-closed>256={q68 in s68}; draft.22 SPEC-02:68 '>255 -> absent_from_utxo'={q68old in old02}; "
          f"still in d23={q68old in s68}; ADR-037 edited in draft.23={bool(d37)}")
    if c3:
        found.append("ADR-037:30 absent_from_utxo >255-block reporting vs SPEC-02:68 (d23) CHAIN_UNHEALTHY beyond 256 blocks")
    # ---------------- regression pins (draft.22 G-D01..G-D07)
    pins = [("G-D01", adr("023"), 31, "**optional** `log_id`", "required `log_id`"),
            ("G-D02", adr("027"), 31, "unconditionally on **every** post-registration page", "Tip `NAME_EXPIRED` is enforced on terminal pages"),
            ("G-D03", adr("030"), 33, "all other `seallink/count` units debit `1`", "all other units/kinds debit `1`"),
            ("G-D04", adr("005"), 32, "the **spent previous name input** of `OP_NAME_UPDATE` authorship", "`OP_NAME_UPDATE` authorship MUST have"),
            ("G-D05", adr("026"), 35, "carrying the 10 required closed fields", "carrying closed fields `seq`, `terminal`, `root_log_id`, optional"),
            ("G-D06", adr("030"), 34, "Strictly root grants **without `delegate`** only", "Strictly root grants only ("),
            ("G-D07", adr("034"), 32, "the 6 reserved `open` service-type skeletons `xmpp`, `blob`, `wallet`, `names`, `compute`, `rental`", "skeletons `xmpp`, `blob`, `wallet`, `names`, `compute`)")]
    for gid, p, n, new, bad in pins:
        t = L(p, n)
        st = "FIXED" if (new in t and bad not in t) else "NOT FIXED"
        reg.append((gid, st))
        print(f"{gid} {p}:{n}: new text present={new in t}; old contradicting text present={bad in t} -> {st}")
    if found:
        print(f"RESULT: CONFIRMED {len(found)} current ADR Decision-section contradiction(s): " + " | ".join(found)
              + f"; draft.22 G-D01..G-D07: {sum(1 for _, s in reg if s == 'FIXED')}/7 fixed")
        return 0
    print(f"RESULT: NOT-CONFIRMED no current Decision contradiction among the pinned items; G-D01..G-D07 {sum(1 for _, s in reg if s == 'FIXED')}/7 fixed")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback; traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
