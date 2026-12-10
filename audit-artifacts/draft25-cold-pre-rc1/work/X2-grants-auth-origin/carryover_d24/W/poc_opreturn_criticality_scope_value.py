#!/usr/bin/env python3
"""PoC W-01: RUNNERS §5.2 opreturn_criticality asserts decoded critical_scope "critical_forward_only"; the 5 vectors
carry "forward_only".  A runner that implements RUNNERS.md literally emits ok:false on 5 canonical PASS rows.

Clean-room: reads only vectors/RUNNERS.md, the 41-file corpus (for the vocabulary search) and the ledger vector file.
Run from the repo root:  <venv>/bin/python -P -s <this file>      exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error
"""
import glob
import json
import re
import subprocess
import sys


def main():
    lines = open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")
    ln = next(i for i, l in enumerate(lines, 1) if l.startswith("- `opreturn_criticality[]`"))
    bullet = lines[ln - 1]
    m = re.search(r'critical_scope: "([^"]+)"', bullet)
    runners_value = m.group(1) if m else None
    print("RUNNERS.md:%d asserts decoded critical_scope = %r" % (ln, runners_value))
    d23 = subprocess.run(["git", "show", "945e99c:vectors/RUNNERS.md"], capture_output=True, text=True, check=True).stdout
    d23_bullet = next(l for l in d23.split("\n") if l.startswith("- `opreturn_criticality[]`"))
    print("draft.23 bullet: %s" % d23_bullet[:160])

    data = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    crit = [it for it in data["opreturn_criticality"] if 0x15 <= int(it["decoded"]["action"], 16) <= 0x1F]
    vec_values = sorted({it["decoded"].get("critical_scope") for it in crit})
    print("ledger vector: %d critical-forward-only items, decoded.critical_scope values = %s" % (len(crit), vec_values))

    # where does the bare value "forward_only" occur as a *value* in the 41-file normative corpus?
    corpus = (glob.glob("spec/SPEC-0*.md") + glob.glob("schemas/*.schema.json") + glob.glob("registry/*.json")
              + ["profiles/PROFILE-agent-v1.md", "profiles/PROFILE-artifact-v1.md", "profiles/PROFILE-mail-v1.md",
                 "conformance/schemas/chainview.schema.json", "conformance/schemas/independent-verification.schema.json",
                 "CONFORMANCE.md", "OPEN-QUESTIONS.md", "vectors/RUNNERS.md"])
    assert len(corpus) == 41, len(corpus)
    bare = []
    for f in corpus:
        for i, l in enumerate(open(f, encoding="utf-8"), 1):
            for mm in re.finditer(r"(?<![A-Za-z_])forward_only(?![A-Za-z_])", l):
                bare.append("%s:%d" % (f, i))
    print("bare 'forward_only' token in the 41-file corpus: %s" % (bare or "none (only inside 'critical_forward_only')"))

    # literal runner: compute decoded per RUNNERS and compare with the vector's decoded (RUNNERS §7.1: ok == match)
    rows = []
    for it in crit:
        runner_decoded = {"action": it["decoded"]["action"], "critical_scope": runners_value}
        ok = runner_decoded == it["decoded"]
        rows.append({"id": "opreturn_criticality#" + it["id"], "ok": ok, "refusal_code": "",
                     "suite": "ledger-scripts-and-opreturn.json", "verdict": "PASS"})
    bad = [r for r in rows if not r["ok"]]
    canon = {}
    import os  # X2 d25 adapter: the draft.24 lead NDJSON is diagnostic-only and absent here
    _nd = "audit-artifacts/draft24-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson"
    for line in (open(_nd, encoding="utf-8") if os.path.exists(_nd) else []):
        r = json.loads(line)
        if r["suite"] == "ledger-scripts-and-opreturn.json" and r["id"].startswith("opreturn_criticality#"):
            canon[r["id"]] = r
    print("canonical rows (diagnostic): %s" % [(k, v["verdict"], v["ok"]) for k, v in sorted(canon.items())][:7])
    for r in bad:
        print("literal-runner row: %s" % json.dumps(r, sort_keys=True, separators=(",", ":")))
    confirmed = (runners_value == "critical_forward_only" and vec_values == ["forward_only"] and len(bad) == 5
                 and not bare and all(canon[r["id"]]["ok"] is True for r in bad))
    if confirmed:
        print("RESULT: CONFIRMED RUNNERS.md:%d asserts critical_scope=%r but 5/5 vectors carry %r (a token absent from "
              "the corpus); a literal runner emits ok:false on 5 canonical ok:true PASS rows" % (ln, runners_value, vec_values[0]))
        return 0
    print("RESULT: NOT-CONFIRMED values agree or row count differs (%s vs %s, %d bad)" % (runners_value, vec_values, len(bad)))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
