"""
ID(s): S6-H18 (coverage part; SHA256SUMS parsing is Class III, see report)
Class: II (normative description of the trace-evidence freshness guard is ambiguous and the guard
       misses registries the reference verifier loads at run time)
Severity: LOW

Claim:
  CONFORMANCE.md:70 says `run_traces_regtest.py --self-check` "verifies raw artifact_sha256 on all
  4 Python scripts and normalized artifact_content_sha256 on all 17 schemas/registries". The
  normative corpus has 17 schemas (15 + 2 conformance) and 10 registries, so "all 17" reads as
  "the 17 schemas"; the recorded set is actually 15 schemas + chainview.schema.json +
  registry/opreturn-actions.json (independent-verification.schema.json is absent). More
  importantly, the reference verifier reads registry/actions.json, refusal-codes.json,
  object-types.json and locator-schemes.json at run time, none of which is in the provenance set.
  Changing e.g. the risk class of `mail/list` in registry/actions.json after
  the live nc28.0 traces were recorded leaves the self-check green, so stale trace evidence
  (whose digest implementers sign without being able to re-run it) is not detected.

Spec anchors: CONFORMANCE.md:70 (self-check coverage claim), CONFORMANCE.md:67/89 (live_traces_sha256)
Code anchors: conformance/traces-regtest/run_traces_regtest.py:149-157 (_artifact_targets),
  :6674-6721 (staleness check), tools/seallink_verifier.py:46-56,154 and tools/seallink_ref.py:3820,5590
  (run-time registry reads)

Method: `git archive` of the audited commit into a temp dir; the CLI self-check is run there.
Paired control: a no-op-semantics edit of the COVERED registry/opreturn-actions.json makes the
  same self-check fail ("Stale observed-traces.json artifact_sha256"), and the unmodified copy passes.

Proposed minimal fix: derive the provenance set from every file the traces execute or load
  (all 41 normative files + the 4 scripts), or at least add the run-time registries and
  independent-verification.schema.json; reword CONFORMANCE.md:70 to name the exact set.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

ID = "S6-H18"
AUDITED = "a44447f97031510dd9544755fee681aa3a399fed"


def main() -> int:
    obs = json.loads((ROOT / "conformance/traces-regtest/observed-traces.json").read_text(encoding="utf-8"))
    covered = set(obs["artifact_content_sha256"])
    non_py = sorted(k for k in covered if not k.endswith(".py"))
    corpus_schemas = sorted([f"schemas/{p.name}" for p in (ROOT / "schemas").glob("*.schema.json")]
                            + [f"conformance/schemas/{p.name}" for p in (ROOT / "conformance/schemas").glob("*.schema.json")])
    print(f"[defect] provenance non-.py entries: {len(non_py)}; corpus schemas: {len(corpus_schemas)}")
    print(f"         schemas NOT covered: {sorted(set(corpus_schemas) - set(non_py))}; non-schema covered: {sorted(set(non_py) - set(corpus_schemas))}")
    src = (ROOT / "tools/seallink_verifier.py").read_text(encoding="utf-8") + (ROOT / "tools/seallink_ref.py").read_text(encoding="utf-8")
    runtime_regs = sorted({f"registry/{m}" for m in re.findall(r'"registry"\s*/\s*"([a-z-]+\.json)"', src)})
    uncovered_runtime = [r for r in runtime_regs if r not in covered]
    print(f"[defect] registries read at run time by the reference verifier: {runtime_regs}; not covered: {uncovered_runtime}")

    with tempfile.TemporaryDirectory(prefix="poc-h18-") as tdir:
        repo = Path(tdir) / "repo"
        repo.mkdir()
        tar = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", AUDITED], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(repo)], input=tar, check=True)

        def selfcheck() -> tuple[int, str]:
            p = subprocess.run([sys.executable, "-I", str(repo / "conformance/traces-regtest/run_traces_regtest.py"), "--self-check"],
                               capture_output=True, text=True)
            out = (p.stdout + p.stderr).strip().splitlines()
            return p.returncode, (out[-1] if out else "")[:160]

        base = selfcheck()
        print(f"[control] unmodified copy: rc={base[0]} {base[1][:70]}")
        acts_p = repo / "registry/actions.json"
        orig = acts_p.read_text(encoding="utf-8")
        acts = json.loads(orig)
        for a in acts["actions"]:
            if a["action"] == "mail/list":
                a["risk_class"] = 1 if a["risk_class"] != 1 else 2
        acts_p.write_text(json.dumps(acts, indent=2) + "\n", encoding="utf-8")
        stale = selfcheck()
        print(f"[defect] registry/actions.json mail/list risk_class changed -> self-check rc={stale[0]} {stale[1][:70]}")
        acts_p.write_text(orig, encoding="utf-8")
        op_p = repo / "registry/opreturn-actions.json"
        op = json.loads(op_p.read_text(encoding="utf-8"))
        op["$comment"] = str(op.get("$comment", "")) + " (edited)"
        op_p.write_text(json.dumps(op, indent=2) + "\n", encoding="utf-8")
        covered_edit = selfcheck()
        print(f"[control] covered registry/opreturn-actions.json edited -> rc={covered_edit[0]} {covered_edit[1][:100]}")

    defect = (len(non_py) == 17 and "conformance/schemas/independent-verification.schema.json" not in covered
              and "registry/opreturn-actions.json" in covered and "registry/actions.json" in uncovered_runtime
              and stale[0] == 0)
    control = base[0] == 0 and covered_edit[0] != 0 and "Stale observed-traces.json" in covered_edit[1]
    if defect and control:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
