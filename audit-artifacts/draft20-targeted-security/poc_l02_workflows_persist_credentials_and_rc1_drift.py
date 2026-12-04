#!/usr/bin/env python3
"""
PoC S4-07: GitHub Actions Workflow Supply-Chain Hardening Gaps in Unmodified e28f381:
  Part A — Missing `persist-credentials: false` on ALL 7 `actions/checkout` steps across
           `.github/workflows/ci.yml` (3 jobs) and `.github/workflows/release.yml` (4 jobs,
           including `publish` with `permissions: contents: write` running repo scripts),
           whereas `.github/workflows/deploy-site.yml:50` enforces `persist-credentials: false`.
  Part B — RC1/Final parity check drift between `release.yml:125-138` and `deploy-site.yml:176-186`:
           `deploy-site.yml` omits `py_total <= 0`, `repo_commit`, and `toolchain` validation
           enforced by `release.yml`.

Runs directly against unmodified v1.0.0-draft.20 (e28f381) workflow files.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml

WORKTREE = Path(__file__).resolve().parents[2]
WF_DIR = WORKTREE / ".github" / "workflows"


def inspect_checkouts(wf_path: Path) -> list[dict[str, Any]]:
    doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    out: list[dict[str, Any]] = []
    for job_name, job in (doc.get("jobs") or {}).items():
        perms = job.get("permissions", doc.get("permissions"))
        for step in (job.get("steps") or []):
            uses = str(step.get("uses", ""))
            if uses.startswith("actions/checkout@"):
                w = step.get("with") or {}
                out.append({
                    "workflow": wf_path.name,
                    "job": job_name,
                    "step": step.get("name"),
                    "permissions": perms,
                    "persist_credentials": w.get("persist-credentials", True),  # GitHub default is True!
                })
    return out


def main() -> None:
    print("=== PART A: actions/checkout persist-credentials Audit Across All Workflows ===")
    ds_checkouts = inspect_checkouts(WF_DIR / "deploy-site.yml")
    ci_checkouts = inspect_checkouts(WF_DIR / "ci.yml")
    rel_checkouts = inspect_checkouts(WF_DIR / "release.yml")

    # NEGATIVE CONTROL: deploy-site.yml sets persist-credentials: false
    assert len(ds_checkouts) == 1 and ds_checkouts[0]["persist_credentials"] is False, ds_checkouts
    print(f"  NEG_CTRL (deploy-site.yml): {ds_checkouts[0]['job']} -> persist-credentials={ds_checkouts[0]['persist_credentials']}")

    # POSITIVE ASSERTION: ALL 3 ci.yml checkouts and ALL 4 release.yml checkouts omit persist-credentials: false (default True!)
    assert len(ci_checkouts) == 3 and all(c["persist_credentials"] is True for c in ci_checkouts), ci_checkouts
    assert len(rel_checkouts) == 4 and all(c["persist_credentials"] is True for c in rel_checkouts), rel_checkouts
    pub = next(c for c in rel_checkouts if c["job"] == "publish")
    assert pub["permissions"] == {"contents": "write"} and pub["persist_credentials"] is True, pub

    print(f"  EXPLOIT_A1 (ci.yml):      {len(ci_checkouts)}/3 checkouts default to persist-credentials=True ({[c['job'] for c in ci_checkouts]})")
    print(f"  EXPLOIT_A2 (release.yml): {len(rel_checkouts)}/4 checkouts default to persist-credentials=True ({[c['job'] for c in rel_checkouts]})")
    print(f"  EXPLOIT_A3 (release.yml publish): permissions={pub['permissions']}, persist-credentials={pub['persist_credentials']} (write-scoped token persisted in .git/config!)")

    print("\n=== PART B: RC1/Final Verification Gate Parity Drift (release.yml vs deploy-site.yml) ===")
    rel_txt = (WF_DIR / "release.yml").read_text(encoding="utf-8")
    ds_txt = (WF_DIR / "deploy-site.yml").read_text(encoding="utf-8")
    for token in ("py_total <= 0", '"repo_commit", "toolchain"'):
        in_rel = token in rel_txt
        in_ds = token in ds_txt
        assert in_rel is True and in_ds is False, (token, in_rel, in_ds)
        print(f"  CHECK {token:28s}: release.yml={in_rel} (NEG_CTRL) | deploy-site.yml={in_ds} (MISSING)")

    print("\nALL S4-07 ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()
