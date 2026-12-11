"""Extract verbatim `run: |` literal block scalars from a GitHub workflow file by job + step name.

Dependency-free (no PyYAML) so it can run under the hash-pinned audit venvs with -I; a PyYAML
cross-check is performed separately (see rc1_gate_dryrun27.py `wfcheck`).
"""
from __future__ import annotations

import re
from pathlib import Path


def _indent(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def extract_steps(path: Path, job: str) -> list[dict[str, object]]:
    lines = path.read_text(encoding="utf-8").split("\n")
    out: list[dict[str, object]] = []
    in_jobs = False
    job_indent = None
    in_job = False
    i = 0
    cur: dict[str, object] | None = None
    while i < len(lines):
        ln = lines[i]
        if re.match(r"^jobs:\s*$", ln):
            in_jobs = True
            i += 1
            continue
        if in_jobs and re.match(r"^  [A-Za-z0-9_-]+:\s*$", ln):
            in_job = ln.strip()[:-1] == job
            job_indent = 2
            i += 1
            continue
        if not in_job:
            i += 1
            continue
        m_step = re.match(r"^(\s*)- name:\s*(.+?)\s*$", ln)
        if m_step:
            cur = {"name": m_step.group(2), "line": i + 1, "run": None, "env": {}, "id": None, "uses": None}
            out.append(cur)
            i += 1
            continue
        m_run = re.match(r"^(\s*)run:\s*\|\s*$", ln)
        m_run1 = re.match(r"^(\s*)run:\s*(\S.*)$", ln)
        if cur is not None and m_run:
            key_ind = len(m_run.group(1))
            j = i + 1
            block: list[str] = []
            content_ind = None
            while j < len(lines):
                lj = lines[j]
                if lj.strip() == "":
                    block.append("")
                    j += 1
                    continue
                ind = _indent(lj)
                if content_ind is None:
                    if ind <= key_ind:
                        break
                    content_ind = ind
                if ind < content_ind:
                    break
                block.append(lj[content_ind:])
                j += 1
            while block and block[-1] == "":
                block.pop()
            cur["run"] = "\n".join(block) + "\n"
            cur["run_line"] = i + 1
            i = j
            continue
        if cur is not None and m_run1 and not m_run:
            cur["run"] = m_run1.group(2)
            cur["run_line"] = i + 1
        m_id = re.match(r"^\s*id:\s*(\S+)\s*$", ln)
        if cur is not None and m_id and cur.get("run") is None:
            cur["id"] = m_id.group(1)
        m_uses = re.match(r"^\s*uses:\s*(\S+)", ln)
        if cur is not None and m_uses and cur.get("run") is None:
            cur["uses"] = m_uses.group(1)
        m_env = re.match(r"^(\s*)([A-Z_][A-Z0-9_]*):\s*(.+?)\s*$", ln)
        if cur is not None and m_env and cur.get("run") is None:
            cur["env"][m_env.group(2)] = m_env.group(3)  # type: ignore[index]
        i += 1
    return out


def step_by_prefix(steps: list[dict[str, object]], prefix: str) -> dict[str, object]:
    hits = [s for s in steps if str(s["name"]).startswith(prefix)]
    if len(hits) != 1:
        raise KeyError(f"step prefix {prefix!r} matched {len(hits)} steps")
    return hits[0]
