# Shared brief — cold pre-`rc1` review of SealLink `v1.0.0-draft.20`

You are one slice reviewer in a team doing the **final cold-start readiness review before `v1.0.0-rc1` is frozen**.
A lead auditor coordinates; you own exactly one slice (see your slice prompt). Read this file completely first.

## 1. Target (exact)

- Repo checkout (READ-ONLY for every tracked file): `/home/agent/seallink-spec-draft20-cold-pre-rc1-4ada8464` — call it `$REPO`.
- It is checked out at tag `v1.0.0-draft.20` = commit `e28f381ac290cb6ac3a0d2368449585fa0393f85`. The previous tag `v1.0.0-draft.19` is available in the same clone
  (`git -C $REPO diff v1.0.0-draft.19 v1.0.0-draft.20 -- <paths>` shows exactly what changed; `CHANGELOG.md` lines 5–25 summarise it as `D20-DEC-1..10` / `D20-FIX-01..40`).
- Normative corpus: `spec/SPEC-00..07`, `profiles/PROFILE-{mail,agent,artifact}-v1.md`, `schemas/*.schema.json` (15) + `conformance/schemas/chainview.schema.json`,
  `registry/*.json` (10), `CONFORMANCE.md`, `vectors/RUNNERS.md`, `vectors/*.json` (9 suites), `decisions/ADR-001..038`.
  Reference tooling (NOT normative, but it generated the vectors): `tools/seallink_ref.py`, `tools/seallink_verifier.py` (class `Tier1Verifier`), `tools/nc_rpc_adapter.py`,
  `tools/speclint.py`, `tools/mutation_audit.py`, `tools/gen_vectors.py` + `tools/build_*_suite.py`.
- Lines in the prose are very long (one paragraph per line). Use `grep -n` / `rg -n` and read with offsets; cite `path:line`.

## 2. The question we must answer

> Can `v1.0.0-rc1` be frozen as-is (apart from the already-known, still-open Go + Rust dual-implementation gate)? Is there anything in your slice that would be
> **painful or impossible to fix after the freeze**?

The owner explicitly wrote: *"`0` findings is a valid and welcome result if everything genuinely holds."* **Do not pad.** A short, true report beats a long speculative one.
Equally, do not wave things through: if you claim something is clean, say how you checked it.

Two lenses, both required:

1. **Standards lens (implementability).** Could a third-party team implement your slice strictly from the prose + closed schemas + registries + `vectors/RUNNERS.md`,
   *without reading `tools/*.py`*, and pass the vectors? Look for: behaviour the vectors require that the prose does not state (hidden constants, check ordering / first-refusal
   precedence, defaults, encodings); prose ↔ schema ↔ registry ↔ vector ↔ ADR contradictions; MUSTs with no vector; terms used before/without definition; places where two careful
   implementers would plausibly diverge on ADMIT/REFUSE or on the refusal code.
2. **Systems/security lens (freeze risk).** Wire-format or consensus-visible rules that are wrong, self-contradictory, physically infeasible at the stated limits, or exploitable
   (third-party bricking, permanent DoS/deadlock, authority forgery, revocation bypass, split-brain between conformant verifiers). The draft.20 changes are the highest-risk area:
   new machinery added to close draft.19 findings.

## 3. Rules of engagement

- **Cold start / independence.** Work only from the tag's own content plus your own experiments. Do **not** read other auditors' work: nothing under
  `/home/agent/seallink-spec/.temp/`, no other `audit/*` branches, no other `audit-artifacts/` directories — **except** the draft.19 regression seeds named in your slice prompt
  (they are the lead's own previous audit). Do the cold read of your slice FIRST and write down your own candidate list BEFORE opening any regression seed.
- **Never modify tracked files** in `$REPO`, never run `git` write commands there, never run `tools/gen_vectors.py` or any builder that writes into `$REPO`
  (they rewrite `vectors/`, `site/`, `dist/`). If you need to run something that writes, or want an isolated tree, make a private copy:
  `git clone -q $REPO <your scratch>/repo && git -C <your scratch>/repo checkout -q --detach e28f381`.
- **Your scratch dir:** `/tmp/claude-1001/s/391411962084/scratchpad/d20/<slice>/` (create it). **Your deliverable dir:**
  `$REPO/audit-artifacts/draft20-cold-pre-rc1/work/<slice>/` (create it; write ONLY there inside `$REPO`). Other reviewers write to sibling directories — never touch them.
- Running Python from `$REPO` is fine with `python3 -B` (no `__pycache__`). `jsonschema` 4.19 is installed. Python is 3.14. The machine is shared (12 cores, other jobs running):
  one full `python3 tools/speclint.py` run costs ~75 CPU-seconds; `vectors/security-conformance.json` is 94 MB — load it once per script, not per check.
- No network access is needed for your slice unless your slice prompt says so. Never put personal data, names or e-mail addresses into any outside request.
- Do not spawn further sub-agents. Do not commit or push; the lead commits.

## 4. Evidence standard

- Every finding needs **exact `path:line` citations** into the tag (prose, schema, registry, vector, ADR, tool) — quote the decisive words.
- Every finding rated MEDIUM or above that claims a *behaviour* needs a **runnable PoC** `poc_<short_name>.py` in your deliverable dir:
  - locates the repo root by walking up from `__file__` until it finds `tools/seallink_verifier.py`, and accepts `--repo PATH` to override;
  - offline, read-only with respect to the repo; drives the real reference (`tools/seallink_verifier.py`, `tools/seallink_ref.py`, `tools/nc_rpc_adapter.py`) and/or
    mechanically checks schemas / prose / vectors (e.g. validates an instance against a schema, greps the two contradicting lines and asserts both are present);
  - prints its evidence and ends with a last line `CONFIRMED: <one sentence>` + exit 0 when the defect reproduces on the tree, or `NOT REPRODUCED: <why>` + exit 1 otherwise.
  - Run it yourself and paste the tail of its output into your report. A finding whose PoC you did not run is a hypothesis — drop it or label it as such in §"Dropped".
- "Prose says X, the reference does Y" is a finding only if you can show both sides (line + PoC). "The prose does not say" must name the place where it would have to say it
  and the vector(s) that depend on it.
- For regression seeds (draft.19 findings): status is one of `FIXED` (state what changed: prose? schema? reference? vector added?), `PARTIALLY FIXED`, `STILL OPEN`,
  `FIX INTRODUCES NEW DEFECT`. A draft.19 PoC that now crashes because an API changed proves nothing — port it or reason from the code and say which.

## 5. Severity scale (use it strictly)

- **BLOCKER** — must be fixed before `rc1` is frozen: a defect in the normative artifacts (prose, schema, registry, vectors) or the specified design whose correction would
  change verdicts on confirmed-chain facts, the wire format, or the conformance contract (expected vector outcomes / NDJSON) after the freeze; or an exploitable break of a core
  guarantee (third-party bricking, permanent custody deadlock, revocation bypass, authority forgery, split-brain between conformant verifiers); or a physically infeasible
  normative limit (an object the spec requires that cannot fit the wire).
- **HIGH** — serious security/interop defect or false assurance that can be fixed without touching frozen wire/consensus rules (e.g. the reference contradicts clear prose in a
  security check; a CI gate that passes while the guarded property is false; a MUST that vectors pin the wrong way).
- **MEDIUM** — ambiguity or drift two implementers would plausibly resolve differently; a MUST with no negative vector; behaviour required by vectors but stated only in the reference.
- **LOW** — editorial: stale numbers, wrong cross-references, wording.

## 6. What to return

Write `FINDINGS.md` in your deliverable dir AND return the same content as your final message (the lead only sees your final message and your files). Structure:

1. **Verdict for the slice** — one paragraph: is there anything that blocks freezing `rc1`? Say `0 BLOCKER` plainly if so.
2. **Findings table** — `ID | Severity | Title | Key citations | PoC`. IDs `<SLICE>-NN`.
3. **Finding details** — per finding: what is wrong; why it matters at the freeze (what becomes unfixable); evidence (quotes + PoC output tail); minimal surgical fix.
4. **Verified clean** — bullet list of concrete things you checked that hold, each with *how* it was checked (script/PoC name, vector IDs, line numbers).
5. **Draft.19 regression status** — table for the seeds in your slice prompt (if any).
6. **Dropped hypotheses** — one line each: what you suspected and why it did not hold.
7. **Not covered** — anything in your slice you did not get to.

Keep the final message under ~2,500 words; details and long outputs live in your files.
