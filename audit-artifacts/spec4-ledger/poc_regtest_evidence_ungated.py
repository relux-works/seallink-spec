#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
the recorded live evidence under conformance/traces-regtest/ is not bound to anything by any offline gate.

Claim under test
  * conformance/traces-regtest/README.md:39  "... recorded in observed-traces.json ... and integrity-pinned in SHA256SUMS"
  * .github/workflows/release.yml:127        "... **70 live `Tier1Verifier` verdicts** ... with `SHA256SUMS` verified"
  * CHANGELOG.md:38                          "... plus offline `--self-check` AST/schema/verifier gate enforced in CI"
Reality shown here
  * the only CI step that touches conformance/traces-regtest/ is `run_traces_regtest.py --self-check`
    (.github/workflows/ci.yml:34-35, release.yml:34-35); it never opens observed-traces.json, the Tier-2 SPV fixture or
    SHA256SUMS, never executes run_trace_01..08, and its AST walk only resolves `sl.*` / `sv.*` attribute names
    (run_traces_regtest.py:4674-4680), not `nca.*` (the cold-observer adapter the live traces depend on);
  * tools/speclint.py, tools/nc_rpc_adapter.py, tools/build_bundle.py and tools/build_site.py contain no reference to
    conformance/traces-regtest/ at all.
So forged, stale or deleted evidence - and a live harness whose trace bodies are gone or relaxed - passes every
offline gate of the CI `validate` job.

The audited checkout is never modified: every mutation is applied to a throw-away copy under
.temp/spec4-ledger/regtest-checks/ which is removed on exit.
Exit status: 0 iff the issue reproduces (baseline passes, positive controls are caught, every forgery passes all gates).
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
SCRATCH_PARENT = ROOT / ".temp" / "spec4-ledger" / "regtest-checks"
TR = Path("conformance") / "traces-regtest"
RUNNER = TR / "run_traces_regtest.py"
IGNORE = shutil.ignore_patterns(".git", ".temp", "audit-artifacts", ".claude", "__pycache__", ".DS_Store", "dist", "site", "build")


def run(cmd: list[str], cwd: Path, env: dict[str, str], timeout: int = 600) -> tuple[bool, str]:
    p = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
    lines = [ln for ln in (p.stdout + "\n" + p.stderr).splitlines() if ln.strip()]
    return p.returncode == 0, (lines[-1][:150] if lines else "")


def gates(repo: Path, env: dict[str, str], site_out: Path, *, full: bool) -> dict[str, tuple[bool, str]]:
    """The offline steps of the CI `validate` job (.github/workflows/ci.yml:28-43), in order."""
    out: dict[str, tuple[bool, str]] = {}
    if full:
        out["speclint --require-jsonschema        (ci.yml:29)"] = run([PY, "-B", "tools/speclint.py", "--require-jsonschema"], repo, env)
        out["nc_rpc_adapter.py self-test          (ci.yml:32)"] = run([PY, "-B", "tools/nc_rpc_adapter.py"], repo, env)
    out["run_traces_regtest.py --self-check   (ci.yml:35)"] = run([PY, "-B", str(RUNNER), "--self-check"], repo, env)
    if full:
        out["build_bundle.py --check              (ci.yml:38)"] = run([PY, "-B", "tools/build_bundle.py", "--version", "poc0000", "--check"], repo, env)
        shutil.rmtree(site_out, ignore_errors=True)
        out["build_site.py smoke build            (ci.yml:42)"] = run(
            [PY, "-B", "tools/build_site.py", "--version", "poc0000", "--archive-tags", "none", "--out", str(site_out)], repo, env
        )
        shutil.rmtree(site_out, ignore_errors=True)
    return out


def sums_state(repo: Path) -> str:
    d = repo / TR
    sp = d / "SHA256SUMS"
    if not sp.is_file():
        return "SHA256SUMS absent"
    bad = []
    for line in sp.read_text().splitlines():
        want, name = line.split()
        f = d / name
        got = hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else "missing"
        if got != want:
            bad.append(name)
    return "SHA256SUMS all match" if not bad else f"SHA256SUMS MISMATCH for {', '.join(bad)}"


def light_copy(base: Path) -> Path:
    """Minimal tree that `--self-check` needs (tools it imports, registry, schemas, conformance)."""
    t = Path(tempfile.mkdtemp(prefix="light-", dir=str(base)))
    (t / "tools").mkdir()
    for f in ("seallink_ref.py", "seallink_verifier.py", "nc_rpc_adapter.py"):
        shutil.copy2(ROOT / "tools" / f, t / "tools" / f)
    for d in ("registry", "schemas", "conformance"):
        shutil.copytree(ROOT / d, t / d, ignore=IGNORE)
    return t


def live_region_split(src: str) -> tuple[str, str]:
    marker = "\ndef _run_offline_self_check() -> int:"
    i = src.index(marker)
    return src[:i], src[i:]


def stub_live_traces(src: str) -> tuple[str, int]:
    """Replace the body of run_trace_01 .. run_trace_08 with a single `raise` (keeps the def lines)."""
    tree = ast.parse(src)
    lines = src.splitlines(keepends=True)
    fns = sorted((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("run_trace_0")), key=lambda n: -n.lineno)
    removed = 0
    for fn in fns:
        first, last = fn.body[0].lineno, fn.end_lineno
        removed += last - first + 1
        lines[first - 1 : last] = ['    raise RuntimeError("live trace body removed by PoC - never executed by any offline gate")\n']
    return "".join(lines), removed


def main() -> int:
    SCRATCH_PARENT.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="poc-ungated-", dir=str(SCRATCH_PARENT))).resolve()
    tmpd = base / "tmp"
    tmpd.mkdir()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(tmpd), "TMP": str(tmpd), "TEMP": str(tmpd)}
    ok_all = True
    try:
        print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.")
        print(f"python: {PY}\nrepo  : {ROOT}\n")

        # ------------------------------------------------------------------ static: who references the evidence?
        print("== 1. Which gate tooling references conformance/traces-regtest/ evidence files? ==")
        needles = ("observed-traces", "trace-07-tier2-spv-fixture", "SHA256SUMS", "traces-regtest")
        for rel in ("tools/speclint.py", "tools/nc_rpc_adapter.py", "tools/build_bundle.py", "tools/build_site.py", "tools/mutation_audit.py",
                    ".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/workflows/deploy-site.yml"):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            hits = [f"L{i}" for i, ln in enumerate(txt.splitlines(), 1) if any(n in ln for n in needles)]
            print(f"   {rel:38s} lines mentioning the evidence dir/files: {hits or 'none'}")
        runner_src = (ROOT / RUNNER).read_text(encoding="utf-8")
        _live, sc_src = live_region_split(runner_src)
        sc_body = sc_src[: sc_src.index("\ndef main() -> int:")]
        reads = [n for n in ("observed-traces", "trace-07-tier2-spv-fixture", "SHA256SUMS", "run_trace_0", "ColdNamecoinObserver", "nca.") if n in sc_body]
        print(f"   _run_offline_self_check() body references to evidence files / live traces / adapter: {reads or 'none'}")
        static_ok = not reads
        print(f"   [{'CONFIRMED' if static_ok else 'NOT-REPRODUCED'}] the self-check body never touches observed-traces.json, the SPV fixture, SHA256SUMS, run_trace_0N or nca.*\n")
        ok_all &= static_ok

        # ------------------------------------------------------------------ full copy: baseline + forgeries through ALL gates
        full = base / "full"
        shutil.copytree(ROOT, full, ignore=IGNORE)
        site_out = base / "site-out"

        def show(label: str, res: dict[str, tuple[bool, str]], repo: Path, expect_pass: bool = True) -> bool:
            print(f"-- {label}")
            good = True
            for g, (ok, tail) in res.items():
                print(f"     {'PASS' if ok else 'FAIL'}  {g}   | {tail}")
                good &= (ok == expect_pass)
            print(f"     evidence integrity (checked by NO gate): {sums_state(repo)}")
            return good

        print("== 2. Baseline / positive control: unmodified copy passes every offline CI gate ==")
        b_ok = show("unmodified copy", gates(full, env, site_out, full=True), full)
        print(f"   [{'CONFIRMED' if b_ok else 'NOT-REPRODUCED'}] baseline green\n")
        ok_all &= b_ok

        print("== 3. Forgery A: evidence rewritten + live trace bodies removed, SHA256SUMS left stale ==")
        obs_p = full / TR / "observed-traces.json"
        o = json.loads(obs_p.read_text())
        o["final_tip_height"] = 123456
        o["node_meta"]["subversion"] = "/NotNamecoin:0.0.1/"
        o["trace_01_mail_read_executor_ref_offline_revoke"]["verdicts"]["mempool_revocation"] = {"verdict": "ADMIT", "outcome": "executed"}
        o["trace_08_draft16_csv65535_cred0x14_sets_fido2_spv"]["verdicts"]["b06_post_fraud_log_compromised"] = {"verdict": "ADMIT"}
        o["trace_05_historical_diploma_expiry_reregistration"]["reg1_firstupdate_txid"] = "00" * 32
        o["trace_09_never_ran"] = {"verdicts": {"invented": {"verdict": "ADMIT"}}}
        obs_p.write_text(json.dumps(o, indent=2, sort_keys=True) + "\n")
        fx_p = full / TR / "trace-07-tier2-spv-fixture.json"
        fx = json.loads(fx_p.read_text())
        fx["full_page"]["headers"][5]["header_hex"] = "00" * 80  # breaks the header chain of the "real mined" fixture
        fx_p.write_text(json.dumps(fx, indent=2, sort_keys=True) + "\n")
        stubbed, removed = stub_live_traces((full / RUNNER).read_text())
        (full / RUNNER).write_text(stubbed)
        print(f"   applied to the COPY: 2 verdicts flipped to ADMIT, tip=123456, subversion=/NotNamecoin/, a txid zeroed, a 9th trace invented,")
        print(f"   SPV fixture header[5] zeroed, bodies of run_trace_01..08 replaced by `raise` ({removed} source lines removed)")
        a_ok = show("forged evidence + gutted live harness", gates(full, env, site_out, full=True), full)
        print(f"   [{'CONFIRMED' if a_ok else 'NOT-REPRODUCED'}] every offline gate still PASSes; nothing verifies SHA256SUMS\n")
        ok_all &= a_ok

        print("== 4. Forgery B: evidence deleted outright ==")
        for n in ("observed-traces.json", "trace-07-tier2-spv-fixture.json", "SHA256SUMS", "README.md"):
            (full / TR / n).unlink()
        d_ok = show("observed-traces.json + SPV fixture + SHA256SUMS + README.md removed", gates(full, env, site_out, full=True), full)
        print(f"   [{'CONFIRMED' if d_ok else 'NOT-REPRODUCED'}] every offline gate still PASSes with no evidence present at all\n")
        ok_all &= d_ok
        shutil.rmtree(full, ignore_errors=True)

        # ------------------------------------------------------------------ light copies: one runner mutation at a time
        print("== 5. One mutation of the LIVE trace code at a time vs. the only gate that parses the runner (--self-check) ==")

        def mutated(label: str, edit, expect_pass: bool) -> bool:
            t = light_copy(base)
            p = t / RUNNER
            src = p.read_text()
            live, rest = live_region_split(src)
            new_live = edit(live)
            assert new_live != live, f"mutation did not apply: {label}"
            p.write_text(new_live + rest)
            ok, tail = run([PY, "-B", str(RUNNER), "--self-check"], t, env)
            verdict = "CONFIRMED" if ok == expect_pass else "NOT-REPRODUCED"
            print(f"   [{verdict}] --self-check {'PASS' if ok else 'FAIL'} (expected {'PASS' if expect_pass else 'FAIL'}): {label}\n               | {tail}")
            shutil.rmtree(t, ignore_errors=True)
            return ok == expect_pass

        def rep(a: str, b: str, count: int = -1):
            def _e(s: str) -> str:
                assert a in s, f"pattern not found: {a!r}"
                return s.replace(a, b, count)
            return _e

        node_b_args = "            self.dirs[1],\n            self.ports[1],\n            regtest=True,\n            rpcuser=self.obs_user,\n            rpcpassword=self.obs_password,\n        )"
        node_a_args = "            self.dirs[0],\n            self.ports[0],\n            regtest=True,\n        )"
        ok_all &= mutated("harness<->adapter contract broken: nca.ColdNamecoinObserver( -> nca.NoSuchObserver(, .pre_effect_recheck( -> .no_such_method(",
                          lambda s: rep("obs1.pre_effect_recheck(", "obs1.no_such_method(")(rep("nca.ColdNamecoinObserver(", "nca.NoSuchObserver(")(s)), True)
        ok_all &= mutated("cold observer pointed at the WRITER node A (self.dirs[0]/ports[0], no read-only credential)", rep(node_b_args, node_a_args), True)
        ok_all &= mutated("every live-trace Tier1Verifier relaxed: require_observation_bracket=True -> False (live region only)",
                          rep("require_observation_bracket=True", "require_observation_bracket=False"), True)
        ok_all &= mutated('Trace 01 expectation inverted: mempool revoke ("REFUSE","SEAL_SPENT") -> ("ADMIT", None)',
                          rep('assert (res_mempool_revoke.verdict, res_mempool_revoke.refusal_code) == ("REFUSE", "SEAL_SPENT")',
                              'assert (res_mempool_revoke.verdict, res_mempool_revoke.refusal_code) == ("ADMIT", None)'), True)
        ok_all &= mutated("Trace 01 Q5 path removed: recipient_auth_proof dropped from the invocation bundle (PASS line still says 'Trace 01 Q5')",
                          rep('        "recipient_auth_proof": bob_auth_proof,\n        "recipient_manifest": bob_man,\n    }', "    }"), True)
        ok_all &= mutated("all eight run_trace_0N bodies replaced by `raise`", lambda s: stub_live_traces(s + "\n")[0], True)
        print("   positive controls - what the self-check DOES catch (so the PASSes above are not a broken PoC):")
        ok_all &= mutated("control: unknown reference symbol in a live trace (sl.sign_envelope -> sl.no_such_fn, first use)",
                          rep("sl.sign_envelope(", "sl.no_such_fn(", 1), False)
        ok_all &= mutated('control: unregistered refusal-code literal in a live trace ("SEAL_SPENT" -> "SEAL_SPENTT", first use)',
                          rep('"SEAL_SPENT"', '"SEAL_SPENTT"', 1), False)

        print()
        print("RESULT:", "[CONFIRMED] forged / deleted evidence and a gutted or relaxed live harness pass every offline gate" if ok_all
              else "[NOT-REPRODUCED] at least one expectation above did not hold")
        return 0 if ok_all else 1
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
