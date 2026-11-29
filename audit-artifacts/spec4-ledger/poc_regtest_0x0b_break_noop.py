#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
the Trace 08 "live `0x0B` credential-break" is a stray OP_RETURN that is not a break under SPEC-05, is never observed or
verified, leaves no trace in observed-traces.json, and is "checked" by an assertion that cannot fail.

Claims under test
  * conformance/traces-regtest/README.md:27  "... closing log to `LOG_COMPROMISED` -> live `0x0B` `credential-break` frame + `B-08` ..."
  * README.md:61                             "... `0x14` `role="cred"` lifecycle/RBF/handover/fraud + `0x0B` break ..."
  * CHANGELOG.md:38                          "... new **Trace 08** (**18 live verdicts**) proving ... absent-slot fraud + live `0x0B` break ..."
  * .github/workflows/release.yml:127        "... `0x14` `role="cred"` lifecycle/RBF/handover/fraud + `0x0B` break ..."
Rule
  * spec/SPEC-05-contracts-and-credentials.md:97  "the actor's cold `name_owner` `ScriptPolicy` broadcasts an `OP_NAME_UPDATE` (...
    signed `SIGHASH_ALL`) containing the 50-byte `0x0b` frame"; :98 the break is reconstructed "directly from the name history - using
    the confirmed spent previous name output `name_input`"; :99 anchors at `h_anchor >= h_c` refuse `CRED_ISSUER_CLOSED`.
Reality (conformance/traces-regtest/run_traces_regtest.py L4312-4329)
  * the transaction carrying the `0x0B` frame spends ONE funding coin of the cluster funder key and pays change back to it: it is not
    an OP_NAME_UPDATE of id/t8-univ, does not spend the `name_input` its own `seallink-credential-break/1` object names, and is not
    signed by the name owner;
  * the only statement after the broadcast is `assert len(brk_tx) == 64` (a txid is always 64 hex chars);
  * no later ColdNamecoinObserver view or verifier call involves it; observed-traces.json has no key for it and no CRED_ISSUER_CLOSED.

The audited checkout is never modified; the one mutation is applied to a scratch copy under .temp/spec4-ledger/regtest-checks/
that is removed on exit. Exit status: 0 iff the issue reproduces.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable
SCRATCH_PARENT = ROOT / ".temp" / "spec4-ledger" / "regtest-checks"
TR = Path("conformance") / "traces-regtest"
RUNNER = TR / "run_traces_regtest.py"
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

results: list[bool] = []


def check(ok: bool, msg: str) -> bool:
    print(f"   [{'CONFIRMED' if ok else 'NOT-REPRODUCED'}] {msg}")
    results.append(ok)
    return ok


def trace08(src: str) -> ast.FunctionDef:
    return next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "run_trace_08")


def return_keys(fn: ast.FunctionDef) -> tuple[list[str], list[str]]:
    ret = [n for n in fn.body if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict)][-1].value
    keys = [k.value for k in ret.keys]
    vd = next(v for k, v in zip(ret.keys, ret.values) if k.value == "verdicts")
    return keys, [k.value for k in vd.keys]


def main() -> int:
    print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.\n")
    src = (ROOT / RUNNER).read_text(encoding="utf-8")
    lines = src.splitlines()
    fn = trace08(src)

    print("== 1. What the harness actually broadcasts as the 'credential break' ==")
    brk_assign = next(n for n in ast.walk(fn) if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Tuple)
                      and [e.id for e in n.targets[0].elts if isinstance(e, ast.Name)] == ["brk_tx", "brk_raw"])
    call = brk_assign.value
    ins, outs = call.args[0], call.args[1]
    in_src = [ast.unparse(e) for e in ins.elts]
    out_src = [ast.unparse(e) for e in outs.elts]
    stmt_src = ast.get_source_segment(src, brk_assign) or ""
    print(f"   L{brk_assign.lineno}: inputs  = {in_src}")
    for o in out_src:
        print(f"           output  = {o[:150]}")
    brk_p = next(n for n in ast.walk(fn) if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "brk_p")
    name_input_src = next(ast.unparse(v) for k, v in zip(brk_p.value.keys, brk_p.value.values) if k.value == "name_input")
    print(f"   L{brk_p.lineno}: the break object it commits to says name_input = {name_input_src}")
    check(in_src == ["f_all[fi]"] and "encode_name_output" not in stmt_src and "NAME_UPDATE" not in stmt_src and "univ_rec" not in stmt_src,
          "the 0x0B transaction spends only a cluster funding coin: no id/t8-univ name input, no OP_NAME_UPDATE output, not owner-signed "
          "(SPEC-05:97 requires the owner's OP_NAME_UPDATE to contain the frame)")
    uses = [(n.lineno, lines[n.lineno - 1].strip()) for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == "brk_tx" and isinstance(n.ctx, ast.Load)]
    print(f"   every read of `brk_tx` in run_trace_08: {uses}")
    check(len(uses) == 1 and uses[0][1] == "assert len(brk_tx) == 64",
          "the only check on the break is `assert len(brk_tx) == 64`, which can never fail for a txid")
    after = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n, "lineno", 0) > brk_assign.lineno
             and isinstance(n.func, ast.Attribute) and n.func.attr == "build_chain_view"]
    mention = [n.lineno for n in after if any(tok in ast.unparse(n) for tok in ("brk", "dip_env", "cp5_bad", "univ"))]
    print(f"   ColdNamecoinObserver.build_chain_view() calls after the break: {len(after)}; of them referencing the break / the credential / id/t8-univ: {mention or 'none'}")
    check(not mention, "no cold-observer view is ever taken that could contain the break (the only later use of the credential is the synthetic nmc:main call at L4631)")
    print()

    print("== 2. Nothing of it is recorded ==")
    obs = json.loads((ROOT / TR / "observed-traces.json").read_text(encoding="utf-8"))
    t8 = obs["trace_08_draft16_csv65535_cred0x14_sets_fido2_spv"]
    blob = json.dumps(obs)
    keys_like = [k for k in list(t8) + list(t8["verdicts"]) if any(t in k.lower() for t in ("0b", "break", "brk", "issuer_closed"))]
    print(f"   Trace 08 keys: {sorted(k for k in t8 if k != 'verdicts')}")
    check(not keys_like and "CRED_ISSUER_CLOSED" not in blob,
          "observed-traces.json has no txid / height / verdict for the break and CRED_ISSUER_CLOSED appears nowhere in the recorded run")
    print()

    print("== 3. Mutation on a scratch copy: delete the whole 0x0B block ==")
    start = next(i for i, ln in enumerate(lines) if "# Live 0x0b credential-compromise break" in ln)
    end = next(i for i, ln in enumerate(lines) if ln.strip() == "assert len(brk_tx) == 64")
    SCRATCH_PARENT.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="poc-0x0b-", dir=str(SCRATCH_PARENT))).resolve()
    try:
        (base / "tmp").mkdir()
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(base / "tmp")}
        t = base / "copy"
        (t / "tools").mkdir(parents=True)
        for f in ("seallink_ref.py", "seallink_verifier.py", "nc_rpc_adapter.py"):
            shutil.copy2(ROOT / "tools" / f, t / "tools" / f)
        for d in ("registry", "schemas", "conformance"):
            shutil.copytree(ROOT / d, t / d, ignore=shutil.ignore_patterns("__pycache__"))
        p0 = subprocess.run([PY, "-B", str(RUNNER), "--self-check"], cwd=str(t), env=env, capture_output=True, text=True, timeout=300)
        mutated = "\n".join(lines[:start] + lines[end + 1 :]) + "\n"
        (t / RUNNER).write_text(mutated, encoding="utf-8")
        p1 = subprocess.run([PY, "-B", str(RUNNER), "--self-check"], cwd=str(t), env=env, capture_output=True, text=True, timeout=300)
        k0, v0 = return_keys(fn)
        k1, v1 = return_keys(trace08(mutated))
        print(f"   removed runner lines {start + 1}-{end + 1} ({end - start + 1} lines: break object, tx build, broadcast, mine(1), assert)")
        print(f"   baseline copy --self-check: {'PASS' if p0.returncode == 0 else 'FAIL'}   mutated copy --self-check: {'PASS' if p1.returncode == 0 else 'FAIL'}")
        print(f"   run_trace_08 return keys identical: {k0 == k1}; verdict keys identical: {v0 == v1} ({len(v1)} verdicts)")
        check(p0.returncode == 0 and p1.returncode == 0 and k0 == k1 and v0 == v1,
              "with the 0x0B step deleted the harness still type-checks, passes the CI gate and would emit the same 18 verdict keys "
              "(only final_tip_height would drop by the one block mined for it)")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print()

    print("== 4. Reference-verifier semantics: a 0x0b frame outside the name's own update is not a break ==")
    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    case = next(c for c in cases if c.get("id") == "bnd-0b-single-hc-eq-inclusion-refuse")
    inp = case["inputs"]
    ch = inp["chain"]
    v = sv.Tier1Verifier(pinned_network=ch["network"], pinned_genesis=ch["genesis"], require_jsonschema=True)
    ctl = v.verify_issuer_role_at_height(inp["issuer_pin"], inp["envelope"], inp["role"], inp["anchor_height"], sv.ChainView(copy.deepcopy(ch)))
    moved = copy.deepcopy(ch)
    nm = inp["issuer_pin"]["name"]
    upd = next(u for u in moved["names"][nm]["updates"] if "opreturn_hex" in u)
    frame = upd.pop("opreturn_hex")
    dec = sl.decode_opreturn(bytes.fromhex(frame))
    stray = sl.sha256(b"poc-stray-0x0b-tx").hex()
    funder_spk = "0014" + sl.hash160(bytes.fromhex(sl.compressed_pubkey(sl.deterministic_privkey("poc-unrelated-funder")))).hex()
    # harness shape (runner L4322-4325): vout0 = OP_RETURN 0x0B frame, vout1 = change to an unrelated key, confirmed at the same height
    moved["txs"][stray] = {"confirmed_height": upd["confirmed_height"], "inputs": [sv.make_segwit_input(sl.sha256(b"poc-funding").hex(), 0)],
                           "opreturn_hex": frame, "outputs": {"0": {"script_pubkey_hex": frame}, "1": {"script_pubkey_hex": funder_spk}}}
    got = v.verify_issuer_role_at_height(inp["issuer_pin"], inp["envelope"], inp["role"], inp["anchor_height"], sv.ChainView(moved))
    print(f"   vector {case['id']} (frame action={dec.get('action')}, h_c={dec.get('h_c')}) inside the owner's OP_NAME_UPDATE -> {ctl!r}   (expected {case['expected_refusal']!r})")
    print(f"   same frame moved into an unrelated funder-key transaction (the Trace 08 shape)                    -> {got!r}")
    check(ctl == "CRED_ISSUER_CLOSED" and got is None,
          "positive control refuses CRED_ISSUER_CLOSED; the harness-shaped stray frame closes nothing - so the live step cannot have exercised a break")
    print()

    ok = all(results)
    print("RESULT:", "[CONFIRMED] the 'live 0x0B break' is an unverified, non-conformant OP_RETURN guarded by a vacuous assertion" if ok
          else "[NOT-REPRODUCED] at least one expectation above did not hold")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
