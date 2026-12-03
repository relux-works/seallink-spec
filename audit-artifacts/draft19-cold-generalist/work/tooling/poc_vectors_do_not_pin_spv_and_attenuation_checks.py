#!/usr/bin/env python3
"""PoC (conformance tooling): the complete published-vector oracle (all 9 `vectors/*.json` suites, the same oracle
`tools/mutation_audit.py --vectors-only` uses) stays GREEN when core security checks of the reference primitives are
sabotaged — a Tier-2 SPV verifier that accepts ANY Merkle branch, an AuxPoW check that ignores the merged-mining
slot, or a delegation check where ANY child `eq` "narrows" a parent `eq` all pass 100% of the conformance vectors.

Why it matters for the freeze
  CONFORMANCE.md:64 / OPEN-QUESTIONS.md:21  the rc1 gate is "Go and Rust pass 100% of all 9 vectors/*.json suites";
  the vectors are therefore the ONLY oracle for the clean-room implementations (they cannot run Python `self_test()`).
  CHANGELOG.md:7  reports `--vectors-only` 24.1% (266/1102) on tools/seallink_ref.py and describes the survivors as
  "generator/signer/raw-tx/CAuxPow/CBOR edge sites" — the lead auditor's own run (logs/mutation_ref_vectors_only.json:
  266/1102, 520 uncovered + 288 covered-but-surviving) shows they include the verification predicates below.
  .github/workflows/ci.yml:91-117  runs `--vectors-only` for `verifier` only; `conformance/floor.json:58-60` ("ref": {"all": 24.0})
  is read by nothing.

Sabotaged checks (exact single-token edits of tools/seallink_ref.py, applied in memory only; each equals a mutant that
`mutation_audit.py --target ref --vectors-only` classifies `survived`):
  S1 tools/seallink_ref.py:3840  verify_btc_merkle_branch   `idx == 0 and cur == expected_root_le` -> `or`
       (every Merkle inclusion branch of the right depth is accepted, whatever root it produces)
  S2 tools/seallink_ref.py:3981  verify_segwit_name_update_proof  `not cb_branch or not verify_btc_merkle_branch(` -> `and`
       (the coinbase branch that pins the tree depth — the 64-byte-tx / CVE-2017-12842 defence — need not verify)
  S3 tools/seallink_ref.py:4436  verify_namecoin_auxpow   `got_sz == merkle_size and got_nonce == merkle_nonce` -> `or`
  S4 tools/seallink_ref.py:4427  verify_namecoin_auxpow   `ss.find(magic, mpos + 4) != -1 or mpos + 4 != pc` -> `and`
       (merged-mining commitment slot / header uniqueness no longer enforced)
  S5 tools/seallink_ref.py:2951  narrows_predicate        `cop == "eq" and type(cval) ...` -> `cop == "eq" or type(cval) ...`
       (monotonic attenuation SL-ARCH-005: a child `{"eq": X}` is accepted under a parent `{"eq": Y}`)
  C0 (control) schnorr_verify returns True unconditionally -> the oracle MUST go red (shows the harness detects sabotage).

Each variant runs `speclint.verify_all_vectors(...)` (wire/ledger/constraints goldens + 4 traces + 90 matrix cases +
2405 security cases + schema validation of every case) in a forked child. Runtime ~1-3 min (6 children in parallel).
Exit 0 + CONFIRMED when S1..S5 all leave the oracle green and C0 turns it red.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
import sys
import time


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


SABOTAGES = [
    ("S1 merkle-branch root ignored", "verify_btc_merkle_branch",
     "return idx == 0 and cur == expected_root_le", "return idx == 0 or cur == expected_root_le"),
    ("S2 coinbase-branch check weakened", "verify_segwit_name_update_proof",
     'if not cb_branch or not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_branch, merkle_root_le):',
     'if not cb_branch and not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_branch, merkle_root_le):'),
    ("S3 auxpow merkle size/nonce", "verify_namecoin_auxpow",
     "return got_sz == merkle_size and got_nonce == merkle_nonce", "return got_sz == merkle_size or got_nonce == merkle_nonce"),
    ("S4 auxpow mm-header position", "verify_namecoin_auxpow",
     "if ss.find(magic, mpos + 4) != -1 or mpos + 4 != pc:", "if ss.find(magic, mpos + 4) != -1 and mpos + 4 != pc:"),
    ("S5 any child eq narrows parent eq", "narrows_predicate",
     'return cop == "eq" and type(cval) is type(pval) and cval == pval', 'return cop == "eq" or type(cval) is type(pval) and cval == pval'),
    ("C0 control: schnorr_verify always True", "schnorr_verify", None, None),
]


def _child(repo: str, idx: int, w_fd: int) -> None:
    out = {"ok": None, "errors": [], "line": None}
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        sys.dont_write_bytecode = True
        sys.path.insert(0, os.path.join(repo, "tools"))
        os.chdir(repo)
        import seallink_ref as sl  # noqa: E402
        import speclint as sp  # noqa: E402

        name, fn_name, old, new = SABOTAGES[idx]
        fn = getattr(sl, fn_name)
        if old is None:
            sl.schnorr_verify = lambda *a, **k: True  # control
        else:
            src = inspect.getsource(fn)
            assert src.count(old) == 1, f"pattern not found exactly once in {fn_name}"
            first = fn.__code__.co_firstlineno
            out["line"] = first + src[: src.index(old)].count("\n")
            exec(compile(src.replace(old, new), f"<sabotaged {fn_name}>", "exec"), sl.__dict__)
            assert getattr(sl, fn_name) is not fn
        vectors = {n: json.load(open(os.path.join(repo, "vectors", n), encoding="utf-8"))
                   for n in sorted(os.listdir(os.path.join(repo, "vectors"))) if n.endswith(".json")}
        reg = json.load(open(os.path.join(repo, "registry", "refusal-codes.json"), encoding="utf-8"))
        codes = {c["code"] for c in reg["codes"]}
        errs: list[str] = []
        checked = sp.verify_all_vectors(vectors, codes, True, errs, fail_fast=True)
        out["ok"] = not errs
        out["errors"] = [e[:160] for e in errs[:2]]
        out["counts"] = list(checked)
    except BaseException as exc:  # noqa: BLE001
        out["ok"] = False
        out["errors"] = [f"{type(exc).__name__}: {exc}"[:200]]
    os.write(w_fd, json.dumps(out).encode())
    os._exit(0)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    repo = ap.parse_args().repo
    t0 = time.monotonic()
    kids = []
    for i in range(len(SABOTAGES)):
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_fd)
            _child(repo, i, w_fd)
        os.close(w_fd)
        kids.append((pid, r_fd))
    results = []
    for (pid, r_fd), (name, fn_name, old, new) in zip(kids, SABOTAGES):
        buf = b""
        while True:
            b = os.read(r_fd, 65536)
            if not b:
                break
            buf += b
        os.close(r_fd)
        os.waitpid(pid, 0)
        res = json.loads(buf.decode() or '{"ok": false, "errors": ["child died"]}')
        results.append(res)
        where = f"tools/seallink_ref.py:{res['line']} {fn_name}" if res.get("line") else fn_name
        verdict = "ALL PUBLISHED VECTORS STILL PASS" if res["ok"] else f"oracle red: {res['errors'][0] if res['errors'] else '?'}"
        print(f"{name:38s} [{where}] -> {verdict}")
    print(f"(elapsed {time.monotonic() - t0:.0f}s; oracle = speclint.verify_all_vectors over all 9 suites, schema validation on)")
    survived = [r["ok"] for r in results[:-1]]
    control_red = results[-1]["ok"] is False
    print()
    if all(survived) and control_red:
        print("CONFIRMED: with Merkle-root comparison, coinbase-branch verification, AuxPoW slot checks or eq-predicate attenuation disabled, "
              "all 9 published vector suites still pass (the control sabotage is detected) — passing 100% of the vectors does not show a "
              "clean-room verifier implements these checks")
        return 0
    print(f"NOT REPRODUCED: survived={survived} control_red={control_red}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
