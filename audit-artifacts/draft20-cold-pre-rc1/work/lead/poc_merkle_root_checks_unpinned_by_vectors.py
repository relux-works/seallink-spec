#!/usr/bin/env python3
"""PoC: the published vectors still do not pin the Tier-2 SPV Merkle-root comparisons — the two draft.20 vectors
that were added to close this (draft.19 finding H-18, sabotages S1 and S2) are refused by the *depth* check instead.

Claim under test (CHANGELOG.md:24 `D20-FIX-20`, tools/build_draft20_suite.py:1805 "ALL 5 R19-4 H-18 seallink_ref.py
Sabotage Pins S1..S5", CHANGELOG.md:3 "86 D20/H-18 conformance vectors"):
  * `d20-s1-merkle-branch-wrong-root-matching-depth-refuse`  — "Tier-2 Merkle branch with idx==0 (matching depth) but
    wrong sibling hash MUST refuse"
  * `d20-s2-coinbase-merkle-branch-nonempty-bogus-refuse`

What the vectors actually contain: the honest proof has a depth-2 tree (`coinbase_merkle_branch` and `txid_branch`
both have 2 entries). The S1 vector replaces `txid_branch` by ONE hash, the S2 vector replaces
`coinbase_merkle_branch` by ONE hash. Both are therefore refused by the equal-depth rule
(tools/seallink_ref.py Step 3: `len(txid_branch) != d_tree`, PROFILE-artifact-v1 SegWitNameUpdateProof check) before
any hash is compared with the block header's Merkle root.

Part A — sabotage the reference (in memory, in forked children) and run the published vectors as the only oracle
         (`speclint.verify_all_vectors(..., include_mutation_tests=False)`: 9 suites, schema validation on):
   S1   verify_btc_merkle_branch            `return idx == 0 and cur == expected_root_le` -> `return idx == 0`
        (no Merkle branch is ever compared with a root: txid tree, coinbase branch, AuxPoW parent coinbase branch)
   S1'  same line, the original draft.19 sabotage (`and` -> `or`)
   S2   verify_segwit_name_update_proof     coinbase branch root check removed (length check kept)
   S2'  verify_legacy_firstupdate_proof     coinbase branch root check removed (length check kept)
   S3   verify_segwit_name_update_proof     txid branch root check removed
   C0   control: schnorr_verify always True -> the oracle MUST turn red
Part B — constructive: take the published S1 vector, restore the honest `txid_branch` (it is published inside the S2
         vector) and corrupt its FIRST sibling, keeping the depth. The untouched reference refuses it; the S1-sabotaged
         reference ADMITs it. That is the vector the suite is missing.

Exit 0 + `CONFIRMED` when at least S1 and S2 leave every published vector green while the control is detected and
Part B shows the unmasked negative separates the two implementations.
"""
from __future__ import annotations

import argparse
import copy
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


CB_OLD = 'not (1 <= len(cb_branch) <= 32) or not verify_btc_merkle_branch(cb_tx["txid_le"], 0, cb_branch, merkle_root_le):'
CB_NEW = 'not (1 <= len(cb_branch) <= 32):'
SABOTAGES = [
    ("S1  Merkle root never compared", "verify_btc_merkle_branch", "return idx == 0 and cur == expected_root_le", "return idx == 0"),
    ("S1' root compared with `or`", "verify_btc_merkle_branch", "return idx == 0 and cur == expected_root_le", "return idx == 0 or cur == expected_root_le"),
    ("S2  SegWit proof: coinbase branch root unchecked", "verify_segwit_name_update_proof", CB_OLD, CB_NEW),
    ("S2' legacy proof: coinbase branch root unchecked", "verify_legacy_firstupdate_proof", CB_OLD, CB_NEW),
    ("S3  SegWit proof: txid branch root unchecked", "verify_segwit_name_update_proof",
     'if not verify_btc_merkle_branch(tx["txid_le"], tx_index, txid_branch, merkle_root_le):', "if False:"),
    ("C0  control: schnorr_verify always True", "schnorr_verify", None, None),
]
S1_ID = "d20-s1-merkle-branch-wrong-root-matching-depth-refuse"
S2_ID = "d20-s2-coinbase-merkle-branch-nonempty-bogus-refuse"


def _proofs(o, out):
    if isinstance(o, dict):
        if "txid_branch" in o and "coinbase_merkle_branch" in o:
            out.append(o)
        for v in o.values():
            _proofs(v, out)
    elif isinstance(o, list):
        for v in o:
            _proofs(v, out)
    return out


def _apply(sl, idx: int):
    name, fn_name, old, new = SABOTAGES[idx]
    fn = getattr(sl, fn_name)
    if old is None:
        sl.schnorr_verify = lambda *a, **k: True
        return None
    src = inspect.getsource(fn)
    assert src.count(old) == 1, f"pattern not found exactly once in {fn_name}"
    line = fn.__code__.co_firstlineno + src[: src.index(old)].count("\n")
    exec(compile(src.replace(old, new), f"<sabotaged {fn_name}>", "exec"), sl.__dict__)
    assert getattr(sl, fn_name) is not fn
    return line


def _child(repo: str, idx: int, w_fd: int) -> None:
    out = {"ok": None, "errors": [], "line": None, "partB": None}
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        sys.dont_write_bytecode = True
        sys.path.insert(0, os.path.join(repo, "tools"))
        os.chdir(repo)
        import build_security_suite as bss  # noqa: E402
        import seallink_ref as sl  # noqa: E402
        import speclint as sp  # noqa: E402

        vectors = {n: json.load(open(os.path.join(repo, "vectors", n), encoding="utf-8"))
                   for n in sorted(os.listdir(os.path.join(repo, "vectors"))) if n.endswith(".json")}
        cases = {c["id"]: c for c in vectors["security-conformance.json"]["cases"]}
        s1, s2 = cases[S1_ID], cases[S2_ID]
        honest_txid_branch = _proofs(s2["inputs"]["page"], [])[0]["txid_branch"]
        pristine = copy.deepcopy(s1)
        _proofs(pristine["inputs"]["page"], [])[0]["txid_branch"] = list(honest_txid_branch)
        unmasked = copy.deepcopy(pristine)
        pr = _proofs(unmasked["inputs"]["page"], [])[0]
        pr["txid_branch"] = ["5a" * 32] + list(honest_txid_branch[1:])  # same depth, wrong first sibling
        out["shape"] = {"honest_depth": len(honest_txid_branch), "s1_vector_txid_branch_len": len(_proofs(s1["inputs"]["page"], [])[0]["txid_branch"]),
                        "s1_vector_coinbase_branch_len": len(_proofs(s1["inputs"]["page"], [])[0]["coinbase_merkle_branch"]),
                        "s2_vector_coinbase_branch_len": len(_proofs(s2["inputs"]["page"], [])[0]["coinbase_merkle_branch"]),
                        "s2_vector_txid_branch_len": len(_proofs(s2["inputs"]["page"], [])[0]["txid_branch"])}
        before = {"pristine": bss.execute_security_case(pristine, require_jsonschema=True),
                  "unmasked": bss.execute_security_case(unmasked, require_jsonschema=True)}
        out["line"] = _apply(sl, idx)
        after = {"pristine": bss.execute_security_case(pristine, require_jsonschema=True),
                 "unmasked": bss.execute_security_case(unmasked, require_jsonschema=True),
                 "published_s1": bss.execute_security_case(s1, require_jsonschema=True),
                 "published_s2": bss.execute_security_case(s2, require_jsonschema=True)}
        out["partB"] = {"before": before, "after": after}
        codes = {c["code"] for c in json.load(open(os.path.join(repo, "registry", "refusal-codes.json"), encoding="utf-8"))["codes"]}
        errs: list[str] = []
        checked = sp.verify_all_vectors(vectors, codes, True, errs, fail_fast=True, include_mutation_tests=False)
        out["ok"] = not errs
        out["errors"] = [e[:170] for e in errs[:2]]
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
    sh = results[0].get("shape", {})
    print("Shape of the two draft.20 vectors that were meant to pin the root comparisons:")
    print(f"  honest proof: coinbase_merkle_branch and txid_branch both have {sh.get('honest_depth')} entries (depth-{sh.get('honest_depth')} tree)")
    print(f"  {S1_ID}: txid_branch has {sh.get('s1_vector_txid_branch_len')} entry, coinbase_merkle_branch {sh.get('s1_vector_coinbase_branch_len')}  -> refused by `len(txid_branch) != d_tree`")
    print(f"  {S2_ID}: coinbase_merkle_branch has {sh.get('s2_vector_coinbase_branch_len')} entry, txid_branch {sh.get('s2_vector_txid_branch_len')}  -> d_tree = 1, refused by the same depth rule")
    print("\nPart A — published vectors as the only oracle:")
    for res, (name, fn_name, old, new) in zip(results, SABOTAGES):
        where = f"tools/seallink_ref.py:{res['line']} {fn_name}" if res.get("line") else fn_name
        verdict = "ALL 9 PUBLISHED VECTOR SUITES STILL PASS" if res["ok"] else f"oracle red: {res['errors'][0] if res['errors'] else '?'}"
        print(f"  {name:50s} [{where}] -> {verdict}")
    print("\nPart B — the missing vector (honest proof, first txid sibling corrupted, depth kept):")
    b0 = results[0].get("partB") or {}
    print(f"  untouched reference : honest proof {tuple(b0.get('before', {}).get('pristine', []))}, same-depth wrong sibling {tuple(b0.get('before', {}).get('unmasked', []))}")
    print(f"  S1-sabotaged        : honest proof {tuple(b0.get('after', {}).get('pristine', []))}, same-depth wrong sibling {tuple(b0.get('after', {}).get('unmasked', []))}, "
          f"published S1 vector {tuple(b0.get('after', {}).get('published_s1', []))}, published S2 vector {tuple(b0.get('after', {}).get('published_s2', []))}")
    print(f"(elapsed {time.monotonic() - t0:.0f}s)")
    control_red = results[-1]["ok"] is False
    s1_green, s2_green = results[0]["ok"] is True, results[2]["ok"] is True
    partb = (b0.get("before", {}).get("unmasked", [None])[0] == "REFUSE" and b0.get("after", {}).get("unmasked", [None])[0] != "REFUSE"
             and b0.get("after", {}).get("published_s1", [None])[0] == "REFUSE")
    print()
    if s1_green and s2_green and control_red and partb:
        n_green = sum(1 for r in results[:-1] if r["ok"])
        print(f"CONFIRMED: {n_green}/5 Merkle-root sabotages leave all 9 published vector suites green (control detected); the draft.20 vectors "
              f"d20-s1/d20-s2 are refused by the depth rule, so a verifier that never compares a Merkle branch with the header root passes 100% "
              f"of the vectors yet admits a forged inclusion proof of the right depth")
        return 0
    print(f"NOT REPRODUCED: s1_green={s1_green} s2_green={s2_green} control_red={control_red} partB={partb} all={[r['ok'] for r in results]}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
