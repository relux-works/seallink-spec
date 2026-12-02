#!/usr/bin/env python3
"""PoC (H-2a): security-relevant binding checks in the reference verifier can be DELETED and the reference still passes
every published artifact (all 9 vector suites incl. traces, 90 matrix cases, 1762 security cases, schema fixtures).

So a clean-room implementation that omits any of these checks is "100% conformant" while being exploitable, e.g.
(1) a Fixed-Depth-256 SMT absence proof for an UNRELATED key is accepted as proof that a revoked item is not revoked;
(2) a 0x13 rebind candidate binding for a DIFFERENT origin is accepted;
(3)/(4) a predecessor log of another role / another issuer is accepted in a 0x14 handover chain;
(5) a guardian-slot spend that fails Witness Profile W is accepted in the slot walk.
The shipped mutation audit reports these sites as "killed" only because the verifier's private self_test() catches them.

Each probe deletes ONE condition (replaced by `False` inside its `or` chain) in a temp copy of the repo and runs the
published-artifact oracle (speclint.verify_all_vectors + speclint.verify_jsonschema, no self_test). A control probe that
must be killed proves the oracle is live. Run from repo root (~1-3 min, 3 processes).
"""
import concurrent.futures, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VER = "tools/seallink_verifier.py"
PROBES = [  # (unique needle in VER, replacement, meaning, control?)
    ("recency_k: int = 432,", "recency_k: int = 431,", "control: K = 432 -> 431 (must be killed)", True),
    ('or smt_proof.get("key_str") != denial_key', "or False", "SMT denial proof bound to the item's denial key", False),
    ('cand.get("binding_mode") != "voluntary"\n            or cand["origin_id"] != origin_id',
     'cand.get("binding_mode") != "voluntary"\n            or False', "0x13 rebind candidate bound to this origin_id", False),
    ('or pt_p["role"] != role\n', "or False\n", "0x14 predecessor log bound to the same role", False),
    ('or not _same_actor_reg(pt_p["issuer"], issuer_pin)', "or False", "0x14 predecessor log bound to the same issuer", False),
    ("or not self._tx_satisfies_witness_w(u_tx, chain)", "or False", "guardian-slot spend satisfies Witness Profile W", False),
]
ORACLE = r'''
import json, sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root / "tools"))
import speclint as sp
vecs = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((root / "vectors").glob("*.json"))}
codes = {c["code"] for c in json.loads((root / "registry/refusal-codes.json").read_text())["codes"]}
errs = []
try:
    sp.verify_all_vectors(vecs, codes, True, errs, fail_fast=True)
    if not errs:
        schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted((root / "schemas").glob("*.schema.json"))}
        sp.verify_jsonschema(schemas, vecs, True, errs, [])
except Exception as exc:
    errs.append(f"{type(exc).__name__}: {exc}")
print(json.dumps(errs[:1]))
'''

def run_probe(probe):
    needle, repl, meaning, control = probe
    with tempfile.TemporaryDirectory(prefix="seallink-bindprobe-") as d:
        dst = Path(d) / "repo"
        for sub in ("tools", "schemas", "registry", "vectors", "conformance"):
            shutil.copytree(ROOT / sub, dst / sub, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        src = (dst / VER).read_text(encoding="utf-8")
        assert src.count(needle) == 1, (needle, src.count(needle))
        line_no = src[: src.index(needle)].count("\n") + 1
        (dst / VER).write_text(src.replace(needle, repl, 1), encoding="utf-8")
        (Path(d) / "oracle.py").write_text(ORACLE, encoding="utf-8")
        p = subprocess.run([sys.executable, "-B", str(Path(d) / "oracle.py"), str(dst)], capture_output=True, text=True, timeout=1200)
        try:
            errs = json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            errs = [f"oracle crashed: {p.stderr.strip()[-200:]}"]
        return probe, line_no, errs

def smt_false_admit_demo() -> bool:
    """Unit-level: what deleting the SMT key binding means. Item X is revoked in the log's SMT; an ABSENCE proof for an
    unrelated key Y under the very same denials_root is presented for X."""
    sys.path.insert(0, str(ROOT / "tools"))
    sys.dont_write_bytecode = True
    import seallink_ref as sl
    import seallink_verifier as sv
    kv = {"target:" + "aa" * 32 + "|*": sl.sha256(b"revocation-record").hex()}   # X is revoked
    root = sl.smt_root(kv)
    x_key = next(iter(kv))
    y_proof = sl.smt_prove(kv, "target:" + "bb" * 32 + "|*")                 # absence proof for unrelated Y
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = sv.ChainView({"network": "main", "genesis": v.pinned_genesis, "tip_height": 1, "tip_hash": "00" * 32,
                       "blocks": {"00" * 32: 1}, "txs": {}, "utxos": {}, "names": {}, "now": 1})
    args = (y_proof, root, x_key, None, "11" * 32, "notary", {}, 1, ch)
    orig = v._check_smt_denial(*args)
    src = Path(sv.__file__).read_text(encoding="utf-8")
    patched_src = src.replace('or smt_proof.get("key_str") != denial_key', "or False", 1)
    mod = type(sys)("seallink_verifier_patched"); mod.__file__ = sv.__file__
    sys.modules["seallink_verifier_patched"] = mod
    exec(compile(patched_src, sv.__file__, "exec"), mod.__dict__)
    vp = mod.Tier1Verifier(enabled_modules=mod.ALL_OPTIONAL_MODULES)
    chp = mod.ChainView({"network": "main", "genesis": vp.pinned_genesis, "tip_height": 1, "tip_hash": "00" * 32,
                         "blocks": {"00" * 32: 1}, "txs": {}, "utxos": {}, "names": {}, "now": 1})
    patched = vp._check_smt_denial(y_proof, root, x_key, None, "11" * 32, "notary", {}, 1, chp)
    print(f"[unit] revoked item X, absence proof for unrelated Y (proof verifies on its own: {sl.smt_verify_proof(y_proof)})")
    print(f"[unit] reference verifier            -> {orig!r}  (refused)")
    print(f"[unit] key binding deleted           -> {patched!r}  (None = treated as NOT revoked -> false admit)")
    return orig is not None and patched is None


if __name__ == "__main__":
    demo_ok = smt_false_admit_demo()
    with concurrent.futures.ProcessPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(run_probe, PROBES))
    survivors, control_ok = [], True
    for (needle, repl, meaning, control), line_no, errs in results:
        shown = needle.strip().splitlines()[-1].strip()
        print(f"[{'KILLED  ' if errs else 'SURVIVED'}] {VER}:{line_no + needle.strip().count(chr(10))} delete `{shown}`  ({meaning})")
        if errs:
            print(f"           first failing published check: {errs[0][:120]}")
        if control and not errs:
            control_ok = False
        if not control and not errs:
            survivors.append(meaning)
    if control_ok and survivors and demo_ok:
        print(f"CONFIRMED: {len(survivors)} security binding checks can be deleted while every published vector still passes "
              f"(the SMT one turns a revoked item into an admit via an unrelated absence proof): {survivors}")
        sys.exit(0)
    print("NOT REPRODUCED"); sys.exit(1)
