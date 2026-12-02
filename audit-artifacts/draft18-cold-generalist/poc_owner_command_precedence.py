#!/usr/bin/env python3
"""PoC (IDEN-01): SPEC-03 §6 lists the owner-command checks as "verify issued_at <= now < expires_at
(INVOKE_TIME_INVALID), check fenced journal continuity, verify target_executor == expected_target_executor
(DEVICE_UNAUTHORIZED), reject replayed nonce (INVOKE_REPLAY)". The published vectors require a DIFFERENT, unstated
precedence (target before journal). We run every `owner_command` vector through the real reference verifier twice:
unchanged, and with a thin pre-check layer that applies exactly the prose order before delegating to the reference
code. A prose-faithful implementation fails published vectors. Run from repo root.
"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

spec = (ROOT / "spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
anchor = "verify `issued_at <= now < expires_at` (`INVOKE_TIME_INVALID`), check fenced journal continuity, verify `target_executor == expected_target_executor` (`DEVICE_UNAUTHORIZED` on mismatch), reject replayed `nonce` values (`INVOKE_REPLAY`)"
ln = next(i for i, l in enumerate(spec.splitlines(), 1) if anchor in l) if anchor in spec else None
print(f"SPEC-03 prose order (line {ln}): time -> journal -> target_executor -> nonce")

orig = sv.Tier1Verifier.verify_owner_command
def prose_order(self, cmd_env, device_proof, is_foreign_service, chain, **kw):
    ok, res = self._verify_object_wire(cmd_env, expected_type="seallink-owner-command/1")
    if not ok:
        return sv.VerifierResult("REFUSE", res)
    p = res["payload"]
    if is_foreign_service:
        return sv.VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
    if self._check_chain_binding(chain) or p["network"] != self.pinned_network or p["genesis"] != self.pinned_genesis:
        return sv.VerifierResult("REFUSE", "CHAIN_MISMATCH")
    if not (p["iat"] <= chain.now < p["exp"]):                       # 1. time
        return sv.VerifierResult("REFUSE", "INVOKE_TIME_INVALID")
    j = kw.get("journal")                                             # 2. journal continuity
    if j is None:
        return sv.VerifierResult("REFUSE", "JOURNAL_LOST")
    j_err = self._check_journal(j)
    if j_err:
        return sv.VerifierResult("REFUSE", j_err)
    ete = kw.get("expected_target_executor")                          # 3. target executor
    if not ete or p["target_executor"] != ete:
        return sv.VerifierResult("REFUSE", "DEVICE_UNAUTHORIZED")
    return orig(self, cmd_env, device_proof, is_foreign_service, chain, **kw)

cases = [c for c in json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"] if c["runner"] == "owner_command"]
def run_all():
    out = {}
    for c in cases:
        rc = c if c["module"] != "core" or "enabled_modules" in c["inputs"] else {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
        out[c["id"]] = bss.execute_security_case(rc, require_jsonschema=True)
    return out
ref = run_all()
sv.Tier1Verifier.verify_owner_command = prose_order
pro = run_all()
sv.Tier1Verifier.verify_owner_command = orig
bad_ref = [cid for cid in ref if ref[cid] != (next(c for c in cases if c["id"] == cid)["expected_verdict"], next(c for c in cases if c["id"] == cid).get("expected_refusal"))]
fails = []
for c in cases:
    exp = (c["expected_verdict"], c.get("expected_refusal"))
    if pro[c["id"]] != exp:
        fails.append((c["id"], exp, pro[c["id"]]))
print(f"owner_command vectors: {len(cases)}; reference verifier failures: {len(bad_ref)}")
print(f"prose-order implementation failures: {len(fails)}")
for cid, exp, got in fails:
    inp = next(c for c in cases if c["id"] == cid)["inputs"]
    print(f"  {cid}: expected {exp}, prose-order gives {got} "
          f"(inputs: journal={'present' if 'journal' in inp else 'ABSENT'}, expected_target_executor={inp.get('expected_target_executor')!r})")
if ln and not bad_ref and fails:
    print(f"CONFIRMED: {len(fails)} published owner_command vector(s) require a check precedence that contradicts the order SPEC-03 §6 lists")
    sys.exit(0)
print("NOT REPRODUCED"); sys.exit(1)
