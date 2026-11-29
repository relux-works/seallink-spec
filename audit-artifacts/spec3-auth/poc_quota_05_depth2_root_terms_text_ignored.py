#!/usr/bin/env python3
"""
PoC QUOTA-05 (LOW) - Text-vs-Effect invariant is enforced on the LEAF grant only: a mechanical
effect executor admits a depth-2 invocation whose ROOT (parent) grant carries `terms_text`.

Normative text
  * SPEC-06 §1.5 (`SL-GRNT-005`): "Any mechanical effect executor (`mail/*`, `agent/tool`,
    `agent/session`, ...) **MUST** refuse **any grant containing `terms_text`**
    (`GRANT_TEXT_FORBIDDEN`)."  SPEC-06 §4 Step 11c: "Mechanical effect text ban".
  * PROFILE-agent-v1 §3: `agent/tool` = "Mechanical effect (`GRANT_TEXT_FORBIDDEN`)".
  * A depth-2 invocation presents TWO grants (`proof_path = [parent, child]`); the parent is the
    grant that carries the issuer's signature and all delegated authority.

Verifier: tools/seallink_verifier.py `admit_and_reserve` l.9035-9037
      if act_meta.get("mechanical", True) and "terms_text" in leaf_gp:
          return VerifierResult("REFUSE", "GRANT_TEXT_FORBIDDEN")
  (`root_gp` is never inspected.)

Why it matters: the issuer's prose on the root ("children may only ... on weekdays ...") is
operative text that a mechanical executor cannot enforce. Invoked directly, that root is refused;
routed through a child signed by `delegate.key` (which simply omits the text) the same authority is
exercised with the prose silently dropped - exactly the outcome SL-GRNT-005 exists to prevent.
Interpretation note: the finding relies on reading "any grant" as "any grant in the presented
proof path" (the only reading under which the invariant survives delegation).

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_quota_05_depth2_root_terms_text_ignored.py
Exit status: 0 iff the root-with-text / child-without-text chain is admitted while both controls refuse.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Callable

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402  (imported as a module only; nothing is rebuilt)

GEN = brm.GENESIS_MAIN
PROSE = "Children may run the test-suite on weekdays only and must never touch release branches."


def _iss_digest(env: dict[str, Any]) -> str:
    prep = {
        "genesis": GEN,
        "grant_content_addr": sl.content_addr(env),
        "grant_id": sl.object_id(env["payload"]),
        "type": "seallink-issuance/1",
    }
    return sl.signing_digest(prep).hex()


def build(
    parent_mut: Callable[[dict[str, Any]], None] | None = None,
    child_mut: Callable[[dict[str, Any]], None] | None = None,
    root_only: bool = False,
) -> dict[str, Any]:
    """Stock `_delegation_fx()` (root -> child, `agent/tool`) with re-signed / re-anchored mutations."""
    f = brm._delegation_fx()
    parent_env, child_env = f["bundle"]["grants"]
    pp = copy.deepcopy(parent_env["payload"])
    cp = copy.deepcopy(child_env["payload"])
    if parent_mut:
        parent_mut(pp)
    parent_env = sl.sign_envelope(pp, [f["_keys"]["alice_gr"]["sk"]])
    pid = sl.object_id(pp)
    cp["parent"]["grant_id"] = pid
    if child_mut:
        child_mut(cp)
    child_env = sl.sign_envelope(cp, [f["_del_k"]["sk"]])
    cid = sl.object_id(cp)
    p_itx, c_itx = brm._h32("p-iss-tx"), brm._h32("c-iss-tx")
    f["chain"]["txs"][p_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(parent_env)).hex()
    f["chain"]["txs"][c_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _iss_digest(child_env)).hex()
    ip = copy.deepcopy(f["invocation"]["payload"])
    ip["proof_path"] = [{"grant_id": pid, "issuance_txid": p_itx}]
    if not root_only:
        ip["proof_path"].append({"grant_id": cid, "issuance_txid": c_itx})
    f["invocation"] = sl.sign_envelope(ip, [f["_keys"]["agent_req"]["sk"]])
    f["bundle"]["grants"] = [parent_env, child_env]
    return f


def verdict(f: dict[str, Any]) -> str:
    v = sv.Tier1Verifier(  # exact vectors/RUNNERS.md §2 defaults
        pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, allow_window_only=False,
        enforce_schemas=True, require_jsonschema=True,
    )
    res = v.verify_invocation(
        f["invocation"], f["bundle"], sv.ChainView(f["chain"]), sv.FencedJournal.from_dict(f["journal"]), f["executor_cfg"]
    )
    return res.verdict if res.verdict != "REFUSE" else str(res.refusal_code)


def add_text(gp: dict[str, Any]) -> None:
    gp["terms_text"] = PROSE


def main() -> int:
    base = verdict(build())
    root_direct = verdict(build(parent_mut=add_text, root_only=True))
    child_text = verdict(build(child_mut=add_text))
    attack = verdict(build(parent_mut=add_text))

    print("positive control  root(no text)  -> child(no text), agent/tool          :", base)
    print("negative control  root(TEXT) invoked directly (depth 1), agent/tool     :", root_direct)
    print("negative control  root(no text)  -> child(TEXT), agent/tool             :", child_text)
    print("ATTACK            root(TEXT)     -> child(no text), agent/tool          :", attack)
    ok = base == "ADMIT" and root_direct == "GRANT_TEXT_FORBIDDEN" and child_text == "GRANT_TEXT_FORBIDDEN" and attack == "ADMIT"

    print()
    print("observed     : ADMIT - mechanical `agent/tool` executed under a proof path whose root grant carries terms_text")
    print("spec-expected: REFUSE GRANT_TEXT_FORBIDDEN (SL-GRNT-005: 'MUST refuse any grant containing terms_text')")
    print("RESULT:", "DEVIATION REPRODUCED" if ok else "not reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
