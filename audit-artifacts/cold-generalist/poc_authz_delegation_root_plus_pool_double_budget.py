#!/usr/bin/env python3
"""PoC (authz): a delegating root grant yields root_cap + pool, not max(root_cap, pool).

R8.5 demands pool_max(q) <= root_cap(q) ("whole-parent aggregate budget"), but the accounting
model debits children only against the child's `own` account and the parent's per-row `row`
account. Nothing links child consumption to the root grant's own quota account, so the root
recipient spends the full root cap directly (free of the template's `where` narrowing) while the
rows spend the full pool on top of it.

Fixture: the published trace-03 parent grant, unmodified (root cap = 6 calls, pool = 6 calls,
group A = 3 rows x 2 calls on station:id/station-a:tools). Children are freshly signed with the
vector's deterministic delegate key and anchored in a simulated ChainView.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
TARGET = "station:id/station-a:tools"
PROSE = [
    "spec/SPEC-06-grants-and-delegation.md:99-105  R8.5 'Whole-parent aggregate budget': sum(rows*cap) <= pool_max(q) AND pool_max(q) <= root_cap(q)",
    "spec/SPEC-06-grants-and-delegation.md:69      accounts debited for a child: child `own` + parent per-row `row` (no whole-parent / root account)",
    "spec/SPEC-06-grants-and-delegation.md:201     'split budgets across ... parent row groups verified under R8.5'",
    "tools/seallink_verifier.py:9156-9162           account_targets = own(leaf) [+ row(root, ordinal)]; root's own:<root_gid> balance is never touched by children",
    "tools/seallink_ref.py:2529-2537                pool <= root cap is checked, then never used for accounting",
]


def h32(label: str) -> str:
    return sl.sha256(f"poc-authz-pool:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    return {"sk": sk, "x": sl.xonly_pubkey(sk), "c": sl.compressed_pubkey(sk)}


def spk(policy: dict) -> str:
    return sl.compile_script_policy(policy)[0].hex()


def main() -> int:
    vec = json.loads((root / "vectors" / "trace-03-delegation-pool-single-use.json").read_text())
    parent = vec["parent_grant"]["object"]
    pp = parent["payload"]
    pid = sl.object_id(pp)
    p_itx = vec["child_1_trace"]["invocation"]["object"]["payload"]["proof_path"][0]["issuance_txid"]
    exec_a = vec["station_a_config"]
    chain = copy.deepcopy(vec["initial_chain_state"])
    w1, dk, csk, st_a, org = kp("t3-worker1-req"), kp("t3-delegate-key"), kp("t3-child-seal-key"), kp("t3-station-a-rcpt"), kp("t3-org-owner")
    assert pp["delegate"]["key"] == dk["x"] and pp["recipient"]["key"] == w1["x"], "fixture key labels changed"

    grp = pp["delegate"]["groups"][0]
    rows_tx = grp["ranges"][0]["txid"]
    row_cap = int(grp["template"]["capabilities"][0]["quotas"][0]["max"])
    rows = grp["ranges"][0]["count"]
    root_cap = int(next(q for c in pp["capabilities"] if c["target"] == TARGET for q in c["quotas"] if q["unit"] == "calls")["max"])
    pool = int(next(q for q in pp["delegate"]["pools"] if q["resource"] == TARGET)["max"])

    # Mint one revocable child per row (ordinals 1..3), each at the full template row cap.
    children = []
    for ordinal in range(1, rows + 1):
        cp = {
            "capabilities": copy.deepcopy(grp["template"]["capabilities"]),
            "executor": {"key": st_a["x"], "name": "id/station-a"},
            "genesis": GENESIS,
            "network": "main",
            "not_after_height": 755000,
            "not_before_height": 750100,
            "parent": {"grant_id": pid, "ordinal": ordinal},
            "recent_block": pp["recent_block"],
            "recipient": {"key": w1["x"], "mode": "key"},
            "revocation": {"construction": "W", "kind": "revocable", "mode": "seal",
                           "seal": {"script_policy": {"kind": "key", "pk": csk["c"]}, "txid": h32(f"seal-{ordinal}"), "vout": 0}},
            "type": "seallink-grant/1",
        }
        env = sl.sign_envelope(cp, [dk["sk"]])
        cid = sl.object_id(cp)
        itx = h32(f"itx-{ordinal}")
        prep = {"genesis": GENESIS, "grant_content_addr": sl.content_addr(env), "grant_id": cid, "type": "seallink-issuance/1"}
        seal = cp["revocation"]["seal"]
        chain["txs"][seal["txid"]] = {
            "confirmed_height": 750101,
            "inputs": [sv.make_segwit_input(h32(f"fund-{ordinal}"), 0)],
            "outputs": {"0": {"script_pubkey_hex": spk(seal["script_policy"])}, "1": {"script_pubkey_hex": spk({"kind": "key", "pk": org["c"]})}},
        }
        chain["txs"][itx] = {
            "confirmed_height": 750102,
            "inputs": [sv.make_segwit_input(rows_tx, ordinal - 1), sv.make_segwit_input(seal["txid"], 1)],
            "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep).hex(), 0x00).hex(),
            "outputs": {},
        }
        chain["txs"][rows_tx]["outputs"][str(ordinal - 1)]["spent_by_txid"] = itx
        children.append((env, cid, itx))

    v = sv.Tier1Verifier()
    ch = sv.ChainView(chain)
    jr = sv.FencedJournal.from_dict({"journal_id": h32("journal")})

    def invoke(path: list, bundle: dict, tool: str, nonce: str) -> sv.VerifierResult:
        payload = {
            "action": "agent/tool",
            "arguments": {"input_sha256": h32("in-" + nonce), "max_output_bytes": "10", "tool_name": tool},
            "executor": {"key": st_a["x"], "name": "id/station-a"},
            "exp": 1795221000, "genesis": GENESIS, "iat": 1795220000, "network": "main",
            "nonce": h32("nonce-" + nonce), "proof_path": path, "target": TARGET, "type": "seallink-invocation/1",
        }
        return v.verify_invocation(sl.sign_envelope(payload, [w1["sk"]]), bundle, ch, jr, exec_a)

    root_admits = 0
    for i in range(root_cap + 2):
        # tool "deploy-prod" is OUTSIDE the template's where {tool_name in [git-diff, pytest]}: the root capability has no `where`.
        r = invoke([{"grant_id": pid, "issuance_txid": p_itx}], {"grants": [parent]}, "deploy-prod", f"root-{i}")
        root_admits += r.verdict == "ADMIT"
    child_admits = 0
    for env, cid, itx in children:
        for i in range(row_cap + 1):
            r = invoke([{"grant_id": pid, "issuance_txid": p_itx}, {"grant_id": cid, "issuance_txid": itx}], {"grants": [parent, env]}, "pytest", f"c-{cid[:8]}-{i}")
            child_admits += r.verdict == "ADMIT"

    total = root_admits + child_admits
    print("Violated / relevant rules:")
    for p in PROSE:
        print("  -", p)
    print()
    print(f"signed root capability quota (calls on {TARGET}) : {root_cap}")
    print(f"signed delegate.pools entry for the same quota key      : {pool}   (R8.5: pool <= root cap holds: {pool <= root_cap})")
    print(f"rows x template row cap                                 : {rows} x {row_cap} = {rows * row_cap}")
    print()
    print(f"expected by prose (root cap bounds the whole parent)   : <= {root_cap} admitted calls in total")
    print(f"actual: root recipient direct (no template `where`)     : {root_admits} ADMIT")
    print(f"actual: children via rows                               : {child_admits} ADMIT")
    print(f"actual: total admitted calls under ONE root grant       : {total}")
    print("journal balances (scope, used):")
    for (scope, qkey, _bucket), used in sorted(jr.quotas_used.items()):
        if "calls" in qkey:
            print(f"    {scope[:24]}..  {used}")
    ok = total > root_cap and total == root_cap + rows * row_cap
    print()
    print("RESULT: CONFIRMED" if ok else "RESULT: NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
