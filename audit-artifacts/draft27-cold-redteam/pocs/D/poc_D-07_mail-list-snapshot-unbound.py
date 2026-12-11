#!/usr/bin/env python3
"""D-07 PoC: `mail/list` snapshot_id is not bound to grant / folder / requester (PROFILE-mail §5).

Model (stated assumptions):
  * Agent A holds two concurrent mail/list grants from id/alice on the SAME mailbox target
    `mailbox:id/alice:work`: G1 (broad, no `where`) and G2 (narrow, `where.folder eq "Invoices"`).
  * A lists folder "Personal" under G1 (page 0) -> the provider mints snapshot S (TTL <= 300 s).
  * Alice revokes G1 (mempool spend of G1's revocable seal, witnessed by the provider).
  * A never re-uses G1. It continues paging S with a newly signed invocation under G2 carrying
    `folder = "Invoices"` (inside G2's where-scope) and `snapshot_id = S`.

Section A drives the UNMODIFIED reference Tier1Verifier end-to-end (no stubs).
Section B is a minimal spec-literal provider snapshot store written ONLY from PROFILE-mail §5
(the reference ships no mail/list executor or snapshot store; nothing in tools/ handles
`snapshot_id`). It shows what the admitted request returns.

Exit 0 iff the claim reproduces; exit 2 on fixture/harness error.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl, sv = U.sl, U.sv
TGT = "mailbox:id/alice:work"
SNAP_TTL = 300


def build(revoke_g1: bool, g2_where: dict) -> dict:
    f = U.base_inv_fx()
    k = f["_keys"]
    # G1: broad mail/list grant (reuses the fixture's seal + 0x01 issuance tx)
    gp1 = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    gp1["capabilities"] = [{"action": "mail/list", "target": TGT}]
    U.reanchor_grant(f, gp1)
    g1_env = f["bundle"]["grants"][0]
    g1_id = sl.object_id(gp1)
    # G2: narrow mail/list grant (folder eq Invoices) with its own seal + 0x01 issuance tx
    seal2 = U.kp("d07-seal2")
    seal2_pol = {"kind": "key", "pk": seal2["comp"]}
    seal2_tx, iss2_tx = U.h32("d07-seal2-tx"), U.h32("d07-iss2-tx")
    gp2 = copy.deepcopy(gp1)
    gp2["capabilities"] = [{"action": "mail/list", "target": TGT, "where": g2_where}]
    gp2["revocation"] = {"construction": "W", "kind": "revocable", "mode": "seal",
                         "seal": {"script_policy": seal2_pol, "txid": seal2_tx, "vout": 0}}
    g2_env = sl.sign_envelope(gp2, [k["alice_gr"]["sk"]])
    g2_id = sl.object_id(gp2)
    prep2 = {"genesis": U.GENESIS_MAIN, "grant_content_addr": sl.content_addr(g2_env), "grant_id": g2_id,
             "type": "seallink-issuance/1"}
    f["chain"]["txs"][seal2_tx] = {
        "confirmed_height": 749995,
        "inputs": [sv.make_segwit_input(U.h32("d07-fund2-tx"), 0)],
        "outputs": {"0": {"script_pubkey_hex": U.spk_hex(seal2_pol)},
                    "1": {"script_pubkey_hex": U.spk_hex(f["_alice_owner_pol"])}},
    }
    f["chain"]["txs"][iss2_tx] = {
        "confirmed_height": 749998,
        "inputs": [sv.make_segwit_input(seal2_tx, 1, witness_extra=[k["alice_own"]["comp"]])],
        "opreturn_hex": sl.encode_opreturn(0x01, sl.signing_digest(prep2).hex(), 0x00).hex(),
        "outputs": {},
    }
    if revoke_g1:
        # id/alice revokes G1: spends G1's revocable seal; the provider sees the spend in its mempool.
        seal1_tx, rev_tx = U.h32("alice-seal-tx"), U.h32("d07-revoke-g1-tx")
        seal1_pol = gp1["revocation"]["seal"]["script_policy"]
        f["chain"]["txs"][seal1_tx]["outputs"]["0"]["spent_by_txid"] = rev_tx
        f["chain"]["txs"][rev_tx] = {"in_mempool": True, "inputs": [U.make_policy_input(seal1_tx, 0, seal1_pol)],
                                      "outputs": {"0": {"script_pubkey_hex": U.spk_hex(seal1_pol), "value_sat": 990000}}}
    f.pop("actual_message_meta", None)
    inp = U.normalize_inputs(f)
    base_inv = inp["invocation"]["payload"]

    def inv(gid: str, itx: str, args: dict, n: str) -> dict:
        p = copy.deepcopy(base_inv)
        p["action"] = "mail/list"
        p["arguments"] = args
        p["nonce"] = U.h32("d07-n-" + n)
        p["proof_path"] = [{"grant_id": gid, "issuance_txid": itx}]
        return sl.sign_envelope(p, [k["agent_req"]["sk"]])

    b1 = copy.deepcopy(inp["bundle"])
    b1["grants"] = [g1_env]
    b2 = copy.deepcopy(inp["bundle"])
    b2["grants"] = [g2_env]
    return {"inp": inp, "b1": b1, "b2": b2, "g1": g1_id, "g2": g2_id,
            "inv_g1": lambda a, n: inv(g1_id, U.h32("alice-iss-tx"), a, "g1-" + n),
            "inv_g2": lambda a, n: inv(g2_id, iss2_tx, a, "g2-" + n)}


def verify(S: dict, v, j, env: dict, bundle: dict, meta: dict | None = None):
    return v.verify_invocation(env, bundle, sv.ChainView(S["inp"]["chain"]), j, S["inp"]["executor_cfg"],
                               actual_message_meta=meta)


# ---------------------------------------------------------------------------------------------
# Section B: spec-literal provider snapshot store, written only from PROFILE-mail-v1.md §5 (94-97):
#   (1) page 0 w/o snapshot_id -> provider-local immutable snapshot (snapshot_id, TTL <= 300 s,
#       frozen to matching messages present at that invocation's observation);
#   (2) page >= 1 MUST include snapshot_id and re-run the full SPEC-06 §4 pipeline (verifier ADMIT);
#   (3) seal spent between pages -> page 1 refuses SEAL_SPENT and discards the snapshot;
#   (4) unknown / foreign-provider snapshot_id -> INVOKE_CONSTRAINT_FAILED.
# No rule binds a snapshot to the grant, recipient, target or folder, so the literal store keys by id.
# ---------------------------------------------------------------------------------------------
MAILSTORE = {
    "Personal": [{"message_id": f"p-{i}", "folder": "Personal", "sender_domain": d, "size_bytes": str(900 + i),
                  "received_at": 1795210000 + i}
                 for i, d in enumerate(["clinic.example", "bank.example", "lawyer.example", "family.example", "dating.example"])],
    "Invoices": [{"message_id": f"i-{i}", "folder": "Invoices", "sender_domain": "vendor.example", "size_bytes": "512",
                  "received_at": 1795200000 + i} for i in range(2)],
}
PAGE = 2


class LiteralSnapshotHost:
    def __init__(self, bound: bool = False) -> None:
        self.snaps: dict[str, dict] = {}
        self.bound = bound  # bound=True is the proposed fix: snapshot bound to (grant_id, target, folder)

    def serve(self, verdict, inv_env: dict, grant_id: str, now: int):
        a = inv_env["payload"]["arguments"]
        if verdict.verdict != "ADMIT":
            if verdict.refusal_code == "SEAL_SPENT" and a.get("snapshot_id") in self.snaps:
                del self.snaps[a["snapshot_id"]]  # §5(3) "... and discards the snapshot"
            return ("REFUSE", verdict.refusal_code)
        p = inv_env["payload"]
        if a["page"] == 0 and "snapshot_id" not in a:
            sid = sl.sha256(b"provider-local-snapshot:" + sl.jcs_encode(p)).hex()
            self.snaps[sid] = {"rows": copy.deepcopy(MAILSTORE[a["folder"]]), "created": now,
                               "bind": (grant_id, p["target"], a["folder"])}
            rows = self.snaps[sid]["rows"][:PAGE]
            return ("RESULT", {"snapshot_id": sid, "page": 0, "has_more": len(self.snaps[sid]["rows"]) > PAGE,
                               "messages": rows})
        sid = a.get("snapshot_id")
        snap = self.snaps.get(sid)
        if snap is None or now - snap["created"] > SNAP_TTL:
            return ("REFUSE", "INVOKE_CONSTRAINT_FAILED")
        if self.bound and snap["bind"] != (grant_id, p["target"], a["folder"]):
            return ("REFUSE", "INVOKE_CONSTRAINT_FAILED")
        lo = a["page"] * PAGE
        rows = snap["rows"][lo:lo + PAGE]
        return ("RESULT", {"snapshot_id": sid, "page": a["page"], "has_more": len(snap["rows"]) > lo + PAGE,
                           "messages": rows})


def main() -> None:
    R = U.Result("D-07")
    W2 = {"folder": {"eq": "Invoices"}}
    pre, post = build(False, W2), build(True, W2)
    now = int(pre["inp"]["chain"]["now"])
    v = U.verifier()
    j = U.journal(v, pre["inp"]["journal"])
    host = LiteralSnapshotHost()
    fixed = LiteralSnapshotHost(bound=True)

    # ---------------- t0: G1 still live ----------------
    r = verify(pre, v, j, pre["inv_g2"]({"folder": "Personal", "page": 0}, "nc0"), pre["b2"])
    R.check("[neg-control] G2 (folder eq Invoices) page0 folder=Personal is refused by the reference",
            (r.verdict, r.refusal_code), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    inv_p0 = pre["inv_g1"]({"folder": "Personal", "page": 0}, "p0")
    r0 = verify(pre, v, j, inv_p0, pre["b1"])
    R.check("t0: G1 page0 folder=Personal admitted by the reference", (r0.verdict, r0.refusal_code), ("ADMIT", None))
    kind0, res0 = host.serve(r0, inv_p0, pre["g1"], now)
    fixed.serve(r0, inv_p0, pre["g1"], now)
    S = res0["snapshot_id"]
    R.note(f"provider mints snapshot S={S[:16]}... page0 rows={[m['message_id'] for m in res0['messages']]}")

    # ---------------- t1: G1 revoked (mempool seal spend); attacker pages S via G2 ----------------
    inv_x = post["inv_g2"]({"folder": "Invoices", "page": 1, "snapshot_id": S}, "p1")
    rx = verify(post, v, j, inv_x, post["b2"])
    R.check("[exploit] reference ADMITS G2 page1 folder=Invoices snapshot_id=S (S minted under now-revoked G1 over 'Personal')",
            (rx.verdict, rx.refusal_code), ("ADMIT", None))
    kind, out = host.serve(rx, inv_x, post["g2"], now)
    leaked = out.get("messages", []) if kind == "RESULT" else []
    R.check("[exploit] spec-literal host serves page1 of S for G2's admitted request", kind, "RESULT")
    R.check("[exploit] every served row has folder 'Personal' (outside G2 where.folder eq 'Invoices')",
            bool(leaked) and all(m["folder"] == "Personal" for m in leaked), True)
    R.check("served MailListResult is schema-valid (nothing for a client/auditor to flag)",
            sv.validate_against_schema("schemas/profile-mail.schema.json#/$defs/MailListResult", out, require_jsonschema=True), None)
    R.note(f"leaked after revocation: {[(m['message_id'], m['folder'], m['sender_domain']) for m in leaked]}")

    # ---------------- negative controls ----------------
    kf, of = fixed.serve(rx, inv_x, post["g2"], now)
    R.check("[neg-control / fix] host binding snapshot to (grant_id, target, folder) refuses the same admitted request",
            (kf, of), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    inv_g1p1 = post["inv_g1"]({"folder": "Personal", "page": 1, "snapshot_id": S}, "p1")
    r1 = verify(post, v, j, inv_g1p1, post["b1"])
    R.check("[neg-control] same-grant path works: G1 page1 snapshot=S refuses SEAL_SPENT (PROFILE-mail §5(3))",
            (r1.verdict, r1.refusal_code), ("REFUSE", "SEAL_SPENT"))
    R.check("[neg-control] durable SEAL_SPENT closure persisted for G1's seal", "closure" in U.journal_kinds(j), True)
    host.serve(r1, inv_g1p1, post["g1"], now)  # §5(3) discard happens only via the revoked grant's own page request
    inv_after = post["inv_g2"]({"folder": "Invoices", "page": 2, "snapshot_id": S}, "p2")
    ra = verify(post, v, j, inv_after, post["b2"])
    R.check("(the spec's discard is triggered only if the attacker re-uses revoked G1; afterwards S is gone)",
            host.serve(ra, inv_after, post["g2"], now), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))

    # ---------------- what the reference/issuer could do ----------------
    inv_hook = post["inv_g2"]({"folder": "Invoices", "page": 2, "snapshot_id": S}, "p3")
    rh = verify(post, v, j, inv_hook, post["b2"], meta={"folder": "Personal"})
    R.check("[reference hook] host-fed actual_message_meta{folder: snapshot folder} -> refused (non-normative for mail/list)",
            (rh.verdict, rh.refusal_code), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
    post_w = build(True, {"folder": {"eq": "Invoices"}, "snapshot_id": {"eq": S}})
    vw = U.verifier()
    jw = U.journal(vw, post_w["inp"]["journal"])
    rw = verify(post_w, vw, jw, post_w["inv_g2"]({"folder": "Invoices", "page": 1, "snapshot_id": S}, "w1"), post_w["b2"])
    R.check("[no issuer-side fix] snapshot_id is not where-constrainable (registry/actions.json:31-35) -> WIRE_CONSTRAINT",
            (rw.verdict, rw.refusal_code), ("REFUSE", "WIRE_CONSTRAINT"))
    R.note("spec: profiles/PROFILE-mail-v1.md:94-97 define no snapshot binding; the forged-folder ban (line 86) is mail/read-only")
    R.note("code: tools/seallink_verifier.py:20149-20155 checks where on arguments and re-checks actual_message_meta only if a host "
           "supplies it; zero 'snapshot_id' references in tools/seallink_verifier.py / seallink_ref.py")
    R.finish("CLASS II LOW CONFIRMED")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fixture / harness failure
        print(f"ERROR: {type(exc).__name__}: {exc}")
        sys.exit(2)
