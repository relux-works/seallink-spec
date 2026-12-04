#!/usr/bin/env python3
"""GRANTS-03 PoC: the reference does not follow the "exact deterministic order" of SPEC-06 §4/§5/§6.5.
Five doubly-invalid inputs for which a prose-following clean-room executor emits a different
(verdict, refusal_code) - and in one case a different journal - than tools/seallink_verifier.py.
For (a), (b), (e) a scan of the published suites found no case pinning either order: 0 of 340
`invocation` cases (security-conformance + refusal matrix) combine a foreign (network, genesis) with an
expired window or executor mismatch; 0 `session_lifecycle` steps replay a nonce after `exp`; none of the
17 cases that seed a `recovery` entry re-presents an invocation that already has a cached terminal
receipt - so the Go/Rust gate cannot notice which order an implementation chose.  For the session-open
order there is worse: published vector d19-mc6-so-missing-leaf-grant-before-nonce-refuse (b') REQUIRES
the reference order, i.e. a prose-faithful clean-room implementation FAILS a published vector.

Each sub-case first shows that every fault ALONE produces the code the prose assigns to its step,
then presents both faults together.

(a) Invocation (network, genesis) pin vs Step 2a/2b
    prose  spec/SPEC-06-grants-and-delegation.md:131-134  2a [iat,exp) -> 2b executor -> 3a/4b (network, genesis)
           vectors/RUNNERS.md:121                          "1 Wire -> 2a [iat, exp) -> 2b Executor -> 3 Bundle wire & (network, genesis)"
    code   tools/seallink_verifier.py:12294-12300          CHAIN_MISMATCH is tested BEFORE the iat window and the executor pin
(b) seallink-session-open/1: (grant_id, nonce) replay vs wall-clock window
    prose  spec/SPEC-06-grants-and-delegation.md:179       "Check order ...: ... recovery_epoch_cutoff & single-use (grant_id, nonce) replay (INVOKE_REPLAY ...), wall-clock window ... (SESSION_INVALID), ..."
    code   tools/seallink_verifier.py:13957-13981          window (SESSION_INVALID) -> executor -> grants -> nonce replay
    vector vectors/security-conformance.json               d19-mc6-so-missing-leaf-grant-before-nonce-refuse REQUIRES SESSION_INVALID for a
                                                           replayed nonce + missing leaf grant, i.e. the opposite of the prose order (b')
(c) Step 10a issuer-name-expiry bound vs Step 10c issuance frame
    prose  spec/SPEC-06-grants-and-delegation.md:159,161   10a "... not_after_height <= issuer_name_expiry_at_issuance ... -> GRANT_WINDOW_CLOSED" precedes 10c frame check
    code   tools/seallink_verifier.py:14315-14366          frame / recency / funding first, expiry bound afterwards
(d) Depth-2: Step 10 is evaluated grant-by-grant (root 10a..10c, then leaf), not sub-step by sub-step
    prose  spec/SPEC-06-grants-and-delegation.md:158-163   10a (windows) listed before 10c (seals)
    code   tools/seallink_verifier.py:13507-13558          for pe in ppath: window -> anchor -> seal   (root's SEAL_SPENT + durable closure
                                                           wins over the leaf's GRANT_WINDOW_CLOSED which writes nothing)
(e) Attended-recovery cutoff vs cached receipt
    prose  spec/SPEC-06-grants-and-delegation.md:210       "Any seallink-invocation/1 ... with iat < boundary_header_time MUST refuse INVOKE_REPLAY"
           spec/SPEC-06-grants-and-delegation.md:146       Step 5.6 does not mention the cutoff at all
    code   tools/seallink_verifier.py:12432-12446          cached receipt is returned (ADMIT) before the cutoff is consulted
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True


def _repo() -> str:
    if "--repo" in sys.argv:
        return sys.argv[sys.argv.index("--repo") + 1]
    p = os.path.dirname(os.path.abspath(__file__))
    while not os.path.exists(os.path.join(p, "tools", "seallink_verifier.py")):
        np = os.path.dirname(p)
        if np == p:
            raise SystemExit("repo root not found")
        p = np
    return p


REPO = _repo()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

G = rm.GENESIS_MAIN
_h32 = rm._h32
RESULTS: list[tuple[str, bool]] = []


def verifier(**kw):
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, **kw)


def invoke(f, journal=None):
    j = journal if journal is not None else sv.FencedJournal.from_dict(f["journal"])
    r = verifier().verify_invocation(f["invocation"], f["bundle"], sv.ChainView(f["chain"]), j, f["executor_cfg"],
                                     actual_message_meta=f.get("actual_message_meta"))
    return (r.verdict, r.refusal_code), [e["kind"] for e in j.entries]


def report(tag, single, got, prose):
    differs = got != prose
    RESULTS.append((tag, differs))
    for lbl, val in single:
        print(f"    alone: {lbl:<58} -> {val}")
    print(f"    BOTH : reference = {got}   prose order = {prose}   {'DIVERGES' if differs else 'same'}")


def case_a():
    print("(a) invocation with wrong genesis AND expired [iat, exp)")
    def mk(genesis=None, exp=None, executor=None):
        f = rm._base_invocation_fixture()
        p = copy.deepcopy(f["invocation"]["payload"])
        if genesis:
            p["genesis"] = genesis
        if exp:
            p["exp"] = p["iat"] + 1
        if executor:
            p["executor"] = {"name": "id/somebody-else", "key": p["executor"]["key"]}
        f["invocation"] = sl.sign_envelope(p, [f["_keys"]["agent_req"]["sk"]])
        return f
    s1 = invoke(mk(exp=True))[0]
    s2 = invoke(mk(genesis="11" * 32))[0]
    both = invoke(mk(genesis="11" * 32, exp=True))[0]
    report("a", [("expired window (Step 2a)", s1), ("foreign genesis (Step 3a/4b)", s2)], both, ("REFUSE", "INVOKE_TIME_INVALID"))
    s3 = invoke(mk(executor=True))[0]
    both2 = invoke(mk(genesis="11" * 32, executor=True))[0]
    report("a'", [("executor pin mismatch (Step 2b)", s3)], both2, ("REFUSE", "GRANT_EXECUTOR_MISMATCH"))


def case_b():
    print("(b) replayed seallink-session-open/1 whose exp has meanwhile elapsed")
    f = rm._base_invocation_fixture()
    k = f["_keys"]
    now = f["chain"]["now"]
    p = {"type": "seallink-session-open/1", "network": "main", "genesis": G,
         "executor": {"name": f["executor_cfg"]["name"], "key": f["executor_cfg"]["key"]},
         "proof_path": f["invocation"]["payload"]["proof_path"], "op": "open", "slot_binding": "slot-b", "quotas": [],
         "nonce": _h32("poc3-b-nonce"), "iat": now - 5, "exp": now + 600}
    env = sl.sign_envelope(p, [k["agent_req"]["sk"]])
    v = verifier(enabled_modules=["core", "bearer-sessions"])
    j = sv.FencedJournal(_h32("poc3-b-j"), chain_scope=("main", G))
    r0 = v.verify_session_open(env, f["bundle"], sv.ChainView(f["chain"]), j, f["executor_cfg"])
    r1 = v.verify_session_open(env, f["bundle"], sv.ChainView(f["chain"]), j, f["executor_cfg"])
    later = copy.deepcopy(f["chain"])
    for key in ("now", "tip_header_time", "tip_first_sight", "clock_watermark"):
        later[key] += 700
    r2 = v.verify_session_open(env, f["bundle"], sv.ChainView(later), j, f["executor_cfg"])
    # fresh nonce, expired window only
    p2 = dict(p, nonce=_h32("poc3-b-nonce-2"))
    r3 = v.verify_session_open(sl.sign_envelope(p2, [k["agent_req"]["sk"]]), f["bundle"], sv.ChainView(later), j, f["executor_cfg"])
    print(f"    first open                                                       -> {(r0.verdict, r0.refusal_code)}")
    report("b", [("same envelope replayed inside its window", (r1.verdict, r1.refusal_code)),
                 ("fresh nonce, exp elapsed", (r3.verdict, r3.refusal_code))],
           (r2.verdict, r2.refusal_code), ("REFUSE", "INVOKE_REPLAY"))


def case_b_vector():
    print("(b') PUBLISHED vector d19-mc6-so-missing-leaf-grant-before-nonce-refuse pins the reference order against the prose order")
    import json
    import build_security_suite as bss
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        c = next(x for x in json.load(fh)["cases"] if x["id"] == "d19-mc6-so-missing-leaf-grant-before-nonce-refuse")
    st = c["inputs"]["steps"][0]
    sp = st["session_open"]["payload"]
    seeded = c["inputs"]["journal"].get("nonces", {})
    present = {sl.object_id(g["payload"]) for g in st["bundle"]["grants"]}
    missing = [pe["grant_id"][:10] for pe in sp["proof_path"] if pe["grant_id"] not in present]
    got = bss.execute_security_case(copy.deepcopy(c))
    print(f"    journal seed already holds nonce {sp['nonce'][:12]}..: {sp['nonce'] in seeded} (replay) ; proof_path grants missing from bundle: {missing}")
    print(f"    vector step expects {(st['want_verdict'], st.get('want_refusal'))}; case verdict on reference = {got}; note: {c['note'][-78:]}")
    differs = sp["nonce"] in seeded and bool(missing) and st.get("want_refusal") == "SESSION_INVALID" and got == ("ADMIT", None)
    RESULTS.append(("b'", differs))
    print(f"    BOTH : vector/reference = ('REFUSE', 'SESSION_INVALID')   prose order (:179 replay before grant lookup) = ('REFUSE', 'INVOKE_REPLAY')   {'DIVERGES' if differs else 'same'}")


def case_c():
    print("(c) root grant: not_after_height > issuer_name_expiry_at_issuance AND 0x01 frame commits something else")
    def mk(bad_window=False, bad_frame=False):
        f = rm._base_invocation_fixture()
        if bad_window:
            gp = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
            gp["not_after_height"] = 749000 + 36000 + 1  # last issuer update <= anchor is h=749000, name_expiry_blocks = 36000
            rm._reanchor_grant(f, gp)
        if bad_frame:
            itx = f["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
            f["chain"]["txs"][itx]["opreturn_hex"] = sl.encode_opreturn(0x01, _h32("poc3-unrelated"), 0x00).hex()
        return f
    report("c", [("expiry bound exceeded (Step 10a)", invoke(mk(bad_window=True))[0]),
                 ("issuance frame mismatch (Step 10c)", invoke(mk(bad_frame=True))[0])],
           invoke(mk(True, True))[0], ("REFUSE", "GRANT_WINDOW_CLOSED"))


def case_d():
    print("(d) depth-2: parent seal spent (10c of root) AND child not_after_unix elapsed (10a of leaf)")
    def mk(parent_spent=False, child_expired=False):
        f = rm._delegation_fx()
        if parent_spent:
            ps = f["bundle"]["grants"][0]["payload"]["revocation"]["seal"]
            f["chain"]["txs"][ps["txid"]]["outputs"]["0"]["spent_by_txid"] = _h32("poc3-pseal-spend")
            f["chain"]["txs"][_h32("poc3-pseal-spend")] = {"in_mempool": True, "inputs": [rm.make_policy_input(ps["txid"], 0, ps["script_policy"])], "outputs": {}}
        if child_expired:
            parent_env, child_env = f["bundle"]["grants"]
            cp = copy.deepcopy(child_env["payload"])
            cp["not_after_unix"] = f["chain"]["now"] - 1
            child2 = sl.sign_envelope(cp, [f["_del_k"]["sk"]])
            cid = sl.object_id(cp)
            inv_p = copy.deepcopy(f["invocation"]["payload"])
            c_itx = inv_p["proof_path"][1]["issuance_txid"]
            f["chain"]["txs"][c_itx]["opreturn_hex"] = sl.encode_opreturn(0x01, sl.signing_digest(
                {"genesis": G, "grant_content_addr": sl.content_addr(child2), "grant_id": cid, "type": "seallink-issuance/1"}).hex()).hex()
            inv_p["proof_path"][1]["grant_id"] = cid
            f["invocation"] = sl.sign_envelope(inv_p, [f["_keys"]["agent_req"]["sk"]])
            f["bundle"]["grants"] = [parent_env, child2]
        return f
    s1 = invoke(mk(parent_spent=True))
    s2 = invoke(mk(child_expired=True))
    both = invoke(mk(True, True))
    report("d", [("parent seal spent", s1[0]), ("child not_after_unix elapsed", s2[0])], both[0], ("REFUSE", "GRANT_WINDOW_CLOSED"))
    print(f"    journal entries written: reference = {both[1]} ; prose order (GRANT_WINDOW_CLOSED first) = [] -> journal commitment c(n) differs too")


def case_e():
    print("(e) invocation settled before an attended recovery, re-presented after it (iat < boundary_header_time)")
    f = rm._base_invocation_fixture()
    k = f["_keys"]
    now = f["chain"]["now"]
    v = verifier()
    j = sv.FencedJournal(_h32("poc3-e-j"), chain_scope=("main", G))
    ch = sv.ChainView(f["chain"])
    r = v.admit_and_reserve(f["invocation"], f["bundle"], ch, j, f["executor_cfg"], actual_message_meta=f["actual_message_meta"])
    iid, gid = r.details["invocation_id"], r.details["grant_id"]
    rcpt = sl.sign_envelope({"action": "mail/read", "executor_name": "id/mail-host-a", "genesis": G, "grant_id": gid, "invocation_id": iid,
                             "network": "main", "outcome": "executed", "recorded_at": now, "result_sha256": _h32("poc3-res"), "settlements": [],
                             "tip_hash": f["chain"]["tip_hash"], "tip_height": f["chain"]["tip_height"], "type": "seallink-receipt/1"},
                            [k["host_rcpt"]["sk"]])
    c = v.commit_result(rcpt, j, f["executor_cfg"], invocation_id=iid, grant_id=gid)
    iat = f["invocation"]["payload"]["iat"]
    bt = iat + 5
    j.append("recovery", {"boundary_header_time": bt, "boundary_height": 750005, "fenced_at": bt - 7201, "new_write_token": 2, "prev_write_token": 1})
    r2 = v.admit_and_reserve(f["invocation"], f["bundle"], ch, j, f["executor_cfg"], actual_message_meta=f["actual_message_meta"])
    p3 = dict(copy.deepcopy(f["invocation"]["payload"]), nonce=_h32("poc3-e-n3"), iat=bt - 1)
    r3 = v.admit_and_reserve(sl.sign_envelope(p3, [k["agent_req"]["sk"]]), f["bundle"], ch, j, f["executor_cfg"], actual_message_meta=f["actual_message_meta"])
    print(f"    admit + commit before recovery -> {(r.verdict, r.refusal_code)} / {(c.verdict, c.refusal_code)} ; iat={iat} ; recovery boundary_header_time={bt}")
    report("e", [("never-seen invocation with iat = boundary-1", (r3.verdict, r3.refusal_code))],
           (r2.verdict, r2.refusal_code), ("REFUSE", "INVOKE_REPLAY"))
    print(f"    (reference returned cached_receipt={r2.details.get('cached_receipt')})")


def main() -> int:
    for fn in (case_a, case_b, case_b_vector, case_c, case_d, case_e):
        fn()
    bad = [t for t, d in RESULTS if not d]
    print("summary:", ", ".join(f"{t}={'DIVERGES' if d else 'same'}" for t, d in RESULTS))
    if not bad:
        print(f"CONFIRMED: {len(RESULTS)}/{len(RESULTS)} doubly-invalid inputs get a different (verdict, refusal_code) from the reference than SPEC-06's stated check order prescribes (one of them is a published vector)")
        return 0
    print(f"NOT REPRODUCED: sub-cases without divergence: {bad}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
