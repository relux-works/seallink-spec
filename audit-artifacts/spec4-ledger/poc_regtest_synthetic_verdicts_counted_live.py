#!/usr/bin/env python3
"""PoC (SealLink v1.0.0-draft.16 audit, slice "live nc28.0 regtest evidence"):
several of the "70 live `Tier1Verifier` verdicts" are produced with no nc28.0 input at all, or only after the harness
edits the cold observer's output by hand - and are reproducible, byte-identical, on a machine without namecoind.

Claims under test
  * conformance/traces-regtest/README.md:3   "... **70 live `Tier1Verifier` verdicts** ... with every `ChainView` constructed by a
      brand-new stateless **`ColdNamecoinObserver`** ... querying **strictly the independent read-only peer node (`node B`...)** ...
      and verified live through ... `Tier1Verifier(pinned_network="regtest", require_jsonschema=True, require_observation_bracket=True)`"
  * conformance/traces-regtest/README.md:27  Trace 08 row, column "Live `Tier1Verifier` & `nc28.0` Consensus Results": "... `H-04`
      `rebracket_tip` expiry -> `REFUSE / GRANT_WINDOW_CLOSED`; `B-09` mainnet `h=0` -> `REFUSE / TICKET_PROOF_INVALID`, unregistered
      `nmc:main` -> `REFUSE / CHAIN_MISMATCH` (**18 live verdicts**)"; operations column: "`H-04` `grant.not_after_unix` caught during
      Step 12 `pre_effect_recheck` `rebracket_tip`" and "`B-08` iterative `seq = 1005` `0x14` walk"
  * README.md:61, CHANGELOG.md:38, .github/workflows/release.yml:127 repeat "70 live `Tier1Verifier` verdicts" / "18 live verdicts".
Reality shown here (runner line numbers refer to conformance/traces-regtest/run_traces_regtest.py at the audited commit)
  * `spv_h0_no_checkpoint`           L4590-4606: verifier pinned to "main", hand-packed mainnet genesis header, no ChainView, no node.
  * `unregistered_nmc_main`          L4630-4632: verifier pinned to "nmc:main", ChainView is a dict literal; the assertion is also
                                     non-discriminating (a registered network gives the same CHAIN_MISMATCH for the same object).
  * `h04_not_after_unix_rebracket`   L4573-4587: observer output is overwritten (`ch_na_dict["rebracket_tip"] = {... "now":
                                     not_after_unix + 5}`); `pre_effect_recheck` is never called anywhere in run_trace_08.
  * `fido2_*` (3 verdicts)           L4512-4535: software-made assertion; the ChainView contributes only network/genesis/clock.
  * B-08 seq=1005 walk               L4331-4353: 1005 sha256-named "transactions" in a dict literal, private method call.
  * Trace 03 clock rollback          L2257-2264: JSON copy of the observer output with `now` / `clock_watermark` overwritten.

Nothing in the audited checkout is modified (the runner is only imported for its `kp()` key helper; no files are written).
Exit status: 0 iff the issue reproduces.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
TR = ROOT / "conformance" / "traces-regtest"
RUNNER = TR / "run_traces_regtest.py"
sys.path.insert(0, str(ROOT / "tools"))
_spec = importlib.util.spec_from_file_location("rtr_audit_copy", RUNNER)
rtr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rtr)  # defines functions only; main() is not invoked, no node is contacted
sl, sv, kp, op_return_spk, dsha256 = rtr.sl, rtr.sv, rtr.kp, rtr.op_return_spk, rtr.dsha256

OBS = json.loads((TR / "observed-traces.json").read_text(encoding="utf-8"))
T8 = OBS["trace_08_draft16_csv65535_cred0x14_sets_fido2_spv"]["verdicts"]
SRC = RUNNER.read_text(encoding="utf-8")
TREE = ast.parse(SRC)
FUNCS = {n.name: n for n in TREE.body if isinstance(n, ast.FunctionDef)}
GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
REG_GEN = OBS["node_meta"]["regtest_genesis_hash"]
results: list[bool] = []


def check(ok: bool, msg: str) -> bool:
    print(f"   [{'CONFIRMED' if ok else 'NOT-REPRODUCED'}] {msg}")
    results.append(ok)
    return ok


def vd(r) -> dict:
    d = {"verdict": r.verdict}
    if r.refusal_code is not None:
        d["refusal_code"] = r.refusal_code
    return d


def seg(fn_name: str) -> str:
    fn = FUNCS[fn_name]
    return "\n".join(SRC.splitlines()[fn.lineno - 1 : fn.end_lineno])


# ---------------------------------------------------------------------------------------------------------------------
def section_static() -> None:
    print("== 1. Static: where does each sv.ChainView(...) of the live traces come from? ==")
    rows = []
    for name in sorted(n for n in FUNCS if n.startswith("run_trace_0")):
        fn = FUNCS[name]
        from_obs: set[str] = set()
        copied: set[str] = set()
        edited: dict[str, list[int]] = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1:
                tgt, val = n.targets[0], n.value
                if isinstance(tgt, ast.Name) and isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute):
                    if val.func.attr in ("build_chain_view", "pre_effect_recheck"):
                        from_obs.add(tgt.id)
                    elif val.func.attr == "loads":
                        copied.add(tgt.id)
                if isinstance(tgt, ast.Subscript):
                    base = tgt.value
                    while isinstance(base, ast.Subscript):
                        base = base.value
                    if isinstance(base, ast.Name):
                        edited.setdefault(base.id, []).append(n.lineno)
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "ChainView" and n.args:
                a = n.args[0]
                if isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "build_chain_view":
                    kind = "observer"
                elif isinstance(a, ast.Name) and a.id in from_obs and a.id not in edited:
                    kind = "observer"
                elif isinstance(a, ast.Name) and a.id in from_obs:
                    kind = f"observer output, then hand-edited at L{edited[a.id]}"
                elif isinstance(a, ast.Name) and a.id in copied:
                    kind = f"JSON copy of observer output, hand-edited at L{edited.get(a.id, [])}"
                elif isinstance(a, ast.Dict):
                    net = next((v.value for k, v in zip(a.keys, a.values) if isinstance(k, ast.Constant) and k.value == "network" and isinstance(v, ast.Constant)), "?")
                    kind = f"dict literal written in the harness (network={net!r})"
                else:
                    kind = "other"
                rows.append((name, n.lineno, kind))
    n_obs = sum(1 for r in rows if r[2] == "observer")
    print(f"   sv.ChainView(...) constructions in run_trace_01..08: {len(rows)}; straight from ColdNamecoinObserver: {n_obs}")
    for name, ln, kind in rows:
        if kind != "observer":
            print(f"     {name} L{ln}: {kind}")
    not_obs = [r for r in rows if r[2] != "observer"]
    check(len(not_obs) >= 4, f"{len(not_obs)} ChainViews are NOT 'constructed by ColdNamecoinObserver' as README.md:3 states for *every* ChainView")
    t8 = seg("run_trace_08")
    check("pre_effect_recheck(" not in t8.replace("Step 12 pre_effect_recheck", ""),
          "run_trace_08 never calls pre_effect_recheck(); the README says H-04 was 'caught during Step 12 `pre_effect_recheck` `rebracket_tip`'")
    check('v_spv_main = sv.Tier1Verifier(pinned_network="main"' in t8 and 'v_unreg = sv.Tier1Verifier(pinned_network="nmc:main"' in t8,
          "two recorded Trace 08 verdicts come from verifiers that are not pinned to regtest (\"main\", \"nmc:main\")")
    readme = (TR / "README.md").read_text(encoding="utf-8")
    check("(**18 live verdicts**)" in readme and "**70 live `Tier1Verifier` verdicts**" in readme and "with every `ChainView` constructed by a brand-new stateless" in readme,
          "README still presents all 18 / 70 verdicts as live and every ChainView as observer-built")
    print()


# ---------------------------------------------------------------------------------------------------------------------
def section_spv_h0() -> None:
    print("== 2. `spv_h0_no_checkpoint` reproduced with no node (runner L4590-4606) ==")
    hdr0 = (struct.pack("<I", 1) + bytes(32) + bytes.fromhex("41c62dbd9068c89a449525e3cd5ac61b20ece28c3c38b3f35b2161f0e6d3cb0d")[::-1]
            + struct.pack("<III", 1303000001, 0x1C007FFF, 0xA21EA192))
    page = {"genesis": GENESIS_MAIN, "has_more": True, "headers": [{"header_hex": hdr0.hex(), "height": 0}], "limit": 1, "name": "id/t8-spv",
            "network": "main", "next_header_checkpoint": {"block_hash": GENESIS_MAIN, "epoch_start_time": 1303000001, "height": 0, "nbits_hex": "1c007fff"},
            "registration": {"txid": "11" * 32, "vout": 0}, "type": "seallink-tier2-name-history/1", "updates": []}
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=["core", "artifact-notarization"])
    pol = {"kind": "key", "pk": kp("t8-org-own")["comp"]}
    r = v.verify_tier2_name_history_page(page, pol, trusted_checkpoint=None, current_time=1700000000)
    ctl = v.verify_tier2_name_history_page(page, pol, trusted_checkpoint=None, current_time=1700000000, minimum_chainwork=1)
    print(f"   offline result: {vd(r)}   recorded: {T8['spv_h0_no_checkpoint']}   (control with minimum_chainwork=1: {vd(ctl)})")
    check(vd(r) == T8["spv_h0_no_checkpoint"] and ctl.verdict == "ADMIT", "recorded 'live' verdict reproduced from constants only; it contains no regtest / nc28.0 input")
    print()


def _credential(network: str, genesis: str) -> dict:
    own, c1, stu = kp("t8-univ-own"), kp("t8-univ-c1"), kp("t8-stu-own")
    reg = {"txid": sl.sha256(b"poc-any-registration").hex(), "vout": 0}
    p = {"claims": {"degree": "BSc Computer Science"}, "credential_kind": "education/diploma", "genesis": genesis, "issued_at": 1795000000,
         "issuer": {"name": "id/t8-univ", "owner_policy": {"kind": "key", "pk": own["comp"]}, "registration": reg, "role_policy": {"m": 1, "pks": [c1["xonly"]]}},
         "lifecycle": "log_tracked", "log_id": sl.sha256(b"poc-any-log").hex(), "network": network, "not_before_height": 10,
         "subject": {"mode": "name", "name_pin": {"name": "id/t8-student", "owner_policy": {"kind": "key", "pk": stu["comp"]}, "registration": reg}},
         "type": "seallink-credential/1"}
    return sl.sign_envelope(p, [c1["sk"]])


def section_nmc_main() -> None:
    print("== 3. `unregistered_nmc_main` reproduced with no node, and shown to be non-discriminating (runner L4630-4632) ==")

    def run(pinned: str, cnet: str, cgen: str):
        v = sv.Tier1Verifier(pinned_network=pinned, pinned_genesis=GENESIS_MAIN, require_jsonschema=True, enabled_modules=["core"])
        ch = sv.ChainView({"network": pinned, "genesis": GENESIS_MAIN, "tip_height": 100, "tip_hash": sl.sha256(b"t").hex(), "now": 1795000000, "txs": {}, "blocks": {}, "names": {}})
        return v.verify_credential(_credential(cnet, cgen), None, ch), v.binding_profile is None

    h, h_unreg = run("nmc:main", "regtest", REG_GEN)
    a, a_unreg = run("main", "regtest", REG_GEN)
    b, _ = run("nmc:main", "nmc:main", GENESIS_MAIN)
    print(f"   harness shape  : regtest credential on verifier pinned 'nmc:main' (unregistered={h_unreg}) -> {vd(h)}   recorded: {T8['unregistered_nmc_main']}")
    print(f"   control A      : SAME regtest credential on verifier pinned REGISTERED 'main' (unregistered={a_unreg}) -> {vd(a)}")
    print(f"   control B      : credential that itself says network='nmc:main' on the 'nmc:main' verifier -> {vd(b)}")
    check(vd(h) == T8["unregistered_nmc_main"], "recorded 'live' verdict reproduced on a dict-literal ChainView with an arbitrary credential")
    check(vd(a) == vd(h) and not a_unreg,
          "the assertion cannot fail for the property it names: a registered network returns the same CHAIN_MISMATCH for the same (regtest) object")
    print()


def _base_chain(names: dict, txs: dict, *, now_s: int, tip_h: int, tip_hash: str, blocks: dict | None = None) -> dict:
    return {"best_header_height": tip_h, "blocks": blocks or {tip_hash: tip_h}, "clock_watermark": now_s - 600,
            "comparison_peers": [{"hash_at_tip": tip_hash, "height": tip_h, "healthy": True, "id": "peer-1"}], "credible_utc_interval": [now_s - 60, now_s + 60],
            "genesis": REG_GEN, "in_ibd": False, "names": names, "network": "regtest", "node_reachable": True, "now": now_s,
            "observation_bracket": {"consistent": True, "end": {"hash": tip_hash, "height": tip_h}, "start": {"hash": tip_hash, "height": tip_h}},
            "tip_first_sight": now_s - 10, "tip_hash": tip_hash, "tip_header_time": now_s - 20, "tip_height": tip_h, "tip_median_time_past": now_s - 60,
            "txindex": True, "txs": txs}


def section_fido2() -> None:
    print("== 4. `fido2_*` (3 verdicts) reproduced on an empty hand-written ChainView (runner L4512-4535) ==")
    now0, tip_h, tip_hash = 1795220010, 200, sl.sha256(b"poc-tip").hex()
    sk = sl.sha256(b"t8-fido2-p256-sk")
    svc = "https://auth.t8.example"
    p = {"auth_alg": "fido2-es256", "auth_pubkey": sl.p256_compressed_pubkey(sk), "expires_at": now0 + 60, "genesis": REG_GEN, "issued_at": now0,
         "network": "regtest", "nonce": sl.sha256(b"t8-f2-nonce").hex(), "rp_id": "auth.t8.example", "service_id": svc, "type": "seallink-auth-challenge/1"}
    uv = sl.sign_envelope(p, [sk], alg="fido2-es256", rp_id="auth.t8.example", origin=svc, fido2_flags=0x05)
    n0 = sl.sha256(b"t8-f2-n-up0").hex()
    up0 = sl.sign_envelope({**p, "nonce": n0}, [sk], alg="fido2-es256", rp_id="auth.t8.example", origin=svc, fido2_flags=0x00)
    j = sv.FencedJournal(sl.sha256(b"poc-f2-j").hex())
    for n in (p["nonce"], n0):
        j.auth_nonces[n] = {"expires_at": now0 + 60, "issued_at": now0, "service_id": svc, "used": False}
    ch = sv.ChainView(_base_chain({}, {}, now_s=now0, tip_h=tip_h, tip_hash=tip_hash))
    kw = dict(pinned_network="regtest", pinned_genesis=REG_GEN, require_jsonschema=True, require_observation_bracket=True)
    v_core, v_f2 = sv.Tier1Verifier(**kw, enabled_modules=["core"]), sv.Tier1Verifier(**kw, enabled_modules=["core", "webauthn-fido2"])
    got = {"fido2_module_disabled": vd(v_core.verify_auth_challenge(uv, ch, j, svc, expected_rp_id="auth.t8.example")),
           "fido2_up0_refused": vd(v_f2.verify_auth_challenge(up0, ch, j, svc, expected_rp_id="auth.t8.example")),
           "fido2_uv_admit": vd(v_f2.verify_auth_challenge(uv, ch, j, svc, expected_rp_id="auth.t8.example"))}
    for k, g in got.items():
        print(f"   {k:24s} offline: {g}   recorded: {T8[k]}")
    check(all(got[k] == T8[k] for k in got), "all three recorded verdicts reproduced with names={} and txs={} - no ledger fact is involved; the assertion is made by sl.sign_envelope, not an authenticator")
    print()


def section_h04() -> None:
    print("== 5. `h04_not_after_unix_rebracket`: the refusal is caused by the value the harness writes, not by the node (runner L4573-4587) ==")
    now0, tip_h, tip_hash = 1795220010, 200, sl.sha256(b"poc-tip").hex()
    org_o, org_g, na_o, na_r, na_k, na_s = kp("sc-org-o"), kp("sc-org-g"), kp("sc-na-o"), kp("sc-na-r"), kp("sc-na-k"), kp("sc-na-s")
    org_pol, na_pol = {"kind": "key", "pk": org_o["comp"]}, {"kind": "key", "pk": na_o["comp"]}
    org_reg, na_reg = {"txid": sl.sha256(b"sc-org-reg").hex(), "vout": 0}, {"txid": sl.sha256(b"sc-na-reg").hex(), "vout": 0}
    na_man = {"network": "regtest", "owner": "id/t8-na-host", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://t8-na.regtest.invalid/seallink",
              "receipt_key": na_r["xonly"], "service_type": "mail", "tls_spki_sha256": sl.sha256(b"sc-tls").hex()}, "type": "seallink-manifest/1"}
    org_man = {"network": "regtest", "owner": "id/t8-org", "providers": [{"label": "inbox", "provider": {"name": "id/t8-na-host", "owner_policy": na_pol, "registration": na_reg},
               "service_type": "mail"}], "seq": 1, "type": "seallink-manifest/1"}
    na_ca, org_ca = sl.content_addr(na_man), sl.content_addr(org_man)
    names = {"id/t8-org": sv.make_name_history("id/t8-org", org_reg, org_pol, {"link": {"grant": org_g["xonly"]}, "m": {"h": org_ca, "s": 1}}, first_height=180, update_height=190),
             "id/t8-na-host": sv.make_name_history("id/t8-na-host", na_reg, na_pol, {"m": {"h": na_ca, "s": 1}}, first_height=180, update_height=190)}
    stx, itx, blk = sl.sha256(b"sc-na-stx").hex(), sl.sha256(b"sc-na-itx").hex(), sl.sha256(b"sc-na-blk").hex()
    gp = {"capabilities": [{"action": "mail/read", "target": "mailbox:id/t8-org:inbox", "where": {}}], "executor": {"key": na_r["xonly"], "name": "id/t8-na-host"},
          "genesis": REG_GEN, "issuer": {"name": "id/t8-org", "owner_policy": org_pol, "registration": org_reg, "role_policy": {"m": 1, "pks": [org_g["xonly"]]}},
          "network": "regtest", "not_after_height": tip_h + 10, "not_after_unix": now0 + 30, "not_before_height": tip_h - 5, "recent_block": blk,
          "recipient": {"key": na_k["xonly"], "mode": "key"},
          "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": {"kind": "key", "pk": na_s["comp"]}, "txid": stx, "vout": 0}},
          "type": "seallink-grant/1"}
    ge = sl.sign_envelope(gp, [org_g["sk"]])
    gid = sl.object_id(gp)
    inv = sl.sign_envelope({"action": "mail/read", "arguments": {"folder": "Inbox", "message_id": "m1"}, "executor": {"key": na_r["xonly"], "name": "id/t8-na-host"},
                            "exp": now0 + 300, "genesis": REG_GEN, "iat": now0 - 5, "network": "regtest", "nonce": sl.sha256(b"sc-na-inv").hex(),
                            "proof_path": [{"grant_id": gid, "issuance_txid": itx}], "target": "mailbox:id/t8-org:inbox", "type": "seallink-invocation/1"}, [na_k["sk"]])
    iss = op_return_spk(0x01, sl.signing_digest({"genesis": REG_GEN, "grant_content_addr": sl.content_addr(ge), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex()
    txs = {stx: {"confirmed_height": tip_h - 4, "outputs": {"0": {"script_pubkey_hex": na_s["p2wpkh_spk"].hex()}, "1": {"script_pubkey_hex": na_s["p2wpkh_spk"].hex()}}},
           itx: {"confirmed_height": tip_h - 2, "inputs": [sv.make_segwit_input(stx, 1)], "opreturn_hex": iss, "outputs": {}}}
    base = _base_chain(names, txs, now_s=now0, tip_h=tip_h, tip_hash=tip_hash, blocks={blk: tip_h - 3, tip_hash: tip_h})
    ecfg = {"key": na_r["xonly"], "name": "id/t8-na-host", "pin": {"name": "id/t8-na-host", "owner_policy": na_pol, "registration": na_reg}}
    bun = {"grants": [ge], "manifests": {na_ca: na_man, org_ca: org_man}}
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=REG_GEN, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])
    r_plain = v.admit_and_reserve(inv, bun, sv.ChainView(copy.deepcopy(base)), sv.FencedJournal(sl.sha256(b"poc-j0").hex()), ecfg, actual_message_meta={"folder": "Inbox"})
    edited = copy.deepcopy(base)
    # exactly the edit of runner L4576-4580: keep the tip, overwrite only the decision clock
    edited["rebracket_tip"] = {"first_sight": edited["tip_first_sight"], "hash": edited["tip_hash"], "header_time": edited["tip_header_time"],
                               "height": edited["tip_height"], "now": gp["not_after_unix"] + 5}
    r_edit = v.admit_and_reserve(inv, bun, sv.ChainView(edited), sv.FencedJournal(sl.sha256(b"poc-j1").hex()), ecfg, actual_message_meta={"folder": "Inbox"})
    print(f"   same ChainView WITHOUT the hand-written rebracket_tip.now : {vd(r_plain)}")
    print(f"   same ChainView WITH    rebracket_tip.now := not_after_unix+5: {vd(r_edit)}   recorded: {T8['h04_not_after_unix_rebracket']}")
    check(r_plain.verdict == "ADMIT" and vd(r_edit) == T8["h04_not_after_unix_rebracket"],
          "the recorded GRANT_WINDOW_CLOSED is produced by a clock value typed into the ChainView by the harness (reproduced with no node)")
    print()


def section_b08() -> None:
    print("== 6. `B-08` seq=1005 `0x14` walk is a dict of sha256-named pseudo-transactions (runner L4331-4353) ==")
    seal = kp("t8-univ-seal")
    txs: dict = {}
    g0 = sl.sha256(b"t8-iter-gen").hex()
    prev = {"txid": g0, "vout": 0}
    txs[g0] = {"confirmed_height": 1, "inputs": [], "outputs": {"0": {"script_pubkey_hex": seal["p2wpkh_spk"].hex()}}}
    for i in range(1, 1005):
        cur = sl.sha256(f"t8-iter-{i}".encode()).hex()
        opr = op_return_spk(0x14, sl.sha256(f"ca-{i}".encode()).hex()).hex()
        txs[cur] = {"confirmed_height": 1 + i, "inputs": [sv.make_segwit_input(prev["txid"], prev["vout"])], "opreturn_hex": opr,
                    "outputs": {"0": {"script_pubkey_hex": opr}, "1": {"script_pubkey_hex": seal["p2wpkh_spk"].hex()}}}
        prev = {"txid": cur, "vout": 1}
    ch = sv.ChainView({"network": "regtest", "genesis": REG_GEN, "tip_height": 2000, "tip_hash": sl.sha256(b"tip1005").hex(), "now": 1795000000, "txs": txs, "blocks": {}, "names": {}})
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=REG_GEN, require_jsonschema=True, require_observation_bracket=True, enabled_modules=["core"])
    ok = v._verify_0x14_utxo_chain(1005, prev, sl.sha256(b"ca-1004").hex(), {"txid": g0, "vout": 0}, ch) is True
    tip = OBS["final_tip_height"]
    check(ok and tip < 2000, f"the walk passes offline on a ChainView claiming tip_height=2000 while the recorded chain tip is {tip}; nothing of it was ever on the regtest chain")
    print()


def section_trace03() -> None:
    print("== 7. Trace 03 `depth2_post_restart_clock_rollback` uses an edited copy of the observer output (runner L2257-2264) ==")
    t3 = seg("run_trace_03")
    pat = ['ch_back_dict = json.loads(json.dumps(ch_dict))', 'ch_back_dict["now"] = ch.now - 1', 'ch_back_dict["clock_watermark"] = ch.now - 1',
           'sv.ChainView(ch_back_dict), restarted_j, exec_cfg)']
    check(all(p in t3 for p in pat), "QUOTA_CLOCK_REGRESSION is obtained by overwriting `now` and `clock_watermark` in a copy "
          "(source comment calls it a 'fresh observer clock'); README.md:22 lists it under live results")
    print()


def main() -> int:
    print("NOTE: static/offline PoC. namecoind was NOT started; the live nc28.0 run was NOT re-executed.\n")
    section_static()
    section_spv_h0()
    section_nmc_main()
    section_fido2()
    section_h04()
    section_b08()
    section_trace03()
    ok = all(results)
    print("RESULT:", "[CONFIRMED] verdicts counted as live nc28.0 evidence are reproducible without a node / depend on hand-written ChainView values"
          if ok else "[NOT-REPRODUCED] at least one expectation above did not hold")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
