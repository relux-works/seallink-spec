#!/usr/bin/env python3
"""
PoC 12 (MEDIUM M-08, M-09, M-10, M-11 & LOW L-01..L-04):
  - M-08: `ColdNamecoinObserver` Frameless Revocation Spend `vout 0` Wallet-Chain DoS
          (`CHAIN_UNHEALTHY`, `1635-1638, 1902-1918`), Substring `-5:`/`-8:` Misclassification
          (`206, 808`, False `absent_txids`!), & Malformed `raw_hist[0]["vout"]` Crash (`1604`).
  - M-09: `tools/build_site.py:854-868` Archived Standalone HTML Bundles Always Silently Fail
          (`NameError: _page` + `TypeError: standalone=True` Swallowed by `except Exception: pass`)
          & Backslash Protocol-Relative `/\\evil.com` Link Bypass (`139`).
  - M-10: `tools/mutation_audit.py` 291+ Unmutated Boolean-Assignment Connectives (`265-277`) &
          Multi-Code `wrong-code` `break` (`503-508`) + `tools/speclint.py` Physical-Consistency
          Gate Blind Spots (`1835-1999`).
  - M-11: `verify_migration` Swallowing Propagated Refusal Codes (`MANIFEST_ROLLBACK`, `JOURNAL_*`,
          `CRED_ISSUER_CLOSED`) into `SERVICE_MIGRATION_INVALID` (`15235-15247, 15382-15384, 15402-15411`)
          + `verify_statement:11750` `private_body_salt_hex` Unguarded `bytes.fromhex` Whitespace/Uppercase.
  - L-01..L-04: Tier-2 `expected_cursor` Optional `name`/`registration` + Missing `int/bool` Guard (`11038-11050`)
          & Gatekeeper Gossip Cross-Log `log_id` Supersession (`10455-10480, 10795-10799`);
          `either_of_2(a=2-of-2)` `WIRE_MEMBER` vs `CHAIN_SCRIPT_UNSUPPORTED` Drift & `construction="L"`
          Under `enforce_schemas=False`; `log.schema.json:189-192` Missing `"maximum": 4096` & `ADR-010:32`
          Envelope Count & `verify_ward_approvals:7248` Missing `_check_chain_binding`/`_check_journal`;
          `allowed_origins` Native-Only Filter Allowing `file://`/`javascript:`/Leading Whitespace (`1570-1573`).

Exit 0 iff ALL exploits AND controls reproduce against unmodified draft.19 (fe8cc226).
"""
from __future__ import annotations

import ast
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import build_site
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
GENESIS_REG = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def attack_m08_adapter_frameless_vout0_dos_and_rpc_substring() -> None:
    # 8A: Substring `-5:` / `-8:` misclassification turns transient HTTP 503/timeout into FALSE absent_txids!
    e_real = RuntimeError("error code: -5 No such mempool or blockchain transaction")
    e_transient = RuntimeError("socket reset at 2026-05-01T12:00:00-5:00 (EOF)")
    is_nf_real = nca._is_rpc_not_found(e_real)
    is_nf_false = nca._is_rpc_not_found(e_transient)

    # 8B: Frameless spend (grant revocation) forces BFS to walk arbitrary wallet vout 0 chain -> CHAIN_UNHEALTHY DoS!
    seal_kp = rm._kp("m08-seal")
    seal_pol = {"kind": "key", "pk": seal_kp["comp"]}
    seal_spk = rm._spk_hex(seal_pol)
    wallet_kp = rm._kp("m08-unrelated-wallet")
    wallet_spk = rm._spk_hex({"kind": "key", "pk": wallet_kp["comp"]})
    sig_d = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"
    # Build seal_tx -> frameless revocation tx (vout 0 = unrelated wallet) -> 5-hop wallet chain (with max_spend_hops=3)
    t_seal = _h32("m08-seal-tx")
    t_rev = _h32("m08-rev-frameless")
    hops = [_h32(f"m08-hop-{i}") for i in range(6)]
    tip_h = 200
    bhs = {h: _h32(f"m08-blk-{h}") for h in range(tip_h + 1)}
    bhs[0] = GENESIS_REG
    txs_r = {
        t_seal: {"txid": t_seal, "blockhash": bhs[100], "confirmations": 101, "version": 2, "vin": [{"coinbase": "01"}], "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": seal_spk}}]},
        t_rev: {"txid": t_rev, "blockhash": bhs[101], "confirmations": 100, "version": 2, "vin": [{"txid": t_seal, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_d, seal_kp["comp"]]}], "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": wallet_spk}}]},
    }
    prev_tid = t_rev
    for i, hid in enumerate(hops):
        txs_r[hid] = {
            "txid": hid, "blockhash": bhs[102 + i], "confirmations": tip_h - (102 + i) + 1, "version": 2,
            "vin": [{"txid": prev_tid, "vout": 0, "scriptSig": {"hex": ""}, "txinwitness": [sig_d, wallet_kp["comp"]]}],
            "vout": [{"n": 0, "value": 0.0001, "scriptPubKey": {"hex": wallet_spk}}],
        }
        prev_tid = hid
    unspent = {(hops[-1], 0): {"confirmations": 1, "scriptPubKey": {"hex": wallet_spk}}}

    def rpc(m: str, *p):
        if m == "getblockchaininfo":
            return {"blocks": tip_h, "bestblockhash": bhs[tip_h], "chain": "regtest", "headers": tip_h, "initialblockdownload": False, "mediantime": 1795220000}
        if m == "getindexinfo":
            return {"txindex": {"synced": True}}
        if m == "getblockhash":
            return bhs[int(p[0])]
        if m == "getblockheader":
            h = next(k for k, val in bhs.items() if val == p[0])
            return {"hash": p[0], "height": h, "time": 1795220000 - (tip_h - h) * 600, "mediantime": 1795220000 - (tip_h - h) * 600, "confirmations": tip_h - h + 1}
        if m == "getblock":
            h = next(k for k, val in bhs.items() if val == p[0])
            return {"hash": p[0], "height": h, "tx": [t for t in txs_r.values() if t["blockhash"] == p[0]], "time": 1795220000 - (tip_h - h) * 600, "mediantime": 1795220000 - (tip_h - h) * 600}
        if m == "getrawmempool":
            return []
        if m == "getrawtransaction":
            if p[0] in txs_r:
                return txs_r[p[0]]
            raise RuntimeError("error code: -5 No such mempool or blockchain transaction")
        if m == "gettxout":
            return unspent.get((p[0], int(p[1])))
        raise RuntimeError(f"unexpected: {m}")

    obs = nca.ColdNamecoinObserver(rpc, [("p1", rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    cv_dos = obs.build_chain_view(extra_outpoints=[(t_seal, 0)], max_spend_hops=3)

    # 8C: Malformed raw_hist[0]["vout"] = "bad" crashes _discover_name_lineages with ValueError!
    def rpc_bad_hist(m: str, *p):
        if m == "name_history":
            return [{"name": "id/badv", "txid": _h32("badv"), "vout": "not-an-int", "height": 10}]
        if m == "getrawtransaction":
            raise RuntimeError("error code: -5 No such transaction")
        return rpc(m, *p)
    obs_bh = nca.ColdNamecoinObserver(rpc_bad_hist, [("p1", rpc)], network="regtest", clock_mode="regtest_deterministic", allow_local_clock_for_testing=True)
    crashed_vout = None
    try:
        obs_bh._discover_name_lineages("id/badv", {}, {}, {})
    except Exception as exc:
        crashed_vout = type(exc).__name__

    print("[M-08 - ColdNamecoinObserver Frameless vout-0 DoS, `-5:` Substring Bug, & `raw_hist` Crash]")
    print(f"  8A _is_rpc_not_found: real={is_nf_real}, transient '12-5:00'={is_nf_false} (FALSE ABSENT_TXIDS!)")
    print(f"  8B Frameless revocation spend walks wallet vout 0 chain: node_reachable={cv_dos['node_reachable']} (CHAIN_UNHEALTHY DoS!)")
    print(f"  8C Malformed raw_hist[0]['vout']='not-an-int': crash={crashed_vout}")

    assert is_nf_real is True and is_nf_false is True
    assert cv_dos["node_reachable"] is False
    assert crashed_vout == "ValueError"


def attack_m09_build_site_broken_standalone_and_backslash_link() -> None:
    # 9A: markdown_to_html rejects `//evil.com`, but permits backslash protocol-relative `/\evil.com`!
    ctrl_html = build_site.markdown_to_html("[click](//evil.com/phish)", {})[0]
    exp_html = build_site.markdown_to_html("[click](/\\evil.com/phish)", {})[0]

    # 9B: build_site.py:854-868 archived standalone HTML renderer calls undefined `_page(..., standalone=True)`
    # (guaranteed NameError; and render_page lacks `standalone` param too) — silently swallowed by `except Exception: pass`!
    src_bs = (ROOT / "tools" / "build_site.py").read_text()
    import inspect
    rp_params = set(inspect.signature(build_site.render_page).parameters.keys())
    has_standalone_param = "standalone" in rp_params
    has_undefined_page_fn = (not hasattr(build_site, "_page")) and ("arch_html = _page(" in src_bs) and ("standalone=True" in src_bs)

    print("[M-09 - `tools/build_site.py` Backslash Protocol-Relative Bypass & Broken Standalone Archives]")
    print(f"  9A '//evil.com' has <a>={'<a ' in ctrl_html} vs '/\\\\evil.com' rendered={exp_html.strip()!r} (BYPASSED!)")
    print(f"  9B render_page has standalone={has_standalone_param}, undefined _page(..., standalone=True) call={has_undefined_page_fn}")

    assert "<a " not in ctrl_html and '<a href="/\\evil.com/phish">' in exp_html
    assert has_standalone_param is False and has_undefined_page_fn is True


def attack_m10_mutation_audit_and_speclint_blindspots() -> None:
    # 10A: Count production BoolOp assignments (Assign + AnnAssign) in tools/seallink_verifier.py skipped by mutation_audit.py!
    sv_src = (ROOT / "tools" / "seallink_verifier.py").read_text()
    tree = ast.parse(sv_src)
    assign_boolops = 0
    assign_connectives = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and getattr(node, "lineno", 999999) < 15700:
            found = False
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.BoolOp):
                    found = True
                    assign_connectives += max(1, len(sub.values) - 1)
            if found:
                assign_boolops += 1
    ma_src = (ROOT / "tools" / "mutation_audit.py").read_text()
    skips_assign_boolop = "isinstance(node, (ast.If, ast.IfExp, ast.Assert))" in ma_src and "ast.Assign" not in ma_src[ma_src.find("_collect_bool_logic_positions"):ma_src.find("_collect_bool_logic_positions") + 1500]
    has_first_code_break = "code_match = (ln + offset_i, m_i)\n                    break" in ma_src

    # 10B: speclint.py Physical-Consistency Gate misses spent_by_txid <-> inputs[] & confirmed spending unconfirmed!
    sl_src = (ROOT / "tools" / "speclint.py").read_text()
    phys_section = sl_src[sl_src.find("D19-DEC-10A"):sl_src.find("D19-DEC-10A") + 5000]
    checks_spent_by = "spent_by_txid" in phys_section
    checks_in_mempool_parent = "in_mempool" in phys_section

    print("[M-10 - `mutation_audit.py` & `speclint.py` Physical-Consistency Gate Blind Spots]")
    print(f"  10A Production BoolOp-in-Assign skipped: {assign_boolops} stmts / {assign_connectives} connectives, skips_assign={skips_assign_boolop}, first_code_break={has_first_code_break}")
    print(f"  10B speclint D19-DEC-10A checks spent_by_txid={checks_spent_by}, checks parent in_mempool={checks_in_mempool_parent}")

    assert assign_boolops >= 200 and assign_connectives >= 290 and skips_assign_boolop is True and has_first_code_break is True
    assert checks_spent_by is False and checks_in_mempool_parent is False


def attack_m11_migration_swallowing_and_statement_salt_fromhex() -> None:
    # 11A: verify_statement:11750 allows whitespace/uppercase in private_body_salt_hex via unguarded bytes.fromhex!
    fx = rm._build_base_invocation_fixture()
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(fx["chain"])
    now = ch["now"]
    alice_pin = fx["bundle"]["grants"][0]["payload"]["issuer"]
    alice_np = {k: alice_pin[k] for k in ("name", "owner_policy", "registration")}
    k_own = fx["_keys"]["alice_own"]
    body_b = b'{"secret":"payload"}'
    salt_clean = _h32("m11-priv-salt")
    salt_dirty = "  " + salt_clean.upper() + "\n"
    priv_comm = sl.tagged_hash("seallink-clause/1", bytes.fromhex(salt_clean) + body_b).hex()
    stmt_p = {
        "body_sha256": priv_comm,
        "genesis": GENESIS_MAIN, "issuer": alice_np,
        "network": "main", "not_after": now + 3600, "not_before": now - 60,
        "seq": 1, "statement_kind": "profile-section",
        "subject": {"section_kind": "example.org/bio", "visibility": "private"}, "type": "seallink-statement/1",
    }
    stmt_env = sl.sign_envelope(stmt_p, [k_own["sk"]])
    rm.normalize_chain_fixture(ch)
    r_dirty = v.verify_statement(stmt_env, sv.ChainView(ch), expected_policy={"m": 1, "pks": [k_own["xonly"]]}, private_body_bytes=body_b, private_body_salt_hex=salt_dirty)

    # 11B: verify_migration swallows MANIFEST_ROLLBACK & JOURNAL_FENCED into SERVICE_MIGRATION_INVALID!
    src_mig = (ROOT / "tools" / "seallink_verifier.py").read_text().splitlines()
    mig_block = "\n".join(src_mig[15380:15415])
    assert 'if d_merr is not None or d_man is None:' in mig_block
    assert 'return VerifierResult("REFUSE", "SERVICE_MIGRATION_INVALID")' in mig_block

    print("[M-11 - `verify_migration` Refusal Swallowing & `verify_statement` Dirty `private_body_salt_hex`]")
    print(f"  11A verify_statement w/ uppercase+newline salt_hex: {r_dirty.verdict} (ACCEPTED UNVALIDATED HEX!)")
    print("  11B verify_migration:15383,15403 swallows d_merr/s_res.refusal_code into SERVICE_MIGRATION_INVALID confirmed")

    assert r_dirty.verdict == "ADMIT"


def attack_lows_l01_to_l04() -> None:
    # L-01: Gatekeeper gossip cross-log supersession (`10795-10799`) & Tier-2 expected_cursor bool/optional gaps (`11038-11050`)
    src = (ROOT / "tools" / "seallink_verifier.py").read_text().splitlines()
    gossip_slice = "\n".join(src[10793:10801])
    assert "head_sseq > g_sseq" in gossip_slice and "log_id" not in gossip_slice
    t2_cur_slice = "\n".join(src[11035:11055])
    assert '("name" in expected_cursor and' in t2_cur_slice and '("registration" in expected_cursor and' in t2_cur_slice

    # L-02: either_of_2(a=2-of-2) WIRE_MEMBER (schema) vs CHAIN_SCRIPT_UNSUPPORTED (compiler) drift & construction="L" under enforce_schemas=False
    k1, k2, k3 = rm._kp("l02-1")["comp"], rm._kp("l02-2")["comp"], rm._kp("l02-3")["comp"]
    pol_2of2 = {"kind": "branch", "keys": {"a": {"m": 2, "pks": sorted([k1, k2])}, "b": k3}, "template": "either_of_2"}
    compiled_err = None
    try:
        sl.compile_script_policy(pol_2of2)
    except ValueError as exc:
        compiled_err = str(exc)
    sch_e2 = sv.validate_against_schema("schemas/common.schema.json#/$defs/ScriptPolicy", pol_2of2, require_jsonschema=True)
    # Also verify _verify_issuance_anchor_live has NO runtime check on rev["construction"] when enforce_schemas=False!
    fx = rm._build_base_invocation_fixture()
    v_ns = sv.Tier1Verifier(enforce_schemas=False, require_jsonschema=False)
    g0 = copy.deepcopy(fx["bundle"]["grants"][0])
    g0["payload"]["revocation"]["construction"] = "L"
    ch = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(ch)
    g0_signed = sl.sign_envelope(g0["payload"], [fx["_keys"]["alice_gr"]["sk"]])
    gid_l = sl.object_id(g0["payload"])
    itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    f_01 = sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(g0_signed), "grant_id": gid_l, "type": "seallink-issuance/1"}).hex()).hex()
    ch["txs"][itx]["opreturn_hex"] = f_01
    ch["txs"][itx]["outputs"] = {"0": {"script_pubkey_hex": f_01, "value_sat": 0}}
    err_l = v_ns._verify_issuance_anchor_live(g0_signed, {"grant_id": gid_l, "issuance_txid": itx}, sv.ChainView(ch), recent_height=ch["blocks"][g0["payload"]["recent_block"]])

    # L-03: schemas/log.schema.json:189-192 missing `"maximum": 4096` + verify_ward_approvals missing _check_chain_binding/_check_journal
    log_sch = json.loads((ROOT / "schemas" / "log.schema.json").read_text())
    seq_prop = log_sch["$defs"]["LogCheckpoint"]["properties"]["payload"]["properties"]["seq"]
    has_max_4096 = seq_prop.get("maximum") == 4096
    adr010 = (ROOT / "docs" / "decisions" / "ADR-010-guardian-bounds-and-wire-envelope.md").read_text() if (ROOT / "docs" / "decisions" / "ADR-010-guardian-bounds-and-wire-envelope.md").exists() else ""
    ward_slice = "\n".join(src[7245:7275])
    ward_checks_chain_j = "_check_chain_binding" in ward_slice or "_check_journal" in ward_slice

    # L-04: allowed_origins native-only filter allows `file:///etc/passwd` & `javascript:alert(1)` & leading whitespace!
    f2_sk = sl.deterministic_p256_privkey("l04-f2")
    f2_pk = sl.p256_compressed_pubkey(f2_sk)
    dig = sl.sha256(b"l04-msg")
    env_file = sl.sign_envelope({"type": "x", "v": 1}, [f2_sk], alg="fido2-es256", rp_id="example.org", origin="file:///app")
    ok_file, code_file = sl.verify_signature_set(
        sl.signing_digest({"type": "x", "v": 1}), env_file["signatures"],
        expected_policy={"alg": "fido2-es256", "m": 1, "pks": [f2_pk], "rp_id": "example.org"},
        allowed_origins=["file:///app", "javascript:alert(1)"],
    )

    print("[LOW L-01..L-04 - Hygiene, Schema Drift, & Defense-in-Depth Findings]")
    print(f"  L-01 Gossip missing log_id check & Tier-2 optional cursor name/reg: confirmed")
    print(f"  L-02 either_of_2(2-of-2) compiler={compiled_err} vs schema={sch_e2}; construction='L' (enforce_schemas=False) err={err_l}")
    print(f"  L-03 log.schema.json seq has maximum=4096: {has_max_4096}; verify_ward_approvals checks chain/journal: {ward_checks_chain_j}")
    print(f"  L-04 allowed_origins accepts file:///app: ok={ok_file}, code={code_file}")

    assert compiled_err == "CHAIN_SCRIPT_UNSUPPORTED" and sch_e2 == "WIRE_MEMBER" and err_l is None
    assert has_max_4096 is False and ward_checks_chain_j is False
    assert ok_file is True and code_file == "OK"


if __name__ == "__main__":
    attack_m08_adapter_frameless_vout0_dos_and_rpc_substring()
    attack_m09_build_site_broken_standalone_and_backslash_link()
    attack_m10_mutation_audit_and_speclint_blindspots()
    attack_m11_migration_swallowing_and_statement_salt_fromhex()
    attack_lows_l01_to_l04()
    print("POC_12_REPRODUCED_OK")
