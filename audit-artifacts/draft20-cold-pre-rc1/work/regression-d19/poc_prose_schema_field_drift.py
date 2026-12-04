#!/usr/bin/env python3
"""GRANTS-08 PoC (LOW, mechanical): field names / wire surface that SPEC-06 prose (or an ADR) states
differently from the closed schemas, the reference and the vectors.

 A. Delegation ranges: prose names `first_vout` / `stop_first_vout`; the closed schema has `first` /
    `stop_first` and additionally REQUIRES `script_policy` / `stop_script_policy`, which prose never names.
      spec/SPEC-06-grants-and-delegation.md:100,120,121  vs  schemas/grant.schema.json (delegate.groups[].ranges[])
 B. Session journal state: prose appends "`session-state` (`state = "closed"` ...)" and tests "`state == "open"`";
    the schema has no `state` member (it has `op`).
      spec/SPEC-06-grants-and-delegation.md:182,183     vs  schemas/invocation.schema.json JournalEntry(kind "session-state")
 C. statement-head: prose "(seq, statement_content_addr) ... per (issuer_name, issuer_registration, statement_kind,
    subject_scope_key)"; schema/reference persist `statement_id` (= object_id(payload), a different hash) and `scope_key`.
      spec/SPEC-06-grants-and-delegation.md:205         vs  schema + tools/seallink_verifier.py:11966
 D. Dead wire surface: Receipt.settlements[].account = "session" can never reconcile (Phase-1 reservations only
    carry own/row), and JournalEntry(kind "nonce").scope values "invocation" | "assent" | "session-open" are never written.
      spec/SPEC-06-grants-and-delegation.md:88,179      vs  tools/seallink_verifier.py:13722-13764, 4232/4435/4607/15796
 E. ADR-029 says a group has ONE stop coin whose spend "halts all children minted in that group" and promises a
    "one-tx subtree kill via stop coin"; spec/schema/reference implement one stop coin PER ROW.
      decisions/ADR-029-...md:31,37                     vs  spec/SPEC-06-grants-and-delegation.md:120, verifier 13326-13331
 F. 32 journal vectors (journal_cas_fence / continuity / replay_journal_tamper) are tagged `SL-GRNT-008`
    (= §2.3 Signed Receipt) instead of `SL-GRNT-014` (journal), skewing per-rule coverage accounting.
 G. PROFILE-mail §4 permits a self-hosted mailbox when "issuer equals the executor's own full NamePin AND
    issuer.name == <owner_name>"; the reference additionally demands an undocumented `executor_cfg.self_hosted = true`
    and otherwise refuses GRANT_TARGET_UNAUTHORIZED (the single self-hosted vector sets the flag).
      profiles/PROFILE-mail-v1.md:63, vectors/RUNNERS.md:77   vs  tools/seallink_verifier.py:12093-12097,12112
 H. A quota-free bearer use appends NO journal entry, although §5.2 ends "... by appending ONE durable `session-use` JournalEntry".
      spec/SPEC-06-grants-and-delegation.md:188         vs  tools/seallink_verifier.py:15019 (`if debit_lines:`)
 I. `op = "close"` is exempt from `exp <= decision_now + 3600`, which the §5.1 "Check order" states for the message type.
      spec/SPEC-06-grants-and-delegation.md:179         vs  tools/seallink_verifier.py:13960
"""
from __future__ import annotations

import collections
import copy
import json
import os
import re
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
OK: dict[str, bool] = {}


def spec_lines(rel, needle):
    return [i + 1 for i, ln in enumerate(open(os.path.join(REPO, rel), encoding="utf-8").read().split("\n")) if needle in ln]


def main() -> int:
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=G, enforce_schemas=True, require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
    spec = "spec/SPEC-06-grants-and-delegation.md"

    # ---- A
    f = rm._delegation_fx("optional_stop", with_stop=True)
    parent = copy.deepcopy(f["bundle"]["grants"][0]["payload"])
    ok_base, _ = v._verify_object_wire(sl.sign_envelope(parent, [f["_keys"]["alice_gr"]["sk"]]), expected_type="seallink-grant/1")
    prose_named = copy.deepcopy(parent)
    rng = prose_named["delegate"]["groups"][0]["ranges"][0]
    rng["first_vout"] = rng.pop("first")
    rng["stop_first_vout"] = rng.pop("stop_first")
    ok_prose, code_prose = v._verify_object_wire(sl.sign_envelope(prose_named, [f["_keys"]["alice_gr"]["sk"]]), expected_type="seallink-grant/1")
    sch = json.load(open(os.path.join(REPO, "schemas", "grant.schema.json")))
    rprops = sch["$defs"]["GrantPayload"]["properties"]["delegate"]["properties"]["groups"]["items"]["properties"]["ranges"]["items"]
    print(f"A. prose lines using first_vout: {spec_lines(spec, 'first_vout')} ; schema range properties: {sorted(rprops['properties'])} required={rprops['required']}")
    print(f"   grant with schema names -> wire ok={ok_base}; same grant with the prose names -> ok={ok_prose} ({code_prose})")
    OK["A"] = ok_base and not ok_prose and code_prose == "WIRE_MEMBER" and "first_vout" not in rprops["properties"]

    # ---- B
    inv_sch = json.load(open(os.path.join(REPO, "schemas", "invocation.schema.json")))
    kinds = {b["properties"]["kind"]["const"]: b["properties"]["body"] for b in inv_sch["$defs"]["JournalEntry"]["oneOf"]}
    ss_props = sorted(kinds["session-state"]["properties"])
    j = sv.FencedJournal(_h32("poc8-j"), chain_scope=("main", G))
    body = {"session_id": _h32("s"), "grant_id": _h32("g"), "slot_binding": "x", "op": "close", "request_id": _h32("r"), "nonce": _h32("n"), "expires_at": 1, "recorded_at": 1}
    j.append("session-state", body)
    try:
        j.append("session-state", dict(body, nonce=_h32("n2"), state="closed"))
        b_err = None
    except ValueError as exc:
        b_err = str(exc)
    print(f"B. prose lines with state = \"closed\" / state == \"open\": {spec_lines(spec, 'state = \"closed\"')} / {spec_lines(spec, 'state == \"open\"')} ; schema session-state members: {ss_props}")
    print(f"   append(session-state with state='closed') -> {b_err}")
    OK["B"] = "state" not in ss_props and b_err == "WIRE_MEMBER"

    # ---- C
    sh_props = sorted(kinds["statement-head"]["properties"])
    src = open(os.path.join(REPO, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    print(f"C. prose line with statement_content_addr / subject_scope_key: {spec_lines(spec, 'statement_content_addr')} ; schema statement-head members: {sh_props} ; "
          f"reference persists object_id: {'stmt_id = sl.object_id(sp)' in src}")
    OK["C"] = "statement_content_addr" not in sh_props and "subject_scope_key" not in sh_props and "stmt_id = sl.object_id(sp)" in src

    # ---- D
    fb = rm._base_invocation_fixture()
    kb = fb["_keys"]
    jd = sv.FencedJournal(_h32("poc8-d"), chain_scope=("main", G))
    r1 = v.admit_and_reserve(fb["invocation"], fb["bundle"], sv.ChainView(fb["chain"]), jd, fb["executor_cfg"], actual_message_meta=fb["actual_message_meta"])
    iid, gid = r1.details["invocation_id"], r1.details["grant_id"]
    rc = sl.sign_envelope({"action": "mail/read", "executor_name": "id/mail-host-a", "genesis": G, "grant_id": gid, "invocation_id": iid, "network": "main",
                           "outcome": "executed", "recorded_at": fb["chain"]["now"], "result_sha256": _h32("r"), "tip_hash": fb["chain"]["tip_hash"],
                           "tip_height": fb["chain"]["tip_height"], "type": "seallink-receipt/1",
                           "settlements": [{"account": "session", "kind": "seallink/count", "resource": "x", "unit": "reads", "window": "term", "reserved": "1", "settled": "1", "released": "0"}]},
                          [kb["host_rcpt"]["sk"]])
    wire_ok, _ = v._verify_object_wire(rc, expected_type="seallink-receipt/1")
    r2 = v.commit_result(rc, jd, fb["executor_cfg"], invocation_id=iid, grant_id=gid)
    res_accounts = sorted(set(re.findall(r'\("(own|row|session)", ', src[src.index("def admit_and_reserve"):src.index("def _match_capability_where")])))
    scopes_written = sorted(set(re.findall(r'"scope": "([a-z-]+)"', src[:src.index("def self_test")])))
    scope_enum = kinds["nonce"]["properties"]["scope"]["enum"]
    print(f"D. receipt with account='session' line: wire ok={wire_ok}, commit_result -> {r2.verdict} {r2.refusal_code}; accounts admit_and_reserve can reserve: {res_accounts}")
    print(f"   nonce.scope schema enum={scope_enum}; scopes the reference ever writes={scopes_written}")
    OK["D"] = wire_ok and (r2.verdict, r2.refusal_code) == ("REFUSE", "WIRE_MEMBER") and "session" not in res_accounts and set(scopes_written) == {"auth", "owner-command"}

    # ---- E
    adr = "decisions/ADR-029-depth-2-delegation-row-coins-and-r85-r86-pools.md"
    ch = copy.deepcopy(f["chain"])
    stop_tx = f["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["ranges"][0]["stop_txid"]
    stop_pol = f["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["ranges"][0]["stop_script_policy"]
    ch["txs"][stop_tx]["outputs"]["0"]["spent_by_txid"] = _h32("poc8-stop-spend")
    ch["txs"][_h32("poc8-stop-spend")] = {"in_mempool": True, "inputs": [rm.make_policy_input(stop_tx, 0, stop_pol)], "outputs": {}}
    je = sv.FencedJournal(_h32("poc8-e"), chain_scope=("main", G))
    re_ = v.verify_invocation(f["invocation"], f["bundle"], sv.ChainView(ch), je, f["executor_cfg"])
    subj = [e["body"]["subject"] for e in je.entries if e["kind"] == "closure"]
    rows = f["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["ranges"][0]["count"]
    print(f"E. ADR-029 lines mentioning a per-group stop coin: {spec_lines(adr, 'per-group `stop` coin')} ; group has {rows} rows; spending stop coin vout 0 -> "
          f"{re_.verdict} {re_.refusal_code}, closure subject(s) = {[(s['subject_kind'], s.get('ordinal')) for s in subj]} (row 1 only)")
    OK["E"] = re_.refusal_code == "GRANT_ROW_STOPPED" and [(s["subject_kind"], s.get("ordinal")) for s in subj] == [("row", 1)] and bool(spec_lines(adr, "per-group `stop` coin"))

    # ---- F
    with open(os.path.join(REPO, "vectors", "security-conformance.json")) as fh:
        cases = json.load(fh)["cases"]
    tag = collections.Counter()
    for c in cases:
        if c["runner"] in ("journal_cas_fence", "continuity", "replay_journal_tamper"):
            for r in c["rules"]:
                tag[r] += 1
    print(f"F. rule tags on journal_cas_fence/continuity/replay_journal_tamper cases: {dict(tag)}  (SL-GRNT-008 is §2.3 Signed Receipt; journals are SL-GRNT-014)")
    OK["F"] = tag["SL-GRNT-008"] > tag["SL-GRNT-014"]

    # ---- G
    import build_security_suite as bss
    cg = next(c for c in cases if c["id"] == "d19-mc6-target-auth-self-hosted-no-manifest-admit")
    with_flag = bss.execute_security_case(copy.deepcopy(cg))
    cg2 = copy.deepcopy(cg)
    cg2["inputs"]["executor_cfg"].pop("self_hosted")
    without_flag = bss.execute_security_case(cg2)
    iss = cg["inputs"]["bundle"]["grants"][0]["payload"]["issuer"]
    pin_equal = {k: iss[k] for k in ("name", "registration", "owner_policy")} == cg["inputs"]["executor_cfg"]["pin"]
    n_other = sum(1 for c in cases if c["runner"] == "invocation" and isinstance(c["inputs"].get("executor_cfg"), dict)
                  and c["inputs"]["executor_cfg"].get("self_hosted") and c["id"] != cg["id"])
    print(f"G. self-hosted mailbox (issuer NamePin == executor pin: {pin_equal}, no mailbox_bindings): executor_cfg.self_hosted=true -> {with_flag}; "
          f"flag omitted -> {without_flag}; prose lines naming a self_hosted flag: {spec_lines('profiles/PROFILE-mail-v1.md', 'self_hosted') + spec_lines(spec, 'self_hosted')}; "
          f"other vectors setting it: {n_other}")
    OK["G"] = pin_equal and with_flag == ("ADMIT", None) and without_flag == ("REFUSE", "GRANT_TARGET_UNAUTHORIZED") and not spec_lines("profiles/PROFILE-mail-v1.md", "self_hosted")

    # ---- H / I (bearer sessions)
    fh_ = rm._base_invocation_fixture()
    kh = fh_["_keys"]
    nowh = fh_["chain"]["now"]

    def so(op, nonce, exp, sid=None):
        pl = {"type": "seallink-session-open/1", "network": "main", "genesis": G, "executor": {"name": fh_["executor_cfg"]["name"], "key": fh_["executor_cfg"]["key"]},
              "proof_path": fh_["invocation"]["payload"]["proof_path"], "op": op, "slot_binding": "s", "quotas": [], "nonce": _h32(nonce), "iat": nowh - 5, "exp": exp}
        if sid:
            pl["session_id"] = sid
        return sl.sign_envelope(pl, [kh["agent_req"]["sk"]])

    jh = sv.FencedJournal(_h32("poc8-h"), chain_scope=("main", G))
    ro = v.verify_session_open(so("open", "poc8-o", nowh + 600), fh_["bundle"], sv.ChainView(fh_["chain"]), jh, fh_["executor_cfg"])
    n0 = len(jh.entries)
    ru = v.verify_bearer_session(ro.details["bearer_token"], "s", sv.ChainView(fh_["chain"]), jh, grant_env=fh_["bundle"]["grants"][0],
                                 presented_manifests=fh_["bundle"]["manifests"], action="mail/read", target="mailbox:id/alice:work",
                                 arguments={"folder": "Invoices", "message_id": "m1"}, actual_message_meta={"folder": "Invoices"}, executor_cfg=fh_["executor_cfg"])
    print(f"H. quota-free bearer use -> {ru.verdict}; journal entries appended by the use: {len(jh.entries) - n0}  (SPEC-06:188 'by appending ONE durable session-use JournalEntry')")
    OK["H"] = ru.verdict == "ADMIT" and len(jh.entries) == n0
    rc_ = v.verify_session_open(so("close", "poc8-c", nowh + 86400, ro.details["session_id"]), fh_["bundle"], sv.ChainView(fh_["chain"]), jh, fh_["executor_cfg"])
    print(f"I. op='close' with exp = decision_now + 86400 -> {rc_.verdict} {rc_.refusal_code}  (SPEC-06:179 check order lists 'iat <= decision_now < exp <= decision_now + 3600 (SESSION_INVALID)' for the message type)")
    OK["I"] = rc_.verdict == "ADMIT"

    print("summary:", OK)
    if all(OK.values()):
        print(f"CONFIRMED: {len(OK)} prose/ADR/vector-tag statements about grant, session, journal and executor-config fields/behaviour disagree with the closed schemas and the reference")
        return 0
    print("NOT REPRODUCED: " + ", ".join(k for k, val in OK.items() if not val))
    return 1


if __name__ == "__main__":
    sys.exit(main())
