#!/usr/bin/env python3
"""PoC: how a bearer-session `seallink-session-open/1` nonce is journaled is specified two incompatible ways.

* SPEC-06 §5.1 "Check order & replay": "single-use `nonce` (`INVOKE_REPLAY`, persisted under `scope = "session-open"`
  with `invocation_id = SHA256(JCS(open.payload))`)" -- i.e. a `kind = "nonce"` JournalEntry whose body is
  {scope: "session-open", nonce, invocation_id, expires_at} (schemas/invocation.schema.json allows exactly that), and
  "persist ONE atomic `session-state` `JournalEntry`".
* Reference (verify_session_open) writes NO nonce entry; it embeds `nonce` in the session-state body and restores
  (grant_id, nonce) from it on replay.  The `scope: "session-open"` enum value is never produced by the reference.
* No session_lifecycle vector pins journal bytes/commitments, so both encodings pass the suite while producing
  different entry counts and commitments (and different replay inputs) for identical requests.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_session_nonce_persistence.py
"""
from __future__ import annotations

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_draft10_suite as bd10  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

s06 = (ROOT / "spec/SPEC-06-grants-and-delegation.md").read_text()
phrase = 'persisted under `scope = "session-open"` with `invocation_id = SHA256(JCS(open.payload))`'
print(f"[spec] SPEC-06 §5.1 contains: {phrase!r}: {phrase in s06}")
js = json.loads((ROOT / "schemas/invocation.schema.json").read_text())["$defs"]["JournalEntry"]["oneOf"]
nonce_branch = next(b for b in js if b["properties"]["kind"].get("const") == "nonce")
ss_branch = next(b for b in js if b["properties"]["kind"].get("const") == "session-state")
print(f"[schema] nonce entry scopes: {nonce_branch['properties']['body']['properties']['scope']['enum']}; "
      f"session-state body has optional nonce: {'nonce' in ss_branch['properties']['body']['properties']}")
src = (ROOT / "tools/seallink_verifier.py").read_text()
print(f"[ref] occurrences of '\"session-open\"' as a nonce scope in seallink_verifier.py: {src.count(chr(34) + 'session-open' + chr(34))}")

fs = rm._base_invocation_fixture()
gp = copy.deepcopy(fs["bundle"]["grants"][0]["payload"])
gp["capabilities"] = [{"action": "mail/read", "target": "mailbox:id/alice:work", "where": {"folder": {"in": ["Invoices"]}},
                       "quotas": [{"kind": "seallink/count", "max": "5", "resource": "mailbox:id/alice:work", "unit": "reads", "window": "term"}]}]
_, gid = bd10._reanchor(fs, gp)
itx = fs["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
now = fs["chain"]["now"]
so = sl.sign_envelope({"executor": gp["executor"], "exp": now + 600, "genesis": rm.GENESIS_MAIN, "iat": now - 10, "network": "main",
                       "nonce": rm._h32("poc-sn-nonce"), "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": itx}],
                       "quotas": gp["capabilities"][0]["quotas"], "slot_binding": "slot-sn", "type": "seallink-session-open/1"},
                      [fs["_keys"]["agent_req"]["sk"]])
v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules=["core", "bearer-sessions"])
j = sv.FencedJournal(rm._h32("poc-sn-j"), chain_scope=("main", rm.GENESIS_MAIN))
r = v.verify_session_open(so, fs["bundle"], sv.ChainView(fs["chain"]), j, fs["executor_cfg"], bearer_token=rm._h32("poc-sn-tok"))
kinds = [(e["kind"], e["body"].get("scope")) for e in j.entries]
ss = [e for e in j.entries if e["kind"] == "session-state"]
print(f"[ref] session open -> {r.verdict}; journal entries written: {kinds}")
print(f"[ref] session-state body carries nonce: {'nonce' in ss[0]['body'] if ss else None}")

# What a spec-literal implementation would additionally journal (schema-valid):
lit = sv.FencedJournal(rm._h32("poc-sn-j"), chain_scope=("main", rm.GENESIS_MAIN))
for e in j.entries:
    if e["kind"] == "session-state":
        lit.append("nonce", {"expires_at": so["payload"]["exp"], "invocation_id": sl.object_id(so["payload"]),
                             "nonce": so["payload"]["nonce"], "scope": "session-open"})
    lit.append(e["kind"], e["body"])
print(f"[alt] spec-literal journal: {[(e['kind'], e['body'].get('scope')) for e in lit.entries]}")
print(f"[alt] head commitment ref={j.commitment[:16]}.. (pos {j.pos})  spec-literal={lit.commitment[:16]}.. (pos {lit.pos})")

sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
JOURNAL_PIN_KEYS = {"expect_head_commitment", "c_after", "c_before", "witness_commitment", "commitment", "expect_entries_delta", "expect_total_entries"}


def pin_keys(o, acc):
    if isinstance(o, dict):
        for k, val in o.items():
            if k in JOURNAL_PIN_KEYS:
                acc.add(k)
            pin_keys(val, acc)
    elif isinstance(o, list):
        for x in o:
            pin_keys(x, acc)
    return acc


pinned = [c["id"] for c in sec if c["runner"] in ("session_lifecycle", "bearer_session") and pin_keys(c.get("inputs", {}), set())]
print(f"[vectors] session vectors that pin journal commitments / entry counts ({sorted(JOURNAL_PIN_KEYS)}): {pinned}")

if phrase in s06 and "session-open" in nonce_branch["properties"]["body"]["properties"]["scope"]["enum"] and r.verdict == "ADMIT" \
        and all(k != "nonce" for k, _ in kinds) and ss and "nonce" in ss[0]["body"] and j.commitment != lit.commitment and not pinned:
    print("CONFIRMED: SPEC-06 §5.1 prescribes a scope=\"session-open\" nonce entry, the reference embeds the nonce in session-state "
          "instead, and no vector pins session journal bytes -> conformant implementations produce different journal commitments")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
