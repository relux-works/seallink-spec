"""C-SBUG028-SCHEMA: SPEC-06:186 (D27-FORK-4) makes proof_path a "MANDATORY non-empty" member of the op="open"
session-state JournalEntry, but schemas/invocation.schema.json#/$defs/JournalEntry (session-state branch) only makes
token_sha256 conditionally required for op=="open"; proof_path stays optional. The reference journal therefore accepts
(append + replay) an open session-state entry WITHOUT proof_path; the defect only surfaces later at bearer use
(SESSION_INVALID), never as WIRE_MEMBER / JOURNAL_LOST.
CONFIRMED iff schema-valid append and replay both accept an open entry lacking proof_path.
"""
import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common as C  # noqa: E402

import build_refusal_matrix as rm  # noqa: E402
import seallink_verifier as sv  # noqa: E402

schema = json.load(open(os.path.join(C.ROOT, "schemas/invocation.schema.json")))
cond = None
for br in schema["$defs"]["JournalEntry"]["oneOf"]:
    if br.get("properties", {}).get("kind", {}).get("const") == "session-state":
        cond = br["properties"]["body"]["allOf"]
        req = br["properties"]["body"]["required"]
print("session-state body.required =", req)
print("session-state body.allOf    =", json.dumps(cond))
body = copy.deepcopy(C.load_case("d26m-s7-bs-req-notary-missing-refuse", 3)["inputs"]["journal"]["initial_entries"][0]["body"])
body.pop("proof_path")
j = sv.FencedJournal("ab" * 32, chain_scope=("main", rm.GENESIS_MAIN), enabled_modules=sv.ALL_OPTIONAL_MODULES)
appended = True
try:
    j.append("session-state", body)
except ValueError as e:
    appended = False
    print("append refused:", e)
print("append(open session-state without proof_path) accepted:", appended)
j2 = sv.FencedJournal.replay_persisted_entries(j.journal_id, copy.deepcopy(j.entries), chain_scope=j.chain_scope, witness_pos=j.witness_pos, witness_commitment=j.witness_commitment, write_token_active=True, enabled_modules=sv.ALL_OPTIONAL_MODULES)
print("replay continuity:", j2.check_continuity())
C.result(appended and j2.check_continuity() is None and "proof_path" not in req and "proof_path" not in json.dumps(cond))
