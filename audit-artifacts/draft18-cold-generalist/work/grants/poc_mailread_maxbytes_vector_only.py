#!/usr/bin/env python3
"""PoC: a mail/read `where.max_bytes` vector encodes reference-only semantics that contradict PROFILE-mail prose.

* PROFILE-mail-v1 §4.1: "Because `MailReadArgs` carries `{folder, message_id}` without client-claimed `sender_domain`
  or `max_bytes`, for `mail/read` the constraint keys `sender_domain` and `max_bytes` are **server-observed** ... the
  provider MUST ... evaluate ... `max_bytes` against **`actual_message_meta.size_bytes`**".
* schemas/profile-mail.schema.json MailReadArgs DOES define optional `sender_domain` and `max_bytes`.
* Reference `_match_capability_where` additionally evaluates a client-supplied `arguments.max_bytes` against the
  predicate AND requires `int(arguments.max_bytes) >= actual size` ("L3-22") -- behaviour stated nowhere in prose.
* Vector `d17-mut-where-maxbytes-arg-lt-actual-refuse` (rules: undeclared "SL-AUTH-004") demands
  INVOKE_CONSTRAINT_FAILED for max_bytes range [0,1000], arguments.max_bytes "499", actual size 500 -- a prose
  implementation (server-observed size 500 in [0,1000]) ADMITs.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/grants/poc_mailread_maxbytes_vector_only.py
"""
from __future__ import annotations

import copy
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # PoC must not write outside its work dir (no tools/__pycache__ updates)
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

prof = (ROOT / "profiles/PROFILE-mail-v1.md").read_text()
claim = "Because `MailReadArgs` carries `{folder, message_id}` without client-claimed `sender_domain` or `max_bytes`"
props = sorted(json.loads((ROOT / "schemas/profile-mail.schema.json").read_text())["$defs"]["MailReadArgs"]["properties"])
print(f"[profile] claim present: {claim in prof}")
print(f"[schema] MailReadArgs properties: {props}")
sec = json.loads((ROOT / "vectors/security-conformance.json").read_text())["cases"]
c = next(x for x in sec if x["id"] == "d17-mut-where-maxbytes-arg-lt-actual-refuse")
inp = c["inputs"]
print(f"[vector] rules={c['rules']} where={inp['bundle']['grants'][0]['payload']['capabilities'][0]['where']} "
      f"args={inp['invocation']['payload']['arguments']} actual_meta={inp['actual_message_meta']} expected={c['expected_verdict']}/{c['expected_refusal']}")
ref = bss.execute_security_case(copy.deepcopy(c))
# Prose semantics: max_bytes is server-observed -> predicate vs actual size only.  Simulate with the same request minus
# the client-claimed argument (the only difference the prose recognises), re-signed by the same recipient key.
p = copy.deepcopy(inp["invocation"]["payload"])
del p["arguments"]["max_bytes"]
signer = None
import build_refusal_matrix as rm  # noqa: E402
fx = rm._base_invocation_fixture()
if p["proof_path"] and inp["invocation"]["signatures"]["policy"]["pks"] == [fx["_keys"]["agent_req"]["xonly"]]:
    signer = fx["_keys"]["agent_req"]["sk"]
c2 = copy.deepcopy(c)
c2["inputs"]["invocation"] = sl.sign_envelope(p, [signer]) if signer else c2["inputs"]["invocation"]
prose = bss.execute_security_case(c2)
pred_ok = sl.match_predicate({"range": ["0", "1000"]}, inp["actual_message_meta"]["size_bytes"])
print(f"[ref] vector as published: {ref}")
print(f"[prose] server-observed check range[0,1000] vs actual size {inp['actual_message_meta']['size_bytes']}: {pred_ok}; "
      f"same request without the client-claimed max_bytes: {prose}")
if claim in prof and "max_bytes" in props and ref == ("REFUSE", "INVOKE_CONSTRAINT_FAILED") and pred_ok and prose == ("ADMIT", None):
    print("CONFIRMED: PROFILE-mail says MailReadArgs has no max_bytes (schema says it does) and defines max_bytes as server-observed only, "
          "yet a vector citing undeclared SL-AUTH-004 requires refusing on a client-supplied max_bytes < actual size")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
