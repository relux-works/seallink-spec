#!/usr/bin/env python3
"""PoC A-03: RUNNERS.md §2.2 ("Exact serialized field & key formats", lines 89-102) describes a
JournalSeed that contradicts schemas/runner-contract.schema.json#/$defs/JournalSeed and every journal
seed actually used by the vectors.

(1) Builds one seed fragment per index EXACTLY as RUNNERS §2.2 describes it and validates it against
    the closed JournalSeed schema (Draft 2020-12, referencing Registry): RUNNERS-shaped seeds are rejected.
(2) Surveys all journal seeds in refusal-coverage-matrix.json + security-conformance.json and shows the
    vectors use the schema shapes/key semantics, not the RUNNERS ones (incl. sessions keyed by
    SHA256(UTF8(token)) per SPEC-06:190, not by session_id).
(3) Counts bearer_session cases whose expected outcome requires the seeded session to be found.

Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import hashlib
import json
import os
import re
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

H = "ab" * 32
H2 = "cd" * 32


def registry():
    res = []
    paths = [os.path.join("schemas", f) for f in sorted(os.listdir("schemas")) if f.endswith(".schema.json")]
    paths.append("conformance/schemas/chainview.schema.json")
    for p in paths:
        s = json.load(open(p, encoding="utf-8"))
        res.append((s["$id"], Resource.from_contents(s)))
    return Registry().with_resources(res)


def main():
    try:
        reg = registry()
        rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
        V = Draft202012Validator({"$ref": rc["$id"] + "#/$defs/JournalSeed"}, registry=reg)
        md = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
        quotes = {n: md[n - 1].strip()[:170] for n in (89, 92, 93, 94, 95, 96, 97, 98, 99, 101, 102)}
    except Exception as ex:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (ex,))
        return 2
    for n, q in quotes.items():
        print("RUNNERS.md:%d: %s" % (n, q))
    qk = '["calls","mail/read","calls","term"]'
    prose = {
        "quotas_used as map '<account>|<quota_key_json>|<bucket_id>' -> int (l.95)": {"quotas_used": {"own:%s|%s|term" % (H, qk): 1}},
        "quota_watermarks as map '<account>|<quota_key_json>' -> uint53 (l.96)": {"quota_watermarks": {"own:%s|%s" % (H, qk): 1795220000}},
        "nonces as list of [scope, nonce] pairs (l.93)": {"nonces": [[H, H2]]},
        "auth_nonces keyed '<purpose>|<account_or_name>|<nonce>' (l.94)": {"auth_nonces": {"auth-challenge|id/alice|%s" % H2: {"service_id": "s", "issued_at": 1, "expires_at": 2}}},
        "sessions keyed '<session_id>' with debits[] (l.97)": {"sessions": {H: {"grant_id": H2, "slot_binding": "slot-1", "exp": 5, "closed": False, "debits": []}}},
        "manifest_heads as map '<name>' -> {seq, manifest_sha256, anchoring_txid} (l.98)": {"manifest_heads": {"id/alice": {"seq": 1, "manifest_sha256": H, "anchoring_txid": H2}}},
        "closures ClosureSeed with reason + cutoff_height/retired_before_height/recorded_at (l.92)": {"closures": {"role|id/alice|grant": {"subject": {"subject_kind": "grant", "subject_id": H}, "reason": "GRANT_CLOSED", "cutoff_height": 5, "retired_before_height": 4, "recorded_at": 3}}},
        "log_heads with next_log_vout/recorded_at/checkpoint_height (l.99)": {"log_heads": {H: {"max_seq": 1, "checkpoint_txid": H2, "checkpoint_state_id": H, "checkpoints_root": H, "checkpoints_peaks": [H], "cumulative_entries_count": 1, "issuer_name": "id/notary", "issuer_registration": {"txid": H, "vout": 0}, "role": "notary", "terminal": False, "next_log_vout": 1, "recorded_at": 1, "checkpoint_height": 1}}},
        "receipt_store value as raw JCS string (l.102)": {"receipt_store": {H: "{\"payload\":{}}"}},
    }
    rejected = 0
    for name, frag in prose.items():
        seed = {"journal_id": H}
        seed.update(frag)
        errs = list(V.iter_errors(seed))
        print("[%s] RUNNERS-shaped seed: %s" % ("REJECTED" if errs else "accepted", name))
        if errs:
            rejected += 1
            print("      schema error: %s" % errs[0].message[:160])
    nojid = V.is_valid({"pos": 0})
    print("[%s] seed without journal_id (RUNNERS l.90 says 'journal_id (required Hex64)')" % ("accepted by schema" if nojid else "rejected"))
    body_open = V.is_valid({"journal_id": H, "initial_entries": [{"kind": "nonce", "body": {"anything": [1, {"x": True}]}}]})
    print("[%s] initial_entries[].body arbitrary object (RUNNERS l.89 claims 'zero bare {\"type\": \"object\"} placeholders')" % ("accepted" if body_open else "rejected"))

    # (2) vector survey
    shapes = {"quotas_used": set(), "quota_watermarks": set(), "manifest_heads": set(), "nonces": set()}
    an_keys = {"hex64": 0, "pipe": 0, "other": 0}
    cl_keys = {"hex64": 0, "pipe": 0, "colon": 0, "other": 0}
    sess = {"key==sha256(utf8(token))": 0, "key==session_id": 0, "other": 0}
    wm_has_account = 0
    bearer_lookup_dependent = []
    hexre = re.compile(r"^[0-9a-f]{64}$")
    for f in ("vectors/refusal-coverage-matrix.json", "vectors/security-conformance.json"):
        d = json.load(open(f, encoding="utf-8"))
        for c in d["cases"]:
            inp = c["inputs"]
            j = inp.get("journal")
            if not isinstance(j, dict):
                continue
            for k in shapes:
                if k in j:
                    shapes[k].add(type(j[k]).__name__)
            for k in j.get("auth_nonces", {}) or {}:
                an_keys["hex64" if hexre.match(k) else ("pipe" if "|" in k else "other")] += 1
            for k in j.get("closures", {}) or {}:
                cl_keys["hex64" if hexre.match(k) else ("pipe" if "|" in k else ("colon" if ":" in k else "other"))] += 1
            for w in j.get("quota_watermarks", []) or []:
                if isinstance(w, dict) and ("scope" in w or "account" in w):
                    wm_has_account += 1
            for k, v in (j.get("sessions") or {}).items():
                tok = inp.get("token")
                if isinstance(tok, str) and hashlib.sha256(tok.encode("utf-8")).hexdigest() == k:
                    sess["key==sha256(utf8(token))"] += 1
                elif v.get("session_id") == k:
                    sess["key==session_id"] += 1
                else:
                    sess["other"] += 1
            if c["runner"] == "bearer_session" and j.get("sessions"):
                ev = c.get("expected_verdict", "REFUSE")
                er = c.get("expected_refusal")
                if ev == "ADMIT" or er not in ("SESSION_INVALID", "ACTION_UNSUPPORTED", "CHAIN_TIP_STALE"):
                    bearer_lookup_dependent.append((c.get("id") or c.get("code"), ev, er))
        del d
    print("vector shapes: %s" % {k: sorted(v) for k, v in shapes.items()})
    print("auth_nonces key formats: %s" % an_keys)
    print("closures key formats: %s" % cl_keys)
    print("quota_watermarks entries carrying an account/scope: %d (SPEC-06:220 'quota_watermarks[qkey]')" % wm_has_account)
    print("sessions keys: %s" % sess)
    print("bearer_session cases whose expected outcome needs the seeded session to be found: %d" % len(bearer_lookup_dependent))
    for x in bearer_lookup_dependent:
        print("      %s -> %s/%s" % x)
    confirmed = (rejected == len(prose) and nojid and body_open and sess["key==session_id"] == 0
                 and sess["key==sha256(utf8(token))"] > 0 and an_keys["pipe"] == 0 and an_keys["hex64"] > 0
                 and "dict" not in shapes["quotas_used"] and "dict" not in shapes["manifest_heads"])
    if confirmed:
        print("RESULT: CONFIRMED %d/%d RUNNERS §2.2 JournalSeed formats are rejected by the closed schema; vectors key sessions by SHA256(UTF8(token)) (%d/%d) and auth_nonces by bare nonce (%d/%d), not as RUNNERS states"
              % (rejected, len(prose), sess["key==sha256(utf8(token))"], sum(sess.values()), an_keys["hex64"], sum(an_keys.values())))
        return 0
    print("RESULT: NOT-CONFIRMED RUNNERS §2.2 shapes are consistent with schema/vectors")
    return 1


if __name__ == "__main__":
    sys.exit(main())
