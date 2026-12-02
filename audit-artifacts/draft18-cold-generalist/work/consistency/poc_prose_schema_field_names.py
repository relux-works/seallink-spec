#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): prose names fields the closed schemas do not have, or never defines
fields/semantics the schemas (and the reference) rely on.

1. spec/SPEC-01-wire-and-crypto.md:245 (Step 10) lists origin seal outpoints incl. `initial_vacant_slots`;
   schemas/origin.schema.json has no such member (it is `guardian_policy.slots[].vacant_utxo`, as SPEC-04:38/93 say).
2. spec/SPEC-06-grants-and-delegation.md:100 bounds row ranges by `first_vout + count`; the closed
   GrantPayload.delegate.groups[].ranges[] member is `first`. The same ranges carry `stop_txid`, `stop_first`,
   `stop_script_policy` (schemas/grant.schema.json) which no normative text names, and SPEC-06 §3 item 4 never
   states which outpoint is the stop coin of a given ordinal; the reference uses `stop_first + offset`
   (tools/seallink_verifier.py:11856, :12957) - the mapping behind the draft.18 D18-B10 fix is undocumented.
3. spec/SPEC-02-ledger-and-names.md:38/48/49 name the LedgerBindingProfile flag `supports_namecoin_tier2_spv`;
   the reference dataclass and all init_verifier vectors use `supports_namecoin_spv`, and the runner contract
   `LedgerBindingProfileCfg` accepts both spellings.
4. profiles/PROFILE-mail-v1.md:85 "Because `MailReadArgs` carries `{folder, message_id}` without client-claimed
   `sender_domain` or `max_bytes`"; schemas/profile-mail.schema.json MailReadArgs also admits optional
   `sender_domain` and `max_bytes` (and registry/actions.json allows `where` predicates on them).
5. `seallink-migration/1` payload requires `journal_pos` / `journal_commitment` (schemas/invocation.schema.json
   MigrationManifest); SPEC-07 §2.2 never mentions them, yet the reference refuses unless they equal the
   bundle/fence `source_journal_pos`/`source_journal_commitment` (tools/seallink_verifier.py:13629-13661).

Fix: rename in prose (1, 2, 3) or schema; define the stop-coin ordinal mapping and the migration journal
binding normatively; state whether client-supplied MailReadArgs.sender_domain/max_bytes are ignored or refused.
"""
import glob
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)


def lines_with(path, needle):
    return [i for i, ln in enumerate(open(path, encoding="utf-8"), 1) if needle in ln]


def all_props(node, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "properties" and isinstance(v, dict):
                out.update(v.keys())
            all_props(v, out)
    elif isinstance(node, list):
        for v in node:
            all_props(v, out)
    return out


def main() -> int:
    ok = []
    props = set()
    for p in glob.glob("schemas/*.schema.json"):
        if "runner-contract" not in p:
            all_props(json.load(open(p, encoding="utf-8")), props)
    norm = "\n".join(open(p, encoding="utf-8").read() for p in sorted(glob.glob("spec/SPEC-0*.md"))
                     + sorted(glob.glob("profiles/PROFILE-*-v1.md")) + ["CONFORMANCE.md"])

    l1 = lines_with("spec/SPEC-01-wire-and-crypto.md", "`initial_vacant_slots`")
    print(f"[1] SPEC-01:{l1} uses `initial_vacant_slots`; in any wire schema: {'initial_vacant_slots' in props}; "
          f"origin schema has vacant_utxo: {'vacant_utxo' in all_props(json.load(open('schemas/origin.schema.json')), set())}")
    ok.append(bool(l1) and "initial_vacant_slots" not in props)

    l2 = lines_with("spec/SPEC-06-grants-and-delegation.md", "first_vout + count")
    g = json.load(open("schemas/grant.schema.json", encoding="utf-8"))
    rng = g["$defs"]["GrantPayload"]["properties"]["delegate"]["properties"]["groups"]["items"]["properties"]["ranges"]["items"]
    stop_named = {k: (k in norm) for k in ("stop_txid", "stop_first", "stop_script_policy")}
    vref = [i for i, ln in enumerate(open("tools/seallink_verifier.py", encoding="utf-8"), 1)
            if 'rng["stop_first"] + offset' in ln]
    print(f"[2] SPEC-06:{l2} `first_vout`; ranges[] members: {sorted(rng['properties'])}; stop-coin fields named in "
          f"normative prose: {stop_named}; reference ordinal->stop mapping at seallink_verifier.py:{vref}")
    ok.append(bool(l2) and "first_vout" not in rng["properties"] and not any(stop_named.values()) and bool(vref))

    l3 = lines_with("spec/SPEC-02-ledger-and-names.md", "supports_namecoin_tier2_spv")
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]["LedgerBindingProfileCfg"]
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    bp = [c["inputs"]["binding_profile"] for c in sec if c["runner"] == "init_verifier" and "binding_profile" in c["inputs"]]
    spell = sorted({k for b in bp for k in b if k.startswith("supports_")})
    ref = "supports_namecoin_spv: bool" in open("tools/seallink_verifier.py", encoding="utf-8").read()
    print(f"[3] SPEC-02:{l3} `supports_namecoin_tier2_spv`; vectors use {spell}; reference field "
          f"supports_namecoin_spv={ref}; runner contract accepts "
          f"{sorted(k for k in rc['properties'] if k.startswith('supports_'))}")
    ok.append(bool(l3) and spell == ["supports_namecoin_spv"] and ref)

    l4 = lines_with("profiles/PROFILE-mail-v1.md", "Because `MailReadArgs` carries `{folder, message_id}`")
    mra = json.load(open("schemas/profile-mail.schema.json", encoding="utf-8"))["$defs"]["MailReadArgs"]
    acts = {a["action"]: a for a in json.load(open("registry/actions.json", encoding="utf-8"))["actions"]}
    print(f"[4] PROFILE-mail:{l4}; MailReadArgs properties {sorted(mra['properties'])}, required {mra['required']}; "
          f"registry mail/read where-args {sorted(acts['mail/read']['allowed_where_predicates'])}")
    ok.append(bool(l4) and {"sender_domain", "max_bytes"} <= set(mra["properties"]))

    mm = json.load(open("schemas/invocation.schema.json", encoding="utf-8"))["$defs"]["MigrationManifest"]["properties"]["payload"]
    s07 = open("spec/SPEC-07-services-and-portability.md", encoding="utf-8").read()
    named = {k: bool(re.search(r"(?<!source_)\b" + k + r"\b", s07)) for k in ("journal_pos", "journal_commitment")}
    vref5 = [i for i, ln in enumerate(open("tools/seallink_verifier.py", encoding="utf-8"), 1)
             if 'mp["journal_pos"]' in ln or 'mp["journal_commitment"]' in ln]
    print(f"[5] MigrationManifest.payload required includes journal_pos/journal_commitment: "
          f"{'journal_pos' in mm['required'] and 'journal_commitment' in mm['required']}; named in SPEC-07: {named}; "
          f"reference equality checks at seallink_verifier.py:{vref5}")
    ok.append("journal_pos" in mm["required"] and not any(named.values()) and bool(vref5))

    if all(ok):
        print("CONFIRMED: 5 prose<->closed-schema field-name/semantics gaps (initial_vacant_slots, first_vout + "
              "undefined stop-coin fields, supports_namecoin_tier2_spv vs _spv, MailReadArgs, migration journal_pos)")
        return 0
    print(f"NOT REPRODUCED {ok}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
