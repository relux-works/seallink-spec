#!/usr/bin/env python3
"""
IDENTITY-03 — NIP-05 `nostr.names.<other>` entries (which prose says are NOT read) invalidate the whole
name value in the reference, and ONE such past owner-authored update permanently kills every grant of
the registration (history walk), although the name itself and its current value resolve fine.

Claim / citations
-----------------
Prose: only `names._` matters.
  * spec/SPEC-03-identity-and-custody.md:23 — `nostr` ... NIP-05 object `{"names":{"_":"<64hex>"},"relays":{...}}`.
    "Only `"_"` is read. Strictly zero protocol authority".
  * spec/SPEC-03-identity-and-custody.md:43 — disjointness set = owner_policy, link.*, "`nostr` (direct 64-hex
    string OR NIP-05 `names._`)", disclosed bip340 auth/device entries.
  * spec/SPEC-03-identity-and-custody.md:44 — history: clean owner-authored updates "MUST pass the exact Namecoin
    prefix grammar and 520-byte JCS rules" (nothing about schema / disjointness / relay hosts).
  * schemas/name-value.schema.json:62 — other `names.*` values only need the 64-hex pattern.
Reference: ALL names are curve-checked and made disjoint from owner/role keys, and the full check runs on
every historical owner-authored update in the grant role-continuity walk only.
  * tools/seallink_verifier.py:2891-2899 (`nostr_pks.extend(n_names.values())` -> NAME_VALUE_INVALID),
    :3639-3642 (`_collect_role_key_sets` uses all names),
    :3190-3192 (`resolve_role_policy` history loop: `_parse_update_value` on EVERY owner-authored update,
    also those before `recent_block`), versus :3052-3056 (`resolve_name` history: JCS validity only).
No published vector has a NIP-05 object with a name other than `_`.

Scenario
--------
An organisation `id/alice` publishes a NIP-05 map; a member hands in as "my nostr key" the 32-byte string
equal to the org's own on-chain `link.grant` key (public data, no proof-of-possession in NIP-05), or simply
an off-curve 64-hex string.  The admin publishes it, notices nothing works, and removes it 10 blocks later.
From then on: the name resolves, statements verify, but every grant ever issued (and every future grant)
under that registration refuses NAME_VALUE_INVALID on the reference; a prose-following verifier admits.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    ok = True

    # 0. no vector exercises a NIP-05 name other than "_"
    others = 0
    for c in cases.values():
        ch = c["inputs"].get("chain")
        if not isinstance(ch, dict):
            continue
        for nr in (ch.get("names") or {}).values():
            for u in nr.get("updates") or []:
                try:
                    val = json.loads(sl.parse_name_output(bytes.fromhex(u["output_script_hex"]))["value"])
                except Exception:
                    continue
                n = val.get("nostr") if isinstance(val, dict) else None
                if isinstance(n, dict) and set((n.get("names") or {}).keys()) - {"_"}:
                    others += 1
    print(f"published name values carrying a NIP-05 name other than '_': {others}")
    ok &= others == 0

    base = cases["d7-b01-control-owner-mailbox-admit"]  # full mail/read invocation, issuer id/alice, ADMIT
    name = "id/alice"
    nr = base["inputs"]["chain"]["names"][name]
    reg, opol = nr["registration"], nr["updates"][-1]["owner_policy"]
    cur = json.loads(sl.parse_name_output(bytes.fromhex(nr["updates"][-1]["output_script_hex"]))["value"])
    grant_key = cur["link"]["grant"]
    k_self = rm._kp("poc-nostr-self")["xonly"]
    recent_h = base["inputs"]["chain"]["blocks"][base["inputs"]["bundle"]["grants"][0]["payload"]["recent_block"]]
    variants = {
        "names.bob == org's own link.grant key": {**cur, "nostr": {"names": {"_": k_self, "bob": grant_key}}},
        "names.bob == off-curve 64-hex (ff..ff)": {**cur, "nostr": {"names": {"_": k_self, "bob": "ff" * 32}}},
    }
    clean_nostr = {**cur, "nostr": {"names": {"_": k_self}}}

    def chain_with(extra_vals: list) -> dict:
        ch = copy.deepcopy(base["inputs"]["chain"])
        extra = [{"value": v, "txid": rm._h32(f"poc-nip05-{i}-{len(extra_vals)}"), "confirmed_height": 749100 + 10 * i}
                 for i, v in enumerate(extra_vals)]
        ch["names"][name] = sv.make_name_history(name, reg, opol, cur, extra_updates=extra)
        return ch

    def resolve(ch: dict, **kw) -> tuple:
        return bss.execute_security_case({"runner": "name_resolve", "module": "core",
                                          "inputs": {"chain": rm.normalize_chain_fixture(copy.deepcopy(ch)), "name": name, **kw}})

    def invoke(ch: dict) -> tuple:
        c = copy.deepcopy(base)
        c["inputs"]["chain"] = ch
        c["inputs"]["chain"] = rm.normalize_chain_fixture(c["inputs"]["chain"], wire_context=c["inputs"])
        return bss.execute_security_case(c)

    print(f"grant recent_block height = {recent_h}; poisoned update at 749100, repaired at 749110")
    ctrl = invoke(chain_with([clean_nostr, cur]))
    print(f"control (add clean NIP-05 '_' at 749100, remove at 749110): mail/read invocation -> {ctrl}")
    ok &= ctrl == ("ADMIT", None)
    for label, bad in variants.items():
        tip = resolve(chain_with([bad]))
        hist = chain_with([bad, cur])
        r_name = resolve(hist)
        r_role_now = resolve(hist, check_role="grant")
        r_role_grant = resolve(hist, check_role="grant", recent_block_height=recent_h)
        r_inv = invoke(hist)
        print(f"[{label}]")
        print(f"   while published (tip)                           : resolve_name -> {tip}")
        print(f"   after repair: resolve_name                       -> {r_name}")
        print(f"   after repair: link.grant at tip (statement path) -> {r_role_now}")
        print(f"   after repair: grant role walk (recent_block)     -> {r_role_grant}")
        print(f"   after repair: full mail/read invocation          -> {r_inv}")
        ok &= (tip == ("REFUSE", "NAME_VALUE_INVALID") and r_name == ("ADMIT", None) and r_role_now == ("ADMIT", None)
               and r_role_grant == ("REFUSE", "NAME_VALUE_INVALID") and r_inv == ("REFUSE", "NAME_VALUE_INVALID"))

    if ok:
        print("CONFIRMED: a NIP-05 names entry other than '_' (prose: not read) makes the reference refuse NAME_VALUE_INVALID, "
              "and one such historical owner-authored update permanently refuses every grant of the registration")
        return 0
    print("NOT REPRODUCED: reference accepted non-'_' NIP-05 names or history walk did not fail")
    return 1


if __name__ == "__main__":
    sys.exit(main())
