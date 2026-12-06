#!/usr/bin/env python3
"""Slice G PoC: ADR *Decision*-section sentences that contradict the current 41-file normative corpus of
SealLink v1.0.0-draft.22, falsifying D22-FIX-12 ("Synchronized all 25 contradicting ADR *Decision* lines ...").

For each item the script:
  1. asserts the ADR quote is an exact substring of the cited ADR line and that line lies in the ADR's `## Decision`
     section (or the stated section for the non-Decision items);
  2. asserts every corpus quote is an exact substring of the cited corpus line;
  3. runs an item-specific mechanical predicate (schema validation, registry lookup, vector expectation, census);
  4. prints both quotes, the predicate result and CONFIRMED / NOT-CONFIRMED.
Reads vectors/security-conformance.json line-by-line (one case per line) without parsing the 74 MB file.

Run from repo root:
  <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/poc_adr_decision_contradictions.py [--only G-D01,G-D02] [--list]
Ends with exactly one line `RESULT: CONFIRMED|NOT-CONFIRMED <reason>`.
Exit 0 if every selected item is confirmed, 1 if any is not, 2 on error.
"""
import glob
import json
import os
import re
import sys

_C = {}


def text(p):
    if p not in _C:
        with open(p, encoding="utf-8") as f:
            _C[p] = f.read()
    return _C[p]


def line(p, n):
    return text(p).split("\n")[n - 1]


def jl(p):
    k = "json:" + p
    if k not in _C:
        _C[k] = json.loads(text(p))
    return _C[k]


def sec_case(cid):
    """fetch one case from security-conformance.json (one case per line) without parsing the whole file."""
    key = f'"id":"{cid}"'
    with open("vectors/security-conformance.json", encoding="utf-8") as f:
        for ln in f:
            if key in ln:
                return json.loads(ln.strip().rstrip(","))
    raise KeyError(cid)


def adr(n):
    return glob.glob(f"decisions/ADR-{n:03d}-*.md")[0]


def section_of(p, n):
    cur = "Header"
    for i, l in enumerate(text(p).split("\n"), 1):
        if l.startswith("## "):
            h = l[3:].strip()
            cur = ("Decision" if h == "Decision" else "Drivers" if h.startswith("Decision Drivers") else
                   "Alternatives" if h.startswith("Considered") else h.split(" ")[0])
        if i == n:
            return cur
    return "?"


S01, S02, S03, S04, S05, S06, S07 = (glob.glob(f"spec/SPEC-0{i}-*.md")[0] for i in range(1, 8))
PA = "profiles/PROFILE-artifact-v1.md"


# ------------------------------------------------------------------ predicates
def p_log_id_optional():
    import referencing
    import referencing.jsonschema
    from jsonschema import Draft202012Validator
    res = []
    for p in sorted(glob.glob("schemas/*.schema.json")):
        s = json.loads(text(p))
        res.append((s["$id"], referencing.Resource.from_contents(s, default_specification=referencing.jsonschema.DRAFT202012)))
    reg = referencing.Registry().with_resources(res)
    cred = json.loads(text("schemas/credential.schema.json"))
    schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": cred["$id"] + "#poc",
              "$ref": cred["$id"] + "#/$defs/CredentialBreak"}
    v = Draft202012Validator(schema, registry=reg)
    h = "ab" * 32
    unscoped = {"type": "seallink-credential-break/1", "genesis": h, "issuer": {"name": "id/acme", "registration": {"txid": h, "vout": 0}},
                "role": "log_seal", "name_input": {"txid": h, "vout": 1}, "h_c": 100}
    errs = sorted(e.message for e in v.iter_errors(unscoped))
    if errs and any("registration" in e or "txid" in e for e in errs):
        # tolerate a different ActorRegistrationPin / Outpoint shape: report the errors instead of guessing
        return False, f"schema errors on probe instance (shape mismatch, not a log_id requirement): {errs[:3]}"
    scoped_bad = dict(unscoped, compromised_policy={"m": 1, "pks": ["79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"]})
    errs2 = sorted(e.message for e in v.iter_errors(scoped_bad))
    req = cred["$defs"]["CredentialBreak"]["required"]
    ok = not errs and "log_id" not in req and bool(errs2)
    return ok, (f"CredentialBreak.required={req} (no log_id); unscoped role=log_seal break WITHOUT log_id validates: {not errs}; "
                f"same break WITH compromised_policy rejected: {bool(errs2)}")


def p_name_expired_every_page():
    c = sec_case("d14-b08-tier2-post-fu-bridging-exact-expiry-refuse")
    t = sec_case("d17-dec5-tier2-terminal-page-unconditional-expiry-refuse")
    hm, ht = c["inputs"]["page"].get("has_more"), t["inputs"]["page"].get("has_more")
    ok = hm is True and c["expected_refusal"] == "NAME_EXPIRED" and c["runner"] == "tier2_name_history"
    return ok, (f"vector {c['id']}: page.has_more={hm} (NON-terminal) -> {c['expected_verdict']} {c['expected_refusal']}; "
                f"control {t['id']}: has_more={ht} -> {t['expected_refusal']}")


def p_other_kinds_not_one():
    kinds = jl("registry/constraints.json")["standard_quota_kinds"]
    other = {k["kind"]: k["reserve_formula"][:60] for k in kinds if k["kind"] != "seallink/count"}
    ok = len(other) == 5 and all("parse_uint64_str" in f for f in other.values())
    return ok, f"registry/constraints.json non-count kinds and reserve formulas (none is the constant 1): {other}"


def p_profile_w_scope():
    t = line(S02, 203)
    lst = re.findall(r"`(0x[0-9a-f]{2})`", t[t.index("seal-creation and anchoring transactions"):t.index("Profile-W-checked spends")])
    acts = {a["code"].lower(): a["name"] for a in jl("registry/opreturn-actions.json")["actions"]}
    excluded = [c for c in ("0x0b", "0x10") if c not in lst and c in acts]
    return excluded == ["0x0b", "0x10"], (f"SPEC-02:203 Profile-W tx list ({len(lst)} codes) excludes name-update-borne frames "
                                          f"{[c + ' ' + acts[c] for c in excluded]}; SPEC-02:150 and PROFILE-artifact:75 scope "
                                          f"owner-authorship checks to the spent previous name input only")


def p_tea_fields():
    import referencing
    import referencing.jsonschema
    from jsonschema import Draft202012Validator
    res = []
    for sp in sorted(glob.glob("schemas/*.schema.json")):
        sj = json.loads(text(sp))
        res.append((sj["$id"], referencing.Resource.from_contents(sj, default_specification=referencing.jsonschema.DRAFT202012)))
    reg = referencing.Registry().with_resources(res)
    log = json.loads(text("schemas/log.schema.json"))
    tea = log["$defs"]["TrustedEpochAnchor"]
    adr_fields = {"seq", "terminal", "root_log_id", "ancestor_log_ids", "next_log_vout", "next_log_policy", "handover_next_vout", "handover_next_policy"}
    missing_req = sorted(set(tea["required"]) - adr_fields)
    dep = tea["dependentRequired"]["ancestor_log_ids"]
    v = Draft202012Validator({"$ref": log["$id"] + "#/$defs/TrustedEpochAnchor"}, registry=reg)
    h = "cd" * 32
    adr_shaped = {"seq": 7, "terminal": False, "root_log_id": h, "ancestor_log_ids": [h]}
    errs = sorted(e.message[:80] for e in v.iter_errors(adr_shaped))
    return bool(missing_req) and dep == ["predecessor_log_id"] and bool(errs), (
        f"TrustedEpochAnchor.required={tea['required']}; required fields absent from the ADR's 'closed fields' list: {missing_req}; "
        f"dependentRequired ancestor_log_ids -> {dep} (also absent from the ADR list); an ADR-shaped anchor fails the schema "
        f"with {len(errs)} error(s), e.g. {errs[:2]}")


def p_window_only_delegate():
    g = json.loads(text("schemas/grant.schema.json"))
    s = json.dumps(g)
    ok = '"mode": {"const": "window_only"}' in s and '"not": {"anyOf": [{"required": ["delegate"]}, {"required": ["parent"]}]}' in s
    rc = [c for c in jl("registry/refusal-codes.json")["codes"] if c["code"] == "GRANT_NOT_DELEGABLE"][0]["description"]
    return ok and "window_only + delegate" in rc, ("grant.schema.json: if revocation.mode == window_only then NOT (delegate OR parent) "
                                                  f"-> a ROOT grant carrying `delegate` is schema-invalid (WIRE_MEMBER); refusal-codes.json notes "
                                                  f"'window_only + delegate' refusal: {'window_only + delegate' in rc}")


def p_rental_open():
    st = jl("registry/service-types.json")["standard_types"]
    open_ = sorted(t["service_type"] for t in st if t.get("status") == "open")
    adr_sk = ["xmpp", "blob", "wallet", "names", "compute"]
    status_line = line(adr(34), 3)
    return "rental" in open_ and len(open_) == 6 and "rental" not in adr_sk and "6 reserved `open` `service_type`s" in status_line, (
        f"registry status=open service types: {open_} (6); ADR-034:32 reserved-open skeleton list: {adr_sk} (5, rental filed as a "
        f"blueprint); ADR-034:3 Status itself says '6 reserved open service_types'")


# ------------------------------------------------------------------ items
def item(id_, sev, title, a, corpus, why, fn=None, section="Decision"):
    return {"id": id_, "sev": sev, "title": title, "adr": a, "corpus": corpus, "why": why, "fn": fn, "section": section}


ITEMS = [
    item("G-D01", "LOW", "ADR-023: `log_id` REQUIRED for `role == \"log_seal\"` breaks (corpus: optional; omitted = freeze ALL logs)",
         (adr(23), 31, "OR required `log_id` (and FORBIDDEN `compromised_policy`) for `role == \"log_seal\"`"),
         [(S05, 107, "For **`role == \"log_seal\"`**: `compromised_policy` is FORBIDDEN and optional `log_id` (`Hex64`) scopes the freeze to one specific `0x14` log"),
          (S05, 107, "or is omitted to freeze ALL `0x14` logs under `(issuer.name, issuer.registration)`"),
          ("schemas/credential.schema.json", None, "for role == 'log_seal', compromised_policy is forbidden and optional log_id scopes the freeze to one log (omitted freezes all 0x14 logs under issuer)")],
         "Introduced by the D22-FIX-12 rewrite of C-18. An implementer following the ADR rejects (or never reconstructs) the "
         "unscoped `0x0b(role=log_seal)` candidate, so an owner's issuer-wide freeze is missed. The same ADR line later writes "
         "`0x0b(role=\"log_seal\", log_id?)`, i.e. it is also self-inconsistent.", p_log_id_optional),
    item("G-D02", "LOW", "ADR-027: tip `NAME_EXPIRED` scoped to terminal pages (profile: EVERY post-registration page)",
         (adr(27), 31, "Tip `NAME_EXPIRED` is enforced on terminal pages, and `max_tip_age_seconds`"),
         [(PA, 70, "**Unconditional tip liveness/expiry on every post-registration page & configurable `max_tip_age_seconds` on terminal pages:**"),
          (PA, 70, "After evaluating `updates[]` on **every** page where a registration has been observed"),
          (PA, 70, "AND **`prev_h < prev_h_u + name_expiry_blocks`** (**`NAME_EXPIRED`** otherwise)")],
         "Introduced by the D22-FIX-12 rewrite of C-04 (draft.21 text said 'unconditionally', which was right for NAME_EXPIRED). "
         "Following the ADR, a non-terminal page whose header tip passes the registration's expiry is not refused; the published "
         "vector d14-b08-tier2-post-fu-bridging-exact-expiry-refuse (has_more=true) requires NAME_EXPIRED.", p_name_expired_every_page),
    item("G-D03", "LOW", "ADR-030: 'all other units/kinds debit `1`' (corpus: the 5 non-count kinds debit argument-derived amounts)",
         (adr(30), 33, "**only** when `unit == \"starts\"` (all other units/kinds debit `1`)"),
         [(S06, 69, "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == \"starts\"`, else `1`; `seallink/bytes` -> `size_bytes -> max_output_bytes -> max_bytes`"),
          (S06, 69, "`seallink/duration` -> `max_duration_sec -> max_wall_sec`, failing closed if absent; `seallink/tokens -> max_tokens`; `seallink/cost -> max_cost`; `seallink/coins -> amount`"),
          ("registry/constraints.json", 75, "\"reserve_formula\": \"0 if (action == 'agent/session' and unit == 'starts' and arguments.get('op') in ('checkpoint', 'halt')) else 1\"")],
         "Introduced by the D22-FIX-12 rewrite of C-22. 'else 1' applies to `seallink/count` only; an `agent/session` "
         "checkpoint/halt under a `seallink/duration` (or bytes/tokens/cost/coins) quota debits the argument value "
         "(fail-closed QUOTA_EXCEEDED if absent), not 1.", p_other_kinds_not_one),
    item("G-D04", "LOW", "ADR-005: Witness Profile W (every input SegWit v0, empty scriptSig, ...) extended to every input of `OP_NAME_UPDATE` authorship",
         (adr(5), 32, "and `OP_NAME_UPDATE` authorship MUST have `len(inputs) >= 1`, empty `scriptSig` (native SegWit v0 `P2WPKH`/`P2WSH`)"),
         [(S02, 203, "Witness Profile `W` is enforced uniformly with zero waivers on **ALL** seal-creation and anchoring transactions (`0x01`, `0x02`, `0x04`, `0x05`, `0x07`, `0x08`, `0x09`, `0x0a`, `0x0c`, `0x0d`, `0x0e`, `0x0f`, `0x11`, `0x12`, `0x13`, `0x14`) and Profile-W-checked spends."),
          (S02, 150, "For `OP_NAME_UPDATE` (`updates[i]`, `i >= 1`): the spent previous name input's trailing `scriptPubKey` equals `compile(prev_owner_policy)`"),
          (PA, 75, "empty `script_sig == b\"\"` on the spent name input")],
         "Pre-existing (not touched by D22-FIX-12; found by this review). The spec decides owner-authorship of a name update from the spent "
         "name input alone and lists Profile-W transactions without 0x0b/0x10. Following the ADR, an owner-authored 0x0b break or 0x10 "
         "cancel funded by a legacy (non-SegWit) fee input is treated as not owner-authored (inert), i.e. a compromise break is missed.",
         p_profile_w_scope),
    item("G-D05", "LOW", "ADR-026: TrustedEpochAnchor 'closed fields' list omits 7 required fields and the predecessor_log_id that the new ancestor_log_ids depends on",
         (adr(26), 35, "carrying closed fields `seq`, `terminal`, `root_log_id`, optional ordered `ancestor_log_ids[]`"),
         [(S05, 155, "`{log_id, root_log_id, seq [1..4096], terminal, issuer_name, issuer_registration, genesis_seal_outpoint, checkpoint_state_id, checkpoint_txid, denials_root, predecessor_log_id?, predecessor_terminal_denials_root?, ancestor_log_ids?, next_log_vout?, next_log_policy?, handover_next_vout?, handover_next_policy?}`"),
          ("schemas/log.schema.json", 347, "\"log_id\", \"root_log_id\", \"seq\", \"terminal\","),
          ("schemas/log.schema.json", 381, "\"ancestor_log_ids\": [\"predecessor_log_id\"],")],
         "Sentence extended by draft.22 (D22-FIX-04/D22-FIX-12 inserted ancestor_log_ids). The ADR's 'closed' field set cannot form a valid "
         "anchor (log_id, issuer_*, genesis_seal_outpoint, checkpoint_state_id, checkpoint_txid, denials_root missing) and pairs "
         "ancestor_log_ids with no predecessor_log_id, which the schema makes mandatory.", p_tea_fields),
    item("G-D06", "LOW", "ADR-030: `window_only` limited to 'root grants only', dropping the 'without `delegate`' condition",
         (adr(30), 34, "Strictly root grants only (`not_after_height - not_before_height <= 12` blocks, ~2 hours), disabled unless executor opts in and `actions.json` `require_seal == false`."),
         [(S06, 46, "Strictly permitted ONLY on **root** grants without `delegate` (`parent` and `delegate` MUST be absent)"),
          ("schemas/grant.schema.json", 411, "\"not\": { \"anyOf\": [{ \"required\": [\"delegate\"] }, { \"required\": [\"parent\"] }] }")],
         "Pre-existing (found by this review; same class as draft.21 C-07). A delegating root grant in window_only mode satisfies every "
         "condition the ADR lists but is schema-invalid (WIRE_MEMBER); ADR-004:30 states the rule correctly ('strictly non-delegatable').",
         p_window_only_delegate),
    item("G-D07", "LOW", "ADR-034: `rental` filed as a blueprint and only 5 reserved-open service types listed (registry/OPEN-QUESTIONS: 6 incl. rental)",
         (adr(34), 32, "`rental`, plus reserved `open` skeletons `xmpp`, `blob`, `wallet`, `names`, `compute`)"),
         [("registry/service-types.json", 71, "\"service_type\": \"rental\","),
          ("OPEN-QUESTIONS.md", 40, "The following standard `service_type` names are reserved with `status = \"open\"`"),
          ("OPEN-QUESTIONS.md", 49, "| `rental` | `PROFILE-rental-v1.md` |")],
         "Pre-existing (found by this review). The ADR's own Status line (ADR-034:3) says 6 reserved-open types; README.md:59 repeats the "
         "5-skeleton split while profiles/drafts/README.md lists rental under the reserved-open skeletons.", p_rental_open),
]


def check(it):
    ok = True
    p, n, q = it["adr"]
    have = q in line(p, n)
    sec = section_of(p, n)
    sec_ok = sec == it["section"]
    ok &= have and sec_ok
    print(f"[{it['id']}] {it['sev']} {it['title']}")
    print(f"   ADR    {p}:{n} ({sec}): \"{q}\"  [{'present' if have else 'MISSING'}{'' if sec_ok else ', WRONG SECTION'}]")
    for cp, cn, cq in it["corpus"]:
        if cn is None:
            hits = [i for i, l in enumerate(text(cp).split("\n"), 1) if cq in l]
            h = bool(hits)
            cn = hits[0] if hits else "?"
        else:
            h = cq in line(cp, cn)
        ok &= h
        print(f"   CORPUS {cp}:{cn}: \"{cq}\"  [{'present' if h else 'MISSING'}]")
    if it.get("fn"):
        r, msg = it["fn"]()
        ok &= bool(r)
        print(f"   CHECK  {msg}  [{'holds' if r else 'FAILS'}]")
    print(f"   WHY    {it['why']}")
    print(f"   => {'CONFIRMED' if ok else 'NOT-CONFIRMED'}")
    return ok


def main():
    if not os.path.isdir("decisions") or not os.path.isdir("spec"):
        print("RESULT: NOT-CONFIRMED error: run from repo root")
        return 2
    if "--list" in sys.argv:
        for it in ITEMS:
            print(it["id"], it["sev"], f"{it['adr'][0]}:{it['adr'][1]}", "-", it["title"])
        print(f"RESULT: CONFIRMED listed {len(ITEMS)} items (not executed)")
        return 0
    sel = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
    items = [it for it in ITEMS if sel is None or it["id"] in sel]
    res = [(it, check(it)) for it in items]
    bad = [it["id"] for it, ok in res if not ok]
    if bad:
        print(f"RESULT: NOT-CONFIRMED {len(res) - len(bad)}/{len(res)} confirmed; not confirmed: {bad}")
        return 1
    dec = [it for it, _ in res if it["section"] == "Decision"]
    adrs = sorted({os.path.basename(it["adr"][0])[:7] for it in dec})
    print(f"RESULT: CONFIRMED {len(res)}/{len(res)} ADR contradictions ({len(dec)} in Decision sections of {len(adrs)} ADRs: "
          f"{', '.join(adrs)}); D22-FIX-12 'all contradicting ADR Decision lines synchronized' does not hold")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error while running checks: {type(e).__name__}: {e}")
        sys.exit(2)
