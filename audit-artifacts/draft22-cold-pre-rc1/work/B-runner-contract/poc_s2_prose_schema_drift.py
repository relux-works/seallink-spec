#!/usr/bin/env python3
"""PoC B (LOW): RUNNERS §2 / §2.0 / §2.2 statements that the closed schema contradicts (no vector outcome affected).

 D1 §2 table "Input Key" column names `profile.max_name_history_entries` and `profile.recency_window_blocks`:
    no runner branch (MatrixCase/SecurityCase) has a `profile` input (only init_verifier `binding_profile`).
 D2 §2.0 "Explicit `null` Behavior" documents `null` handling for inputs the closed schema rejects as `null`:
    statement.journal ("Same as omitted"), owner_command.journal ("Same as omitted"), executor_cfg.actions ("Same as omitted").
 D3 §2.2 ExternalWitness `{journal_id, network?, genesis?, pos, commitment?, active_write_token}` (journal_id, pos,
    active_write_token un-suffixed = required) vs schema: no `required`, plus undocumented `witness_pos`/`witness_commitment`.
 D4 §2.2 ExecutorCfg `mailbox_bindings` (`{ "mailbox:<owner>:<label>": NamePin | {"origin_id": Hex64} }`) and
    `station_slot_bindings` (`{ "station:<host>:<slot>": NamePin[] }`) are typed in prose but bare `{"type":"object"}` in
    the schema; `action_profiles` ("local SLIP overrides") has no shape in either.
 D5 §3.1 `initial_guardian_disclosures` `{ "<slot>": { "salt_hex", "name_pin"? } }` vs vectors carrying `commitment_hex`.
 D6 §2 `allowed_fido2_origins`: "web `http://`, `https://`, ... are FORBIDDEN in `allowed_fido2_origins`" (consequence of a
    forbidden entry unspecified; only RUNNERS mentions the key) vs vectors configuring `https://...` entries there.
CONFIRMED iff any of D1-D6 holds.
Run from repo root with the venv python. Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402


def main():
    try:
        L = B.runners_lines()
        rc = B.load(B.RC_SCHEMA)
        w = B.Walker()
        mb = B.schema_runner_branches(rc, "MatrixCase")
        sb = B.schema_runner_branches(rc, "SecurityCase")
        sec = B.load(B.SEC)["cases"]
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    hits = []
    # D1
    allprops = set().union(*(set(b.get("properties", {})) for b in list(mb.values()) + list(sb.values())))
    for key in ("profile.max_name_history_entries", "profile.recency_window_blocks"):
        ln = B.find_line("`%s`" % key, L)
        if ln and "profile" not in allprops:
            hits.append("D1 RUNNERS.md:%d Input Key `%s` is not an input of any runner (no `profile` member in 58 branches)" % (ln, key))
    # D2
    for runner, key, pat in (("statement", "journal", "| `statement` | `journal` |"), ("owner_command", "journal", "| `owner_command` | `journal` |")):
        ln = B.find_line(pat, L)
        for suite, br in (("security", sb), ("matrix", mb)):
            if runner in br and key in br[runner]["properties"]:
                if not w.valid(br[runner]["properties"][key], rc["$id"], None):
                    hits.append("D2 RUNNERS.md:%d %s.%s explicit null 'Same as omitted' but %s schema rejects null (%s)"
                                % (ln, runner, key, suite, br[runner]["properties"][key]))
    ln = B.find_line("| *(any runner taking `executor_cfg`)* | `executor_cfg.actions` |", L)
    if not w.valid(rc["$defs"]["ExecutorCfg"]["properties"]["actions"], rc["$id"], None):
        hits.append("D2 RUNNERS.md:%d executor_cfg.actions explicit null 'Same as omitted' but ExecutorCfg.actions=%s rejects null"
                    % (ln, rc["$defs"]["ExecutorCfg"]["properties"]["actions"]))
    # D3
    ew = rc["$defs"]["ExternalWitness"]
    ln = B.find_line("`external_witness` (`{journal_id, network?, genesis?, pos, commitment?, active_write_token}`)", L)
    extra = sorted(set(ew["properties"]) - {"journal_id", "network", "genesis", "pos", "commitment", "active_write_token"})
    if ln and ("required" not in ew or extra):
        hits.append("D3 RUNNERS.md:%d ExternalWitness prose {journal_id, network?, genesis?, pos, commitment?, active_write_token} vs "
                    "schema required=%s extra members=%s ({} validates: %s)" % (ln, ew.get("required"), extra,
                                                                                 w.valid({"$ref": "#/$defs/ExternalWitness"}, rc["$id"], {})))
    # D4
    ex = rc["$defs"]["ExecutorCfg"]["properties"]
    ln = B.find_line("`mailbox_bindings` (`{ \"mailbox:<owner>:<label>\"", L)
    for k in ("mailbox_bindings", "station_slot_bindings", "action_profiles"):
        if ex[k] == {"type": "object"}:
            hits.append("D4 RUNNERS.md:%d ExecutorCfg.%s documented %s but schema is bare %s"
                        % (ln, k, "as typed map" if k != "action_profiles" else "only as 'local SLIP overrides'", ex[k]))
    # D5
    cnt = collections.Counter()
    for c in sec:
        for obk in ("origin_bundle", "issuer_origin_bundle"):
            ob = c["inputs"].get(obk)
            if isinstance(ob, dict) and isinstance(ob.get("initial_guardian_disclosures"), dict):
                for v in ob["initial_guardian_disclosures"].values():
                    cnt[tuple(sorted(set(v) - {"salt_hex", "name_pin"}))] += 1
    t = [B.load(B.TRACES[1])["initial_guardian_1_disclosure"]] + list(B.load(B.TRACES[3])["initial_guardian_disclosures"].values())
    for v in t:
        cnt[tuple(sorted(set(v) - {"salt_hex", "name_pin"}))] += 1
    ln = B.find_line("- `initial_guardian_disclosures`: optional map", L)
    off = {k: v for k, v in cnt.items() if k}
    if off:
        hits.append("D5 RUNNERS.md:%d initial_guardian_disclosures entries carrying members outside {salt_hex, name_pin?}: %s" % (ln, off))
    # D6
    ln = B.find_line("| Native FIDO2 allowed origins | `allowed_fido2_origins` |", L)
    web = []

    def scan(o, cid, exp, path):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "allowed_fido2_origins" and isinstance(v, list):
                    bad = [x for x in v if isinstance(x, str) and x.lower().startswith(("http://", "https://", "file:", "javascript:", "data:", "vbscript:"))]
                    if bad:
                        web.append((cid, ".".join(path + [k]), bad, exp))
                scan(v, cid, exp, path + [k])
        elif isinstance(o, list):
            for v in o:
                scan(v, cid, exp, path)
    for c in sec:
        scan(c["inputs"], c["id"], (c["expected_verdict"], c["expected_refusal"]), [])
    if web:
        hits.append("D6 RUNNERS.md:%d declares web origins FORBIDDEN in allowed_fido2_origins; %d vectors configure them: %s"
                    % (ln, len(web), [(w_[0], w_[2][0], w_[3]) for w_ in web][:10]))
    for h in hits:
        print(h)
    if hits:
        print("RESULT: CONFIRMED %d RUNNERS §2/§2.0/§2.2/§3.1 statements disagree with the closed schema or the vector data" % len(hits))
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
