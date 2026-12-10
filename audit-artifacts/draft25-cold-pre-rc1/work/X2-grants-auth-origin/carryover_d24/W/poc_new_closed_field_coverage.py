#!/usr/bin/env python3
"""PoC W-05: draft.24 MUSTs attached to the newly required/closed fields have no vector that refuses when the rule is
skipped (only ADMIT-direction or non-isolated vectors exist):
 (a) NameHistoryCursor.last_tx_index: continuation pages at the cursor height MUST have tx_index > last_tx_index
     (profile-artifact.schema.json NameHistoryCursor.last_tx_index description; PROFILE-artifact-v1 §2 continuation pages);
 (b) GatekeeperPolicy.release_floor keys MUST NOT contain '.'/'..' segments (PROFILE-artifact-v1:29, ARTIFACT_POLICY_DENIED);
 (c) TrustedEpochAnchor.log_root_height scoping of a post-break 0x0b(log_seal) freeze on the TEA path (SPEC-05:110,:160);
 (d) the two negative_schema_fixtures that omit TEA / NameHistoryCursor members omit 5-6 members each, so the new
     required members (checkpoints_root, log_root_height, h_seg, last_tx_index) are never the only defect.
Data-only census (security-conformance.json parsed once).  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_wire as W  # noqa: E402


def find(v, pred, path=""):
    out = []
    if isinstance(v, dict):
        if pred(v):
            out.append((path, v))
        for k, x in v.items():
            out += find(x, pred, path + "/" + k)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            out += find(x, pred, path + "/" + str(i))
    return out


def is_tea(d):
    return {"checkpoint_state_id", "denials_root", "genesis_seal_outpoint", "issuer_registration"} <= set(d)


def main():
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    # (a) same-height continuation pages
    cont = []
    for c in sec:
        if c["runner"] != "tier2_name_history" or not isinstance(c["inputs"].get("expected_cursor"), dict):
            continue
        ec = c["inputs"]["expected_cursor"]
        pg = c["inputs"].get("page")
        pl = pg.get("payload", pg) if isinstance(pg, dict) else {}
        ups = pl.get("updates") or []
        if ups and ups[0].get("block_height") == ec.get("height"):
            cont.append((c["id"], c["expected_verdict"], c.get("expected_refusal"), ec.get("last_tx_index"), ups[0].get("tx_index")))
    neg_a = [x for x in cont if x[4] is not None and x[3] is not None and x[4] <= x[3]]
    print("(a) same-height continuation cases: %s; with tx_index <= last_tx_index: %d" % (cont, len(neg_a)))
    # (b) release_floor dot-segment keys
    dot = re.compile(r"(^|/)\.{1,2}(/|$)")
    floors = [(c["id"], k) for c in sec if isinstance(c["inputs"].get("policy"), dict)
              for k in (c["inputs"]["policy"].get("release_floor") or {}) if dot.search(k)]
    prof = open("profiles/PROFILE-artifact-v1.md", encoding="utf-8").read().split("\n")
    pl29 = next(i for i, l in enumerate(prof, 1) if "nor `release_floor` keys may contain `.` or `..` path segments" in l)
    print("(b) PROFILE-artifact-v1.md:%d MUST; vectors with a dot-segment release_floor key: %d" % (pl29, len(floors)))
    # (c) TEA-path log_seal freeze refusals
    def custody_break(case):
        """a non-owner-authored name update (SPEC-02 §3.3: any witness signature not SIGHASH_ALL = 0x01) that changes
        the owner_policy, i.e. a custody break, anywhere in the case's ChainView name histories."""
        names = ((case["inputs"].get("chain") or {}).get("names") or {})
        for nm, v in names.items():
            ups = v.get("updates") or []
            for i in range(1, len(ups)):
                sh = (ups[i].get("prev_input") or {}).get("sighash_bytes") or []
                if any(b != 1 for b in sh) and ups[i].get("owner_policy") != ups[i - 1].get("owner_policy"):
                    return nm
        return None
    tea_cases = []
    for c in sec:
        teas = find(c["inputs"], is_tea)
        if teas:
            tea_cases.append((c["id"], c["expected_verdict"], c.get("expected_refusal"), [t.get("log_root_height") for _, t in teas],
                              custody_break(c)))
    all_freeze = [x for x in tea_cases if x[2] == "CRED_ISSUER_CLOSED"]
    print("(c) TEA cases expecting CRED_ISSUER_CLOSED (any): %s" % [(x[0], x[4]) for x in all_freeze])
    tea_freeze = [x for x in all_freeze if x[4]]
    cold_break = [(c["id"], c.get("expected_refusal"), custody_break(c)) for c in sec if c["id"].startswith("d24-fix07")]
    print("    d24-fix07 cases with their custody-break name: %s" % cold_break)
    tea_lrh = [x for x in tea_cases if "log_root_height" in x[0] or "fix07" in x[0]]
    print("(c) cases carrying a TEA: %d; post-custody-break TEA cases expecting CRED_ISSUER_CLOSED: %s; TEA fix07 cases: %s"
          % (len(tea_cases), tea_freeze, tea_lrh))
    del sec
    # (d) schema fixture isolation
    c = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    iso = {}
    for it in c["negative_schema_fixtures"]:
        if it["id"] in ("tea-missing-seq-terminal-root-log-id", "name-history-cursor-missing-entries-seen") or it["id"].startswith(("d25-tea-missing-", "d25-cursor-missing-")):  # X2 d25: include new isolated fixtures
            errs = W.schema_errors(it["schema"], it["object"], limit=20)
            iso[it["id"]] = [re.search(r"'([a-z_]+)' is a required", e).group(1) for e in errs if "required" in e]
    print("(d) missing members per fixture: %s" % iso)
    only_new = [k for k, v in iso.items() if set(v) <= {"checkpoints_root", "log_root_height", "h_seg", "last_tx_index"}]
    confirmed = len(neg_a) == 0 and len(cont) >= 1 and len(floors) == 0 and len(tea_freeze) == 0 and not only_new
    if confirmed:
        print("RESULT: CONFIRMED no refusing vector for (a) last_tx_index continuation (only %d ADMIT), (b) dot-segment "
              "release_floor keys (0 vectors), (c) TEA-path post-custody-break log_root_height freeze (0 refusing TEA cases with a custody break); (d) the "
              "new required members are never the only schema defect" % len(cont))
        return 0
    print("RESULT: NOT-CONFIRMED a pinning vector exists: a=%s b=%s c=%s d=%s" % (neg_a, floors, tea_freeze, only_new))
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (e,))
        sys.exit(2)
