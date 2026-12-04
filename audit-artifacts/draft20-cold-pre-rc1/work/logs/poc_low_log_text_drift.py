#!/usr/bin/env python3
"""LOGS-09 PoC (LOW bundle, mechanical) — editorial drift in the `0x14` log text.

(a) SPEC-05 "Mandatory 4-site stateful jump & catch-up rule" enumerates FIVE sites.
(b) ADR-035 "Costs / Accepted Limits" tells cold verifiers of long lineages to "pin a recent epoch `expected_log_id`";
    SPEC-05:155 reserves `expected_log_id` for SHORT lineages and the walk is not shortened by it (see LOGS-04 PoC [b]).
(c) SPEC-05 §6 uses reference-internal identifiers as normative terms without defining them.
(d) The MUST "anchoring a non-terminal `seq == 4096` is provable in Mode 4 as LOG_COMPROMISED" has no ADMIT vector.
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab  # noqa: E402
from loglab import finish  # noqa: E402


def main() -> None:
    repo = loglab.parse_repo_arg()
    s5 = open(os.path.join(repo, "spec", "SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read().split("\n")
    # (a)
    ln_a = next(i for i, l in enumerate(s5, 1) if "Mandatory 4-site stateful jump" in l)
    m = re.search(r"ALL 4 head/handover sites \(([^)]*)\)", s5[ln_a - 1])
    sites = re.findall(r"`([A-Za-z_]+)`", m.group(1))
    print(f"(a) SPEC-05:{ln_a} 'ALL 4 head/handover sites' lists {len(sites)}: {sites}")
    # (b)
    adr = open(os.path.join(repo, "decisions", "ADR-035-bounded-stateless-walk-ceilings-without-compaction.md"), encoding="utf-8").read().split("\n")
    ln_b = next(i for i, l in enumerate(adr, 1) if "pin a recent epoch `expected_log_id`" in l)
    ln_b2 = next(i for i, l in enumerate(s5, 1) if "Alongside plain `expected_log_id` for short lineages" in l)
    print(f"(b) ADR-035:{ln_b} 'pin a recent epoch `expected_log_id`' vs SPEC-05:{ln_b2} 'Alongside plain `expected_log_id` for short lineages'")
    # (c)
    sec6 = s5[147:221]
    ver = open(os.path.join(repo, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    norm_other = ""
    for d in ("spec", "profiles"):
        for f in sorted(os.listdir(os.path.join(repo, d))):
            if f.endswith(".md") and f != "SPEC-05-contracts-and-credentials.md":
                norm_other += open(os.path.join(repo, d, f), encoding="utf-8").read()
    idents = ["_log_seal_freeze_for_issuer", "_verified_nodes", "ex_head_orphaned", "known_lineage_lids", "valid_pred_lids",
              "pred_term_dr", "cp_a_tail_seq", "cur_op"]
    used = {}
    for ident in idents:
        lines = [147 + i + 1 for i, l in enumerate(sec6) if re.search(r"`[^`]*\b" + re.escape(ident) + r"\b[^`]*`", l)]
        if lines:
            used[ident] = (lines, bool(re.search(r"\b" + re.escape(ident) + r"\b", ver)), ident in norm_other)
    for k, (lines, in_ref, elsewhere) in used.items():
        print(f"(c) `{k}` used at SPEC-05:{lines}; identifier exists in tools/seallink_verifier.py: {in_ref}; defined in any other spec/profile: {elsewhere}")
    # (d)
    suite = loglab.load_security_suite(repo)
    pos = []
    for c in suite["cases"]:
        if c["runner"] != "log_fraud":
            continue
        f = c["inputs"].get("fraud") or {}
        cn = f.get("cp_next") if isinstance(f, dict) else None
        if isinstance(cn, dict) and cn.get("payload", {}).get("seq") == 4096 and cn["payload"].get("terminal") is False:
            pos.append((c["id"], c["expected_verdict"]))
    ln_d = next(i for i, l in enumerate(s5, 1) if "anchoring a non-terminal `seq == 4096` is likewise provable in Mode 4" in l)
    print(f"(d) SPEC-05:{ln_d} promises Mode 4 closure for a non-terminal #4096; log_fraud vectors with cp_next seq=4096 terminal=false: {pos}")
    undefined = [k for k, v in used.items() if not v[2]]
    ref_only = [k for k, v in used.items() if v[1] and not v[2]]
    nowhere = [k for k, v in used.items() if not v[1] and not v[2]]
    print(f"(c) undefined in normative text: {undefined}; of which reference-internal names: {ref_only}; defined nowhere at all: {nowhere}")
    ok = len(sites) == 5 and len(ref_only) >= 5 and not pos
    finish(ok, "5 sites under a '4-site' rule, ADR-035 prescribes the wrong knob, reference-internal identifiers are normative terms, "
               "and the non-terminal-#4096 Mode 4 closure has no ADMIT vector.")


if __name__ == "__main__":
    main()
