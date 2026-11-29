#!/usr/bin/env python3
"""
SESS-10 (LOW) - Normative runner contract names a migration mode the verifier refuses, and omits the
mode that the spec, the verifier and the vectors use.

  vectors/RUNNERS.md §2 (status `decided`, "normative conformance harness specification"):
      | Migration verification mode | `mode` | `"activate"` (`"fence"` | `"activate"`) |
  spec/SPEC-07 §2.2 (SL-SERV-003): "MUST strictly separate staging (`mode = "stage"`) from
      activation (`mode = "activate"`, normative default)"
  tools/seallink_verifier.py verify_migration: `if mode not in ("stage", "activate"): REFUSE SERVICE_MIGRATION_INVALID`
  vectors/security-conformance.json: cases with `inputs.mode = "stage"` expecting ADMIT;
      `d8-mk-2a-migration-unknown-mode-refuse` requires unknown modes to refuse.

For ONE specific input (a valid pre-fencing stage bundle):
  * mode "stage"  -> spec/verifier/vectors: ADMIT;   RUNNERS.md: not a defined mode (=> unknown => refuse)
  * mode "fence"  -> RUNNERS.md: defined mode;        verifier: REFUSE SERVICE_MIGRATION_INVALID
A clean-room runner built "strictly from spec/, schemas/, registry/, and this document" cannot satisfy both.

Exit 0 iff the contradiction is present.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32


def main() -> int:
    runners_line = next(
        (ln for ln in (ROOT / "vectors" / "RUNNERS.md").read_text(encoding="utf-8").splitlines() if "Migration verification mode" in ln), ""
    )
    documented = set(re.findall(r'`"([a-z]+)"`', runners_line))
    print(f"RUNNERS.md §2 : {runners_line.strip()}")
    print(f"               documented modes = {sorted(documented)}")
    spec_txt = (ROOT / "spec" / "SPEC-07-services-and-portability.md").read_text(encoding="utf-8")
    spec_modes = set(re.findall(r'(?<![a-z_])mode = "([a-z]+)"', spec_txt))
    print(f"SPEC-07 §2.2  : modes named in normative text = {sorted(spec_modes)}")

    cases = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
    stage_admit = [c["id"] for c in cases if c["runner"] == "migration" and c["inputs"].get("mode") == "stage" and c["expected_verdict"] == "ADMIT"]
    fence_cases = [c["id"] for c in cases if c["runner"] == "migration" and c["inputs"].get("mode") == "fence"]
    print(f"vectors       : {len(stage_admit)} migration cases use mode='stage' expecting ADMIT; {len(fence_cases)} use mode='fence'")

    # one valid pre-fencing stage bundle, executed under both spellings
    fx = brm._base_invocation_fixture()
    d_pin = {"name": "id/mail-host-b", "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-10-dest-owner")["comp"]},
             "registration": {"txid": H("poc-sess-10-dest-reg"), "vout": 0}}
    mid = H("poc-sess-10-migration-id")
    inv = {"holder_name": "id/alice", "migration_id": mid, "service_type": "mail",
           "items": [{"media_type": "message/rfc822", "path": "mail/msg-1.eml", "sha256": H("poc-sess-10-blob"), "size_bytes": "512"}]}
    jc = H("poc-sess-10-jc")
    m_p = {
        "dest_executor": d_pin, "genesis": brm.GENESIS_MAIN,
        "holder": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]},
        "inventory_sha256": sl.sha256(sl.jcs_encode(inv)).hex(), "issued_at": fx["chain"]["now"], "journal_commitment": jc, "journal_pos": 1,
        "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
        "source_executor": {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]},
        "type": "seallink-migration/1",
    }
    env = sl.sign_envelope(m_p, [fx["_keys"]["host_rcpt"]["sk"]])
    eb = {"inventory": inv, "source_journal_commitment": jc, "source_journal_pos": 1}

    def run(mode: str) -> tuple[str, str | None]:
        v = sv.Tier1Verifier(enabled_modules=["core", "service-migration"])
        r = v.verify_migration(env, eb, sv.FencedJournal.from_dict({"journal_id": H("poc-sess-10-journal")}),
                               sv.ChainView(copy.deepcopy(fx["chain"])), fx["bundle"]["manifests"], local_executor_pin=d_pin, mode=mode)
        return r.verdict, r.refusal_code

    r_stage, r_fence = run("stage"), run("fence")
    print(f"verifier      : mode='stage' -> {r_stage}   (SPEC-07 mode; NOT listed in RUNNERS.md)")
    print(f"verifier      : mode='fence' -> {r_fence}   (listed in RUNNERS.md; unknown to SPEC-07 / verifier)")

    contradiction = (
        "fence" in documented and "stage" not in documented
        and "stage" in spec_modes and "fence" not in spec_modes
        and r_stage == ("ADMIT", None) and r_fence == ("REFUSE", "SERVICE_MIGRATION_INVALID")
    )
    if contradiction:
        print("RESULT: REPRODUCED - RUNNERS.md and SPEC-07/verifier/vectors disagree on accept/refuse for the same migration input")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
