#!/usr/bin/env python3
"""
PoC SESS-11 (LOW) — bearer-session paths ignore the closing-bracket decision clock
(`rebracket_tip.now`): `seallink-session-open/1` and in-session `use` are admitted although the
unified decision clock is already past `grant.not_after_unix` / `session.exp`.

Credit: first reported by the independent audit already published on
`origin/audit/draft16-spec3-auth` @ `c7d3cad` (its AUTH-12); independently reproduced here because
"outliving `not_after_unix` via `rebracket_tip` in session open / use" is an explicit audit target.

Normative text
  * SPEC-06 §4 Step 12 (spec/SPEC-06-grants-and-delegation.md:164): `pre_effect_recheck` re-checks
    `INVOKE_TIME_INVALID` and "`GRANT_WINDOW_CLOSED` rechecking `decision_now >= not_after_unix`
    across `leaf_grant`, `root_grant`, `contract`, and `framework`".
  * SPEC-06 §5 (:173): on `open` the "Executor MUST run the complete `§4` backing-grant chain
    admission"; (:176-178) every `use` verifies `now < exp` and re-runs live §4 verification incl.
    "height window & optional `not_after_unix`".
  * SPEC-02 §4: closed-bracket `pre_effect_recheck` "with unified decision clock before side effects".

Verifier: `decision_now` / `rebracket_tip["now"]` are read only in `admit_and_reserve`
(tools/seallink_verifier.py:9094-9103). `verify_session_open` (l.10258-10485),
`_validate_session_backing_grant` (l.10590-10850) and `verify_bearer_session` (l.10853-11134)
compare against the opening-bracket `chain.now` only.

Impact is bounded by the duration of one observation bracket (seconds), hence LOW.

Exit status: 0 iff the signed invocation is refused `GRANT_WINDOW_CLOSED` at the decision clock
while session open and session use are admitted under the same clock.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def H(label: str) -> str:
    return sl.sha256(f"poc-sess11:{label}".encode()).hex()


def main() -> int:
    fx = rm._base_invocation_fixture()
    K = fx["_keys"]
    now = fx["chain"]["now"]
    cutoff = now + 30

    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["not_after_unix"] = cutoff
    rm._reanchor_grant(fx, gp)
    g_env = fx["bundle"]["grants"][0]
    gid = sl.object_id(g_env["payload"])
    iss_txid = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]

    plain = copy.deepcopy(fx["chain"])                       # opening == closing clock (now < cutoff)
    late = copy.deepcopy(fx["chain"])                        # closing bracket observed AFTER the cutoff
    late["rebracket_tip"] = {
        "hash": late["tip_hash"], "height": late["tip_height"],   # same tip: the bracket is consistent
        "header_time": late["tip_header_time"], "first_sight": late["tip_first_sight"], "now": now + 60,
    }

    V = sv.Tier1Verifier(enabled_modules=["core", "bearer-sessions"])

    def invoke(chain: dict[str, Any]) -> str:
        r = V.verify_invocation(
            fx["invocation"], copy.deepcopy(fx["bundle"]), sv.ChainView(copy.deepcopy(chain)),
            sv.FencedJournal.from_dict({"journal_id": H("inv-journal")}), fx["executor_cfg"],
            actual_message_meta=fx["actual_message_meta"],
        )
        return r.refusal_code or r.verdict

    def open_session(chain: dict[str, Any], journal: sv.FencedJournal, tag: str) -> sv.VerifierResult:
        sp = {
            "executor": {"key": K["host_rcpt"]["xonly"], "name": "id/mail-host-a"},
            "exp": cutoff,                                  # exp <= grant.not_after_unix, as required
            "genesis": rm.GENESIS_MAIN, "iat": now - 5, "network": "main", "nonce": H(f"open-{tag}"),
            "op": "open", "proof_path": [{"grant_id": gid, "issuance_txid": iss_txid}],
            "quotas": [], "slot_binding": "tls-slot-1", "type": "seallink-session-open/1",
        }
        return V.verify_session_open(
            sl.sign_envelope(sp, [K["agent_req"]["sk"]]), fx["bundle"], sv.ChainView(copy.deepcopy(chain)), journal, fx["executor_cfg"]
        )

    def use(tok: str, chain: dict[str, Any], journal: sv.FencedJournal) -> str:
        r = V.verify_bearer_session(
            tok, "tls-slot-1", sv.ChainView(copy.deepcopy(chain)), journal, grant_env=g_env,
            presented_manifests=fx["bundle"]["manifests"], action="mail/read", target="mailbox:id/alice:work",
            arguments={"folder": "Invoices", "message_id": "m1"}, actual_message_meta={"folder": "Invoices"},
            executor_cfg=fx["executor_cfg"],
        )
        return r.refusal_code or r.verdict

    print(f"grant.not_after_unix = session.exp = now+30; closing-bracket decision clock = now+60")
    c1 = invoke(plain)
    c2 = invoke(late)
    print(f"  control: signed invocation, decision clock = now       -> {c1}")
    print(f"  control: signed invocation, decision clock = now+60    -> {c2}   (Step 12 pre_effect_recheck)")

    j_open = sv.FencedJournal.from_dict({"journal_id": H("sess-journal-late-open")})
    a1 = open_session(late, j_open, "late")
    a1c = a1.refusal_code or a1.verdict
    print(f"  ATTACK : session OPEN,     decision clock = now+60    -> {a1c}   (spec: GRANT_WINDOW_CLOSED / SESSION_INVALID)")

    j_use = sv.FencedJournal.from_dict({"journal_id": H("sess-journal-use")})
    r_open = open_session(plain, j_use, "plain")
    tok = r_open.details.get("bearer_token") if r_open.verdict == "ADMIT" else None
    c3 = use(tok, plain, j_use) if tok else "open-failed"
    a2 = use(tok, late, j_use) if tok else "open-failed"
    past = copy.deepcopy(fx["chain"])
    past["now"] = now + 60
    past["tip_header_time"] = now + 50
    past["tip_first_sight"] = now + 55
    c4 = use(tok, past, j_use) if tok else "open-failed"
    print(f"  control: session USE,      clock = now                -> {c3}")
    print(f"  ATTACK : session USE,      decision clock = now+60    -> {a2}   (spec: SESSION_INVALID — now >= exp)")
    print(f"  control: session USE,      opening clock itself now+60 -> {c4}")

    ok = c1 == "ADMIT" and c2 == "GRANT_WINDOW_CLOSED" and c3 == "ADMIT" and c4 != "ADMIT" and a1c == "ADMIT" and a2 == "ADMIT"
    print()
    print("REPRODUCED: session open/use ignore the closing-bracket decision clock" if ok else "NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
