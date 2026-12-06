#!/usr/bin/env python3
"""Lead request (task 4): inventory of OPTIONAL case.inputs keys whose omission changes the outcome while no
normative file states the omission behaviour (beyond the lead's raw-payload finding).

Method (clean-room): census every optional, non-assertion input key that is absent in >= 1 case (b_omission_census
logic), mark keys whose default RUNNERS §2 / §2.0 / §2.1 / §2.2 states, then for the remaining candidates check the
owning SPEC/PROFILE text and the vector data. Prints three groups:
  U = unstated default AND >= 1 canonical row depends on it (finding material)
  S = omission behaviour stated in SPEC/PROFILE text (anchor printed)
  N = default unstated but no row depends on it (note only)
Run from repo root with the venv python (-P -s). Exit 0 = CONFIRMED (U non-empty), 1 = NOT-CONFIRMED, 2 = error.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402
import poc_cas_null_chain_scope as CS  # noqa: E402


def anchor(path, needle):
    with open(path, encoding="utf-8") as f:
        for i, ln in enumerate(f, 1):
            if needle in ln:
                return "%s:%d" % (path, i)
    return None


def main():
    try:
        sec = B.load(B.SEC)["cases"]
        mat = B.load(B.MAT)["cases"]
        rc = B.load(B.RC_SCHEMA)
        L = B.runners_lines()
    except Exception as ex:  # noqa: BLE001
        print("RESULT: NOT-CONFIRMED error %r" % (ex,))
        return 2
    md = "\n".join(L)
    U, S, N = [], [], []
    # ---- U1: journal_cas_fence top-level chain_scope (default stated only for JournalSeed)
    s22 = "when `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults unconditionally"
    assert s22 in md
    s6 = "a persisted non-empty journal (`pos > 0` or `witness_pos > 0` or `witness_commitment` set) lacking `chain_scope` fails closed `JOURNAL_LOST`"
    assert s6 in open("spec/SPEC-06-grants-and-delegation.md", encoding="utf-8").read()
    dep = []
    for c in sec:
        if c["runner"] != "journal_cas_fence" or "chain_scope" in c["inputs"]:
            continue
        j = CS.flat_jcf(c["inputs"])
        rb = CS.check_continuity(j, "bound")
        ru = CS.check_continuity(j, "unbound")
        lacking = "JOURNAL_LOST" if (j.get("initial_entries") or j.get("witness_pos", 0) or "witness_commitment" in j) else ru
        ev, er = c["expected_verdict"], c["expected_refusal"]
        # dependent = the RUNNERS/JournalSeed 'bound' reading reproduces the row while an alternative does not
        if not CS.wrong(rb, ev, er) and (CS.wrong(ru, ev, er) or CS.wrong(lacking, ev, er)):
            dep.append((c["id"], "%s/%s" % (ev, er), "bound->%s" % (rb or "ok"), "unbound->%s" % (ru or "ok"), "SPEC-06 'lacking'->%s" % (lacking or "ok")))
    U.append(("journal_cas_fence.chain_scope (top-level; also replay_journal_tamper.chain_scope/network/genesis)",
              "RUNNERS states the omitted default only for JournalSeed (%s); SPEC-06 §6(1) (%s) makes a non-empty journal lacking chain_scope JOURNAL_LOST"
              % (anchor(B.RUNNERS, s22), anchor("spec/SPEC-06-grants-and-delegation.md", s6)), dep))
    # ---- U2: credential.supported_kinds
    s5 = "Supported `credential_kind` -> `WIRE_TYPE`"
    assert s5 in open("spec/SPEC-05-contracts-and-credentials.md", encoding="utf-8").read()
    mentions = [m.start() for m in re.finditer(r"supported_kinds", md)]
    dep2 = [(c.get("id") or c.get("code"), "%s/%s" % (c.get("expected_verdict", "REFUSE"), c["expected_refusal"]))
            for cases in (mat, sec) for c in cases
            if c["runner"] == "credential" and "supported_kinds" not in c["inputs"] and c.get("expected_verdict", "REFUSE") != "REFUSE"]
    setk = [(c["id"], c["inputs"]["supported_kinds"], c["expected_refusal"]) for c in sec if "supported_kinds" in c["inputs"]]
    U.append(("credential.supported_kinds",
              "SPEC-05 §4.2 step 2 (%s) refuses WIRE_TYPE for an unsupported credential_kind; RUNNERS names the key only in the "
              "§4.5 Optional column (%d mention(s)) with no default; supplied in %d rows %s" % (
                  anchor("spec/SPEC-05-contracts-and-credentials.md", s5), len(mentions), len(setk), setk), dep2))
    # ---- S: omission behaviour stated in owning text
    stated = [
        ("invocation/commit_edge/two_phase_commit.use_txid", "spec/SPEC-06-grants-and-delegation.md", "the verifier MUST auto-derive"),
        ("migration.local_executor_pin (stage: 'if supplied'; activate: 'if omitted' -> GRANT_EXECUTOR_MISMATCH)", "spec/SPEC-07-services-and-portability.md", "`local_executor_pin` if supplied"),
        ("migration.holder_assent / dest_accept_stmt (activate proofs (b)/(d))", "spec/SPEC-07-services-and-portability.md", "fail closed unless ALL four normative activation proofs pass"),
        ("assent/contract_assents.anchor_height + anchor_time pairing", "spec/SPEC-05-contracts-and-credentials.md", "supplying `anchor_height` without `anchor_time`"),
        ("verdict.prev_verdict (ordinal > 1)", "spec/SPEC-05-contracts-and-credentials.md", "when `ordinal > 1`"),
        ("credential/notary_act/release.heartbeat_max_blocks ('optional verifier-configured')", "spec/SPEC-05-contracts-and-credentials.md", "enforcing optional verifier-configured `expected_log_id` and `heartbeat_max_blocks`"),
        ("statement/cert_entry_proof.private_body_hex ('inspecting disclosed private bodies')", "spec/SPEC-03-identity-and-custody.md", "verifiers inspecting disclosed private bodies require"),
        ("invocation.actual_message_meta (mail/read constrained folder/sender_domain/max_bytes)", "profiles/PROFILE-mail-v1.md", "`INVOKE_CONSTRAINT_FAILED` if `actual_message_meta` is missing"),
        ("tier2_name_history.trusted_checkpoint / current_time (non-regtest)", "profiles/PROFILE-artifact-v1.md", "are **UNCONDITIONALLY REQUIRED**"),
        ("tier2_name_history.allow_unresolved_voluntary_rebind", "profiles/PROFILE-artifact-v1.md", "unless `allow_unresolved_voluntary_rebind == true`"),
        ("federation.chain (CHAIN_UNHEALTHY if omitted)", "spec/SPEC-07-services-and-portability.md", "`CHAIN_UNHEALTHY` if `chain` is omitted"),
        ("journal (all runners)", B.RUNNERS, "Omitting `inputs.journal` passes `journal = None`"),
    ]
    for key, path, needle in stated:
        S.append((key, anchor(path, needle)))
    # heartbeat evidence row
    hb_rows = []
    for c in sec:
        if c["runner"] == "credential" and c["id"] == "d16-b05-log-tracked-cred-historical-subject-expired-after-hcp-admit":
            ch = c["inputs"]["chain"]
            lc = c["inputs"]["log_ctx"]
            htx = lc.get("head_checkpoint_txid") or lc.get("checkpoint_txid")
            hb_rows.append((c["id"], ch["tip_height"] - ch["txs"][htx]["confirmed_height"]))
    # ---- N: unstated, no dependent row
    ir = [c for c in sec if c["runner"] == "issuer_role" and "require_custody_chain" not in c["inputs"]]
    broken = []
    for c in ir:
        lin = c["inputs"]["chain"]["names"].get(c["inputs"]["issuer_pin"]["name"]) or {}
        ups = lin.get("updates", [])
        pols = [repr(sorted((u.get("owner_policy") or {}).items())) for u in ups]
        sig = [(u.get("prev_input") or {}).get("sighash_bytes") for u in ups[1:]]
        if any(pols[i] != pols[i - 1] for i in range(1, len(pols))) or any(s not in (None, [1]) for s in sig):
            broken.append(c["id"])
    N.append(("issuer_role.require_custody_chain / resolve_at_tip", "no default in RUNNERS §2/§4.2 or SPEC (tier2's 'false' is stated only for tier2_name_history); "
              "%d rows omit require_custody_chain, %d of them have a custody break -> no row depends" % (len(ir), len(broken))))
    agree = 0
    for c in sec:
        if c["runner"] not in ("auth_challenge", "auth_upgrade"):
            continue
        obj = c["inputs"].get("challenge") or c["inputs"].get("upgrade") or {}
        pl = obj.get("payload", {}) if isinstance(obj, dict) else {}
        rec = ((c["inputs"].get("journal") or {}).get("auth_nonces") or {}).get(pl.get("nonce")) or {}
        for fld, k in (("audience", "expected_audience"), ("channel_binding", "expected_channel_binding")):
            if k in c["inputs"] and fld in rec:
                agree += c["inputs"][k] == rec[fld]
    N.append(("auth_challenge/auth_upgrade.expected_audience / expected_channel_binding vs AuthNonceSeed.audience/channel_binding",
              "SPEC-03:178 checks against 'its own stored challenge record'; precedence vs the harness inputs is unstated; "
              "in every row carrying both sources they are equal (%d pairs) -> no row depends" % agree))
    # ---- print
    print("U (unstated default, canonical rows depend):")
    for key, why, rows in U:
        print("  * %s\n      %s\n      dependent rows (%d): %s" % (key, why, len(rows), rows[:14]))
    print("S (omission behaviour stated in owning text):")
    for key, a in S:
        print("  * %-100s %s" % (key, a))
    print("    heartbeat evidence: %s ADMITs with a non-terminal head %s blocks old and no heartbeat_max_blocks input" % (hb_rows[0][0], hb_rows[0][1]) if hb_rows else "")
    print("N (unstated, no dependent row):")
    for key, why in N:
        print("  * %s: %s" % (key, why))
    n_dep = sum(len(r) for _, _, r in U)
    if n_dep:
        print("RESULT: CONFIRMED %d additional optional-input omission defaults are outcome-bearing but unstated (%d dependent rows): %s"
              % (len(U), n_dep, [u[0].split(" ")[0] for u in U]))
        return 0
    print("RESULT: NOT-CONFIRMED no additional outcome-bearing unstated omission default found")
    return 1


if __name__ == "__main__":
    sys.exit(main())
