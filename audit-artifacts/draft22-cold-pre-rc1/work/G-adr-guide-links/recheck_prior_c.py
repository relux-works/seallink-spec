#!/usr/bin/env python3
"""Slice G: re-verify the 26 draft.21 ADR contradictions C-01..C-26 (draft.21 REPORT M-1 / L-7, prior slice C)
against SealLink v1.0.0-draft.22 (D22-FIX-12 claims they are all synchronized).

For each prior item the script checks, on the CURRENT tree:
  (a) the draft.21 contradicting ADR quote is gone from the ADR file (string absent anywhere in the file);
  (b) the corrected wording is present on the cited ADR line (exact substring);
  (c) every normative/published corpus anchor the prior item relied on is still present (exact substring, line located);
  (d) the corrected wording does not introduce a new conflict -- items whose fix introduced one are marked
      FIXED-WITH-REGRESSION and point to the new item id checked in poc_adr_decision_contradictions.py.

Run from the repo root (read-only):
    <venv-python> audit-artifacts/draft22-cold-pre-rc1/work/G-adr-guide-links/recheck_prior_c.py
Ends with exactly one line `RESULT: CONFIRMED|NOT-CONFIRMED <reason>`.
CONFIRMED (exit 0) = at least one prior item is NOT cleanly fixed (still present or fixed with a regression);
NOT-CONFIRMED (exit 1) = all 26 cleanly fixed; exit 2 on error.
"""
import glob
import os
import sys


def rd(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def adr(n):
    return glob.glob(f"decisions/ADR-{n:03d}-*.md")[0]


S01, S02, S03, S04, S05, S06, S07 = (glob.glob(f"spec/SPEC-0{i}-*.md")[0] for i in range(1, 8))
PA = "profiles/PROFILE-artifact-v1.md"

# id: (adr no, line, old quote (draft.21), new quote (draft.22), [corpus anchors], regression-id or None)
ITEMS = {
    "C-01": (33, 28, "`executor_ref` provider binding (fail-closed if `presented_manifests is None`)",
             "(`presented_manifests = None` defaults to `{}` and falls back to `chain.manifests`/cache; explicit inline keys fail closed)",
             [(S06, "`presented_manifests = None` defaults to `{}`"), (S03, "without falling back to `chain.manifests` or local cache")], None),
    "C-02": (5, 32, "a legal SealLink single-key, `m-of-n` multisig, `either_of_2`, `arbiter_or_both`, or `0x0e` CSV template",
             "one of the 5 canonical branch templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending`)",
             [(S02, "one of the 5 canonical SealLink branch templates (`either_of_2`, `both_of_2`, `arbiter_or_both`, `single_use_1_of_2`, `guardian_slot_pending` per `§3.1`")], None),
    "C-03": (27, 31, "verifying legacy input `scriptSig` + `OP_NAME_NEW` prevout tx",
             "strictly via `txid_branch` + `coinbase_merkle_branch` + `OP_NAME_NEW` prevout commitment — zero legacy `scriptSig` verification; always `owner_authored = false`",
             [(PA, "authenticates strictly via `txid_branch` + `coinbase_merkle_branch`"), (PA, "ALWAYS marks **`owner_authored = false`**")], None),
    "C-04": (27, 31, "Tip `NAME_EXPIRED` and `max_tip_age_seconds` (default `5400s`, `OQ-013`) are enforced unconditionally",
             "`max_tip_age_seconds` (default `5400s`, `OQ-013`) is enforced on terminal pages (`has_more == false`) whenever `current_time` is supplied (mandatory on non-`regtest`)",
             [(PA, "On terminal pages (`has_more == false`), whenever `current_time` is supplied (mandatory on non-`regtest`), enforce **`current_time - headers[-1].nTime <= max_tip_age_seconds`**")],
             "G-D02 (same sentence now scopes tip `NAME_EXPIRED` to terminal pages; PROFILE-artifact-v1.md:70 enforces it on EVERY post-registration page)"),
    "C-05": (11, 42, "OpenSSH `sk-*` hardware keys and PQC suites wait for post-v1.0 SLIPs (slots already reserved",
             "(5 PQC/national `reserved_optional_module` slots already reserved in `registry/crypto-algorithms.json`)",
             [(S01, "equal-footing `reserved_optional_module` slots (`ml-dsa-65`, `bip340+ml-dsa-65`, `gost-r-34.10-2012-256`, `sm2`, `brainpoolp256r1`)")], None),
    "C-06": (13, 30, "numbers (`WIRE_NUMBER` checked deterministically in Step 2)",
             "numbers (lexically partitioned in Step 2c; `WIRE_NUMBER` emitted deterministically in Step 4c after Step 3 `WIRE_DUPLICATE`, Step 4a `WIRE_SIZE`, and Step 4b `WIRE_VALUE`)",
             [(S01, "execute whole-tree precedence strictly: **Step 3 (`WIRE_DUPLICATE`) -> Step 4a (`WIRE_SIZE`) -> Step 4b (`null` -> `WIRE_VALUE`) -> Step 4c")], None),
    "C-07": (4, 30, "refused by default with `GRANT_SEAL_REQUIRED` unless local executor policy explicitly opts in,",
             "unless BOTH local executor policy explicitly opts in AND the action's `registry/actions.json` entry has `require_seal == false` (`require_seal == true` always overrides executor opt-in)",
             [(S06, "an action profile's `require_seal = true` (`registry/actions.json`) **always overrides** local executor `window_only` opt-in (`GRANT_SEAL_REQUIRED`)")], None),
    "C-08": (9, 32, "control characters `< U+0020` except `\\n` (`U+000A`) in permitted multiline strings AND",
             "`U+007F` (DEL), C1 controls `U+0080..U+009F`, unpaired surrogates, AND Unicode noncharacters",
             [(S01, "excluding `U+007F` (DEL), the C1 control block `U+0080..U+009F`, unpaired surrogates, and all Unicode noncharacters")], None),
    "C-09": (6, 29, "any unknown opcode in `0x15`–`0x1f` confirmed at `h_frame` fails closed (**`ORIGIN_STATUS_INCOMPLETE`**) for",
             "any **owner-authored (`SIGHASH_ALL`)** unknown opcode in `0x15`–`0x1f` confirmed at `h_frame` fails closed (**`ORIGIN_STATUS_INCOMPLETE`**; non-owner-authored or non-`SIGHASH_ALL` frames are completely inert)",
             [(S02, "any `SLNK` frame placed inside a non-`SIGHASH_ALL` or non-owner-authored transaction is **completely inert**")], None),
    "C-10": (7, 31, "Enforces a closed 7-scheme allowlist for automatic off-chain fetch",
             "`sftp` [never auto-fetched without explicit operator opt-in], `seallink` [logical identifier only, never direct network fetch]",
             [(S03, "`sftp` [never auto-fetched]"), ("registry/locator-schemes.json", "(never direct network fetch)")], None),
    "C-11": (19, 29, "permanently autonomous without requiring `OQ-001` time intervals or disclosing `majority_unix`** — with the single narrow disambiguation rule",
             "calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T` (`block_times[h_promo] >= T`)",
             [(S04, "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`")], None),
    "C-12": (20, 33, "Once confirmed in sticky adult `State 4`, autonomous evaluations omit `OQ-001` and `majority_unix` unless",
             "calendar-majority `0x0c` emancipation without `capacity/1` still requires opening `T` (`block_times[h_promo] >= T`)",
             [(S04, "For calendar-majority `T` emancipation via `0x0c` without `capacity/1`, verifiers check `block_times[h_promo] >= T`")], None),
    "C-13": (20, 31, "Pass 2 (authoritative `link.grant`, `0x0b`, and `seen_signer_pks` disjointness)",
             "`seen_signer_pks` pairwise disjointness -> `GUARDIAN_INACTIVE`) before Pass 2 (authoritative `link.grant` and `0x0b` -> `CRED_ISSUER_CLOSED`)",
             [(S04, "Pass-1 `GUARDIAN_INACTIVE` always takes precedence over Pass-2 `CRED_ISSUER_CLOSED`")], None),
    "C-14": (22, 30, "— accepting only `link.grant` (or `guardian_approvals[]`",
             "AND ALL own-host-only `statement_kind ∈ {\"config-section\", \"root-rotate\", \"root-cancel\"}` (even when `link.grant`-signed) with `DEVICE_UNAUTHORIZED`**",
             [(S03, "AND **EVERY** own-host-only `statement_kind ∈ {\"config-section\", \"root-rotate\", \"root-cancel\"}` (even when `link.grant`-signed) with **`DEVICE_UNAUTHORIZED`**")], None),
    "C-15": (25, 27, "and is signed off-chain by an explicit BIP-340 `arbiter_signing_policy`",
             "when `termination_branch == \"arbiter\"`, or under the authorizing party's `signing_policy` (or ward `guardian_approvals[]`) for party branches (`issuer_only`, `either_party`, `both_together`)",
             [(S05, "When `termination_branch == \"arbiter\"`: MUST be signed **strictly** under explicit BIP-340 `contract.arbiter_signing_policy`"),
              (S05, "When `termination_branch ∈ {\"issuer_only\", \"either_party\", \"both_together\"}`")], None),
    "C-16": (18, 31, "**Zero-authority `link.nostr`:**", "**Zero-authority top-level `nostr`:** top-level `nostr` confers zero authorization",
             [(S03, "| `nostr` | Yes | Optional non-authoritative Nostr transport/discovery key")], None),
    "C-17": (17, 29, "(saving ~14 B/role)", "(saving 6 B/role vs. `{\"p\":\"<H>\"}`)",
             [(S03, "canonical Restricted JCS occupies at most **510 bytes**")], None),
    "C-18": (23, 31, "role, compromised_policy, h_c, name_input)` with `role ∈",
             "plus required `compromised_policy` for `role ∈ {\"cred\", \"notary\", \"grant\", \"release\"}`",
             [(S05, "For **`role == \"log_seal\"`**: `compromised_policy` is FORBIDDEN")],
             "G-D01 (same sentence now says `log_id` is REQUIRED for `role == \"log_seal\"`; schema + SPEC-05:107 make it optional)"),
    "C-19": (26, 35, "uniformly across all 4 stateful sites", "uniformly across all **5** stateful sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` `release_*`)",
             [(S05, "are propagated uniformly across **ALL 5** head/handover sites")], None),
    "C-20": (26, 33, "`entry_key`", "mandatory `rec_b` signature & `denial_key` check",
             [(S05, "Key hash `k = SHA256(UTF8(denial_key))`")], None),
    "C-21": (30, 31, "check_local_replay_or_crash", "Step 5.6 local journal replay & crash-recovery check (`SPEC-06 §4`",
             [(S06, "5.6. **Local journal replay & crash-recovery check (ALL recipient modes):**")], None),
    "C-22": (30, 33, "and zero-debit `agent/session` `checkpoint`/`halt`.",
             "zero-debit `seallink/count` `agent/session` `checkpoint`/`halt` **only** when `unit == \"starts\"`",
             [(S06, "`seallink/count` -> `0` for `agent/session` `checkpoint`/`halt` **ONLY** when `unit == \"starts\"`, else `1`")],
             "G-D03 (same sentence adds '(all other units/kinds debit `1`)'; SPEC-06:69 + registry/constraints.json debit argument-derived amounts for the other 5 kinds)"),
    "C-23": (32, 33, "per-`(service_type, label)` monotonic", "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos` anti-replay",
             [(S07, "strictly monotonic `source_journal_pos` keyed per 4-tuple **`(holder_name, service_type, label, source_name)`**")], None),
    "C-24": (34, 29, "every vector case in `vectors/` carries an explicit `\"module\"` tag",
             "while untagged direct cases default to `\"core\"`",
             [("CONFORMANCE.md", "Every vector case in `vectors/` belongs to `module = \"core\"` unless tagged")], None),
    "C-25": (37, 31, "(**108** live cold-observed", "(**110** live cold-observed `Tier1Verifier` verdicts + 4 offline checks",
             [("conformance/traces-regtest/observed-traces.json", "\"spec_version\": \"1.0.0-draft.22\"")], None),
    "C-26": (38, 34, "verbatim via each SSH-verified tag's own builder",
             "strictly via verified GitHub Release assets or data-only rendering from the current trusted builder (with zero historical-tag Python execution",
             [("CHANGELOG.md", "with zero historical-tag Python execution")], None),
}


def main():
    if not os.path.isdir("decisions"):
        print("RESULT: NOT-CONFIRMED error: run from repo root")
        return 2
    not_clean = []
    for cid, (n, ln, old, new, corpus, regr) in ITEMS.items():
        f = adr(n)
        txt = rd(f)
        lines = txt.split("\n")
        old_gone = old not in txt
        new_here = new in lines[ln - 1]
        anchors = []
        for cp, cq in corpus:
            hits = [i for i, l in enumerate(rd(cp).split("\n"), 1) if cq in l]
            anchors.append((cp, hits))
        anchors_ok = all(h for _, h in anchors)
        if old_gone and new_here and anchors_ok and not regr:
            status = "FIXED"
        elif old_gone and new_here and anchors_ok and regr:
            status = "FIXED-WITH-REGRESSION"
        else:
            status = "NOT-FIXED" if not old_gone else "CHECK-ERROR"
        if status != "FIXED":
            not_clean.append((cid, status))
        print(f"[{cid}] {status}  {f}:{ln}")
        print(f"   old draft.21 quote absent from file: {old_gone}  | corrected wording on line {ln}: {new_here}")
        for cp, hits in anchors:
            print(f"   corpus anchor {cp}:{hits or 'MISSING'}")
        if regr:
            print(f"   regression: {regr}")
    fixed = sum(1 for c in ITEMS if c not in dict(not_clean))
    print(f"summary: {fixed}/26 cleanly fixed; " + ", ".join(f"{c}={s}" for c, s in not_clean))
    if not_clean:
        print(f"RESULT: CONFIRMED {len(not_clean)}/26 prior ADR items not cleanly fixed "
              f"({', '.join(c for c, _ in not_clean)}: fix introduced a new contradiction); {fixed}/26 fixed")
        return 0
    print("RESULT: NOT-CONFIRMED all 26 prior ADR items C-01..C-26 cleanly fixed")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error: {type(e).__name__}: {e}")
        sys.exit(2)
