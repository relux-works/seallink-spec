# sl-journal: SPEC gap notes

Each entry gives the citation with a short verbatim quote, the exposing vectors, the reading
`sl-journal` implements (marked `// SPEC-GAP <id>` in the code), and a minimal spec patch.

---

## JOURNAL-G1: The runner `journal` object (`FencedJournal.from_dict`) is unspecified

- **Citation:** RUNNERS.md §4.6 `continuity`: "Calls `FencedJournal.from_dict(journal).check_continuity()`"; no document defines the members of `journal`.
- **Vectors:** every `journal` input (≈520 objects), e.g. `branch-continuity-witness-journal-id-mismatch` (`witness_journal_id`), `branch-continuity-pos-gap` (`pos`, `witness_pos`), `d10-m15-federation-corrupt-journal-lost` (`witness_readable`), the matrix `JOURNAL_FENCED` case (`write_token_active`), and closures keyed `"<id>"`, `"grant:<id>"`, `"seal:<txid>:<vout>"`, `"<grant_id>:<ordinal>"`, `"role:[<cause>:]<name>:<txid>:<vout>:<role>:<policy>"`, `"guardian_slot:..."`, `"log:<id>"` with records using `cause` or `reason` and full / partial / no `subject`.
- **Interpretation:** `FencedJournal::from_value` reads `journal_id` (required), `network` + `genesis`, `pos` (opaque prefix, commitment unknown), `witness_pos` (default `pos`), `witness_commitment`, `witness_journal_id` (default `journal_id`), `witness_readable` / `store_readable` (default `true`), `write_token_active` (default `true`), the seeded indices `closures`, `nonces`, `auth_nonces`, `sessions`, `quotas_used`, `quota_watermarks`, `manifest_heads`, `log_heads`, `migrations_applied`, and appends `initial_entries[] = {kind, body}` with full validation. Closure subjects come from `subject`, else `subject_kind` / `subject_id`, else are inferred from the key; a `"<hex64>:<n>"` key is a row when the cause is `GRANT_ROW_STOPPED`, else a seal.
- **Patch:** add a `JournalSnapshot` definition to `schemas/runner-contract.schema.json` listing these members and closure key forms.

## JOURNAL-G2: Cross-chain journal reuse code

- **Citation:** SPEC-06 §6 item 1: "a journal initialized for one ledger MUST refuse cross-chain reuse with `CHAIN_MISMATCH` / `JOURNAL_LOST`"; SPEC-06 §4 Step 5: "`(network, genesis)` partition & `journal_id` match (`JOURNAL_LOST`)".
- **Vectors:** `d16-b09-journal-cross-chain-genesis-mismatch` (expects `CHAIN_MISMATCH`).
- **Interpretation:** `FencedJournal::check_partition` refuses `CHAIN_MISMATCH` when a bound partition differs; `journal_id` / witness defects stay `JOURNAL_LOST`.
- **Patch:** SPEC-06 §4 Step 5: "`(network, genesis)` partition (`CHAIN_MISMATCH`), then `journal_id` match (`JOURNAL_LOST`)".

## JOURNAL-G3: Replay failure codes and precedence

- **Citation:** SPEC-06 §6 item 6: "missing witness head MUST fail closed with `JOURNAL_LOST`, and any divergence MUST return `JOURNAL_FENCED` or `JOURNAL_LOST`".
- **Vectors:** `d7-h08-replay-tampered-journal-refuses-journal-lost`, `d7-h08-replay-fenced-write-token-refuses-journal-fenced`, `d8-g7-11-replay-without-witness-fails-closed-journal-lost`, `d10-l9-replay-tampered-uncertain-nonzero-released-refuse`.
- **Interpretation:** every per-entry defect of a replayed entry (wire / schema failure including the `uncertain` release invariant, `journal_id`, `pos != n`, `prev_commitment != c(n-1)`) refuses `JOURNAL_LOST` first (an unreadable local store, continuity item (2)); then the witness: missing head with `require_witness` (`JOURNAL_LOST`), then the SPEC-06 §6 item 4 precedence (inactive write token `JOURNAL_FENCED`, divergent head `JOURNAL_LOST`).
- **Patch:** SPEC-06 §6 item 6: "A replayed entry failing validation or chaining refuses `JOURNAL_LOST`; witness divergence follows §6 item 4."

## JOURNAL-G4: String encoding of quota accounts

- **Citation:** SPEC-06 §2.2 item 1: "`own` account keyed by `(account="own", grant_id=child_grant_id, quota_kind, resource, unit, window, bucket_id)` **and** the parent's per-row `row` account keyed by `(account="row", grant_id=parent_grant_id, row_ordinal=..., ...)`".
- **Vectors:** `accept-sibling-rows-isolated-accounting-and-replay` (`check_balances`), the matrix `QUOTA_EXCEEDED` / `QUOTA_CLOCK_REGRESSION` cases (`quotas_used`, `quota_watermarks`), `session_lifecycle` steps (`scope: "session:<id>"`).
- **Interpretation:** balances are keyed `(scope, qkey, bucket_id)` with `scope ∈ {"own:<grant_id>", "row:<grant_id>:<ordinal>", "session:<session_id>"}` and `qkey = "<quota_kind>|<resource>|<unit>|<window>"`; `session` lines of a `session-use` entry use the entry's `session_id`; watermarks are keyed by `qkey`.
- **Patch:** SPEC-06 §6 item 6: define these canonical string keys for persisted / exported balances.
