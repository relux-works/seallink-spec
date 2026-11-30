# Mutation differential: divergence clusters (Go vs Rust)

## Method

- **Inputs:** every security case was mutated 6 ways: `sig` flips a hex digit of the first `sig`; `hplus`/`hminus` shift the first `*height`/`*_h` integer by ±1; `tplus`/`tminus` shift the first `now`/`expires_at`/`issued_at`/`not_after_unix`/`not_before_unix`/`block_time` by ±1; `dropopt` deletes the first optional member from a fixed list. That is 7,469 mutated cases.
- **Comparison:** each mutant ran through both implementations, and their actual (verdict, refusal) pairs were compared.
- **Normalisation:** harness labels (STEP_MISMATCH / POSTCONDITION / EXPECTATION_FAILED vs HARNESS_ERROR) are treated as equal.
- **Totals:** 223 disagreements, 28 at verdict level and 195 code-only.

## Verdict-level clusters (one implementation admits, or keeps every step expectation, while the other refuses)

**V1. Session-open checks vs §4 grant wire validation (6 cases).**
- Site: a tampered or ±1/dropped field of `bundle.grants[0]` in a `session_lifecycle` step whose own expected refusal is `CHAIN_MISMATCH` or `SESSION_INVALID`.
- Go still returns the step's code: it checks chain pin and single-use before the backing grant's signature and schema.
- Rust returns `WIRE_SIGNATURE` / `WIRE_MEMBER`: it wire-validates presented grants first.
- Underlying question: the order of session-open checks vs the §4 backing-grant verification.

**V2. Session-open `iat <= now` (10 cases).**
- Site: `chain.now - 1` on step 0 of `session_lifecycle` cases.
- Go refuses `SESSION_INVALID` (`iat > now`).
- Rust admits, because it has no `iat <= now` check on session-open.
- SPEC-06 §5 states no `iat` rule for session-open; invocations have `iat <= now < exp` → `INVOKE_TIME_INVALID`.

**V3. Pre-effect recheck clock vs initial decision clock (3 cases).**
- Site: `chain.now + 1` in `rebracket` boundary cases (`bnd-rebracket-rc1/rc2-*`, `d16-bnd-rebracket-future-bound-exact-600-admit`).
- Rust refuses `CHAIN_CLOCK_ERROR` ("recheck clock precedes the initial decision clock").
- Go admits; it checks only `rebracket_tip.now >= clock_watermark`.
- SPEC-02 §2.2 says only "rebracket_tip MUST enforce now >= clock_watermark and header_time - now <= S". Whether the decision clock advances the watermark is unspecified.

**V4. Input `anchor_height` vs the `0x07` tx height (1 verdict + 1 code case).**
- Site: `anchor_height` ±1 in `d14-h08-historical-ward-assent-output-spent-by-0x07-admit`.
- Rust refuses `CHAIN_FRAME_INVALID` (0x07 confirmed at 749999 != anchor_height 750000).
- Go admits.

**V5. Federation contract: machine-clause disclosure (1 case).**
- Site: `chain.now - 1` in `d16-bnd-federation-contract-not-after-unix-exact-eq-refuse`. The window is now open.
- Rust refuses `CONTRACT_TERMS_MISMATCH` (machine clause 0 not disclosed).
- Go admits, because its lighter federation contract check skips machine-clause disclosure.
- SPEC-07 §3 says "matching SPEC-06 §4 Step 8", which includes the machine-clause disclosure.

**V6. Writer evidence missing from the ChainView (`prev_input.sighash_bytes` dropped, which the schema requires) (3 verdict + ~15 code cases).**
- Emancipation case `bnd-emancipation-exact-3-updates-handover-autonomous`: Go admits ADMIT_AUTONOMOUS, because SPEC-04 §5.1 Path 1 asks only for a "confirmed NAME_UPDATE" for the transfer. Rust refuses GUARDIAN_TRANSFER_PENDING: the handover is not authenticated.
- Credential cases `d12-mut-rebound-pin-superseded-b1-cred-refuse` / `d13-mk-rebound-pin-at-exact-h13-boundary-refuse`: Go admits, Rust refuses ORIGIN_BINDING_INVALID.
- Code-only variants across name_resolve, statement, migration, federation and origin_status.
- Underlying question: what happens when a ChainView violates its own schema (missing required evidence). Vectors already contain about 30 schema-invalid chains that expect domain refusals.

**V7. Cached-receipt retry vs re-verifying guardian approvals (1 case).**
- Site: tampered `guardian_approvals[0]` signature in `post_restart_steps` of `accept-restart-recovery-quota-free-guardian-message-receipt`.
- Rust returns the cached receipt (ADMIT).
- Go refuses: it verifies guardian-approval signatures inside the wire pipeline before the replay cache.

## Code-only clusters (both refuse, with different codes)

**C1. Signature validity vs origin / guardian / compromise checks (~104 assent, ~11 contract_assents, a few statement/federation).**
- When an envelope is already invalid for a domain reason and its signature is also invalid, Go reports WIRE_SIGNATURE and Rust reports the domain code.
- For ward envelopes the specific conflict is between SPEC-01 Step 9b.4 (signature pass, which Go applies to `guardian_approvals`) and SL-ORIG-006's two-pass precedence: Pass 1 slot states → GUARDIAN_INACTIVE, then Pass 2 policies, 0x0b and signatures. Rust follows SL-ORIG-006.

**C2. Fraud-proof checkpoint failures (40 log_fraud cases).**
- A tampered `cp_a`/`cp_next` signature gives Go CHAIN_FRAME_INVALID / WIRE_SIGNATURE.
- Rust gives CRED_ANCHOR_MISSING, because `content_addr` includes the signatures, so the `0x14` commitment no longer matches.
- Code and order for fraud-proof checkpoint failures are unspecified.

**C3. Matching bundle grants to `proof_path` (12 invocation cases).**
- A ±1 change to a grant payload changes its `grant_id`.
- Go falls back to matching by position and then fails the signature (WIRE_SIGNATURE).
- Rust requires an id match, so the grant is "not presented in bundle.grants" (WIRE_MEMBER).
- Rust passes all vectors without a positional fallback.

**C4. Name-value grammar vs writer verification order (4 name_resolve cases, plus statement / migration / federation).**
- With `sighash_bytes` dropped: Go → NAME_WRITER_UNVERIFIED; Rust keeps NAME_VALUE_INVALID / DEVICE_UNAUTHORIZED / its domain code.

**C5. Coverage checks vs per-assent wire validation (2 contract_assents cases).**
- With `nonce` dropped: Go → WIRE_MEMBER; Rust → CONTRACT_ASSENT_INVALID (duplicate party is checked first).

**C6. Owner-command time window vs device authorization (1 case).**
- `now - 1`: Go → DEVICE_UNAUTHORIZED; Rust → INVOKE_TIME_INVALID.

**C7. Singletons.**
- origin end-record signature: INCOMPLETE vs CHAIN_DEPTH_INSUFFICIENT
- artifact head checkpoint: LOG_COMPROMISED vs TICKET_PROOF_INVALID
- notary checkpoint: WIRE_SIGNATURE vs CHAIN_FRAME_INVALID
- migration signature: GRANT_EXECUTOR_MISMATCH vs WIRE_SIGNATURE
- origin civil-registry `sighash_bytes`: ORIGIN_BINDING_INVALID vs ORIGIN_UNVERIFIED

## Not real divergences (harness reporting only)

- `log_checkpoint` `d13-h7b…#sig`: both refuse the forged checkpoint. Go's runner checks the journal-write postcondition before reporting the code.
- 266 raw disagreements were only STEP_MISMATCH/POSTCONDITION vs HARNESS_ERROR labels for the same "step expectation not met".
