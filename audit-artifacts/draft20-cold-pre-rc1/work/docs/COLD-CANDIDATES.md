# docs slice — cold candidate list (written before opening any draft.19 regression seed)
C1 ADR-023 D2 "ignoring out-of-range frames" vs SPEC-02 §5.2 (CHAIN_FRAME_INVALID) + PROFILE-artifact §3 (TICKET_PROOF_INVALID) + 6 vectors (ref confirms) -> MEDIUM?
C2 ADR-009 "duplicate or Unicode-folded keys (WIRE_DUPLICATE)" vs SPEC-01 SL-WIRE-003/005 "No Unicode normalization" -> PoC
C3 ADR-015 "Unknown operators fail closed (WIRE_CONSTRAINT)" vs SPEC-01 §7 Step 8 closed ConstraintPredicate oneOf -> WIRE_MEMBER -> PoC
C4 Maturity boundaries: rc1 vs 1.0.0 vs v2 undefined; chain-tested defined differently SPEC-00 §5.1(4) vs CONFORMANCE §4; ADR-036 "empirical mainnet calibration before chain-tested" vs OQ §2 "Locked for v1.0"; OQ open items not classified (ADR-007 says OQ-004 deferred to v2; OQ table says open)
C5 ADR-031 wrong field names ClosureSubject(role="log_seal") / statement-head subject_scope_key,statement_content_addr vs schema + ADR-022
C6 D20-FIX/DEC id labels inconsistent across ADRs (FIX-12 x3, FIX-22 x2, DEC-7 vs DEC-9 for 16 KB, FIX-04 x2); no authoritative FIX list
C7 CHANGELOG D20-FIX-25 "ADR-021 renamed 80-byte -> 82-byte" stale vs actual file name
C8 decisions/README ADR-010 title "16–128 KB ceilings" vs registry 1 KiB..4 MiB
C9 ADR-011 nonexistent entrypoint verify_auth_entry
C10 release.yml notes claim bundle includes 12 drafts + payment-schemes.json; build_bundle excludes
C11 ADR-038 "same killing coverage as Python reference" vs 82.7%/42.2%; floor ratchet rule vs lowered vectors-only floors
C12 ADR-009/013/037 historical clean-room claims unverifiable/overstated
C13 ADR-028 "Optional Module" while seallink-release/1 is core
C15 CHANGELOG D20-DEC-4 garbled "0 < (nSequence & 0xFFFF) >= delay_blocks"
C16 SPEC-02 header status omits open SL-LDGR-013/OQ-006
