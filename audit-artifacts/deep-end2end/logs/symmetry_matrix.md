| entrypoint | CHAIN_MISMATCH | binding_profile | journal/chain_scope | operator_min_depth | observation bracket | rebracket_tip | not_after_unix | expected_rp_id | allowed_fido2_origins | fido2 9a gate | origin/status | SUBJECT_ENDED | forbid_ward | 0x0b cutoff | critical_fwd_only | SL-IDEN-003 disjoint | dormant {p:H} | expected_log_id | wire Step 8/9 | curve keys |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `admit_and_reserve` | D | D | D | T | D | D | T | T | D | T | T | T | T | T | . | T | T | T | D | T |
| `verify_session_open` | D | D | D | T | D | T | T | T | D | T | T | T | T | T | . | T | T | T | D | T |
| `verify_bearer_session` | T | T | D | T | D | T | T | . | T | T | T | T | T | T | . | T | . | . | T | T |
| `verify_federation_disclosure` | D | D | D | D | D | T | D | T | T | T | D | T | T | D | . | T | T | . | D | T |
| `verify_auth_challenge` | D | D | D | D | D | T | . | D | D | T | T | T | T | T | . | T | T | . | D | T |
| `verify_auth_upgrade` | D | D | D | D | D | T | . | D | D | T | T | T | T | T | . | T | T | . | D | T |
| `verify_owner_command` | D | D | D | D | D | T | . | T | T | T | T | T | T | T | . | T | T | . | D | T |
| `verify_statement` | D | D | D | D | D | T | T | T | D | T | D | T | T | D | . | T | T | . | D | T |
| `verify_set_entry` | T | T | D | D | D | T | . | . | T | T | T | T | T | T | . | T | D | . | T | T |
| `verify_cert_entry_proof` | T | T | T | T | T | T | T | T | T | T | T | T | T | T | . | T | T | . | D | T |
| `verify_member_entry_proof` | T | T | T | T | T | T | . | . | T | T | T | T | T | T | . | T | T | . | T | T |
| `verify_migration` | D | D | D | D | D | T | T | T | T | T | D | T | T | D | . | T | T | . | D | T |
| `verify_assent` | D | T | . | T | D | T | T | . | T | T | D | T | T | D | . | T | . | . | D | T |
| `verify_termination` | D | D | D | T | D | T | T | . | T | T | D | T | T | T | . | T | . | . | D | T |
| `verify_credential` | D | D | D | D | D | T | D | . | T | T | D | T | T | T | . | T | . | D | D | T |
| `verify_notary_act` | D | D | D | D | D | T | . | . | T | T | T | T | T | T | . | T | . | D | D | T |
| `verify_release` | D | D | D | D | D | T | . | . | T | T | T | T | T | T | . | T | . | D | D | T |
| `verify_artifact_ticket` | D | D | D | T | D | T | . | . | T | T | T | T | T | T | . | T | . | T | D | T |
| `verify_verdict` | D | D | . | . | . | . | . | . | T | T | . | . | . | . | . | . | . | . | D | T |
| `verify_log_checkpoint` | D | D | D | D | D | T | . | . | T | T | T | T | T | T | . | T | . | . | D | T |
| `verify_log_fraud` | D | D | D | D | D | T | . | . | T | T | T | T | T | T | . | T | . | . | D | T |
| `verify_tier2_name_history_page` | D | D | . | . | . | . | . | . | T | T | . | . | . | . | . | D | . | . | D | T |
| `verify_ward_approvals` | T | T | . | T | . | . | D | . | T | T | T | T | T | D | . | T | . | . | T | T |
| `commit_result` | D | D | D | . | . | . | . | . | T | T | . | . | . | . | . | . | . | . | D | T |
| `verify_invocation` | T | T | T | T | T | T | T | T | T | T | T | T | T | T | . | T | T | T | T | T |
