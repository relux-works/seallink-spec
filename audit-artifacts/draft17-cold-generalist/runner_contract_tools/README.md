# Runner-contract divergence measurement (REPORT.md H-4)

Re-runs every `security-conformance.json` and `refusal-coverage-matrix.json` case through the repo's own Python
runners after restricting and renaming inputs to exactly what `vectors/RUNNERS.md` documents. Run from any
scratch directory; the repo is read only.

```bash
REPO=/path/to/seallink-spec          # checkout at 42cffe8
OUT=$(mktemp -d)
python3 -I -B extract.py "$REPO" "$OUT/by_runner"
python3 -I -B bulk.py "$REPO" "$OUT/by_runner" cleanroom_no_namekey ALL --show 0   # -> 172 flips / 1836
python3 -I -B bulk.py "$REPO" "$OUT/by_runner" cleanroom_all ALL --show 0          # also drops executor name/key
```

`bulk.py` prints `baseline_mismatch=0` (shipped inputs reproduce every expected result) and then the number of
cases whose outcome changes under the documented contract. Edit set `cleanroom_no_namekey` makes these changes:
- moves `runtime_config_sha256` into the bundle;
- renames `executor_cfg.pin` to `executor_pin`, and the bundle keys `contract_assents`, `member_proofs` and
  `notary_act` to `assents[]`, `member_proof` and `notary_acts[]`;
- drops undocumented inputs (`contract_anchor_txid`, `journal_cas_fence.mode`, `log_checkpoint.expected_log_id`
  and `reorg_*`, `init_verifier.binding_profile`, `issuer_role.require_custody_chain`, `statement.expected_rp_id`,
  and the journal-seed keys `nonces`, `migrations_applied`, `witness_readable`, `witness_pos` and `pos`);
- renames `external_witness.{pos,commitment}` to the documented `witness_{pos,commitment}`.
