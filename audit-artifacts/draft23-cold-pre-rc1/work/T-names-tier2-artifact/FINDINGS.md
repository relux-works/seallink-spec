<!-- Saved verbatim by the lead from the slice auditor's final message (subagents cannot write report files in this environment). -->

# Slice T: names, Tier-2 SPV and artifact Gatekeeper (`v1.0.0-draft.23`, clean-room)

## 1. Scope & method

**Target and boundary**
- Target: `945e99c` (`v1.0.0-draft.23`).
- Clean-room: I used only the 41-file normative corpus plus `vectors/*.json`. I did not read or execute anything under `tools/`, and I never drove the reference.
- I used the canonical NDJSON only for diagnosis. Its sha256 `214c7a03…` was re-verified.

**Scope**
- SPEC-02 §3.2–§3.3 (`CNameScript`, authorship, custody, `h_seg`) and §5.2 (SLNK precedence).
- PROFILE-artifact-v1 §2–§3.2, `schemas/profile-artifact.schema.json`, and the `invocation.schema.json` `log_seal` ClosureSubject.
- Rows covered:
  - all 167 `tier2_name_history` rows (165 `artifact-notarization` + 2 `core` gates);
  - all 73 `artifact_ticket` rows;
  - the 14 `namecoin_prefix_scripts` rows;
  - D23-FIX-04 (3 `name_resolve` rows) and D23-FIX-07b (6 `credential` / `log_checkpoint` rows).

**Method**
1. **Independent text-derived Tier-2 verifier** (`t2lib.py`, `t2verify.py`). It covers:
   - raw tx parsing, BIP-143, pure-Python secp256k1 ECDSA (accepting high-S) and BIP-66 DER;
   - headers, AuxPoW, retarget, MTP, BIP94, and the §3.2 Merkle guard;
   - the 7 consensus checks, the cursor state machine, name-value schema, SL-IDEN-003 and relay SSRF.

   Four reading choices were needed to reproduce all 167 rows. All four are derivable from the text:
   - unseeded `epoch_start_time` = nTime(nHeightFirst) of the next boundary (PROFILE:58);
   - after a trailing rotation, the final owner is compared by compiled spk when the optional `final_owner_policy` field is omitted (SPEC-02 §3.1);
   - `nostr.relays` must pass SSRF checks (SPEC-03:168);
   - the verifier returns `final_owner_policy` on every terminal page.
2. **Synthetic consensus-valid regtest builder** (`t2synth.py`): my own keys, real BIP-143 signatures, real blocks with BIP-141 commitments, ground PoW. I used it for scenarios that no vector covers.
3. **Namecoin Core nc28.0 sources** fetched read-only into `dl-T/`: `names.cpp` (sha256 `d1cecf07…`), `solver.cpp`, `script.cpp`, `interpreter.cpp`, `policy.cpp`, `names/main.cpp` and `auxpow.cpp`. I ported `CNameScript` line by line and ran a 400,010-script differential against the SPEC-02 grammar.
4. **Corpus scans**: 9,279 ChainView lineages, of which 22 have a custody break.
5. **Peer triangulation** (requested by the lead): Go finding B1, adjudicated under T-01.

## 2. Verified clean

| Check | Evidence | Result |
|---|---|---|
| All Tier-2 rows derivable from text | `run_t2.py`: the clean-room verifier on 167 rows, plus every runner `expect_*` assertion | **167/167** match (41 ADMIT, 126 REFUSE), including all multi-page and cursor rows |
| D23-FIX-07a: mandatory `custody_broken` | `NameHistoryCursor.required` has `custody_broken` (schema :133/:146); 4 `d23-fix07a-*` rows derived | Holds |
| `custody_broken` cannot be reset by forged, omitted or re-chunked cursors | `check_cursor_custody_multipage.py` on synthetic pages: break on page 1, page 2, the bridge, a forged `next_cursor`, a page served as page 1, a missing field, a `cursor_owner_policy` override | **12/12** probes hold |
| Prior BLK-3 | `check_blk3_regression.py` | Fixed in the text direction (see §4) |
| D23-FIX-01 longest-prefix rule | `check_prefix_vectors.py`: rule derived from PROFILE:31 on every release-bearing ticket row | **48/48** consistent. hijack → DENIED, tie → DENIED, specific issuer → PASS, untrusted prefix → DENIED |
| Prefix semantics | Schema: prefixes match `^…/$`; `product_id` cannot end in `/`; both lowercase only; `minLength` 2 | A byte prefix is equivalent to a `/`-segment prefix. No case ambiguity and no empty prefix |
| D23-FIX-04 acceptance parity with nc28.0 (prior M-11) | `poc_cnamescript_nc28_differential.py`: 400,010 scripts (33,966 name ops) | **0** acceptance, op or args divergences. P2A, P2TR, bare multisig, P2WPKH and P2WSH are rejected by both parsers |
| OP_NOP-only is mainnet-standard in nc28.0 | `policy.cpp` `IsStandard` → `Solver(scriptPubKey)` → `CNameScript.getAddress()` (`solver.cpp:146-148`); consensus uses `IsWitnessProgram(true,…)` (`script.cpp:254-261`) | Claim holds |
| nc28.0 facts used by the text | `MAX_VALUE_LENGTH` 1023, `MAX_NAME_LENGTH` 255, `MIN_FIRSTUPDATE_DEPTH` 12, regtest expiry 30, expiry rule `nPrev + D <= nHeight`, chain-branch cap 30 (`auxpow.cpp:49`) | Consistent with SPEC-02:50-51 and PROFILE:97 |
| 4 MiB Tier-2 bound | PROFILE:50, `registry/object-types.json` (4194304), SPEC-01:17/198/211, CONFORMANCE:33 | Consistent in all of them |
| D23-FIX-07b credential rows | `d23-fix07b-post-theft-0x0b-cred-before-hseg-inert-admit`: without the inert rule the cutoff would be 749000 ≤ anchor 749100, giving CRED_ISSUER_CLOSED | The rule is isolated by a vector |
| Durable `min_log_root_height` | `durable-log-seal-min-root-height-{below,exact}` rows | They pin `log_root_height` = genesis-seal confirmation height (749150) for a log without handover |
| Tip-age default | `d19-dec9b-…-5401-refuse`, `d19-dec9a` (exactly 5400 admits), `d19-mc4-…-max-tip-age-zero` | 5400 s default → CHAIN_TIP_STALE derived |
| `LegacyFirstUpdateProof` rows, BIP94 row, `entries_seen` rows | Derived by `run_t2.py` | Match (but see T-03 and T-10) |

## 3. Findings

| ID | Severity | Title | Anchors |
|---|---|---|---|
| T-03 | **HIGH** | Stripping the witness of an owner-authored SegWit FIRSTUPDATE and presenting it as a `LegacyFirstUpdateProof` turns fail-closed refusals into ADMIT | PROFILE:67, :71, :73, :75; profile-artifact.schema.json:106 |
| T-01 | MEDIUM | Post-break `0x0b` with `h_c < registration_height`: no precedence between "inert" and "refuse"; Tier-1/Tier-2 parity is undefined (peer Go B1) | SPEC-02:145, :153, :266-268; SPEC-05:105; PROFILE:71 |
| T-02 | MEDIUM | `h_seg` is undefined for ≥2 custody breaks; each literal reading breaks a property the same text states | SPEC-02:153; PROFILE:68; SPEC-05:105, :111 |
| T-11 | MEDIUM | D23-FIX-07b `log_root_height < h_seg` exemption: no discriminating vector, term undefined, no SPEC-05 §6 freeze site updated | SPEC-05:105, :110, :160, :176, :199, :221-225 |
| T-04 | MEDIUM | D23-FIX-01 resolves an issuer pin, not a policy entry; duplicate release-issuer pins are allowed, so the log_id lifecycle guard is order-dependent | PROFILE:29, :31; schema :399-421 |
| T-05 | MEDIUM | Gatekeeper "enforcing `custody_broken == false`" on notary and issuer pins has no vector and no stated outcome | PROFILE:31, :44; SPEC-05:139 |
| T-07 | MEDIUM | `namecoin_prefix_scripts` needs an unstated "SealLink-authoring" parse mode; identical bytes are expected to PASS and to REFUSE (prior M-12 residual) | SPEC-02:127, :136-138; RUNNERS:306 |
| T-06 | LOW | The SPEC-02 `<trailing_script_pubkey>` ≠ nc28.0 `getAddress()` for tails that start with a data push (`pc--` quirk); not documented; the spec's reading is the more conservative one | SPEC-02:123-127, :137; `names.cpp:33-37` |
| T-08 | LOW | The "omitted final_owner_policy" vector does not isolate omission; its sibling row admits an omitted policy | PROFILE:70-71 |
| T-09 | LOW | The registry description of NAME_WRITER_UNVERIFIED omits its `require_custody_chain` use | refusal-codes.json:37; PROFILE:52, :68, :70 |
| T-10 | LOW | The "non-configurable" 16384 history bound is tested only through a harness override | SPEC-02:38; RUNNERS:40, :242 |

### T-03 (HIGH): presenter-side witness-strip downgrade of the registration update
**Anchors**
- PROFILE:75 lists everything a `LegacyFirstUpdateProof` must satisfy:
  - "tx MUST be a witnessless legacy transaction (no `00 01` marker/flag), authenticates strictly via `txid_branch` + `coinbase_merkle_branch` (working in blocks both with AND without a BIP-141 coinbase witness commitment!)";
  - "MUST spend `prevout_tx`'s exact `OP_NAME_NEW` output";
  - "ALWAYS marks **`owner_authored = false`**".
- PROFILE:71: "`SLNK` frames are evaluated strictly when `owner_authored == true`".
- The "witnessless non-self-funded legacy registrar" wording appears only as a description of when the variant "MAY" be used (:67, :73). No MUST checks it.
- The schema description (:106) says "mined in an all-legacy block without a BIP-141 coinbase witness commitment", which contradicts :75.
- PROFILE:81 claims "100% Tier-1/Tier-2 parity".

**Failure scenario**
1. A presenter takes a genuine self-funded SegWit FIRSTUPDATE (SIGHASH_ALL, so owner-authored) and drops its witness. The txid, and so the txid Merkle proof, is unchanged.
2. The presenter omits the wtxid branches and sets `proof_kind: "legacy_firstupdate"`.
3. Nothing in :75 rejects this: the spent `OP_NAME_NEW` is P2WPKH, so a witnessless spend is impossible on chain, but the text never checks that.
4. The FIRSTUPDATE becomes non-authorizing, and all its SLNK frames and value checks go inert. A later owner self-update then restores `writer_verified = true`.

**PoC**: `poc_legacy_proof_witness_strip_downgrade.py`. The txid is the same in every case.

| Scenario | Honest page | Witness-stripped page |
|---|---|---|
| S1: `0x15` critical forward-only frame on the FIRSTUPDATE | REFUSE ORIGIN_STATUS_INCOMPLETE | ADMIT, wv=True, tvv=True |
| S2: `0x13` rebind frame | REFUSE ORIGIN_STATUS_INCOMPLETE | ADMIT, wv=True, tvv=True |
| S3: malformed SLNK frame | REFUSE TICKET_PROOF_INVALID | ADMIT, wv=True, tvv=True |
| S4: tip value fails the name-value schema | REFUSE TICKET_PROOF_INVALID | ADMIT, wv=False |
| S5: superseded FIRSTUPDATE value is not Restricted JCS | REFUSE TICKET_PROOF_INVALID | ADMIT, wv=True, tvv=True |

`RESULT: CONFIRMED … 5/5 fail-closed refusals … into ADMIT under PROFILE:75 as written` (exit 0).
- The two published legacy rows spend P2PKH `OP_NAME_NEW` outputs in blocks with no commitment, so they stay valid under the fix below.
- This meets the letter of the BLOCKER criterion ("false ADMIT reachable under the spec"). I rated it HIGH because the frames must sit on the registration update itself, so the blast radius is narrow.
- `synthetic_cases.json` holds the honest and stripped S1 pages as ready-to-run cases, so the lead can check the reference.

**Fix**
- Add MUSTs to the `LegacyFirstUpdateProof` rules: refuse (TICKET_PROOF_INVALID) unless the spent `OP_NAME_NEW` trailing script is not a witness program and its name input carries a non-empty `scriptSig`, and unless the FIRSTUPDATE is non-self-funded.
- Reconcile the schema description with :75.
- Add a negative vector built from a witness-stripped SegWit FIRSTUPDATE.

### T-01 (MEDIUM): adjudication of peer Go B1, post-break `0x0b` with `h_c < reg_h`
**Anchors**
- SPEC-02:153: "`h_c < h_seg` is **strictly inert** (NEVER clamping … and NEVER refusing `CHAIN_FRAME_INVALID`)". By the same line, `h_seg` is the break height or `reg_h`, so `h_seg ≥ reg_h`.
- SPEC-05:105 says the same.
- SPEC-02:268 (decode stage, applied in "strict outer-before-semantic precedence" per :266): "`reg_h <= h_c <= confirmed_height` … any violation refuses `CHAIN_FRAME_INVALID`".
- PROFILE:71: "requires `registration_height <= h_c <= block_height` on **EVERY** page (`TICKET_PROOF_INVALID`)". The same line claims "strict Tier-1 `SLNK` parity".
- SPEC-02:145: Tier-1 and Tier-2 "MUST enforce ONE unified … rule".

**Adjudication: the text does not determine the outcome.**
- Every post-break frame with `h_c < reg_h` also has `h_c < h_seg`. So :153 (never refuse) and :268 / PROFILE:71 (refuse) both apply literally, with opposite results, and no sentence gives precedence.
- The suite pins each rule only on its own:
  - `d18-dec5-tier2-0x0b-below-registration-height-refuse` (no break);
  - `d23-fix07b-…-cred-before-hseg-inert-admit` (`reg_h ≤ h_c < h_seg`).
- No vector reaches the intersection: 0 of 9,279 lineages and 0 of 167 Tier-2 pages.
- Tier-1 and Tier-2 readings can diverge. Go's split (Tier-1 inert, Tier-2 refuse) matches one literal sentence in each tier but breaks the corpus's own parity requirement.
- Tier-2 can apply :153 without `h_seg`, which `NameHistoryCursor` does not carry: `custody_broken` is enough, because `h_c < reg_h ≤ h_seg`.
- Neither reading is a security bypass. Under the refuse reading, the post-theft owner can force a forward-only refusal, which is availability only.

**PoC**: `poc_b1_postbreak_hc_below_reg.py`, on a consensus-valid synthetic page:
- FIRSTUPDATE(A) at h1, then self(A), then an A→B transfer signed SIGHASH_NONE at h3, then self(B) carrying `0x0b(h_c=0)`, with `reg_h = 1`.
- PROFILE:71 literal reading → REFUSE TICKET_PROOF_INVALID. SPEC-02:153 reading → ADMIT with `custody_broken = True`.
- Controls behave the same under both readings: no frame → ADMIT; pre-break `h_c < reg_h` → TICKET_PROOF_INVALID.

`RESULT: CONFIRMED` (exit 0).

**Fix**: state one precedence in both SPEC-02:153 and PROFILE:71. I recommend checking the `reg_h` bound first, at decode, with inertness applying to `reg_h ≤ h_c < h_seg`. Add a paired Tier-1 and Tier-2 vector.

### T-02 (MEDIUM): `h_seg` with ≥2 custody breaks
**Anchors**
- SPEC-02:153: "`h_seg` for a registration [is] the confirmed height of the latest update at which `custody_broken` became `true`"; "a post-theft hijacker … can NEVER retroactively kill pre-theft historical credentials".
- PROFILE:68: "latches `custody_broken = true` monotonically", so it "becomes true" only once.
- SPEC-05:105: "so stateful and cold verifiers agree identically".
- SPEC-05:111: multiple breaks "narrow by `min(h_c)`".

**Failure scenario**
1. Break 1 at h200: O→B1 transfer signed SIGHASH_SINGLE|ANYONECANPAY.
2. B1 issues credential X, anchored at h220.
3. B1's cred key is stolen; the attacker forges credential Y, anchored at h260.
4. h290: B1 emits `0x0b(cred, h_c=250)`.
5. Break 2 at h300: thief T2 takes the name.
6. h310: T2 emits `0x0b(cred, h_c=210)`.

| Reading | Definition of `h_seg` | X | Y | Property broken |
|---|---|---|---|---|
| A | first break (follows the monotonic latch) | REFUSE | REFUSE | T2 kills pre-theft credential X |
| B | latest break in the whole history (follows "latest … for a registration") | ADMIT | ADMIT | Forged Y is admitted. Stateful and cold verifiers also persist and compute different `min_log_root_height` |
| C | latest break at or before the frame (walk order) | ADMIT | REFUSE | None, but this is not the literal definition |

There are 0 vectors with ≥2 breaks.

**PoC**: `poc_hseg_multibreak_ambiguity.py` → `RESULT: CONFIRMED` (exit 0).

**Fix**: define `h_seg` per frame as the height of the latest custody break at or before the frame's update, and persist that value. Replace the undefined term `had_custody_break`. Add a two-break vector.

### T-11 (MEDIUM): post-break `log_seal` exemption is not pinned and not defined
**Anchors**
- SPEC-05:105: "MUST NOT freeze logs whose genesis/anchoring root height `log_root_height < h_seg`". This is the only bare occurrence of the term in the corpus.
- The §6 freeze sites SPEC-05:160, :176, :199, :221, :224 and :225 restate the unscoped freeze, for example :160 "a `0x0b(role = "log_seal")` freeze on **ANY** ancestor freezes all descendants confirmed at `>= h_c`". None mentions `h_seg` or `min_log_root_height`, although the CHANGELOG says §6 was updated.

**Failure scenario**
- In the only cold-path ADMIT row (`…-log-seal-pre-hseg-root-inert-admit`), `h_cp = 749200 < h_c = 749205`, so the checkpoint is never subject to the freeze.
- The exact-boundary row refuses with or without the rule.
- So a verifier that omits the D23 exemption still passes both rows. Discriminating such a verifier needs `root < h_seg ≤ h_c ≤ h_cp`, which no vector has.
- For handover lineages, "root" can mean the lineage root or the log's own genesis, and :160 favors freezing descendants.

**PoC**: `poc_hseg_logseal_root_rule_unisolated.py` → `RESULT: CONFIRMED` (exit 0).

**Fix**: define `log_root_height`, including for handover lineages. Add the `h_seg` scoping to the §6 freeze sites. Add a vector with `root < h_seg ≤ h_c ≤ h_cp`.

### T-04 (MEDIUM): duplicate release-issuer pins
**Anchors**
- PROFILE:29 forbids duplicate `trusted_notaries[]` pins. There is no equivalent rule for `trusted_release_issuers[]`, and the schema has no `uniqueItems`.
- PROFILE:31 accepts the release "ONLY when it matches the unique `issuer_pin` pinned at `best_len`" (pin level).
- PROFILE:31 then applies log_id per entry: "when a policy entry pins `log_id`, it authorizes ONLY `log_tracked`…"; "issuers without a pinned `log_id` authorize `eternal` … only".

**Failure scenario**
- An operator configures issuer X as `{'org.example/critical/', log_id L}` plus `{'org.example/'}` (no log_id).
- X publishes an eternal release for `org.example/critical/app`.
- Depending on reading and entry order, the result is ARTIFACT_POLICY_DENIED or ADMIT. ADMIT bypasses the "no lifecycle downgrade" guard. No vector has duplicate pins.

**PoC**: `poc_release_issuer_duplicate_pin.py` → `RESULT: CONFIRMED` (exit 0).

**Fix**: forbid duplicate `issuer_pin`s (ARTIFACT_POLICY_DENIED), or define the authorizing entry as the one whose prefix matched at `best_len`, failing closed when entries conflict. Add a vector.

### T-05 (MEDIUM): Gatekeeper `custody_broken == false` has no vector and no outcome
**Anchors**
- PROFILE:31 and SPEC-05:139: ActorRegistrationPin roots are used "while enforcing `custody_broken == false`". No refusal code is given.
- Candidate outcomes in the text:
  - the PROFILE:31 group code ARTIFACT_POLICY_DENIED;
  - the PROFILE:44 mapping of "all other" failures to TICKET_PROOF_INVALID;
  - NAME_WRITER_UNVERIFIED, as in the Tier-1 analogue `d17-mut-issuer-role-custody-chain-bad-sighash-refuse`.
- For notaries, it is also undefined whether a custody-broken notary is skipped (so quorum can still be met by others) or refuses the ticket.

**Evidence**: across 171 ticket/release/notary rows (887 lineages), 0 have a custody break.

**PoC**: `poc_gatekeeper_custody_unvectored.py` → `RESULT: CONFIRMED` (exit 0).

**Fix**: state the code and the skip-or-refuse semantics. Add issuer and notary negatives.

### T-07 (MEDIUM): `namecoin_prefix_scripts` parse mode (prior M-12, partly fixed)
**Anchors**
- RUNNERS:306 names a parser only for `consensus_raw_positive[]`.
- SPEC-02:136-138: alternative drop forms with minimal pushes and a SegWit tail "remain valid"; P2PKH tails are observed as `unsupported_script`.
- SPEC-02:127: "SealLink-authored name outputs MUST use … standard wallet drop forms".

**Failure scenario**: with one consensus parser, 4/14 rows flip:
- `nc-bad-firstupdate-cleanup`
- `nc-legacy-p2pkh-tail`
- `nc-noncanonical-drop-drop`
- `nc-name-new-19b-hash`

The bytes of `negative#nc-noncanonical-drop-drop` (REFUSE) are identical to those of `consensus_raw_positive#cnamescript-noncanonical-drop-seq` (PASS). Only an unstated strict-authoring mode reproduces all rows. This section and its RUNNERS line are unchanged since draft.22.

**PoC**: `poc_prefix_scripts_parse_mode.py` → `RESULT: CONFIRMED` (exit 0).

**Fix**: name the "SealLink-authoring" mode for `positive[]` and `negative[]` in RUNNERS §5.2, or move these rows to an authoring section.

### T-06 (LOW): `<trailing_script_pubkey>` vs nc28.0 `getAddress()`
- **Anchors**: SPEC-02:127 defines the tail as "the remaining byte slice" and acknowledges only the empty-tail quirk. nc28.0 `names.cpp:37` does `pc--`, which steps back one byte even after a multi-byte push.
- **Failure scenario**: `53 <name> <val> 61 14 <19B‖00> 14 <20B>` is classified `unsupported_script` by SPEC-02. In nc28.0 its address is P2WPKH, and it is standard and witness-spendable by that key. A malicious registrar could use this to mark a user's registration permanently `custody_broken`. The divergence never goes the other way: in 0 cases does the spec say "supported" while nc28.0 differs.
- **PoC**: `poc_cnamescript_nc28_differential.py`: 5,153 such scripts; `RESULT: CONFIRMED` (exit 0).
- **Fix**: document the divergence as intentional, or adopt `getAddress()` semantics.

### T-08 (LOW): `final_owner_policy` omission is not isolated
- **Anchors**: PROFILE:70-71 never say how the post-rotation owner is derived when the optional `final_owner_policy` field is omitted after a trailing rotation.
- **Failure scenario**: `d14-b08-…-omitted-final-policy-none` refuses only because its `expected_owner_policy` is the old P1. With P2 the same page ADMITs, and `d19-mc4-…-exact-2-updates-admit` omits the field and admits.
- **PoC**: `poc_final_owner_policy_isolation.py` → `RESULT: CONFIRMED` (exit 0).
- **Fix**: state that the final owner is matched by compiled spk to `expected_owner_policy` when the field is omitted, and fix the row's note.

### T-09 (LOW): registry description of NAME_WRITER_UNVERIFIED is incomplete
- **Anchors**: `refusal-codes.json:37` says only "…not authored by pinned ScriptPolicy with SIGHASH_ALL". PROFILE:52, :68 and :70 also use the code for `require_custody_chain`, and 2 `d23-fix07a` rows depend on that use.
- **PoC**: `poc_low_doc_drift.py` (exit 0).
- **Fix**: extend the description.

### T-10 (LOW): the 16384 bound is tested only through a harness knob
- **Anchors**: SPEC-02:38 calls `max_name_history_entries` "NOT an operator-configurable constructor knob". RUNNERS:40 and :242 expose `max_history_steps`, and the only Tier-2 NAME_HISTORY_UNAVAILABLE rows (`d21-fix28-t2-max-history-steps-*`) set it to 1 or 2.
- **PoC**: `poc_low_doc_drift.py` (exit 0).
- **Fix**: mark `max_history_steps` as a test-harness-only override in SPEC-02, or test the real bound.

## 4. Prior-finding regression

| Draft.22 ID | Status at draft.23 | Evidence |
|---|---|---|
| BLK-3 (`tip_value_validated` reset on transfer) | **FIXED** (text direction) | Row now has `next_cursor.tip_value_validated=false` (draft.22: `true`). The text-derived verdict is ADMIT, and the draft.22 value now refuses TICKET_PROOF_INVALID (`check_blk3_regression.py`). All other multi-page Tier-2 rows derive (167/167) |
| M-11 / D-04 (OP_NOP-only `CNameScript`) | **FIXED** | 0 acceptance divergences from nc28.0 over 400,010 scripts; `d23-fix04-*` rows ×3. Residual: T-06 (LOW). There is no Tier-2 or ledger-level OP_NOP-only row |
| M-12 / D-06 (D22-FIX-06 runner-level forms) | **PARTLY** | Owner-authored alternative-drop ADMIT and non-minimal-push REFUSE rows were added. There is still 0 non-owner non-minimal "inert" row, and the parse-mode contradiction remains (T-07) |
| M-12 / D-05 (D22-FIX-03 T_offer) | N/A | SPEC-04, outside this slice |
| L-14 (`coinbase_branch` ≤ 1024) | **NOT FIXED** (unchanged, documented design) | PROFILE:50/:97 unchanged; nc28.0 caps only the chain branch (`auxpow.cpp:49`); the longest vector branch is 33 |
| M-6 (ticket 1 MiB "bounds") | **PARTLY** | PROFILE:23 now calls the sizes illustrative and adds a deployment MUST. Sizes not re-measured (slice C) |
| M-7 (Gatekeeper TEA coverage) | **PARTLY** | 1/73 ticket rows configures a TEA (a D23-FIX-05 negative). There is no positive row and no TEA/notary-log_id mismatch row |
| C-V15 (4 MiB consistency) | Still holds | See §2 |
| draft.21 BLK-2 (Tier-2 empty terminal page) | Still FIXED | `d21-fix09-t2-empty-tail-unvalidated-tip-refuse` derives |

## 5. Notes (unconfirmed)

- **N-1**: Four rows feed caller cursors in a state no verifier can produce (wv=false, tvv=true, entries_seen=1), including the BLK-3 row. This has no effect on verdicts.
- **N-2**: Both the `product_id` and prefix grammars allow `.` and `..` segments, so `org.example/critical/../x` matches the `org.example/critical/` prefix lexically. Consumers that normalize paths could map it into another issuer's namespace, and the literal string also escapes `release_floor`.
- **N-3**: The SPEC-06:212 tightening rule (`min(cutoff_height)`) was not updated for `min_log_root_height`, and the closure key does not include it. An implementation that updates the cutoff in place could keep a narrowing `min_log_root_height`.
- **N-4**: RUNNERS:242 says Tier-2 leaves "empty-tail updates inert". In practice Tier-2 cannot traverse an unsupported tail, so a mandatory Tier-1 fallback applies.
- **N-5**: Coverage gaps:
  - the BIP94 boundary `nTime == prev − 600` (vectors only have −601 refuse and +600 admit);
  - the `coinbase_branch` 1024/1025 schema bound;
  - a positive Gatekeeper-TEA row.
- **N-6**: Rust passing all custody/`h_seg` rows and Go passing all 3,261 rows is consistent with T-01, T-02 and T-11: no published row reaches those cases.
- **N-7**: A non-clean-room party could run `synthetic_cases.json` through `execute_security_case` to learn the reference's behavior on T-01 and T-03.

## 6. Files created

Work dir: `/home/agent/seallink-spec-d23-cold-cc2b6a85/audit-artifacts/draft23-cold-pre-rc1/work/T-names-tier2-artifact/`

- **Library**: `t2lib.py`, `t2verify.py`, `t2synth.py`
- **Extraction and scans**: `extract_cases.py`, `extract_cases2.py`, `extract_cases3.py`, `scan_custody.py`, `scan_name_scripts.py`. Data: `scan_custody.json`, `*_cases.json.gz`, `run_t2.json`.
- **Clean checks**: `run_t2.py`, `check_blk3_regression.py`, `check_cursor_custody_multipage.py`, `check_prefix_vectors.py`
- **PoCs**:
  - `poc_b1_postbreak_hc_below_reg.py` (T-01)
  - `poc_hseg_multibreak_ambiguity.py` (T-02)
  - `poc_legacy_proof_witness_strip_downgrade.py` (T-03)
  - `poc_release_issuer_duplicate_pin.py` (T-04)
  - `poc_gatekeeper_custody_unvectored.py` (T-05)
  - `poc_cnamescript_nc28_differential.py` (T-06)
  - `poc_prefix_scripts_parse_mode.py` (T-07)
  - `poc_final_owner_policy_isolation.py` (T-08)
  - `poc_low_doc_drift.py` (T-09, T-10)
  - `poc_hseg_logseal_root_rule_unisolated.py` (T-11)
- **Synthetic cases for the reference**: `export_synthetic_cases.py` → `synthetic_cases.json`
- **Runner**: `run_all.py` re-runs everything in about 28 s; all 19 scripts exit 0. Each script has a matching `*.log`, and the summary is in `run_all.log`.
- **nc28.0 sources** (read-only): `/tmp/claude-1001/s/276296953222/scratchpad/dl-T/`
