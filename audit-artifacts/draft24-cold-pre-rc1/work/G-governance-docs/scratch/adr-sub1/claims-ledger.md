# ADR-001..010 atomic-claim ledger (sub-reviewer 1, HEAD 58ab5b5 vs draft.23 945e99c)

Legend: OK = consistent with HEAD normative corpus / vectors; C = contradiction; B = borderline.

## ADR-001 (21)
OK status Accepted; OK bridges deferred (OQ §4); OK nc28.0 baseline; OK Binding Profile v1 network {main,regtest};
OK "only live ledger ... miner consensus ... CAuxPow" (SPEC-00 Why); OK ChainView isolation; OK (network,genesis) LBP registry;
OK item1 signed object binds one pair (SPEC-02 §1.2(3)); OK item1 c(0) binds (SPEC-06 §6);
OK item2 Network pattern reserves chain-slug; OK item2 CHAIN_MISMATCH unless registered;
B  item3 constants list omits block_time_lag_slack_seconds (SPEC-02:38); OK item3 no literal main/regtest branching (is_regtest);
OK 520-byte ceiling; OK D=36000; OK no Taproot; OK no UTXO commitments; OK -prune=1+sidecar; OK Tier-2 via CAuxPow;
OK new chains via LBP without schema change; OK bridges out of scope.

## ADR-002 (11)
OK status; OK neutrality/SL-ARCH-001/008/009; OK registries etc. ordinary actors; OK trust is local config (SL-ARCH-001);
OK never presenter-supplied; OK who/what/authority/when; OK legal truth outside; OK two axes (SPEC-00 §3.1);
OK class via origin never card.kind (SL-ARCH-008, SPEC-03 card); OK symmetric primitives; OK local trust lists cost.

## ADR-003 (13)
OK status; OK 3-tuple; OK Admit; OK UNCERTAIN retry zero 2nd effect (SPEC-06 §2.2(3),(4));
OK Refuse codes non-closing (registry); OK Close writes before return; B Close list incl SEAL_SPENT (non-closing anti-DoS row SPEC-02:313);
B verdict set vs RUNNERS:190 enum; OK mempool fast halt; OK confirmed = shared fact;
B "appointing guardians ... governed delays" vs SPEC-04:116 initial 0x12 without delay; OK sub-second / UNCERTAIN; OK mempool eviction keeps closure.

## ADR-004 (18)
OK status; OK 0x01-0x14 + 0x06 reserved; OK seals for grants/contracts/sets/spines/slots (schemas require seal);
OK window_only root-only/non-delegatable/non-child; OK <=12 blocks; OK forbids issuance_txid; OK GRANT_SEAL_REQUIRED default;
B require_seal==false entry required (unregistered SLIP actions); OK require_seal true overrides; OK NAME_ROLE_CHANGED terminates;
OK cred/notary/release 0x14 + SMT-256; OK envelope PUSH5 SLNK||action PUSH_N; OK <=83; OK 78B 0x0c; OK 82B 0x13;
OK registered in opreturn-actions; OK 19 active opcodes (20 entries, 1 reserved); OK 0x15-0x1f / 0x20-0x2f via SLIP.

## ADR-005 (28)
OK status OQ-006 Open (Blocks chain-tested); OK OQ-007 open non-blocking (post-1.0); OK Profile W tx list == SPEC-02:203;
OK spent prev name input (SL-LDGR-007); OK fee inputs 0x0b/0x10 outside list; OK len(inputs)>=1; OK empty scriptSig;
OK HASH160/SHA256 binding; OK template parsing 5 branch templates; OK len(sigs)==m; OK NULLDUMMY; OK CastToBool; OK MINIMALIF relay-only;
OK sighash from signature positions; OK BIP-66 DER + 0x01; OK < h_T seal funding; B < anchor_height all non-linkage (row_coin exemption SPEC-02:209);
OK construction "W" runtime; OK D24 placeholder DER / mineability scope (RUNNERS:134); OK BranchKeySpec roles; OK 2<=n<=5 sorted;
OK either_of_2 2-of-2 branch a schema-permitted, 9b.6 CHAIN_SCRIPT_UNSUPPORTED (+vector D24-FIX-14);
B TRUC "MAY" vs SPEC-02:320 MUST v3 for zero-fee pre-signed tx_revoke; OK 240-sat P2A; (100,000-sat / 239-sat evidence files not in allowed read set);
OK names nVersion 0x7100; OK n<=5 vs 15-of-15; OK mainnet open OQ-006; OK MPC outside freeze.

## ADR-006 (19)
OK status; OK 0x15-0x1f critical_forward_only (registry); OK owner-authored SIGHASH_ALL -> ORIGIN_STATUS_INCOMPLETE; OK non-owner inert;
OK forward-only h_frame; OK refresh on B_1->B_2 promotion (SPEC-04:260); OK 0x06/unknown -> CHAIN_FRAME_INVALID (vectors); OK 0x20-0x2f advisory;
B critical_forward_only label vs vector "forward_only" vs RUNNERS:313 (corpus-internal, D24 RUNNERS edit);
OK blocks[block_hash]==confirmed_height; B tip-age formula lacks max(0,...) clamp (SPEC-02:183 D24); OK clock_watermark rebracket rules;
B "comparison-node LAG" vs OQ-010 reading-node LAG; OK observation bracket; OK decision_now; OK absent_txids needs txindex;
OK missing target -> ORIGIN_STATUS_INCOMPLETE (SPEC-04:209); OK unsupported_script history_truncated=false; OK no retroactive opcodes.

## ADR-007 (25)
OK status OQ-004 open post-1.0; OK 4-channel order; B Channel 1 includes IPFS (SPEC-03:162 / SPEC-02:258 ordering);
OK SHA-256 pin + signatures; OK manifest/set-head pins; OK single SSOT; OK 7 allowed (registry);
C "closed 7-scheme syntax allowlist ...; unrecognized non-forbidden ... pass" vs D24 wss:// LocatorUri rule + vector d24-locator-wss-ssrf-private;
OK sftp opt-in; OK seallink logical; C "12 explicitly forbidden schemes" vs 16 (D24-FIX-13) + vectors;
OK credentials/# ban; OK blossom syntax; OK magnet tracker-free; OK well_known_max_redirects 0;
B SSRF described as blocked-CIDR list; D24 adds require_ipv6_global_unicast_cidr 2000::/3 (+vector [4000::1]);
OK 2001:db8/3fff/2001:30 in registry; OK raster MIME; OK <=10 MiB; OK SHA-256 before decode; OK EXIF strip; OK SVG forbidden;
OK Step 9b.2 WIRE_STRING; OK domain binding non-normative; B Reconsideration "via SLIP" vs SPEC-00:122 Registry Update.

## ADR-008 (9)
OK status; OK formula; OK independent CSPRNG salt per field; OK raw body formula; OK five fields (schemas);
B "across all v1.0 private claims" vs SPEC-07:57 unsalted SHA256 PII field digests; OK linkability; OK ZK as Optional Module SLIP; OK anchors.

## ADR-009 (16)
OK status; OK 39 wire types; B no trailing bytes (WIRE_JSON) vs D24 vector neg-trailing-depth-17-wire-size (precedence);
OK depth<=16 WIRE_SIZE; OK max_bytes WIRE_SIZE; OK null WIRE_VALUE; OK duplicates by code point (D24 surrogate sentinel);
OK <U+0020 except LF at allowlisted paths; OK DEL; OK C1; OK surrogates; OK nonchars; OK floats/exp/neg/leading zero WIRE_NUMBER;
OK >2^53-1 as Uint64Str; OK WIRE_NOT_CANONICAL; OK CBOR exception depth<=16, no numeric dup.

## ADR-010 (17)
OK status; OK id; OK digest H_tag; OK content_addr; OK closed schemas aP:false / uP:false on allOf; OK extensions WIRE_MEMBER;
OK chainview closed; OK name-value aP:true (SL-IDEN-002); OK span 1024..4194304; OK 1024 withdrawal (unsigned); OK 8192 member-entry;
OK 16384 end/log-rev/log-reinst; OK 65536 contract/manifest; OK 131072 four ward envelopes; OK 1 MiB invocation/log-fraud/ticket;
OK 4 MiB tier2 at parse entry (SPEC-01 Step 1); OK /2 or module for new fields.
