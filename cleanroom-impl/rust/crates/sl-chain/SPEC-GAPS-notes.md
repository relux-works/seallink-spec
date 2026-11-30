# sl-chain: SPEC gap notes

Each entry gives the citation with a short verbatim quote, the exposing vectors, the reading
`sl-chain` implements (marked `// SPEC-GAP <id>` in the code), and a minimal spec patch.

---

## CHAIN-G1: `opreturn_hex` vs `opreturns[]` in the ChainView

- **Citation:** SPEC-02 §2.2 `txs` row: "`ChainViewOpReturn` requires `value_sat: uint53`"; `conformance/schemas/chainview.schema.json` `ChainViewTx` / `ChainViewNameUpdate` carry both `opreturn_hex` (a bare script) and `opreturns[]` (`ChainViewOpReturn` objects).
- **Vectors:** `d10-f3-name-history-0x20-advisory-ignorable-admit` (`opreturn_hex` only), `d8-cov-duplicate-opreturn-outputs-refuse` (`opreturns[]` of bare hex strings), `d14-b12-0x14-opreturn-at-vout1-refuse` (both members, object without `value_sat`).
- **Ambiguity:** `opreturn_hex` has no value or `vout`; `opreturns[]` entries are sometimes strings; nothing says which member wins when both are present. `sl-ledger` fails closed on an unreported value (SL-LEDGER-G6), which would refuse every `opreturn_hex` frame.
- **Interpretation:** `opreturns[]` is authoritative when present (string entries = zero-value, unknown `vout`; object entries as given, a missing `value_sat` stays unreported and fails closed). Otherwise `opreturn_hex` is the transaction's single zero-value data-carrier output.
- **Patch:** chainview.schema.json: deprecate `opreturn_hex`, or define it as "the script of the single zero-value `OP_RETURN` output; MUST NOT be combined with `opreturns`".

## CHAIN-G2: Tip-age cutoff for risk classes other than 1 and 2

- **Citation:** SPEC-02 §4 item 3: "Class 1 (...): `tip_age <= 3600s` (60 min; default if unstated). Class 2 (...): `tip_age <= 5400s`". RUNNERS.md §2: "`risk_class` | `1` (`3600s` max tip age; Class 2 = `5400s`)".
- **Vectors:** none outside classes 1 / 2 (`bnd-chain-obs-rc*`).
- **Interpretation:** class 2 = 5400 s; every other value uses the Class 1 cutoff (fail-safe).
- **Patch:** SPEC-02 §4: "Any risk class other than 2 is evaluated as Class 1."

## CHAIN-G3: `evaluate_seal` reading-node precheck

- **Citation:** SPEC-02 §6.1 row 3: "... or node read inconclusive. | **`unavailable`** | ... | `SEAL_UNAVAILABLE`". RUNNERS.md §4.2 `seal`: "Calls `evaluate_seal(seal, chain, required_depth)`".
- **Vectors:** `d10-h2-evaluate-seal-node-unreachable-chain-unhealthy`, `d10-h2-evaluate-single-use-seal-node-unreachable-chain-unhealthy` (the latter with a `key` policy, so the node check precedes the `single_use_1_of_2` template check).
- **Interpretation:** both seal evaluators first require `node_reachable == true`, `in_ibd == false`, `txindex == true` (`CHAIN_UNHEALTHY`), before parsing the seal.
- **Patch:** SPEC-02 §6.1: "Seal evaluation first requires a healthy reading node (`node_reachable`, `!in_ibd`, `txindex`; `CHAIN_UNHEALTHY`)."

## CHAIN-G4: Name values longer than the 520-byte push grammar

- **Citation:** SPEC-02 §3.2 item 1: "multi-byte arguments MUST use minimal `0x02..0x4b`, `OP_PUSHDATA1` (...), or `OP_PUSHDATA2` (`0x4d` for 256..520B)"; SPEC-02 §2.1: "Namecoin consensus (`nc28.0` `MAX_VALUE_LENGTH`) allows `1023` bytes ... SealLink fixes **`520` bytes** as its protocol limit (`SPEC-03`)"; SPEC-03 §1: "at most `520` bytes".
- **Vectors:** `branch-name-value-over-520b` (528-byte value, expects `NAME_VALUE_INVALID`; `sl_ledger::parse_name_output` refuses `CHAIN_SCRIPT_UNSUPPORTED`).
- **Interpretation:** a value push of 521..1023 bytes encoded as a minimal `OP_PUSHDATA2`, in an otherwise exact grammar, is a name *value* defect: the script is re-parsed under the consensus limit and the value refused `NAME_VALUE_INVALID`.
- **Patch:** SPEC-02 §3.2: "A value push of `521..1023` bytes is consensus-valid; SealLink readers refuse it `NAME_VALUE_INVALID` (SPEC-03 §1), not `CHAIN_SCRIPT_UNSUPPORTED`."

## CHAIN-G5: Inline manifest mismatch vs a matching cached manifest

- **Citation:** SPEC-03 §4: "Bytes from ANY channel are accepted **if and only if** `SHA256(bytes)` equals the confirmed ledger/manifest pin and full JCS/schema validation passes (`MANIFEST_MISMATCH` otherwise)."
- **Vectors:** `branch-manifest-hash-mismatch-only`: the inline `manifests` map (keyed by name) holds a tampered manifest while `chain.manifests` holds the genuine one; expected `MANIFEST_MISMATCH`.
- **Ambiguity:** "any channel" suggests the genuine cached copy should be accepted.
- **Interpretation:** channel 0 (inline) is decisive: an inline manifest presented for the name (keyed by the pin hash or the name, or with `owner == name`) that does not hash to the pin refuses `MANIFEST_MISMATCH` without falling back. Other channels are consulted only when nothing was presented inline for the name.
- **Patch:** SPEC-03 §4: "A presented (inline) manifest whose hash differs from the pin MUST refuse `MANIFEST_MISMATCH`; verifiers MUST NOT substitute bytes from another channel."

## CHAIN-G6: Empty name values

- **Citation:** SPEC-03 §1: "carries a compact Restricted JCS JSON object (...) of **at most `520` bytes**".
- **Vectors:** `d13-h1b-repeated-0x13-after-b2-pre-offer-rotation-admit`, `d13-mk-emancipation-self-renewal-at-exact-majority-block-time-admit` (historical `OP_NAME_UPDATE`s with an `OP_0` value; both expect `ADMIT_AUTONOMOUS`).
- **Interpretation:** an empty value (the Namecoin default) carries no SealLink members and reads as `{}`.
- **Patch:** SPEC-03 §1: "An empty name value is equivalent to `{}`."

## CHAIN-G7: Target vs historical update parse failures

- **Citation:** SPEC-02 §3.2 item 1: "Any name output violating these exact prefix and cleanup opcodes, or any unparseable/unfetched name operation encountered during history traversal, MUST refuse (`CHAIN_SCRIPT_UNSUPPORTED` or `NAME_HISTORY_UNAVAILABLE`)". SPEC-03 §1.2 `SL-IDEN-004`: "unparseable historical updates fail closed with `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_VALUE_INVALID`".
- **Vectors:** `branch-name-bad-hex-script`, `branch-name-non-str-script`, `branch-name-script-wrong-name`, `d7-resolve-name-target-update-unsupported-script-refuse` (target update -> `CHAIN_SCRIPT_UNSUPPORTED`); `d8-mk-resolve-name-corrupt-hist-script` (historical `updates[0]` -> `NAME_HISTORY_UNAVAILABLE`).
- **Interpretation:** a script / owner-policy defect in the *target* (latest walked) update refuses `CHAIN_SCRIPT_UNSUPPORTED` (pre-spend verification, §3.2 item 2); the same defect in an earlier update makes the history unavailable (`NAME_HISTORY_UNAVAILABLE`, as if the adapter had set `history_truncated`). Value defects refuse `NAME_VALUE_INVALID` / `WIRE_DUPLICATE` at any position.
- **Patch:** SPEC-02 §3.2: "The evaluated (latest) update refuses `CHAIN_SCRIPT_UNSUPPORTED`; an unparseable earlier update refuses `NAME_HISTORY_UNAVAILABLE`."

## CHAIN-G8: Writer verification across transfers

- **Citation:** SPEC-02 §3.3 item 1: "The spent previous name input's trailing `scriptPubKey` MUST equal `compile(owner_policy)`, and the spending witness MUST satisfy `owner_policy`"; item 2: "a subsequent clean `SIGHASH_ALL` self-update authored by the same `owner_policy` restores `writer_verified = true`".
- **Vectors:** `d7-b09-transfer-written-value-refuses-writer-unverified`, `d13-h10-clean-sighash-all-restores-writer-verified-admit`, `d13-h11-self-funded-firstupdate-admit`.
- **Ambiguity:** "`owner_policy`" is not tied to a specific step for transfers.
- **Interpretation:** update `i > 0` is *owner-authored* iff every `prev_input.sighash_bytes` is `0x01` and `prev_input.witness_policy` equals the previous step's `owner_policy`; `writer_verified` after a step is `true` only for a self-funded `FIRSTUPDATE` or an owner-authored self-update (unchanged `owner_policy`). A transfer leaves the new owner unverified until it self-updates; `SLNK` frames in non-authored updates are inert.
- **Patch:** SPEC-02 §3.3: "A value written in a transfer is authored by the outgoing owner; `writer_verified` for the incoming `owner_policy` requires its own clean self-update."

## CHAIN-G9: Conflicting `link.origin` values in one registration history

- **Citation:** SPEC-04 §2.1 item 3: "Two conflicting trusted origin certificates for one registration MUST refuse (`ORIGIN_UNVERIFIED`)." SPEC-04 §2.2 item 3 (registrar taint guard).
- **Vectors:** `d7-b12-multiple-distinct-origins-in-history-refuse` (`name_resolve` without any origin bundle).
- **Interpretation:** `resolve_name` collects the *effective* `link.origin` ids (values of owner-authored updates, a self-funded `FIRSTUPDATE`, and `registered_bindings`); two distinct ids refuse `ORIGIN_UNVERIFIED`.
- **Patch:** SPEC-04 §2.2: "A registration whose effective history carries two distinct `link.origin` ids refuses `ORIGIN_UNVERIFIED`."

## CHAIN-G10: Absent `link.<role>`

- **Citation:** SPEC-03 §1.2: "Rotating or removing `link.grant` closes active grants (`NAME_ROLE_CHANGED`)".
- **Vectors:** `branch-role-missing-entry` (`link.notary` never present -> `NAME_ROLE_CHANGED`).
- **Interpretation:** a role absent from the evaluated value refuses `NAME_ROLE_CHANGED` (never `NAME_VALUE_INVALID` or `WIRE_SIGNATURE`).
- **Patch:** SPEC-03 §1.2: "Resolving a role absent from the current value refuses `NAME_ROLE_CHANGED`."

## CHAIN-G11: Malformed owner-authored mempool updates

- **Citation:** SPEC-02 §2.2 `names` row: "any unparseable or unfetchable mempool spend MUST set `unparseable: true`, failing closed with retryable `NAME_HISTORY_UNAVAILABLE`"; §3.3 item 4: "A valid owner-authored (`SIGHASH_ALL`) mempool `OP_NAME_UPDATE` that changes or removes `link.grant` immediately accelerates revocation locally (`NAME_ROLE_CHANGED`)".
- **Vectors:** `d7-a05-mempool-role-change-refuse`, `d7-a05-mempool-bad-script-refuse`, `d7-a05-mempool-wrong-name-refuse` (`CHAIN_SCRIPT_UNSUPPORTED`), `d7-a05-mempool-bad-value-refuse` (`NAME_VALUE_INVALID`).
- **Interpretation:** for live `grant`-role resolution, `{unparseable: true}` refuses `NAME_HISTORY_UNAVAILABLE`; every other mempool update that spends the current name output and is owner-authored is parsed like a target update (`CHAIN_SCRIPT_UNSUPPORTED`, `NAME_VALUE_INVALID` / `WIRE_DUPLICATE`); a changed or removed `link.grant` refuses `NAME_ROLE_CHANGED` (closure `retired_before_height = tip + 1`). Non-authored or unrelated spends are ignored.
- **Patch:** SPEC-02 §3.3 item 4: add "A parseable owner-authored mempool update with an invalid script or value refuses `CHAIN_SCRIPT_UNSUPPORTED` / `NAME_VALUE_INVALID`."

## CHAIN-G12: Revocable seal depth shortfall and spend precedence

- **Citation:** SPEC-02 §6.1 row 3: "Creation tx unknown, unconfirmed, depth `< effective_depth`, (...) | **`unavailable`** | (...) | `SEAL_UNAVAILABLE` (or `CHAIN_DEPTH_INSUFFICIENT` / `CHAIN_SCRIPT_UNSUPPORTED`)"; row 2 (revoked) does not mention depth.
- **Vectors:** `branch-seal-depth-insufficient` (`required_depth = 999` -> `SEAL_UNAVAILABLE`), `bnd-seal-depth-exact-required-admit`.
- **Interpretation:** a depth shortfall of a revocable seal refuses `SEAL_UNAVAILABLE`; a witnessed spend (or `absent_from_utxo`) of a confirmed, script-matching creation output is `revoked` regardless of creation depth.
- **Patch:** SPEC-02 §6.1: replace "(or `CHAIN_DEPTH_INSUFFICIENT` / ...)" with "(`CHAIN_SCRIPT_UNSUPPORTED` on script mismatch)" and state "a spend is evaluated before creation depth".

## CHAIN-G13: Foreign `0x11` attribution with an optional `use_txid`

- **Citation:** SPEC-02 §6.2 row 3: "Spent via branch `0` (`grantee`) with a valid `0x11` frame whose `txid` or committed `content_addr` belongs to a *different* invocation". RUNNERS.md §4.2 `single_use_seal`: `use_txid` optional.
- **Vectors:** `branch-su-seal-wrong-use-txid-or-commit`.
- **Interpretation:** foreign (non-closing `SEAL_SPENT`) iff the presented `use_txid` differs from the observed spending txid, or the frame's commitment differs from `invocation_content_addr`; without `use_txid` only the commitment is compared. A grantee spend that is not strict DER `SIGHASH_ALL`, has no `0x11`, or an unattributable witness is `revoked` (closing).
- **Patch:** SPEC-02 §6.2: "Without a presented `use_txid` the observed spend is attributed by its `0x11` commitment alone."

## CHAIN-G14: `check_rebracket` clock members

- **Citation:** SPEC-02 §2.2: "`rebracket_tip` MUST enforce `now >= clock_watermark` and `header_time - now <= S` (`CHAIN_CLOCK_ERROR`)"; chainview.schema.json `rebracket_tip`: `{hash, height, now?, header_time?, first_sight?}`.
- **Vectors:** `branch-rebracket-tip-stale` (only `now`), `bnd-rebracket-rc1-tip-age-exact-3600-admit`, `d7-r1b-rebracket-missing-with-require-bracket-refuse`.
- **Interpretation:** a recheck without `rebracket_tip` refuses `CHAIN_OBSERVATION_VOID`; the recheck decision clock is `rebracket_tip.now` (default `now`, never earlier than `now`), with `header_time` / `first_sight` defaulting to `tip_header_time` / `tip_first_sight` for the clock and tip-age checks.
- **Patch:** chainview.schema.json: document the defaults of the optional `rebracket_tip` members.

## CHAIN-G15: `init_verifier` pin validation

- **Citation:** RUNNERS.md §4.2 `init_verifier`: "bare strings without `NamePin` structure -> `REFUSE / ORIGIN_UNVERIFIED`"; SPEC-04 §2.1 item 1: "`trusted_origin_issuer_pins: list[NamePin]`, never bare name strings alone".
- **Vectors:** `d10-l1-init-bad-origin-issuer-pin-refuse` (a `NamePin` with an extra member).
- **Interpretation:** every entry must validate against the closed `common.schema.json#/$defs/NamePin` and its `owner_policy` must compile as an `OwnerScriptPolicy`; anything else refuses `ORIGIN_UNVERIFIED`. An unregistered pinned network or a genesis not matching the profile refuses `CHAIN_MISMATCH`.
- **Patch:** RUNNERS.md §4.2: "every entry MUST validate as a closed `NamePin` (`ORIGIN_UNVERIFIED`)".
