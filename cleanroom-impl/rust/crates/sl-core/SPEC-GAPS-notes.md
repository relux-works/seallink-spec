# sl-core: SPEC gap notes

Each entry: citation and short quote, the vectors that expose it, the reading this crate
implements (marked `// SPEC-GAP <id>` in code), and a minimal spec patch.

---

## CORE-G1: Order of checks inside Step 2 (WIRE_JSON vs depth WIRE_SIZE)

- **Citation:** SPEC-01 §7 Step 2: "reject UTF-8 BOM, invalid UTF-8, leading/trailing bytes …, non-object root, unclosed containers … as `WIRE_JSON`. Reject container-only nesting depth `> 16` (`WIRE_SIZE`) via iterative lexical scan before recursive decoding."
- **Vectors:** `jcs_negative/neg-depth-17`, `neg-depth-1000-iterative`, matrix `WIRE_SIZE`. None of them combines depth > 16 with a WIRE_JSON defect, so they pass under any order.
- **Ambiguity:** Step 2 yields two codes, and the text does not say which wins when one input has both defects, e.g. leading whitespace plus depth 17, a non-object root `[[[…]]]` with 17 levels, or trailing garbage after a deep object.
- **Interpretation (code `json.rs`):**
  1. BOM → `WIRE_JSON`.
  2. Invalid UTF-8 → `WIRE_JSON`.
  3. String-aware lexical depth scan of the whole input → `WIRE_SIZE`.
  4. Full RFC 8259 syntax parse: leading or trailing bytes, root, tokens, unclosed containers → `WIRE_JSON`.

  Reading: "before recursive decoding" places the depth scan ahead of every syntax check.
- **Patch:** in Step 2, add: "Checks run in this order: (a) BOM, (b) UTF-8 validity, (c) the lexical depth scan (`WIRE_SIZE`), (d) RFC 8259 syntax (`WIRE_JSON`)."

## CORE-G2: Lexical extent of a "malformed ASCII numeric token"

- **Citation:** SPEC-01 §7 Step 2: "Malformed ASCII numeric tokens — leading zeros (`01`, `-01`), explicit `+` (`+1`), leading/trailing dots (`.5`, `-.5`, `1.`), bare exponents (`1e`, `1e+`), and over-length ASCII integer digit strings (`> 16` digits …) — MUST map deterministically to `WIRE_NUMBER` rather than `WIRE_JSON`". It also names `-Infinity` and `0١` as `WIRE_JSON`.
- **Vectors:**
  - `neg-plus-prefix-number`, `neg-leading-dot-number`, `neg-neg-leading-dot-number`, `neg-trailing-dot-number`, `neg-incomplete-exp-number`, `neg-leading-zero-number`, `neg-huge-5000-digit-int` → `WIRE_NUMBER`;
  - `neg-arabic-digit-number`, `neg-infinity-constant`, security `d14-b03-jcs-reject-neginf` / `-arabic-indic-digit` → `WIRE_JSON`.
- **Ambiguity:** The text gives examples but no grammar. Tokens such as `--1`, `1e5e5`, `1-2`, a bare `-` or `+`, and `.` are left undefined. So is the boundary with `-Infinity`, which also starts with `-`.
- **Interpretation (`json.rs` `parse_number`):**
  - A numeric token is the maximal run of `[0-9+\-.eE]` that starts at one of `- + . 0-9`.
  - If the byte after the run is not whitespace, `,`, `}` or `]`, the input is `WIRE_JSON`. This covers `0١` and `-Infinity` (`-` followed by `I`).
  - Otherwise any token that is not a canonical `uint53` is recorded as `WIRE_NUMBER`, and the code is reported at Step 4c. Step 3 duplicates and Step 4b `null` therefore take precedence. Tokens with more than 16 digits are rejected without integer conversion.
- **Patch:** add the lexical rule to Step 2: "a numeric token is the maximal run of `[0-9+\-.eE]` beginning with `[-+.0-9]`; a token not followed by a JSON delimiter is `WIRE_JSON`; any other token not matching `0|[1-9][0-9]{0,15}` (or > 2^53-1) is `WIRE_NUMBER` at Step 4c."

## CORE-G3: How the LF allowlist is keyed, including the standalone `ClauseObject`

- **Citation:** SPEC-01 §1 `SL-WIRE-005`: "`U+000A` … permitted ONLY at the exact four schema paths …: `seallink-grant/1` (`payload.terms_text` / `terms_text`), `seallink-termination/1` (`payload.reason` / `reason`), `seallink-card/1` (`role`), and standalone `ClauseObject` (`text` ONLY …)". Step 4d: "applying the exact 4-path `x-seallink-allow-lf` allowlist (`SL-WIRE-005`, keyed by root `type` / `payload.type`)".
- **Vectors:** `jcs-multiline-lf-allowed` (root `terms_text` with root type grant), `jcs-typed-card-role-lf-allowed`, `neg-lf-in-untyped-terms-text`, `neg-lf-in-non-multiline`, `clause_commitment` (a ClauseObject with no LF).
- **Ambiguity:** A `ClauseObject` has no `type` member, so an allowlist keyed by root `type` / `payload.type` cannot recognise it from the bytes alone. The text also does not say whether `card` permits `payload.role`. Card is unsigned, so the schema would reject that path anyway.
- **Interpretation:**
  - `LfContext::Typed` is the default. It allows LF at:
    - root `terms_text` when root `type` is `seallink-grant/1`;
    - `payload.terms_text` when `payload.type` is `seallink-grant/1`;
    - the same two `reason` paths for `seallink-termination/1`;
    - root `role` when root `type` is `seallink-card/1`.
  - `LfContext::ClauseObject` must be selected by the caller, for example when verifying a disclosed clause. It allows LF only at root `text`.
  - LF in a member name is never allowed.
  - No schema embeds grant, termination, card or ClauseObject objects inside another type, so nested paths never qualify.
- **Patch:** in Step 4d, add: "A `ClauseObject` has no `type`; the `text` exception applies only when the verifier parses bytes in a ClauseObject disclosure context."

## CORE-G4: Raw (unescaped) control characters inside strings

- **Citation:** SPEC-01 `SL-WIRE-002`: "parsing as exactly one RFC 8259 JSON object" (`WIRE_JSON`). `SL-WIRE-005` / Step 4d: "Any forbidden string code point (`< U+0020` …) anywhere in keys or values … → `WIRE_STRING`."
- **Vectors:** `neg-del-char` (raw `0x7F` → `WIRE_STRING`), `neg-c1-control` (raw U+0085 → `WIRE_STRING`), `neg-null-precedes-control-string` (escaped `\t`). No vector has a raw byte below `0x20` inside a string.
- **Ambiguity:** RFC 8259 does not allow raw U+0000..U+001F inside strings, which makes them a syntax error (`WIRE_JSON`). Step 4d separately lists `< U+0020` as `WIRE_STRING`.
- **Interpretation:** a raw byte below `0x20` inside a string is `WIRE_JSON` at Step 2, because the input is not RFC 8259. Step 4d applies to escaped forms (`\t`, `\u0000`, `\r`, LF outside the allowlist) and to raw DEL, C1 and unpaired surrogates.
- **Patch:** in Step 4d, add: "(code points that RFC 8259 forbids unescaped are already `WIRE_JSON` at Step 2 when they appear raw)".

## CORE-G5: The `max_bytes` / `max_bytes_override` runner inputs replace the Step 1 ceiling

- **Citation:** RUNNERS.md §4.1 `wire_raw`: "Calls `verify_wire_bytes(bytes.fromhex(raw_hex), max_bytes_override=max_bytes)`". SPEC-01 Step 1 is a fixed 1 MiB ceiling, and Step 7 is the per-type `max_bytes`.
- **Vectors:** matrix case `WIRE_SIZE` (`{"a":"0123…"}` with `max_bytes: 16`).
- **Ambiguity:** The override could replace either Step 1 or Step 7. In the vector the input has no `type`, so with a Step 7 override it would refuse `WIRE_TYPE` at Step 6. Only a Step 1 override yields the expected `WIRE_SIZE`.
- **Interpretation:** `WireParseOptions::max_bytes` sets the Step 1 ceiling, with default `MAX_WIRE_BYTES`. A runner passes the override there.
- **Patch:** in RUNNERS.md §4.1, add: "`max_bytes` replaces the Step 1 pre-parse ceiling (`SL-WIRE-001`) for this call."

## CORE-G6: Step 1–5 equivalent for inputs supplied as JSON values

- **Citation:** RUNNERS.md §4.1 `raw_wire`: "If `object`: `_verify_object_wire(object, expected_type=...)`". The procedure is not defined; SPEC-01 §7 is defined over bytes.
- **Vectors:** `branch-wire-non-dict-object` (`[1,2,3]` → `WIRE_JSON`), plus the `object` cases that expect `WIRE_STRING` / `WIRE_MEMBER`.
- **Interpretation:** `check_value(v, LfContext)` performs these checks on the value:
  1. a non-object root → `WIRE_JSON`;
  2. depth over 16 → `WIRE_SIZE`;
  3. `null` → `WIRE_VALUE`;
  4. a non-`uint53` number → `WIRE_NUMBER`;
  5. a forbidden code point or a non-allowlisted LF → `WIRE_STRING`.

  Duplicates and the round-trip step cannot occur in a `Value`. `wire_bytes_of` then yields the JCS bytes for Steps 6 and later.
- **Patch:** in RUNNERS.md §4.1, define `_verify_object_wire(o)` as "`verify_wire_bytes(JCS(o))`, where a non-object `o` refuses `WIRE_JSON` and a `null`, a non-`uint53` number or a forbidden string refuses at the corresponding Step 4 code."

## CORE-G7: Duplicate member names that contain unpaired surrogates

- **Citation:** SPEC-01 `SL-WIRE-003`: "No JSON object … MAY contain duplicate member names (compared after escape decoding)". Step 3 (`WIRE_DUPLICATE`) runs before Step 4d (`WIRE_STRING`, unpaired surrogates).
- **Vectors:** none.
- **Ambiguity:** RFC 8259 leaves the decoding of `\ud800` undefined. Many libraries replace it with U+FFFD. Under that decoding `{"\ud800":1,"\udc00":2}` becomes a duplicate (`WIRE_DUPLICATE`). Under exact code-unit decoding it is not a duplicate, and the input refuses `WIRE_STRING` instead. Implementations would therefore disagree.
- **Interpretation:** names are compared as exact decoded code-unit sequences, with lone surrogates kept distinct and never replaced. `{"\ud800":1,"\udc00":2}` → `WIRE_STRING`. `{"\ud800":1,"\ud800":2}` → `WIRE_DUPLICATE`.
- **Patch:** in `SL-WIRE-003`, add: "Names are compared as sequences of UTF-16 code units after escape decoding; unpaired surrogates are not replaced."
