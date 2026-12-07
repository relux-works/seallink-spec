"""Additional ADR Decision contradictions (found by slice-G clean-room sub-reviews, re-verified here)."""
import json
def add(item, L, find, vec_case, jcase):
    A011 = "decisions/ADR-011-four-core-mti-algorithms-and-webauthn-module.md"
    A020 = "decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md"
    A025 = "decisions/ADR-025-script-derived-termination-and-ward-assent-anchoring.md"
    A032 = "decisions/ADR-032-four-proof-service-migration-and-receipt-key-parity.md"
    s01 = "spec/SPEC-01-wire-and-crypto.md"
    closed = "strictly matching an allowlisted native prefix (`android:apk-key-hash:<non-empty>` or `ios:bundle-id:<non-empty>`, empty by default; **every other scheme"
    c = jcase("vectors/wire-jcs-and-hashes.json", "native-origin-unknown-prefix-refuse")
    item("D6 allowed_origins: open class of native custom app schemes vs closed 2-prefix allowlist", A011,
         "with `allowed_origins` restricted exclusively to valid native custom app schemes such as `android:apk-key-hash:...` / `ios:bundle-id:...` and explicitly banning `https://`, `http://`, `file:`, `javascript:`, `data:`, `vbscript:`, and whitespace", [
        (f"{s01}:{find(s01, closed)} closed allowlist '{closed[:80]}...'", find(s01, closed) is not None),
        (f"draft.23 SPEC-01 used the open 'e.g.' list: {find(s01, '(e.g., `android:apk-key-hash:...` or `ios:bundle-id:...`, empty by default', '945e99c') is not None}", find(s01, "(e.g., `android:apk-key-hash:...` or `ios:bundle-id:...`, empty by default", "945e99c") is not None),
        (f"vector wire-jcs-and-hashes.json native-origin-unknown-prefix-refuse allowed_origins={c and c.get('allowed_origins')} expected_valid={c and c.get('expected_valid')}", bool(c) and c.get("expected_valid") is False and c.get("allowed_origins") == ["myapp:custom-origin"])])
    s04 = "spec/SPEC-04-origin-and-guardianship.md"
    exc = "reserving `contested_burned` strictly for confirmed on-chain UTXO/script structural defects (plus ineligible `0x0f retain_active` carry-over at `eff_h(R + 1)`"
    v, r = None, None
    for line in open("vectors/security-conformance.json", encoding="utf-8"):
        if '"id":"d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit"' in line:
            v = '"expect_slot_states":{"1":"contested_burned"}' in line; break
    item("D7 contested_burned 'reserved strictly for on-chain structural defects'", A020,
         "`contested_burned` is reserved strictly for on-chain UTXO/script structural defects", [
        (f"{s04}:{find(s04, exc)} '{exc[:120]}...'", find(s04, exc) is not None),
        (f"draft.23 SPEC-04 had no carry-over exception: {find(s04, exc, '945e99c') is None}", find(s04, exc, "945e99c") is None),
        (f"vector d23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit expects slot 1 contested_burned from a journal-only (evicted halt) closure: {v}", v is True)])
    s05 = "spec/SPEC-05-contracts-and-credentials.md"
    live = "signed EITHER under an autonomous party's live `link.grant` policy (matching `party.signing_policy` or — for a named party whose `link.grant` rotated — its live rotated `link.grant`"
    eb = "its live `effective_binding` `link.grant` policy per `SPEC-04 §6.1`"
    item("D8 termination party-branch signer = `signing_policy` (or guardian_approvals)", A025,
         "or under the authorizing party's `signing_policy` (or ward `guardian_approvals[]`) for party branches", [
        (f"{s05}:{find(s05, live)} '{live[:110]}...' + retired keys refused NAME_ROLE_CHANGED/WIRE_SIGNATURE", find(s05, live) is not None and "refusing retired keys via `NAME_ROLE_CHANGED`/`WIRE_SIGNATURE`" in L(s05)[find(s05, live) - 1]),
        (f"{s05}:{find(s05, eb)} emancipated adult signs via effective_binding link.grant (neither signing_policy nor guardian_approvals)", find(s05, eb) is not None),
        (f"draft.23 SPEC-05 said 'signed EITHER under an autonomous party's `signing_policy`': {find(s05, 'signed EITHER under an autonomous party' + chr(39) + 's `signing_policy`', '945e99c') is not None}", find(s05, "signed EITHER under an autonomous party's `signing_policy`", "945e99c") is not None)])
    s07 = "spec/SPEC-07-services-and-portability.md"
    six = "per-`(holder_name, holder_registration, service_type, label, source_name, source_registration)` monotonic `source_journal_pos`"
    item("D9 migration watermark 4-tuple vs 6-tuple", A032,
         "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos` anti-replay", [
        (f"{s07}:{find(s07, six)} '{six}'", find(s07, six) is not None),
        (f"spec/SPEC-06-grants-and-delegation.md:{find('spec/SPEC-06-grants-and-delegation.md', six)} same 6-tuple", find("spec/SPEC-06-grants-and-delegation.md", six) is not None),
        (f"draft.23 SPEC-07 used the 4-tuple: {find(s07, 'per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos`', '945e99c') is not None}", find(s07, "per-`(holder_name, service_type, label, source_name)` monotonic `source_journal_pos`", "945e99c") is not None)])
