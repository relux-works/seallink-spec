"""S1-H13 -- `not_in` deny-lists on mail identifiers are bypassed by equivalent spellings the protocol never canonicalizes.

Class:    II (design defect: the registry offers `not_in` on `mail/send.to` and `mail/list|read.folder`,
          the schemas admit case / sub-address variants, and SPEC-01 mandates exact code-point matching)
Severity: LOW (a grantee can reach a mailbox/folder/domain the issuer meant to exclude; eq/in/hash_eq
          allow-lists fail closed on these variants, so only `not_in` deny-lists and the raw-string DNS
          `suffix` are affected; mail/read folders are protected by the server-side `folder` equality
          check, mail/list and mail/send are not)

Claim
-----
* IMAP INBOX is case-insensitive (RFC 3501 §5.1: "The case-insensitive mailbox name INBOX is a
  special name"), yet `MailListArgs.folder` is a free string and `not_in(["INBOX"])` admits
  `inbox` / `Inbox`; nothing in PROFILE-mail §4.1 requires the provider to re-check `mail/list`
  folders against a canonical name (only `mail/read` has `arguments.folder == actual_message_meta.folder`).
* `SingleAddrSpec` allows upper-case local parts and `+` sub-addresses; `not_in(["ceo@corp.example"])`
  admits `CEO@corp.example` and `ceo+x@corp.example`, which virtually every provider delivers to the
  same mailbox.  (`sender_domain`, by contrast, is forced to `LowercaseDnsDomain`.)
* Related label-boundary pitfall: registry/constraints.json recommends `suffix` for "lowercase DNS
  domains", but `suffix("corp.example")` is a raw string suffix and also admits `evilcorp.example`
  (`sender_domain` on mail/list|read, `to` on mail/send).

Spec anchors
------------
* spec/SPEC-01-wire-and-crypto.md:21 ("No Unicode normalization is performed; string equality is exact
  code-point equality") and :179 (`not_in` semantics).
* registry/actions.json mail/send `allowed_where_predicates.to` includes `not_in`; mail/list `folder` includes `not_in`.
* schemas/profile-mail.schema.json `SingleAddrSpec` (local part `[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+`), `MailListArgs.folder`.
* profiles/PROFILE-mail-v1.md:76-86 (server-side folder check only for mail/read).

Code anchors
------------
* tools/seallink_verifier.py:20588-20591 (`_match_capability_where` -> `sl.match_predicate` for mail/list and mail/send).
* tools/seallink_ref.py:3390-3395 (`not_in`: exact `arg not in val`).

Proposed minimal fix
--------------------
Remove `not_in` from `allowed_where_predicates` for `to`/`folder` (allow-lists only) and define DNS
`suffix` on label boundaries (`x == s or x.endswith('.' + s)`), or define a
canonical form (lowercase local part per provider policy, strip `+tag`, case-fold `INBOX`) that the
executor MUST apply to the argument before matching and before execution, and add the mail/read-style
server-side canonical folder check to mail/list.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S1-H13"
SCHEMA = "schemas/profile-mail.schema.json#/$defs/"


def allowed(action: str, arg: str, op: str) -> bool:
    return op in sv.ACTION_PROFILES[action]["allowed_where_predicates"][arg]


def main() -> int:
    ok = True
    ok &= allowed("mail/send", "to", "not_in") and allowed("mail/list", "folder", "not_in")
    print(f"[info] registry allows not_in on mail/send.to: {allowed('mail/send', 'to', 'not_in')}, "
          f"on mail/list.folder: {allowed('mail/list', 'folder', 'not_in')}")
    deny_folder = {"not_in": ["INBOX"]}
    for folder, expect_admit in (("INBOX", False), ("inbox", True), ("Inbox", True)):
        args = {"folder": folder, "page": 0}
        schema_ok = sv.validate_against_schema(SCHEMA + "MailListArgs", args) is None
        admitted = sl.match_predicate(deny_folder, folder)
        tag = "[defect]" if expect_admit else "[control]"
        print(f"{tag} mail/list folder={folder!r}: MailListArgs schema valid={schema_ok}; where {deny_folder} admits={admitted}")
        ok &= schema_ok and admitted == expect_admit
    deny_to = {"not_in": ["ceo@corp.example"]}
    for to, expect_admit in (("ceo@corp.example", False), ("CEO@corp.example", True), ("ceo+x@corp.example", True)):
        args = {"to": to, "subject": "s", "body_sha256": "00" * 32, "size_bytes": "1"}
        schema_ok = sv.validate_against_schema(SCHEMA + "MailSendArgs", args) is None
        admitted = sl.match_predicate(deny_to, to)
        tag = "[defect]" if expect_admit else "[control]"
        print(f"{tag} mail/send to={to!r}: MailSendArgs schema valid={schema_ok}; where {deny_to} admits={admitted}")
        ok &= schema_ok and admitted == expect_admit
    # Allow-list predicates fail closed on the same variants (shows the issue is specific to deny-lists).
    allow = {"in": ["ceo@corp.example"]}
    fc = (sl.match_predicate(allow, "CEO@corp.example"), sl.match_predicate(allow, "ceo@corp.example"))
    print(f"[control] allow-list in(['ceo@corp.example']): 'CEO@...' -> {fc[0]}, exact -> {fc[1]}")
    ok &= fc == (False, True)
    # Label-boundary pitfall of the recommended DNS-domain `suffix` predicate.
    sfx = {"suffix": "corp.example"}
    lb = (sl.match_predicate(sfx, "evilcorp.example"), sl.match_predicate(sfx, "mail.corp.example"), sl.match_predicate(sfx, "corp.example.net"))
    print(f"[defect] sender_domain where {sfx}: 'evilcorp.example' -> {lb[0]} (sub-domain 'mail.corp.example' -> {lb[1]}; "
          f"[control] 'corp.example.net' -> {lb[2]})")
    ok &= lb == (True, True, False)
    # sender_domain is forced lowercase by schema, unlike `to` / `folder`.
    sd = sv.validate_against_schema(SCHEMA + "MailListArgs", {"folder": "x", "page": 0, "sender_domain": "Corp.example"})
    print(f"[control] sender_domain 'Corp.example' rejected by LowercaseDnsDomain: {sd}")
    ok &= sd == "WIRE_MEMBER"
    if ok:
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
