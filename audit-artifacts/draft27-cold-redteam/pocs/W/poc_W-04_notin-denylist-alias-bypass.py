#!/usr/bin/env python3
"""W-04 — `not_in` denylists on identifiers with several spellings are bypassable end-to-end.

Class I (spec permits + reference admits).

Spec: SPEC-01:21 ("No Unicode normalization ... string equality is exact code-point equality"), SPEC-01:179 (`not_in`
match = `v not in op`), registry/actions.json allowed_where_predicates offers `not_in` on mail/send.to and
mail/list|read.folder (PROFILE-mail-v1.md:76-80), schemas/profile-mail.schema.json SingleAddrSpec admits mixed-case
local parts and `+` sub-addresses; nothing canonicalises `to` / `folder` and only mail/read binds `folder` to
server metadata (PROFILE-mail-v1.md:86).
Code: tools/seallink_ref.py:3384-3389 (`not_in`: `arg not in val`), tools/seallink_verifier.py:20151 (Step 11e).

Attack: an agent holding `mail/send` with where.to = not_in(["ceo@example.com"]) mails "CEO@example.com" or
"ceo+x@example.com" (RFC 5321 §2.4: local-part case is in practice ignored; sub-addressing is standard), and an agent
holding `mail/list` with where.folder = not_in(["INBOX"]) lists "inbox" (RFC 3501 §5.1: INBOX is case-insensitive).
Negative controls: the exact denylisted spelling is refused; allowlists (`in`) fail closed on the same variants;
mail/read is protected by the server-observed folder binding.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("W-04")
MB = "mailbox:id/alice:work"
Q = [{"kind": "seallink/count", "max": "5", "resource": MB, "unit": "messages", "window": "term"}]
BODY = b"Subject: q3 numbers\r\n\r\nattached."


def send(where: dict, to: str, tag: str) -> tuple:
    args = {"body_sha256": sl.sha256(BODY).hex(), "size_bytes": str(len(BODY)), "subject": "q3 numbers", "to": to}
    c = U.depth1_inv([{"action": "mail/send", "quotas": Q, "target": MB, "where": where}], "mail/send", args,
                     raw_body=BODY, meta={}, nonce_tag=tag)
    return H.run(c)


def lst(where: dict, folder: str, tag: str) -> tuple:
    c = U.depth1_inv([{"action": "mail/list", "target": MB, "where": where}], "mail/list", {"folder": folder, "page": 0}, nonce_tag=tag)
    return H.run(c)


DENY_TO = {"to": {"not_in": ["ceo@example.com"]}}
R.check("NEG  mail/send to=ceo@example.com (exact denylisted spelling)", send(DENY_TO, "ceo@example.com", "w04-a"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
R.check("EXPL mail/send to=CEO@example.com (case alias, same mailbox)", send(DENY_TO, "CEO@example.com", "w04-b"), ("ADMIT", None))
R.check("EXPL mail/send to=ceo+x@example.com (sub-address alias)", send(DENY_TO, "ceo+x@example.com", "w04-c"), ("ADMIT", None))
R.check("CTRL allowlist in([bob@example.org]) refuses Bob@example.org (fail closed)",
        send({"to": {"in": ["bob@example.org"]}}, "Bob@example.org", "w04-d"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))

DENY_F = {"folder": {"not_in": ["INBOX"]}}
R.check("NEG  mail/list folder=INBOX", lst(DENY_F, "INBOX", "w04-e"), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))
R.check("EXPL mail/list folder=inbox (RFC 3501 case-insensitive INBOX)", lst(DENY_F, "inbox", "w04-f"), ("ADMIT", None))

# mail/read is bound to server-observed folder metadata (PROFILE-mail-v1.md:86): a canonical "INBOX" from the store refuses
c_rd = U.depth1_inv([{"action": "mail/read", "target": MB, "where": DENY_F}], "mail/read", {"folder": "inbox", "message_id": "m1"},
                    meta={"folder": "INBOX"}, nonce_tag="w04-g")
R.check("CTRL mail/read folder=inbox vs server meta INBOX (bound)", H.run(c_rd), ("REFUSE", "INVOKE_CONSTRAINT_FAILED"))

R.finish("CLASS I MEDIUM CONFIRMED")
