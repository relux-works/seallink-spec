#!/usr/bin/env python3
"""
SESS-06 (LOW) - Export blocklist refuses ordinary holder documents that SPEC-07 §2.1 says MUST NOT be refused.

Spec (SPEC-07 §2.1 class 3, SL-SERV-002) gives CLOSED lists:
  media types : application/x-pem-file, application/pkcs8, application/x-pkcs12, application/x-x509-key,
                application/vnd.seallink.secret
  prefixes    : .seallink/  seallink-secrets/  secrets/  keys/
  extensions  : .pem .key .p12 .pfx .jks .keystore .seed .mnemonic .env
and then: "Ordinary holder documents outside reserved prefixes and secret media types/extensions
(e.g., `notes/history-of-private-keys.md` with `text/markdown`) MUST NOT be falsely refused."

Code (tools/seallink_verifier.py, `_FORBIDDEN_EXPORT_MEDIA_TYPES`, `_FORBIDDEN_EXPORT_BASENAMES`,
`_is_forbidden_export_item`) additionally refuses
  * any file whose basename OR basename-stem equals private_key / private-key / execution_credential /
    bearer_token / dkim_key / tls_private_key / active_grant (whatever its directory, extension, media type),
  * 12 media-type strings that are not in the normative list (application/pkcs12, application/vnd.seallink.*,
    bare words such as "private_key", ...).
Result: one benign note named `notes/private-key.md` (text/markdown) makes the destination refuse the
WHOLE migration with SERVICE_MIGRATION_INVALID - the holder cannot move providers - and two
implementations following the spec text vs. the reference disagree on accept/refuse for the same input.

Exit 0 iff the false refusal reproduces.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as brm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

H = brm._h32
SPEC_MEDIA = {"application/x-pem-file", "application/pkcs8", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret"}
SPEC_PREFIXES = (".seallink/", "seallink-secrets/", "secrets/", "keys/")
SPEC_EXTS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env")


def spec_forbids(path: str, media_type: str) -> bool:
    """Literal SPEC-07 §2.1 rule (closed lists), using the same benign normalisation the reference applies."""
    mt = media_type.split(";", 1)[0].strip().lower()
    p = path.strip().lstrip("/").lower()
    return mt in SPEC_MEDIA or p.startswith(SPEC_PREFIXES) or p.endswith(SPEC_EXTS)


def stage(path: str, media_type: str) -> tuple[str, str | None]:
    fx = brm._base_invocation_fixture()
    K = fx["_keys"]
    d_pin = {"name": "id/mail-host-b", "owner_policy": {"kind": "key", "pk": brm._kp("poc-sess-06-dest-owner")["comp"]},
             "registration": {"txid": H("poc-sess-06-dest-reg"), "vout": 0}}
    mid = H("poc-sess-06-migration-id")
    inv = {"holder_name": "id/alice", "migration_id": mid, "service_type": "mail",
           "items": [{"media_type": media_type, "path": path, "sha256": H("poc-sess-06:" + path), "size_bytes": "2048"}]}
    jc = H("poc-sess-06-journal-commitment")
    m_p = {
        "dest_executor": d_pin, "genesis": brm.GENESIS_MAIN,
        "holder": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]},
        "inventory_sha256": sl.sha256(sl.jcs_encode(inv)).hex(), "issued_at": fx["chain"]["now"], "journal_commitment": jc, "journal_pos": 1,
        "migration_id": mid, "network": "main", "outstanding_exposure": [], "service_type": "mail",
        "source_executor": {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]},
        "type": "seallink-migration/1",
    }
    v = sv.Tier1Verifier(enabled_modules=["core", "service-migration"])
    r = v.verify_migration(
        sl.sign_envelope(m_p, [K["host_rcpt"]["sk"]]),
        {"inventory": inv, "source_journal_commitment": jc, "source_journal_pos": 1},
        sv.FencedJournal.from_dict({"journal_id": H("poc-sess-06-journal")}),
        sv.ChainView(copy.deepcopy(fx["chain"])),
        fx["bundle"]["manifests"],
        local_executor_pin=d_pin,
        mode="stage",
    )
    return r.verdict, r.refusal_code


def main() -> int:
    rows = [
        # (label, path, media_type)
        ("positive control (spec example)", "notes/history-of-private-keys.md", "text/markdown"),
        ("negative control (spec-forbidden)", "secrets/dkim.pem", "application/x-pem-file"),
        ("FALSE REFUSAL", "notes/private-key.md", "text/markdown"),
        ("FALSE REFUSAL", "notes/private_key.md", "text/markdown"),
        ("FALSE REFUSAL", "docs/bearer_token.pdf", "application/pdf"),
        ("FALSE REFUSAL", "mail/active_grant.eml", "message/rfc822"),
        ("FALSE REFUSAL", "notes/dkim_key.txt", "text/plain"),
        ("list divergence (media type)", "docs/archive.bin", "application/pkcs12"),
        ("list divergence (media type)", "docs/archive.bin", "application/vnd.seallink.active-grant"),
    ]
    results = {}
    for label, path, mt in rows:
        got = stage(path, mt)
        want = "REFUSE" if spec_forbids(path, mt) else "ADMIT"
        results[(path, mt)] = (got, want)
        flag = "OK " if got[0] == want else "MISMATCH"
        print(f"{flag:8} [{label:33}] {path!r:36} {mt!r:40} spec={want:6} verifier={got}")

    pos_ok = results[("notes/history-of-private-keys.md", "text/markdown")][0] == ("ADMIT", None)
    neg_ok = results[("secrets/dkim.pem", "application/x-pem-file")][0] == ("REFUSE", "SERVICE_MIGRATION_INVALID")
    if not (pos_ok and neg_ok):
        print("RESULT: controls did not behave as expected - inconclusive")
        return 2
    false_refusals = [k for k, (got, want) in results.items() if want == "ADMIT" and got[0] == "REFUSE"]
    if ("notes/private-key.md", "text/markdown") in false_refusals:
        print(f"RESULT: REPRODUCED - {len(false_refusals)} items the normative text does not forbid are refused "
              "(SPEC-07 §2.1: 'MUST NOT be falsely refused')")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())
