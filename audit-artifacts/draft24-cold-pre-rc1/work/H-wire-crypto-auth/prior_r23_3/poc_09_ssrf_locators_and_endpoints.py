#!/usr/bin/env python3
"""PoC F-09 (H1-10 + H1-11 + NEW-S1-01): SSRF / URI-validation bypasses across
TransportBindingSubject.endpoint, Card.transports[].address, wss:// in LocatorUri,
localhost.localdomain/.localdomain across ALL validators, unallocated/RFC 9780 IPv6,
dangerous future schemes, fake ipfs:// CIDv1, plus Class II NameValue.nostr.relays,
magnet: case/x.pe.0, and NIP-19 >90-char BIP-173 cap.

Zero external network calls. Resolves REPO_ROOT dynamically.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path("/home/agent/seallink-spec-d24-cold-7a6ae2d2")
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def make_chain(nv_obj: dict, reg_tx: str, owner_pol: dict) -> sv.ChainView:
    bh = lambda h: h32(f"poc09-bh-{h}")
    rec = sv.make_name_history(
        "id/alice",
        {"txid": reg_tx, "vout": 0},
        owner_pol,
        nv_obj,
        first_height=80,
        update_height=100,
    )
    for u in rec["updates"]:
        u["block_hash"] = bh(u["confirmed_height"])
    return sv.ChainView(
        {
            "network": "main",
            "genesis": GEN,
            "tip_height": 100,
            "tip_hash": bh(100),
            "tip_header_time": 1500,
            "tip_first_sight": 1500,
            "now": 1500,
            "clock_watermark": 1000,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "best_header_height": 100,
            "comparison_peers": [{"id": "p1", "height": 100, "hash_at_tip": bh(100), "healthy": True}],
            "blocks": {bh(h): h for h in range(70, 101)},
            "names": {"id/alice": rec},
        }
    )


def make_card(
    *,
    links: list[dict] | None = None,
    relays: list[str] | None = None,
    transports: list[dict] | None = None,
    avatar_locators: list[str] | None = None,
) -> dict:
    card: dict = {
        "contact": "a@example.com",
        "display": "Alice",
        "kind": "person",
        "name": "id/alice",
        "network": "main",
        "relays": relays if relays is not None else [],
        "replaces": 0,
        "role": "user",
        "seq": 1,
        "transports": transports if transports is not None else [],
        "type": "seallink-card/1",
    }
    if links is not None:
        card["links"] = links
    if avatar_locators is not None:
        card["avatar"] = {
            "bytes": 100,
            "locators": avatar_locators,
            "mime": "image/png",
            "sha256": h32("poc09-av"),
        }
    return card


def main() -> None:
    v = sv.Tier1Verifier(require_observation_bracket=False)
    sk1 = sl.deterministic_privkey("poc09-sk1")
    pk1 = sl.xonly_pubkey(sk1)
    sk2 = sl.deterministic_privkey("poc09-sk2")
    cpk2 = sl.compressed_pubkey(sk2)
    owner_pol = {"kind": "key", "pk": cpk2}

    # =========================================================================
    # 1. H1-10: TransportBindingSubject.endpoint -> full verify_statement ADMIT
    # =========================================================================
    reg_tb = h32("poc09-reg-tb")
    ch_tb = make_chain({"link": {"grant": pk1}}, reg_tb, owner_pol)
    ssrf_endpoints = [
        "http://169.254.169.254/latest/meta-data/",
        "https://user:pass@127.0.0.1/",
        "javascript:alert(1)",
    ]
    for ep in ssrf_endpoints:
        st = sl.sign_envelope(
            {
                "genesis": GEN,
                "issuer": {
                    "name": "id/alice",
                    "owner_policy": owner_pol,
                    "registration": {"txid": reg_tb, "vout": 0},
                },
                "network": "main",
                "not_after": 2000,
                "not_before": 1000,
                "seq": 1,
                "statement_kind": "transport-binding",
                "subject": {
                    "endpoint": ep,
                    "key_alg": "sha256-spki",
                    "key_hex": h32("spki"),
                    "transport": "https-tls-spki",
                },
                "type": "seallink-statement/1",
            },
            [sk1],
        )
        res = v.verify_statement(st, ch_tb)
        assert (res.verdict, res.refusal_code) == ("ADMIT", None), (
            f"Expected TransportBindingSubject.endpoint={ep!r} to ADMIT, got {(res.verdict, res.refusal_code)}"
        )

    # Negative control 1: manifest service.endpoint refuses the exact same SSRF URLs
    for ep in ssrf_endpoints:
        man = {
            "network": "main",
            "owner": "id/svc",
            "seq": 1,
            "service": {"actions": [], "endpoint": ep, "receipt_key": pk1, "service_type": "sso"},
            "type": "seallink-manifest/1",
        }
        ok_m, _ = v.verify_wire_bytes(sl.jcs_encode(man))
        assert not ok_m, f"Negative control: manifest service.endpoint must reject {ep!r}"

    # =========================================================================
    # 2. H1-10: Card.transports[].address accepts SSRF/XSS endpoints
    # =========================================================================
    for addr, expected_link_err in [
        ("http://169.254.169.254/latest/meta-data/", "WIRE_STRING"),
        ("https://user:pass@127.0.0.1/", "WIRE_MEMBER"),
        ("javascript:alert(1)", "WIRE_STRING"),
    ]:
        card_t = make_card(transports=[{"address": addr, "transport": "https"}])
        assert v.verify_wire_bytes(sl.jcs_encode(card_t))[0] is True, (
            f"Expected Card.transports[].address={addr!r} to pass wire verification"
        )
        # Negative control 2: same SSRF/XSS URL in Card.links[] is refused
        card_l = make_card(links=[{"label": "neg", "url": addr}])
        assert v.verify_wire_bytes(sl.jcs_encode(card_l)) == (False, expected_link_err)

    # =========================================================================
    # 3. NEW-S1-01: wss://127.0.0.1/ & wss://169.254.169.254/ bypass validate_locator_uri
    #    in Card.avatar.locators[] & Statement(profile-section).locators[]
    # =========================================================================
    wss_ssrf = ["wss://127.0.0.1/blob", "wss://169.254.169.254/latest/meta-data/"]
    for u in wss_ssrf:
        assert sl.validate_locator_uri(u) is True, f"Expected NEW-S1-01 bypass for {u!r}"

    card_av = make_card(avatar_locators=wss_ssrf)
    assert v.verify_wire_bytes(sl.jcs_encode(card_av))[0] is True

    st_prof = sl.sign_envelope(
        {
            "body_sha256": h32("prof-body"),
            "genesis": GEN,
            "issuer": {
                "name": "id/alice",
                "owner_policy": owner_pol,
                "registration": {"txid": h32("r-prof"), "vout": 0},
            },
            "locators": wss_ssrf,
            "network": "main",
            "not_after": 2000,
            "not_before": 1000,
            "seq": 1,
            "statement_kind": "profile-section",
            "subject": {"section_kind": "org.example/bio", "visibility": "public"},
            "type": "seallink-statement/1",
        },
        [sk1],
    )
    assert v.verify_wire_bytes(sl.jcs_encode(st_prof))[0] is True

    # Negative controls 3: ws://127.0.0.1/ in avatar.locators[], wss://127.0.0.1/ in Card.relays[],
    # and https://127.0.0.1/ in profile-section.locators[] are all rejected with WIRE_STRING
    assert sl.validate_locator_uri("ws://127.0.0.1/blob") is False
    assert v.verify_wire_bytes(sl.jcs_encode(make_card(avatar_locators=["ws://127.0.0.1/blob"]))) == (
        False,
        "WIRE_STRING",
    )
    assert v.verify_wire_bytes(sl.jcs_encode(make_card(relays=["wss://127.0.0.1/"]))) == (
        False,
        "WIRE_STRING",
    )
    st_prof_neg = sl.sign_envelope(
        {**st_prof["payload"], "locators": ["https://127.0.0.1/meta"]}, [sk1]
    )
    assert v.verify_wire_bytes(sl.jcs_encode(st_prof_neg)) == (False, "WIRE_STRING")

    # =========================================================================
    # 4. H1-11: localhost.localdomain / .localdomain bypasses ALL URI validators
    # =========================================================================
    assert sl.is_public_locator_host("localhost.localdomain") is True
    assert sl.is_public_locator_host("foo.localdomain") is True

    # 4a. Manifest service.endpoint
    for ep in ("https://localhost.localdomain/", "https://foo.localdomain/"):
        man_ld = {
            "network": "main",
            "owner": "id/svc",
            "seq": 1,
            "service": {"actions": [], "endpoint": ep, "receipt_key": pk1, "service_type": "sso"},
            "type": "seallink-manifest/1",
        }
        assert v.verify_wire_bytes(sl.jcs_encode(man_ld))[0] is True

    # 4b. Card links[] and relays[]
    card_ld = make_card(
        links=[{"label": "ld", "url": "https://localhost.localdomain/"}],
        relays=["wss://localhost.localdomain/", "wss://sub.localdomain/"],
    )
    assert v.verify_wire_bytes(sl.jcs_encode(card_ld))[0] is True

    # 4c. NameValue.nostr.relays (resolve_name!)
    ch_nv_ld = make_chain(
        {"nostr": {"names": {"_": pk1}, "relays": {pk1: ["wss://localhost.localdomain/"]}}},
        h32("poc09-reg-nv-ld"),
        owner_pol,
    )
    rec_ld, err_ld = v.resolve_name("id/alice", ch_nv_ld)
    assert rec_ld is not None and err_ld is None, (
        f"Expected NameValue.nostr.relays wss://localhost.localdomain/ bypass, got {(rec_ld, err_ld)}"
    )

    # 4d. NIP-19 TLV-1 relay hint
    nprof_ld = "nostr:" + sl.bech32_encode(
        "nprofile",
        b"\x00\x20"
        + b"\x11" * 32
        + b"\x01"
        + bytes([len("wss://localhost.localdomain")])
        + b"wss://localhost.localdomain",
    )
    assert sl.validate_locator_uri(nprof_ld) is True
    assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "np", "url": nprof_ld}])))[0] is True

    # 4e. blossom:// and sftp://
    blossom_ld = "blossom://localhost.localdomain/" + "a" * 64
    sftp_ld = "sftp://localhost.localdomain/etc/passwd"
    assert sl.validate_locator_uri(blossom_ld) is True
    assert sl.validate_locator_uri(sftp_ld) is True
    assert v.verify_wire_bytes(
        sl.jcs_encode(make_card(links=[{"label": "b", "url": blossom_ld}, {"label": "s", "url": sftp_ld}]))
    )[0] is True

    # Negative controls 4: localhost, sub.localhost, .internal, .local, .home.arpa, 127.0.0.1 are blocked
    for blocked_host in (
        "localhost",
        "sub.localhost",
        "127.0.0.1",
        "metadata.google.internal",
        "foo.local",
        "foo.home.arpa",
    ):
        assert sl.is_public_locator_host(blocked_host) is False, f"Negative control: {blocked_host!r} must be blocked"

    # =========================================================================
    # 5. H1-11: Unallocated / RFC 9780 IPv6 bypass ([100:0:0:1::1], [::1:7f00:1], [4000::1])
    # =========================================================================
    for v6 in ("https://[100:0:0:1::1]/", "https://[::1:7f00:1]/", "https://[4000::1]/"):
        assert sl.validate_https_uri(v6) is True
        assert sl.validate_locator_uri(v6) is True
        man_v6 = {
            "network": "main",
            "owner": "id/svc",
            "seq": 1,
            "service": {"actions": [], "endpoint": v6, "receipt_key": pk1, "service_type": "sso"},
            "type": "seallink-manifest/1",
        }
        assert v.verify_wire_bytes(sl.jcs_encode(man_v6))[0] is True
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "v6", "url": v6}])))[0] is True

    # Negative controls 5: standard private/loopback/discard/doc IPv6 ranges are blocked
    for blocked_v6 in (
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[fe80::1]/",
        "https://[fc00::1]/",
        "https://[100::1]/",
        "https://[2001:db8::1]/",
    ):
        assert sl.validate_https_uri(blocked_v6) is False
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "nv6", "url": blocked_v6}]))) == (
            False,
            "WIRE_STRING",
        )

    # =========================================================================
    # 6. H1-11: Dangerous "future schemes" pass Card.links[]
    # =========================================================================
    for future_u in (
        "ldaps://127.0.0.1/",
        "ssh://127.0.0.1/",
        "filesystem:https://evil.com/x",
        "view-source:https://127.0.0.1/",
    ):
        assert sl.validate_locator_uri(future_u) is True
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "fs", "url": future_u}])))[0] is True

    # Negative controls 6: explicitly forbidden schemes fail wire validation
    for forbid_u, exp_err in (
        ("javascript:alert(1)", "WIRE_STRING"),
        ("data:text/html,hi", "WIRE_STRING"),
        ("file:///etc/passwd", "WIRE_MEMBER"),
        ("http://example.com/", "WIRE_STRING"),
        ("ws://example.com/", "WIRE_STRING"),
        ("ftp://example.com/", "WIRE_STRING"),
        ("gopher://127.0.0.1/", "WIRE_STRING"),
    ):
        assert sl.validate_locator_uri(forbid_u) is False
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "fb", "url": forbid_u}]))) == (
            False,
            exp_err,
        )

    # =========================================================================
    # 7. H1-11: Fake ipfs:// CIDv1 (no real multibase/CIDv1 decoding)
    # =========================================================================
    for fake_ipfs in ("ipfs://b" + "2" * 50, "ipfs://f" + "00" * 32):
        assert sl.validate_locator_uri(fake_ipfs) is True
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "ip", "url": fake_ipfs}])))[0] is True

    # Negative controls 7: percent-encoded traversal and malformed short CID are blocked
    for bad_ipfs in ("ipfs://b" + "a" * 50 + "/%2e%2e/secret", "ipfs://short"):
        assert sl.validate_locator_uri(bad_ipfs) is False
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "bip", "url": bad_ipfs}]))) == (
            False,
            "WIRE_STRING",
        )

    # =========================================================================
    # 8. Class II defenses verified in Python (clean-room spec traps):
    #    NameValue.nostr.relays, magnet: case/x.pe.0, NIP-19 >90-char BIP-173 cap
    # =========================================================================
    # 8a. NameValue.nostr.relays (defended as NAME_VALUE_INVALID, omitted from SPEC-01:232)
    for bad_r in ("wss://127.0.0.1/", "wss://169.254.169.254/", "ws://relay.example.com/"):
        ch_nv = make_chain(
            {"nostr": {"names": {"_": pk1}, "relays": {pk1: [bad_r]}}},
            h32(f"poc09-reg-nv-{bad_r}"),
            owner_pol,
        )
        assert v.resolve_name("id/alice", ch_nv) == (None, "NAME_VALUE_INVALID")
    # Negative control 8a: valid public wss relay resolves cleanly
    ch_nv_ok = make_chain(
        {"nostr": {"names": {"_": pk1}, "relays": {pk1: ["wss://relay.example.com/"]}}},
        h32("poc09-reg-nv-ok"),
        owner_pol,
    )
    rec_ok, err_ok = v.resolve_name("id/alice", ch_nv_ok)
    assert rec_ok is not None and err_ok is None

    # 8b. magnet: case-insensitivity & x.pe.0 (defended in Python, omitted in SPEC-01:236)
    btmh = "urn:btmh:1220" + "aa" * 32
    for bad_mag in (
        f"magnet:?xt={btmh}&TR=http://127.0.0.1/",
        f"magnet:?xt={btmh}&WS=http://127.0.0.1/",
        f"magnet:?xt={btmh}&MT=http://127.0.0.1/",
        f"magnet:?xt={btmh}&X.PE=127.0.0.1:6881",
        f"magnet:?xt={btmh}&x.pe.0=127.0.0.1:6881",
        f"magnet:?xt={btmh}&tr",
        f"magnet:xt={btmh}",
    ):
        assert sl.validate_locator_uri(bad_mag) is False
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "m", "url": bad_mag}]))) == (
            False,
            "WIRE_STRING",
        )
    # Negative control 8b: valid magnet URI passes
    good_mag = f"magnet:?xt={btmh}&dn=test"
    assert sl.validate_locator_uri(good_mag) is True
    assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "m", "url": good_mag}])))[0] is True

    # 8c. NIP-19 >90-char BIP-173 cap (Python accepts 119-char nprofile1; strict BIP-173 decoders refuse >90)
    nprof_long = "nostr:" + sl.bech32_encode(
        "nprofile",
        b"\x00\x20"
        + b"\x11" * 32
        + b"\x01"
        + bytes([len("wss://relay.example.com/nostr")])
        + b"wss://relay.example.com/nostr",
    )
    bech32_part = nprof_long.removeprefix("nostr:")
    assert len(bech32_part) > 90, f"Expected Bech32 length > 90, got {len(bech32_part)}"
    assert sl.validate_locator_uri(nprof_long) is True
    assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "np", "url": nprof_long}])))[0] is True

    # Negative controls 8c: malformed NIP-19 payloads & TLV-1 loopback are rejected
    npub_valid = sl.bech32_encode("npub", b"\x11" * 32)
    npub_31b = sl.bech32_encode("npub", b"\x11" * 31)
    nprof_no_t0 = "nostr:" + sl.bech32_encode(
        "nprofile", b"\x01" + bytes([len("wss://relay.example.com")]) + b"wss://relay.example.com"
    )
    nprof_loopback = "nostr:" + sl.bech32_encode(
        "nprofile",
        b"\x00\x20" + b"\x11" * 32 + b"\x01" + bytes([len("wss://127.0.0.1")]) + b"wss://127.0.0.1",
    )
    d5 = list(sl._bech32_convertbits(b"\x11" * 32, 8, 5, pad=True))
    d5[-1] ^= 1
    hrp_exp = [ord(c) >> 5 for c in "npub"] + [0] + [ord(c) & 31 for c in "npub"]
    pm = sl._bech32_polymod(hrp_exp + d5 + [0] * 6) ^ 1
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    npub_badpad = "nostr:npub1" + "".join(sl._BECH32_CHARSET[x] for x in d5 + chk)

    for bad_nostr in (
        "nostr:" + npub_31b,
        "nostr:" + npub_valid.upper(),
        nprof_no_t0,
        nprof_loopback,
        npub_badpad,
    ):
        assert sl.validate_locator_uri(bad_nostr) is False
        assert v.verify_wire_bytes(sl.jcs_encode(make_card(links=[{"label": "bn", "url": bad_nostr}]))) == (
            False,
            "WIRE_STRING",
        )

    print("PASS: poc_09_ssrf_locators_and_endpoints")


if __name__ == "__main__":
    main()
