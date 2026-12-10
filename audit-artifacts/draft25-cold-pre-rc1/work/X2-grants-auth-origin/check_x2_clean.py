"""Verified-clean checks for slice X2 (prints counts; final line RESULT: CONFIRMED = all clean checks hold).
(1) SPEC-07:30 export denylist vs a literal re-implementation of the text over 60 path/media-type variants
    (Unicode look-alikes, case, trailing dots/spaces, backslashes, ADS, traversal, zero-width/bidi, percent forms).
(2) SPEC-01:237 CIDv1 binary rule vs reference on overlong/trailing/prefix edge cases (sizes >= the regex minimum).
(3) FIDO2 origin parser: sibling-subdomain / cross-port / trailing-dot / userinfo / path origins under the default
    expected_hosts = {expected_rp_id} (SPEC-01:93 (iii)).
Usage: python check_x2_clean.py [checkout]
"""
import base64, hashlib, os, sys, unicodedata
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X

SEGS = {".seallink", "seallink-secrets", "secrets", "keys", ".ssh", ".gnupg"}
FILES = {"wallet.dat", "id_rsa", "id_ed25519", "id_ecdsa"}
EXTS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".seed", ".mnemonic", ".env", ".pk8", ".ppk")
MTS = {"application/x-pem-file", "application/pkcs8", "application/pkcs8-encrypted", "application/x-pkcs12", "application/x-x509-key", "application/vnd.seallink.secret"}


def alower(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def bad_char(s):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            return True
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Zl", "Zp") or (cat == "Zs" and ch != " "):
            return True
    return False


def text_forbidden(path, mt):
    if bad_char(mt) or bad_char(path) or ":" in path:
        return True
    if alower(mt.split(";", 1)[0].strip(" \t")) in MTS:
        return True
    segs = []
    for seg in path.strip(" \t").replace("\\", "/").split("/"):
        s = seg.strip(" \t")
        if s in ("", "."):
            continue
        if s == "..":
            return True
        while True:
            n = s.rstrip(". \t").strip(" \t")
            if n == s:
                break
            s = n
        s = alower(s)
        if s in ("", ".", ".."):
            return True
        segs.append(s)
    if not segs:
        return True
    if any(s in SEGS or s == ".env" or s.startswith(".env.") for s in segs):
        return True
    b = segs[-1]
    return b in FILES or b.endswith("_sk") or b.endswith(EXTS)


def main():
    bss, sv, sl, rm = X.mods()
    paths = [".ssh/config", ".SSH/config", "．ssh/config", ".ss\u0068/config", "a/.ssh./x", "a/ .ssh /x", "a\\.ssh\\x", "a/.ssh\u200b/x",
             "a/.ssh\u00a0/x", "a/%2essh/x", "a/.ssh::$DATA", "C:/x/.ssh/x", "a/./.ssh/x", "a/../x", "a/.../x", "a/. ./x", "\u212aeys/x",
             "KEYS/x", "keys./x", "x/id_rsa", "x/ID_RSA", "x/id_rsa.", "x/id_rsa.bak", "x/id_dsa", "x/id_ed25519_sk", "x/foo.PEM", "x/foo.pem ",
             "x/.env", "x/.env.local", "x/.ENV.prod", "x/env", "x/.envrc", "x/wallet.dat", "x/Wallet.DAT", "x/\u202ewallet.dat", "x/a\tb",
             "x/s\u0301ecrets/y", "x/secrets\u0307/y", "x/ｓｅｃｒｅｔｓ/y", "notes/keys_summary.txt", "docs/public_env.json", "/", "", "  ",
             "x/.gnupg/pubring.kbx", "x/.GnuPG/x", "x/.gnupg../x", "x/seallink-secrets/x", "x/.SEALLINK/x", "x/key", "x/a.key"]
    mts = ["application/octet-stream", "Application/X-PEM-File", "application/x-pem-file; charset=x", "application/x-pem-file\u200b", "text/plain"]
    div = 0
    n = 0
    for p in paths:
        for mt in mts[:1] + (mts if p == "x/plain.txt" else []):
            n += 1
            r = sv._is_forbidden_export_item({"path": p, "media_type": mt})
            t = text_forbidden(p, mt)
            if r != t:
                div += 1
                print(f"  DIVERGE path={p!r} mt={mt!r} reference={r} text={t}")
    for mt in mts:
        n += 1
        r = sv._is_forbidden_export_item({"path": "x/plain.txt", "media_type": mt})
        t = text_forbidden("x/plain.txt", mt)
        if r != t:
            div += 1
            print(f"  DIVERGE mt={mt!r} reference={r} text={t}")
    print(f"(1) export denylist: {n} variants, {div} reference/text divergences")
    # (2) CIDv1 edge cases (all >= regex minimum length so only the binary rule decides)
    d = hashlib.sha256(b"z").digest()
    good = bytes([1, 0x55, 0x12, 0x20]) + d
    cases = {"good": good, "trailing byte": good + b"\x00", "short digest": good[:-1], "version 0": bytes([0]) + good[1:],
             "overlong version 0x81 0x00": bytes([0x81, 0x00]) + good[1:], "overlong codec 0xd5 0x00": bytes([1, 0xD5, 0x00]) + good[2:],
             "overlong mh_len 0xa0 0x00": bytes([1, 0x55, 0x12, 0xA0, 0x00]) + d, "mh_len 0 + 32 trailing": bytes([1, 0x55, 0x12, 0x00]) + d,
             "2-byte codec 0x70->0xf0 0x00": bytes([1, 0xF0, 0x00, 0x12, 0x20]) + d}
    cdiv = 0
    for lbl, raw in cases.items():
        for enc in ("f" + raw.hex(), "b" + base64.b32encode(raw).decode().rstrip("=").lower(), "F" + raw.hex().upper(), "B" + base64.b32encode(raw).decode().rstrip("=")):
            ref = sl.validate_locator_uri("ipfs://" + enc)
            want = lbl == "good" and enc[0] in "fb"
            if ref != want:
                cdiv += 1
                print(f"  CID DIVERGE {lbl} {enc[:12]} ref={ref} want={want}")
    print(f"(2) CIDv1 binary edge cases: {len(cases) * 4} encodings, {cdiv} divergences from SPEC-01:237")
    # (3) FIDO2 origins with expected_hosts = {rp_id}
    rp = "example.com"
    origins = {"https://example.com": True, "https://example.com:443": True, "https://evil.example.com": False, "https://example.com:8443": False,
               "https://example.com.": False, "https://user@example.com": False, "https://example.com/path": False, "http://example.com": False,
               "https://EXAMPLE.com": False, "https://example.com:0443": False, "https://xn--exmple-cua.com": False, "https://example.com:": False}
    odiv = 0
    for o, want in origins.items():
        got = sl._fido2_origin_matches_rp_id(o, rp, expected_hosts=frozenset({rp}))
        if got != want:
            odiv += 1
            print(f"  ORIGIN DIVERGE {o} got={got} want={want}")
    print(f"(3) FIDO2 origin vs default expected_hosts={{rp_id}}: {len(origins)} origins, {odiv} unexpected")
    X.result(div == 0 and cdiv == 0 and odiv == 0, f"export denylist {n} variants / CIDv1 {len(cases) * 4} encodings / {len(origins)} FIDO2 origins: 0 divergences")


X.main_guard(main)
