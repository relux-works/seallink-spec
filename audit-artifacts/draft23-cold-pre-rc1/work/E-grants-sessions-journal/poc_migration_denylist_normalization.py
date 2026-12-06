"""D23-FIX-07d: migration secret denylist (SPEC-07 §2.1) — new vectors + precision of the normalization rule.

draft.23 SPEC-07:30: "... exact five forbidden credential media types (...) stripping any RFC 2045 `;...` parameters and
  ASCII whitespace before lowercasing via `media_type.split(";", 1)[0].strip().lower()` ... ANY normalized directory segment
  in {".seallink", "seallink-secrets", "secrets", "keys"} (after normalizing `\\` to `/`, collapsing `.`/`..`, and
  iteratively stripping trailing dots and whitespace via `rstrip(". \\t").strip().lower()` on every path segment ...),
  a filename equal to `.env`, starting with `.env.`, equal to `wallet.dat`, `id_rsa`, `id_ed25519`, or `id_ecdsa`, or
  carrying a secret key-file extension (...) (`SERVICE_MIGRATION_INVALID`)"
Part 1 (verified-clean): the 5 d23-fix07d vectors isolate the rule (valid migration signature, inventory_sha256 and
  (migration_id, holder, service_type, label) bindings; the only defect is the denylisted item) and derive
  SERVICE_MIGRATION_INVALID from the text.
Part 2 (precision): the prose says "ASCII whitespace" / "lowercasing", the formula is Python `str.strip()` /
  `str.lower()` (Unicode whitespace and Unicode case mapping). For strings that are valid under SL-WIRE-005 and the
  MigrationInventory schema, an ASCII-semantics implementation and a formula-semantics implementation disagree.
  The corpus is scanned for any vector that pins a non-ASCII, uppercase or whitespace-padded variant.
RESULT: CONFIRMED iff Part 1 holds AND at least one SL-WIRE-005/schema-valid input gets different verdicts under the
  two readings with no vector pinning such a case.
"""
import hashlib, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S7, S1
from slcrypto import jcs, bip340_verify, signing_digest

FORBIDDEN_MT = {'application/x-pem-file', 'application/pkcs8', 'application/x-pkcs12', 'application/x-x509-key',
                'application/vnd.seallink.secret'}
RESERVED = {'.seallink', 'seallink-secrets', 'secrets', 'keys'}
NAMES = {'.env', 'wallet.dat', 'id_rsa', 'id_ed25519', 'id_ecdsa'}
EXT = ('.pem', '.key', '.p12', '.pfx', '.jks', '.keystore', '.seed', '.mnemonic', '.env')
ASCII_WS = ' \t\n\r\x0b\x0c'


def seg_norm(s, mode):
    while True:
        t = s.rstrip('. \t')
        t = t.strip() if mode == 'formula' else t.strip(ASCII_WS)
        if t == s:
            break
        s = t
    return s.lower() if mode == 'formula' else ''.join(ch.lower() if 'A' <= ch <= 'Z' else ch for ch in s)


def forbidden(path, media_type, mode):
    mt = media_type.split(';', 1)[0]
    mt = (mt.strip().lower() if mode == 'formula' else ''.join(ch.lower() if 'A' <= ch <= 'Z' else ch for ch in mt.strip(ASCII_WS)))
    if mt in FORBIDDEN_MT:
        return True
    segs = [seg_norm(x, mode) for x in path.replace('\\', '/').split('/')]
    if '..' in segs or any(x in RESERVED for x in segs[:-1]):
        return True
    fn = segs[-1]
    return fn in NAMES or fn.startswith('.env.') or fn.endswith(EXT)


def wire005_ok(s):
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7f or 0x80 <= o <= 0x9f or 0xfdd0 <= o <= 0xfdef or (o & 0xfffe) == 0xfffe or 0xd800 <= o <= 0xdfff:
            return False
    return True


def main():
    print('Normative text:')
    quote(S7, 'stripping any RFC 2045 `;...` parameters and ASCII whitespace before lowercasing via `media_type.split(";", 1)[0].strip().lower()`')
    quote(S7, 'iteratively stripping trailing dots and whitespace via `rstrip(". \\t").strip().lower()` on every path segment')
    quote(S7, 'equal to `wallet.dat`, `id_rsa`, `id_ed25519`, or `id_ecdsa`')
    quote(S1, 'Every string (including member names) MUST consist solely of Unicode scalar values `>= U+0020`')
    cs = security_cases()
    bad1 = []
    for cid in sorted(k for k in cs if k.startswith('d23-fix07d-')):
        c = cs[cid]; i = c['inputs']; mp = i['migration']['payload']; inv = i['export_bundle']['inventory']
        iso = hashlib.sha256(jcs(inv)).hexdigest() == mp['inventory_sha256'] and inv['migration_id'] == mp['migration_id'] and \
            inv['holder_name'] == mp['holder']['name'] and inv['service_type'] == mp['service_type'] and inv['label'] == mp['label'] and \
            all(bip340_verify(s['pk'], signing_digest(mp), s['sig']) for s in i['migration']['signatures']['sigs'])
        hits = [(it['path'], it['media_type']) for it in inv['items'] if forbidden(it['path'], it['media_type'], 'formula')]
        ok = iso and hits and c['expected_refusal'] == 'SERVICE_MIGRATION_INVALID'
        print(f'  {cid}: isolated={iso} denylisted={hits} -> vector {c["expected_verdict"]}/{c["expected_refusal"]} -> {"derivable" if ok else "NOT derivable"}')
        if not ok:
            bad1.append(cid)
    probes = [('mail/notes.txt', 'application/x-pem-file '),           # trailing NBSP (Unicode whitespace)
              ('mail/notes.txt', 'application/pKcs8'),                 # KELVIN SIGN lowercases to 'k' in Unicode
              ('mail/Keys/a.txt', 'text/plain'),                       # reserved segment via KELVIN SIGN
              ('mail/secrets　/a.txt', 'text/plain'),                   # trailing IDEOGRAPHIC SPACE
              ('mail/backup/id_rsa ', 'text/plain'),                   # trailing EM SPACE on a denylisted name
              ('mail/backup/ID_RSA', 'text/plain'),                         # ASCII uppercase (both readings agree)
              ('mail/notes.txt', 'Application/X-PEM-FILE ; x=1')]           # ASCII case + space before ';' (agree)
    diverge = []
    for p, mt in probes:
        a, f = forbidden(p, mt, 'ascii'), forbidden(p, mt, 'formula')
        valid = wire005_ok(p) and wire005_ok(mt) and len(mt) <= 128 and len(p) <= 512
        print(f'  probe path={p!r} media_type={mt!r}: SL-WIRE-005/schema-valid={valid}; ASCII-prose reading forbidden={a}; '
              f'Python-formula reading forbidden={f}{"   <-- DIVERGE" if a != f else ""}')
        if valid and a != f:
            diverge.append((p, mt))
    pinned = []
    for cid, c in cs.items():
        if c['runner'] != 'migration':
            continue
        eb = c['inputs'].get('export_bundle')
        inv = eb.get('inventory') if isinstance(eb, dict) else None
        for it in (inv or {}).get('items', []) if isinstance(inv, dict) else []:
            pth, mt = it.get('path', ''), it.get('media_type', '')
            differs = forbidden(pth, mt, 'ascii') != forbidden(pth, mt, 'formula')
            # a denylist decision that depends on case folding or whitespace stripping (raw form not already canonical)
            raw_hit = forbidden(pth.lower(), mt.split(';', 1)[0].lower(), 'ascii') and (pth != pth.lower() or mt.split(';', 1)[0] != mt.split(';', 1)[0].strip().lower())
            if differs or raw_hit:
                pinned.append((cid, pth, mt))
    print(f'  migration vectors whose denylist decision depends on case folding / whitespace stripping / non-ASCII handling: {pinned or "none"}')
    finish(not bad1 and bool(diverge) and not pinned,
           f'5/5 d23-fix07d vectors derive; but {len(diverge)} SL-WIRE-005-valid inputs get different verdicts under the prose '
           f'("ASCII whitespace") and the Python formula (`str.strip()`/`str.lower()`), and no vector pins any of them: {diverge}'
           if not bad1 and diverge else f'part1 failures={bad1} diverge={diverge}')


run(main)
