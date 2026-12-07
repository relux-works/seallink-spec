"""D23-FIX-08 / prior L-10: FIDO2 `seallink-session-open/1` signer-capacity figures, recomputed from the schemas.

Published draft.23 text (SPEC-01:122, mirrored at SPEC-06:179):
  "for FIDO2, e.g. on a `~680` B payload, `<= 25-26` minimal signers [with short origins], `<= 23` standard Chrome
   `crossOrigin:false` signers, or `<= 17` Chrome signers with an extra member, depending on `payload` and
   `clientDataJSON` lengths"

Method (corpus only):
  * envelope = {"payload": SessionOpen.payload, "signatures": DeviceSignatureSet}, measured as canonical JCS bytes and
    validated against schemas/invocation.schema.json#/$defs/SessionOpen; cap = registry/object-types.json max_bytes.
  * DeviceSignatureEntry = {authenticator_data_hex (37 B = 74 hex, the exact minimum when ED=0, SPEC-01 §4.1 rule 2),
    client_data_hex (2 hex per clientDataJSON byte), pk (66 hex es256 / 64 hex eddsa), sig (Sig128)}.
  * clientDataJSON variants (all accepted by SPEC-01 §4.1 rule 3):
      bare    {"type","challenge","origin"}                 (crossOrigin optional)
      xo      bare + "crossOrigin":false                    (what browsers normally emit)
      chrome+ xo + Chrome's injected "other_keys_can_be_added_here" member
  * payload sizes: (i) the smallest schema-valid open payload; (ii) payloads padded via slot_binding to exactly 680 B.
The PoC prints the measured maxima and states whether the published figures hold for a ~680 B payload.
RESULT: CONFIRMED iff any published figure differs from the measured maximum at a 680 B payload.
"""
import base64, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import quote, finish, run, load_json, S1, S6
from slcrypto import jcs
import slschema

T = 'seallink-session-open/1'


def hx(tag, n):
    out, i = '', 0
    while len(out) < n:
        out += hashlib.sha256(f'{tag}/{i}'.encode()).hexdigest()
        i += 1
    return out[:n]


def payload(slot='s'):
    return {'type': T, 'network': 'main', 'genesis': hx('genesis', 64),
            'executor': {'name': 'e', 'key': hx('exec', 64)}, 'proof_path': [{'grant_id': hx('g', 64)}],
            'op': 'open', 'slot_binding': slot, 'quotas': [], 'nonce': hx('nonce', 64), 'iat': 0, 'exp': 1}


def payload_of_size(target):
    base = len(jcs(payload()))
    p = payload('s' * (1 + target - base))
    assert len(jcs(p)) == target, (len(jcs(p)), target)
    return p


CHAL = base64.urlsafe_b64encode(bytes(32)).decode().rstrip('=')
CHROME_EXTRA = ',"other_keys_can_be_added_here":"do not compare clientDataJSON against a template. See https://goo.gl/yabPex"'


def client_data(host, variant):
    s = '{"type":"webauthn.get","challenge":"' + CHAL + '","origin":"https://' + host + '"'
    if variant in ('xo', 'chrome+'):
        s += ',"crossOrigin":false'
    if variant == 'chrome+':
        s += CHROME_EXTRA
    return s + '}'


def sigset(n, alg, host, variant):
    pks = sorted(('02' + hx(f'pk{i}', 64)) if alg == 'fido2-es256' else hx(f'pk{i}', 64) for i in range(n))
    cd = client_data(host, variant).encode().hex()
    return {'policy': {'alg': alg, 'm': n, 'pks': pks, 'rp_id': host},
            'sigs': [{'authenticator_data_hex': hx(f'ad{i}', 74), 'client_data_hex': cd, 'pk': pk,
                      'sig': hx(f's{i}', 128)} for i, pk in enumerate(pks)]}


def main():
    cap = [t for t in load_json('registry/object-types.json')['types'] if t['type'] == T][0]['max_bytes']
    v = slschema.validator_for_type(T)
    print('Normative text:')
    quote(S1, 'on a typical `~680` B payload, `16384` B fits `<= 25–26` minimal signers with short origins, `<= 23` standard Chrome `crossOrigin:false` signers, or `<= 17` Chrome signers with an extra browser-specific comment/member')
    quote(S6, 'for FIDO2, e.g. on a `~680` B payload, `<= 25–26` minimal signers, `<= 23` standard Chrome `crossOrigin:false` signers, or `<= 17` Chrome signers with an extra member')
    pmin = len(jcs(payload()))
    print(f'cap = {cap} B; smallest schema-valid open payload = {pmin} B')
    scen = [('fido2-eddsa', 'a.b', 'bare', 'minimal (shortest legal rp_id/origin, no crossOrigin)'),
            ('fido2-es256', 'a.b', 'bare', 'minimal es256'),
            ('fido2-es256', 'example.com', 'xo', 'standard Chrome crossOrigin:false (11-char host)'),
            ('fido2-es256', 'login.example-bank.com', 'xo', 'standard Chrome crossOrigin:false (22-char host)'),
            ('fido2-es256', 'example.com', 'chrome+', 'Chrome + injected extra member (11-char host)')]
    res = {}
    for psize in (pmin, 680):
        p = payload_of_size(psize) if psize != pmin else payload()
        for alg, host, var, label in scen:
            best = 0
            for n in range(1, 33):
                env = {'payload': p, 'signatures': sigset(n, alg, host, var)}
                if len(jcs(env)) <= cap:
                    errs = list(v.iter_errors(env))
                    if errs:
                        print('schema error', alg, host, var, n, errs[0].message[:200]); sys.exit(2)
                    best = n
            one = sigset(1, alg, host, var)
            per = len(jcs({'payload': p, 'signatures': sigset(2, alg, host, var)})) - len(jcs({'payload': p, 'signatures': one}))
            res[(psize, label)] = best
            print(f'  payload {psize:4d} B | {label:55s} | clientDataJSON {len(client_data(host, var)):3d} B | +{per} B/signer | max signers {best}')
    published = {'minimal (shortest legal rp_id/origin, no crossOrigin)': (25, 26),
                 'standard Chrome crossOrigin:false (11-char host)': (23, 23),
                 'Chrome + injected extra member (11-char host)': (17, 17)}
    bad = []
    for label, (lo, hi) in published.items():
        got = res[(680, label)]
        ok = lo <= got <= hi
        print(f'  at 680 B: {label}: measured {got}, published <= {lo}{"-" + str(hi) if hi != lo else ""} -> {"holds" if ok else "DIFFERS"}')
        if not ok:
            bad.append(f'{label}: measured {got} vs published {lo}{"-" + str(hi) if hi != lo else ""}')
    finish(bool(bad), ('published FIDO2 session-open capacity figures differ at a 680 B payload: ' + '; '.join(bad)) if bad
           else 'published FIDO2 session-open capacity figures (25-26 minimal / 23 Chrome / 17 Chrome+extra at ~680 B payload) match the schema-measured maxima')


run(main)
