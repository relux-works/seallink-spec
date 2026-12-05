"""E3-F12: verify_statement check order left open by SPEC-03 §3.1 / RUNNERS §3.3, with two constructed two-defect scenarios.
(a) D21-FIX-24 "zero pre-auth journal mutation": the only statement vector (multi-step d21-fix24-preauth-statement-zero-
    journal-writes-refuse) carries a cryptographically INVALID BIP-340 signature, so it is decided at wire Step 9b.4 and
    never reaches the 0x0b check. A wire-VALID statement signed by a stranger key for an issuer with a confirmed 0x0b(grant)
    break is decided by the unspecified order of the live-0x0b check (CRED_ISSUER_CLOSED + durable closure, SPEC-03 L102)
    versus role-branch authentication (WIRE_SIGNATURE, zero writes).
(b) is_foreign_service + own-host-only statement_kind (no device_proof) + genesis mismatch: RUNNERS §3.3 only places the
    foreign check "when device_proof present" (before CHAIN_MISMATCH); the own-host-kind foreign refusal has no position."""
import copy, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, quote, finish, run
import slcrypto as S


def main():
    cs = security_cases()
    print('Normative text:')
    quote('spec/SPEC-03-identity-and-custody.md', 102, 'enforcing BOTH live `0x0b` compromise breaks — persisting durable `CRED_ISSUER_CLOSED` role closure when `journal` is supplied!')
    quote('vectors/RUNNERS.md', 163, 'name + universal origin/ward gate + pre-auth `resolve_manifest(record_head=false)` (zero pre-auth journal mutation) -> verify exact branch')
    quote('spec/SPEC-03-identity-and-custody.md', 103, 'A foreign verifier MUST refuse **EVERY** device-signed `seallink-statement/1`')
    quote('vectors/RUNNERS.md', 163, 'Wire -> `is_foreign_service` when `device_proof` present (`DEVICE_UNAUTHORIZED`) -> `network`/`genesis` (`CHAIN_MISMATCH`)')
    # (a)
    m = cs['d21-fix24-preauth-statement-zero-journal-writes-refuse']
    st = m['inputs']['steps'][0]
    env = st['statement']
    valid = S.verify_signature_set(env)
    upd = st['chain']['names']['id/alice']['updates']
    has_0b = any('534c4e4b0b' in (u.get('opreturn_hex') or '') for u in upd)
    print(f'(a) vector step {st["label"]}: BIP-340 signature valid={valid} (=> refused at SPEC-01 §7 Step 9b.4); 0x0b frame in issuer history={has_0b}; want={st["want_verdict"]}/{st["want_refusal"]}')
    sk = 0x5ea11 * 7919
    forged = copy.deepcopy(env)
    pk = S.bip340_pubkey(sk)
    forged['signatures'] = {'policy': {'m': 1, 'pks': [pk]}, 'sigs': [{'pk': pk, 'sig': S.bip340_sign(sk, S.signing_digest(forged['payload']))}]}
    print(f'    constructed stranger-signed statement: wire signature valid={S.verify_signature_set(forged)}, signer {pk[:16]}.. != link.grant {env["signatures"]["policy"]["pks"][0][:16]}..')
    print('    reading A (0x0b evaluated with the name-history/origin stage, before branch auth): REFUSE CRED_ISSUER_CLOSED, closure persisted pre-auth')
    print('    reading B (branch authentication first, zero pre-auth mutation): REFUSE WIRE_SIGNATURE, 0 writes')
    # (b)
    f = cs['d17-mut-stmt-foreign-own-host-kind-refuse']
    fi = f['inputs']
    sc = copy.deepcopy(fi['statement'])
    sc['payload']['genesis'] = 'f' * 64
    sc['signatures'] = {'policy': {'m': 1, 'pks': [pk]}, 'sigs': [{'pk': pk, 'sig': S.bip340_sign(sk, S.signing_digest(sc['payload']))}]}
    print(f'(b) base vector d17-mut-stmt-foreign-own-host-kind-refuse: kind={fi["statement"]["payload"]["statement_kind"]} foreign={fi.get("is_foreign_service")} device_proof={"device_proof" in fi} -> {f["expected_refusal"]}')
    print(f'    constructed: same + genesis={sc["payload"]["genesis"][:8]}.. (wire signature valid={S.verify_signature_set(sc)})')
    print('    reading A (RUNNERS §3.3 literal: foreign check only when device_proof present; network/genesis next): REFUSE CHAIN_MISMATCH')
    print('    reading B (SPEC-03 L103 foreign refusal applied at the foreign stage for own-host kinds too): REFUSE DEVICE_UNAUTHORIZED')
    finish(valid is False and has_0b and S.verify_signature_set(forged) and S.verify_signature_set(sc),
           'existing D21-FIX-24 statement vector is wire-level only; two constructed wire-valid two-defect statements have two text-supported outcomes each')


run(main)
