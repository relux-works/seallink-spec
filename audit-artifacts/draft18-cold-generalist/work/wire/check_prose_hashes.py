# Prose-only recomputation of SPEC-01 §1-§5 vector values (no seallink_ref import).
import json, hashlib, struct, base64, sys
sys.dont_write_bytecode = True
def sha(b): return hashlib.sha256(b).digest()
def H(tag, msg):
    t = sha(tag.encode('ascii')); return sha(t + t + msg)
def jcs(v):
    if isinstance(v, bool): return 'true' if v else 'false'
    if isinstance(v, int):
        assert 0 <= v <= 2**53-1; return str(v)
    if isinstance(v, str):
        return '"' + v.replace('\\','\\\\').replace('"','\\"').replace('\n','\\n') + '"'
    if isinstance(v, list): return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, dict):
        return '{' + ','.join(jcs(k)+':'+jcs(v[k]) for k in sorted(v, key=lambda s: s.encode('utf-16-be'))) + '}'
    raise TypeError(type(v))
# --- independent BIP-340 verify (from BIP-340 text) ---
p = 2**256 - 2**32 - 977; n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def padd(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1[0] == P2[0] and P1[1] != P2[1]: return None
    lam = (3*P1[0]*P1[0]*pow(2*P1[1], p-2, p)) % p if P1 == P2 else ((P2[1]-P1[1])*pow(P2[0]-P1[0], p-2, p)) % p
    x3 = (lam*lam - P1[0] - P2[0]) % p
    return (x3, (lam*(P1[0]-x3) - P1[1]) % p)
def pmul(P, k):
    R = None
    while k:
        if k & 1: R = padd(R, P)
        P = padd(P, P); k >>= 1
    return R
def lift_x(x):
    if x >= p: return None
    c = (pow(x,3,p)+7) % p; y = pow(c, (p+1)//4, p)
    if y*y % p != c: return None
    return (x, y if y % 2 == 0 else p-y)
def schnorr_verify(msg, pk, sig):
    P = lift_x(int.from_bytes(pk,'big')); r = int.from_bytes(sig[:32],'big'); s = int.from_bytes(sig[32:],'big')
    if P is None or r >= p or s >= n: return False
    e = int.from_bytes(H("BIP0340/challenge", sig[:32]+pk+msg),'big') % n
    R = padd(pmul(G, s), pmul(P, n-e))
    return R is not None and R[1] % 2 == 0 and R[0] == r

d = json.load(open('vectors/wire-jcs-and-hashes.json'))
res = []
for k in ('envelope_2of3_subset_ab', 'envelope_2of3_subset_ac'):
    v = d['three_hashes_and_signatureset'][k]
    obj = v['object']
    cj = jcs(obj)
    pb = jcs(obj['payload']).encode()
    oid = sha(pb).hex(); dig = H(obj['payload']['type'], pb); ca = sha(cj.encode()).hex()
    sigok = all(schnorr_verify(dig, bytes.fromhex(s['pk']), bytes.fromhex(s['sig'])) for s in obj['signatures']['sigs'])
    res.append((k, cj == v['canonical_jcs'], oid == v['object_id'], dig.hex() == v['signing_digest'], ca == v['content_addr'], sigok, len(obj['signatures']['sigs']) >= obj['signatures']['policy']['m']))
cc = d['clause_commitment']
res.append(('clause', jcs(cc['clause_obj']).encode().hex() == cc['clause_jcs_hex'], H("seallink-clause/1", bytes.fromhex(cc['salt_hex']) + jcs(cc['clause_obj']).encode()).hex() == cc['commitment_hex']))
jv = d['journal_commit_vectors']
c = H("seallink-journal-init/1", jcs({"genesis": jv['genesis'], "journal_id": jv['journal_id'], "network": jv['network']}).encode())
ok = c.hex() == jv['c0']
for st in jv['steps']:
    c = H("seallink-journal-step/1", c + jcs(st['entry']).encode()); ok &= c.hex() == st['c_after']
res.append(('journal', ok))
# SSHSIG preimage
sv = d['artifact_and_log_primitives']['sshsig_real_keygen']
dg = bytes.fromhex(sv['digest_hex'])
s = lambda b: struct.pack('>I', len(b)) + b
pre = b"SSHSIG" + s(b"seallink-v1") + s(b"") + s(b"sha512") + s(hashlib.sha512(dg).digest())
res.append(('sshsig_preimage', len(pre) == 103, pre.hex() == sv['preimage_hex']))
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(sv['pubkey_hex'])).verify(bytes.fromhex(sv['sig_hex']), pre)
    res.append(('sshsig_sig_openssl', True))
except Exception as e:
    res.append(('sshsig_sig_openssl', repr(e)))
# FIDO2 vectors (challenge = base64url_nopad(digest), signed msg = authData || SHA256(cdj))
for k in ('owner_command_fido2_es256', 'owner_command_fido2_eddsa', 'owner_command_ed25519', 'owner_command_p256_low_s', 'owner_command_ssh_ed25519'):
    v = d['device_signature_algorithms'][k]
    res.append((k, sorted(v.keys())))
for r in res: print(r)

from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import hashes
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
def p256v(pk, sig, e32):
    r, s_ = int.from_bytes(sig[:32],'big'), int.from_bytes(sig[32:],'big')
    if not (1 <= r < N256 and 1 <= s_ <= N256//2): return False
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk).verify(utils.encode_dss_signature(r, s_), e32, ec.ECDSA(utils.Prehashed(hashes.SHA256()))); return True
    except Exception: return False
def edv(pk, sig, m):
    try: Ed25519PublicKey.from_public_bytes(pk).verify(sig, m); return True
    except Exception: return False
for k in ('owner_command_fido2_es256', 'owner_command_fido2_eddsa', 'owner_command_ed25519', 'owner_command_p256_low_s', 'owner_command_ssh_ed25519'):
    v = d['device_signature_algorithms'][k]; obj = v['object']
    pb = jcs(obj['payload']).encode(); dig = H(obj['payload']['type'], pb)
    pol = obj['signatures']['policy']; alg = pol.get('alg', 'bip340')
    oks = []
    for e in obj['signatures']['sigs']:
        pk = bytes.fromhex(e['pk']); sg = bytes.fromhex(e['sig'])
        if alg == 'p256': oks.append(p256v(pk, sg, dig))
        elif alg == 'ed25519': oks.append(edv(pk, sg, dig))
        elif alg == 'ssh-ed25519':
            pre = b"SSHSIG" + s(b"seallink-v1") + s(b"") + s(b"sha512") + s(hashlib.sha512(dig).digest()); oks.append(edv(pk, sg, pre))
        else:
            ad = bytes.fromhex(e['authenticator_data_hex']); cd = bytes.fromhex(e['client_data_hex']); cdo = json.loads(cd)
            chal_ok = cdo['challenge'] == base64.urlsafe_b64encode(dig).rstrip(b'=').decode() and cdo['type'] == 'webauthn.get'
            rp_ok = ad[:32] == sha(pol['rp_id'].encode()) and (ad[32] & 1) == 1 and len(ad) == 37
            m = ad + sha(cd)
            sig_ok = p256v(pk, sg, sha(m)) if alg == 'fido2-es256' else edv(pk, sg, m)
            oks.append(chal_ok and rp_ok and sig_ok)
    print(k, alg, 'jcs', jcs(obj) == v['canonical_jcs'], 'oid', sha(pb).hex() == v['object_id'], 'dig', dig.hex() == v['signing_digest'], 'ca', sha(jcs(obj).encode()).hex() == v['content_addr'], 'sigs', oks)
