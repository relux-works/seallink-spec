#!/usr/bin/env python3
"""PoC: byte-exact SSHSIG preimage interop between SealLink prose/registry/code and stock OpenSSH ssh-keygen.

Checks (both directions):
  (1) ssh-keygen -Y sign -n seallink-v1 over the raw 32-byte signing_digest -> raw 64B Ed25519 sig
      verifies under seallink_ref.ssh_ed25519_verify AND through Tier1Verifier.verify_wire_bytes
      inside a seallink-owner-command/1 envelope (alg = ssh-ed25519).
  (2) A signature produced by seallink_ref.ssh_ed25519_sign, wrapped in an armored SSHSIG blob,
      verifies under `ssh-keygen -Y check-novalidate -n seallink-v1`.
  (3) The 103-byte preimage layout equals prose / registry text.
"""
import argparse, base64, json, os, struct, subprocess, sys, tempfile, hashlib

ap = argparse.ArgumentParser()
ap.add_argument('--repo', default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
args = ap.parse_args()
sys.path.insert(0, args.repo + '/tools')
import seallink_ref as sl, seallink_verifier as sv

def rd_string(b, off):
    n = struct.unpack('>I', b[off:off+4])[0]
    return b[off+4:off+4+n], off+4+n

def ssh_string(x):
    return struct.pack('>I', len(x)) + x

vec = json.load(open(os.path.join(args.repo, 'vectors/wire-jcs-and-hashes.json')))
payload = vec['device_signature_algorithms']['owner_command_ssh_ed25519']['object']['payload']
digest = sl.signing_digest(payload)
print('signing_digest =', digest.hex())
ok_all = True
with tempfile.TemporaryDirectory() as td:
    kp = os.path.join(td, 'k')
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', kp, '-C', 'poc'], check=True)
    dpath = os.path.join(td, 'digest.bin')
    open(dpath, 'wb').write(digest)
    subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', kp, '-n', 'seallink-v1', dpath], check=True, capture_output=True)
    armored = open(dpath + '.sig').read()
    blob = base64.b64decode(''.join(l for l in armored.splitlines() if not l.startswith('-----')))
    assert blob[:6] == b'SSHSIG'
    ver = struct.unpack('>I', blob[6:10])[0]
    off = 10
    pubblob, off = rd_string(blob, off)
    ns, off = rd_string(blob, off)
    reserved, off = rd_string(blob, off)
    halg, off = rd_string(blob, off)
    sigblob, off = rd_string(blob, off)
    kt, o2 = rd_string(pubblob, 0); pk, _ = rd_string(pubblob, o2)
    st, o3 = rd_string(sigblob, 0); sig, _ = rd_string(sigblob, o3)
    print('ssh-keygen blob: version=%d keytype=%s namespace=%r reserved=%r hash_alg=%r sigtype=%s' % (ver, kt.decode(), ns, reserved, halg, st.decode()))
    pk_hex, sig_hex = pk.hex(), sig.hex()
    pre = sl.sshsig_preimage(digest)
    print('reference preimage length =', len(pre))
    expected_pre = b'SSHSIG' + ssh_string(ns) + ssh_string(reserved) + ssh_string(halg) + ssh_string(hashlib.sha512(digest).digest())
    c1 = (pre == expected_pre and len(pre) == 103 and ns == b'seallink-v1' and reserved == b'' and halg == b'sha512')
    print('(3) preimage == SSHSIG||string(ns)||string(reserved)||string(hash_alg)||string(SHA512(digest)) from stock blob:', c1)
    c2 = sl.ssh_ed25519_verify(digest, pk_hex, sig_hex)
    print('(1a) sl.ssh_ed25519_verify(stock ssh-keygen sig) =', c2)
    env = {'payload': payload, 'signatures': {'policy': {'alg': 'ssh-ed25519', 'm': 1, 'pks': [pk_hex]}, 'sigs': [{'pk': pk_hex, 'sig': sig_hex}]}}
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    r = v.verify_wire_bytes(sl.jcs_encode(env))
    c3 = r[0] is True
    print('(1b) verify_wire_bytes(owner-command signed by stock ssh-keygen) =', r[0] if r[0] else r)
    # (2) reverse direction: reference signer -> ssh-keygen check-novalidate
    seed = sl.deterministic_ed25519_seed('poc-sshsig')
    rpk = bytes.fromhex(sl.ed25519_pubkey(seed))
    rsig = bytes.fromhex(sl.ssh_ed25519_sign(digest, seed))
    rpubblob = ssh_string(b'ssh-ed25519') + ssh_string(rpk)
    rsigblob = ssh_string(b'ssh-ed25519') + ssh_string(rsig)
    rblob = b'SSHSIG' + struct.pack('>I', 1) + ssh_string(rpubblob) + ssh_string(b'seallink-v1') + ssh_string(b'') + ssh_string(b'sha512') + ssh_string(rsigblob)
    b64 = base64.b64encode(rblob).decode()
    arm = '-----BEGIN SSH SIGNATURE-----\n' + '\n'.join(b64[i:i+70] for i in range(0, len(b64), 70)) + '\n-----END SSH SIGNATURE-----\n'
    spath = os.path.join(td, 'ref.sig'); open(spath, 'w').write(arm)
    p = subprocess.run(['ssh-keygen', '-Y', 'check-novalidate', '-n', 'seallink-v1', '-s', spath], stdin=open(dpath, 'rb'), capture_output=True, text=True)
    c4 = p.returncode == 0
    print('(2) ssh-keygen -Y check-novalidate(reference sig) rc=%d out=%r' % (p.returncode, (p.stdout + p.stderr).strip()))
    # Golden vector in wire-jcs-and-hashes.json
    g = vec['artifact_and_log_primitives']['sshsig_real_keygen'] if 'sshsig_real_keygen' in vec.get('artifact_and_log_primitives', {}) else None
    if g is None:
        for k, val in vec.items():
            if isinstance(val, dict) and 'sshsig_real_keygen' in val:
                g = val['sshsig_real_keygen']
    c5 = g is not None and sl.sshsig_preimage(bytes.fromhex(g['digest_hex'])).hex() == g['preimage_hex'] and sl.ssh_ed25519_verify(bytes.fromhex(g['digest_hex']), g['pubkey_hex'], g['sig_hex'])
    print('golden sshsig_real_keygen vector re-verifies:', c5)
    ok_all = c1 and c2 and c3 and c4 and c5
print('RESULT: NOT CONFIRMED (SSHSIG preimage is byte-exact and interoperable with stock OpenSSH in both directions)' if ok_all else 'RESULT: CONFIRMED SSHSIG interop mismatch')
