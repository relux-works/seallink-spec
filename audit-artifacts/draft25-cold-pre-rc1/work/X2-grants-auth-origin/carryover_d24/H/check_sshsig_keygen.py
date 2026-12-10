#!/usr/bin/env python3
"""Verified-clean: SPEC-01:64 ssh-ed25519 103-byte SSHSIG preimage interoperates with stock OpenSSH `ssh-keygen -Y sign -n seallink-v1`
over the raw 32-byte digest (fresh key in the scratchpad; offline)."""
import base64, os, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__import__('sys').argv[1] if len(__import__('sys').argv) > 1 else "/tmp/claude-1001/s/813929563205/scratchpad/X2/compat"); sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl
tmp = Path(tempfile.mkdtemp(dir="/tmp/claude-1001/s/511564478008/scratchpad/dl-H"))
key = tmp / "k"
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
digest = sl.sha256(b"slice-H sshsig interop")
(tmp / "d.bin").write_bytes(digest)
subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "seallink-v1", str(tmp / "d.bin")], check=True)
arm = (tmp / "d.bin.sig").read_text().splitlines()
blob = base64.b64decode("".join(l for l in arm if not l.startswith("-----")))
def rd(b, i):
    n = int.from_bytes(b[i:i + 4], "big"); return b[i + 4:i + 4 + n], i + 4 + n
assert blob[:6] == b"SSHSIG"; i = 10
pub, i = rd(blob, i); ns, i = rd(blob, i); _res, i = rd(blob, i); halg, i = rd(blob, i); sig, i = rd(blob, i)
_kt, j = rd(pub, 0); pk, _ = rd(pub, j)
_st, j = rd(sig, 0); raw, _ = rd(sig, j)
pre = sl.sshsig_preimage(digest)
ok = sl.ssh_ed25519_verify(digest, pk.hex(), raw.hex())
bad = sl.ssh_ed25519_verify(sl.sha256(b"other"), pk.hex(), raw.hex())
print(f"namespace={ns!r} hash={halg!r} preimage_len={len(pre)} reference_verify={ok} wrong_digest_verify={bad}")
print("CLEAN" if ok and not bad and len(pre) == 103 and ns == b"seallink-v1" and halg == b"sha512" else "MISMATCH")
