#!/usr/bin/env python3
"""Independent check of SPEC-01:64 ('Directly compatible with stock OpenSSH ssh-keygen -Y sign -n seallink-v1 over the
raw 32-byte digest'): verify artifact_and_log_primitives.sshsig_real_keygen with the local OpenSSH ssh-keygen -Y verify,
and confirm a wrong namespace is rejected.  Temp files go to a fresh directory under $TMPDIR (or the scratchpad)."""
import base64
import json
import os
import subprocess
import sys
import tempfile


def main():
    d = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    s = d["artifact_and_log_primitives"]["sshsig_real_keygen"]
    scratch = "/tmp/claude-1001/s/276296953222/scratchpad"
    tmp = tempfile.mkdtemp(prefix="a23-sshsig-", dir=scratch if os.path.isdir(scratch) else None)
    open(os.path.join(tmp, "sig"), "w").write(s["armored_sig"].strip() + "\n")
    open(os.path.join(tmp, "msg.bin"), "wb").write(bytes.fromhex(s["digest_hex"]))
    blob = (11).to_bytes(4, "big") + b"ssh-ed25519" + (32).to_bytes(4, "big") + bytes.fromhex(s["pubkey_hex"])
    open(os.path.join(tmp, "allowed"), "w").write('slice-a namespaces="seallink-v1" ssh-ed25519 %s\n' % base64.b64encode(blob).decode())
    ver = subprocess.run(["ssh", "-V"], capture_output=True, text=True)
    res = {}
    for ns in ("seallink-v1", "seallink-v2"):
        p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "allowed", "-I", "slice-a", "-n", ns, "-s", "sig"],
                           stdin=open(os.path.join(tmp, "msg.bin"), "rb"), capture_output=True, text=True, cwd=tmp)
        res[ns] = p.returncode
        print("ssh-keygen -Y verify -n %s -> exit %d %s" % (ns, p.returncode, (p.stdout + p.stderr).strip().splitlines()[-1:]))
    print((ver.stdout + ver.stderr).strip())
    ok = res["seallink-v1"] == 0 and res["seallink-v2"] != 0
    print("CHECK %s: stock OpenSSH verifies the SSHSIG golden over the raw 32-byte digest under namespace seallink-v1 and rejects seallink-v2"
          % ("PASS" if ok else "FAIL"))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
