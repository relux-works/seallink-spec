#!/usr/bin/env python3
"""Check (slice H, task 4): CONFORMANCE.md §4.1 OpenSSH attestation golden + schema/§4.1 field parity.

1. Extract the implementer-signers line, the signed payload JSON and the armored SSH signature from
   CONFORMANCE.md §4.1 (no hard-coded copies); write them to logs/attest_golden/.
2. SHA-256(payload || LF) must equal the published 4dda6b71...; the payload must be the Restricted-JCS
   (sorted compact) serialization of itself and carry exactly the 11 §4.1 template fields.
3. `ssh-keygen -Y verify -f signers -I example-go@test.invalid -n seallink-rc-attestation-v1 -s sig < payload`
   must succeed; with the LF stripped, a flipped byte, or the wrong namespace it must fail.
4. Decode the SSHSIG blob: magic, version 1, ssh-ed25519 key == signers key, namespace, hash sha512.
5. Field-level parity: every payload field is validated against the schema definition that carries it
   in conformance/schemas/independent-verification.schema.json (manifest-level or ImplementerAttestation).
Verified-clean check: RESULT: NOT-CONFIRMED (no defect) iff the published golden verifies and the 11 payload
fields map onto the closed schema; the two schema-strictness probes (language enum, distinct languages) are reported
informationally (see poc_iv_schema_drift.py).
"""
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import read_text, LOGDIR, jcs, validator, schema_docs, result

conf = read_text("CONFORMANCE.md")
sec = conf[conf.index("### 4.1 Clean-Room Implementer SSH Attestation Contract"):]
blocks = re.findall(r"```(\w*)\n(.*?)```", sec, re.S)
template = [b for lang, b in blocks if lang == "text" and '"canonical_ndjson_sha256":"<Hex64>"' in b][0].strip()
signers_line = [b for lang, b in blocks if lang == "text" and "ssh-ed25519 AAAA" in b][0].strip()
payload_line = [b for lang, b in blocks if lang == "json"][0].strip()
armored = [b for lang, b in blocks if lang == "text" and "BEGIN SSH SIGNATURE" in b][0]
armored = "\n".join(l.strip() for l in armored.strip().splitlines()) + "\n"
pub_sha = re.search(r"SHA-256 `([0-9a-f]{64})`", sec).group(1)
nfields = re.search(r"containing all \*\*(\d+)\*\* fields", sec).group(1)

d = os.path.join(LOGDIR, "attest_golden")
os.makedirs(d, exist_ok=True)
payload = payload_line.encode("utf-8") + b"\n"
paths = {k: os.path.join(d, k) for k in ("signers", "payload.json", "payload.sig", "payload_nolf.json", "payload_flip.json")}
open(paths["signers"], "w").write(signers_line + "\n")
open(paths["payload.json"], "wb").write(payload)
open(paths["payload.sig"], "w").write(armored)
open(paths["payload_nolf.json"], "wb").write(payload[:-1])
flip = bytearray(payload)
flip[payload.index(b"3050")] = ord("4")
open(paths["payload_flip.json"], "wb").write(bytes(flip))

checks = []


def chk(name, ok, detail=""):
    checks.append((name, bool(ok), detail))
    print(("OK   " if ok else "FAIL ") + name + (" :: " + detail if detail else ""))


got = hashlib.sha256(payload).hexdigest()
chk("sha256(payload||LF) == published", got == pub_sha, f"{got}")
obj = json.loads(payload_line)
chk("payload is Restricted-JCS of itself (sorted compact)", jcs(obj) == payload_line)
tmpl_fields = re.findall(r'"([a-z_0-9]+)":', template)
chk(f"§4.1 says {nfields} fields; template has {len(tmpl_fields)}; golden has {len(obj)}",
    int(nfields) == len(tmpl_fields) == len(obj) and sorted(obj) == sorted(tmpl_fields) == tmpl_fields,
    ",".join(tmpl_fields))


def verify(payload_path, ns="seallink-rc-attestation-v1", ident="example-go@test.invalid"):
    with open(payload_path, "rb") as f:
        p = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", paths["signers"], "-I", ident, "-n", ns,
                            "-s", paths["payload.sig"]], stdin=f, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


rc, out = verify(paths["payload.json"])
chk("ssh-keygen -Y verify golden", rc == 0, out)
rc, out = verify(paths["payload_nolf.json"])
chk("negative: payload without trailing LF fails", rc != 0, out[:80])
rc, out = verify(paths["payload_flip.json"])
chk("negative: flipped digit fails", rc != 0, out[:80])
rc, out = verify(paths["payload.json"], ns="seallink-v1")
chk("negative: wrong namespace fails", rc != 0, out[:80])
rc, out = verify(paths["payload.json"], ident="example-rust@test.invalid")
chk("negative: wrong principal fails", rc != 0, out[:80])

# SSHSIG blob decode (PROTOCOL.sshsig)
b64 = "".join(l for l in armored.splitlines() if l and not l.startswith("-----"))
blob = base64.b64decode(b64)


def rd_string(b, o):
    n = struct.unpack(">I", b[o:o + 4])[0]
    return b[o + 4:o + 4 + n], o + 4 + n


o = 6
magic = blob[:6]
ver = struct.unpack(">I", blob[o:o + 4])[0]
o += 4
pk_blob, o = rd_string(blob, o)
ns, o = rd_string(blob, o)
reserved, o = rd_string(blob, o)
halg, o = rd_string(blob, o)
sig_blob, o = rd_string(blob, o)
kt, ko = rd_string(pk_blob, 0)
kraw, _ = rd_string(pk_blob, ko)
signer_b64 = signers_line.split()[2]
chk("SSHSIG magic/version/key/namespace/hash", magic == b"SSHSIG" and ver == 1 and kt == b"ssh-ed25519" and
    base64.b64encode(pk_blob).decode() == signer_b64 and ns == b"seallink-rc-attestation-v1" and
    reserved == b"" and halg == b"sha512" and o == len(blob),
    f"ns={ns.decode()} hash={halg.decode()} key={kraw.hex()}")

# Field-level parity vs the closed schema
sd = schema_docs()["conformance/schemas/independent-verification.schema.json"]
man = sd["$defs"]["IndependentVerificationManifest"]
att = sd["$defs"]["ImplementerAttestation"]
man_fields = set(man["properties"])
att_fields = set(att["properties"])
placement = {}
for k in obj:
    if k in man_fields and k in att_fields:
        placement[k] = "BOTH"
    elif k in man_fields:
        placement[k] = "manifest"
    elif k in att_fields:
        placement[k] = "implementation"
    else:
        placement[k] = "MISSING"
chk("every signed payload field has a schema home", "MISSING" not in placement.values(), json.dumps(placement))
for k, where in placement.items():
    tgt = ("conformance/schemas/independent-verification.schema.json#/$defs/"
           + ("IndependentVerificationManifest" if where == "manifest" else "ImplementerAttestation")
           + "/properties/" + k)
    errs = list(validator(tgt).iter_errors(obj[k]))
    chk(f"golden field {k!r} valid under {where} schema def", not errs, "; ".join(e.message for e in errs)[:120])
extra_att = att_fields - set(obj)
chk("ImplementerAttestation non-payload fields are exactly {attestation_principal, attestation_sig}",
    extra_att == {"attestation_principal", "attestation_sig"}, str(sorted(extra_att)))
lang = att["properties"]["language"]
chk("schema `language` is an enum {go,rust} (§4.1 template says <go|rust>)",
    lang.get("enum") == ["go", "rust"] or lang.get("enum") == ["rust", "go"], json.dumps(lang))
impl = man["properties"]["implementations"]
chk("schema forces distinct languages / both go+rust present", "uniqueItems" in impl or "contains" in impl,
    json.dumps(impl))
with open(os.path.join(LOGDIR, "attest_golden", "checks.json"), "w") as f:
    json.dump(checks, f, indent=1)
core = [c for c in checks if not c[0].startswith("schema `language`") and not c[0].startswith("schema forces")]
result(not all(ok for _, ok, _ in core),
       "OpenSSH golden verifies (sha256 " + got[:12] + "..., 11 fields, negatives fail); schema language/"
       "uniqueness constraints: " + ",".join(str(ok) for n, ok, _ in checks if n.startswith("schema ")))
