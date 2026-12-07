#!/usr/bin/env python3
"""PoC (slice H): SPEC-01 §7 Step 9b.2 SSRF / locator MUSTs with no discriminating vector (draft.23, incl. the new
D23-FIX-07e canonical <public-host> text).

The clean-room pipeline (hwire.py + locator.py) reproduces 187/188 raw_wire/wire_raw rows (the 188th is the separate
DeviceSignatureEntry.pk finding).  Each mutant below drops ONE Step-9b.2 rule and is re-run over all 188 rows; a rule is
undiscriminated iff no row changes.  For each undiscriminated rule a schema-valid seallink-statement/1 profile-section
(the d23-fix07e vector re-signed with an own BIP-340 key so Step 9b.4 passes) shows spec WIRE_STRING vs mutant PASS.
Also: registry/locator-schemes.json `public_dns_hostname_pattern` has no length bound although SPEC-01 Step 9b.2 says
'<= 253 chars'.
RESULT: CONFIRMED iff >= 1 rule is undiscriminated.  Run from the repo root with the venv python (-P -s)."""
import copy
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, jcs_bytes, h_tag, result, write_json, LOGDIR, read_text
import hwire as W
import locator as L
import hsign
import run_raw_wire_cases as R

with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    raw_cases = [c for c in json.load(f)["cases"] if c["runner"] == "raw_wire"]
mat = [c for c in json.load(open(rp("vectors/refusal-coverage-matrix.json"), encoding="utf-8"))["cases"] if c["runner"] == "wire_raw"]


def run_all():
    out = [R.run_case(c["inputs"], c["module"])[:2] for c in raw_cases]
    for c in mat:
        raw = bytes.fromhex(c["inputs"]["raw_hex"])
        out.append(("REFUSE", "WIRE_SIZE") if len(raw) > c["inputs"].get("max_bytes", 1 << 62) else W.run_wire(raw)[:2])
    return out


ORIG = (L.check, set(L.FORBIDDEN), L.public_host)


def mutate(kind):
    L.check, L.FORBIDDEN, L.public_host = ORIG[0], set(ORIG[1]), ORIG[2]
    if kind == "nonpublic-dns":
        W.LOC_SKIP = frozenset({"nonpublic-dns"})
    elif kind == "forbidden-subset":
        W.LOC_SKIP = frozenset()
        L.FORBIDDEN = {"http", "javascript"}  # only the two schemes that have a vector
    elif kind == "uppercase-host":
        W.LOC_SKIP = frozenset()

        def ph(auth, skip=frozenset()):
            return ORIG[2](auth.lower(), skip)
        L.public_host = ph
    elif kind == "dns-253":
        W.LOC_SKIP = frozenset({"dns-253"})
    elif kind == "hex-shorthand-ipv4":
        W.LOC_SKIP = frozenset()

        def ph(auth, skip=frozenset()):
            host = auth.split(":")[0]
            if re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){1,3}", host) and ("0x" in host or host.count(".") < 3) \
                    and not re.fullmatch(r"[0-9]+", host):
                return None  # mutant: only octal-leading-zero and pure-integer forms are rejected
            return ORIG[2](auth, skip)
        L.public_host = ph
    else:
        W.LOC_SKIP = frozenset()


mutate(None)
base = run_all()
exp = [("PASS" if c["expected_verdict"] == "ADMIT" else "REFUSE", c["expected_refusal"]) for c in raw_cases] + \
      [("REFUSE", c["expected_refusal"]) for c in mat]
agree = sum(1 for b, e in zip(base, exp) if (b[0], b[1] if b[0] == "REFUSE" else None) == e)
print(f"baseline clean-room pipeline: {agree}/{len(exp)} raw_wire/wire_raw rows reproduce the vectors")

# counterexample carrier: the d23-fix07e statement, re-signed with an own key
tmpl = next(c for c in raw_cases if c["id"] == "d23-fix07e-ssrf-locator-trailing-dot-refuse")["inputs"]["object"]
SK = 0x5EA1 * 0x10001
PKX = hsign.bip340_keypair(SK).hex()


def statement(uri):
    o = copy.deepcopy(tmpl)
    o["payload"]["locators"] = [uri]
    dg = h_tag(o["payload"]["type"], jcs_bytes(o["payload"]))
    o["signatures"] = {"policy": {"m": 1, "pks": [PKX]}, "sigs": [{"pk": PKX, "sig": hsign.bip340_sign(SK, dg).hex()}]}
    return jcs_bytes(o)


mutate(None)
control = W.run_wire(statement("https://cdn.example.org/artifact.bin"))[:2]
print(f"control statement with a public locator (re-signed): {control}")
long_host = ".".join(["a" * 63] * 4) + ".org"
PROBES = {
    "nonpublic-dns": ["https://metadata.internal/latest", "https://printer.local/x", "https://nas.lan/x", "https://git.corp/x",
                      "https://router.home.arpa/x", "https://admin.localhost/x"],
    "forbidden-subset": ["ftp://files.example.org/x", "ws://relay.example.org/x", "data:text/html,x", "file://host.example.org/etc/passwd",
                         "blob:https://example.org/u", "vbscript:msgbox", "gopher://example.org/x", "ldap://example.org/x",
                         "dict://example.org/x", "smb://example.org/x"],
    "uppercase-host": ["https://CDN.Example.org/x"],
    "dns-253": [f"https://{long_host}/x"],
    "hex-shorthand-ipv4": ["https://0x7f.0.0.1/x", "https://127.1/x"],
}
rows, undiscriminated = [], []
for kind, probes in PROBES.items():
    mutate(kind)
    mut = run_all()
    flips = [(c["id"] if i < len(raw_cases) else mat[i - len(raw_cases)]["code"]) for i, (a, b) in enumerate(zip(base, mut)) if a != b]
    ce = []
    for u in probes:
        mutate(None)
        s = W.run_wire(statement(u))[:2]
        mutate(kind)
        m = W.run_wire(statement(u))[:2]
        ce.append((u, s, m))
    mutate(None)
    rows.append({"rule": kind, "vectors_flipped": flips, "counterexamples": ce})
    diverge = sum(1 for _, s, m in ce if s != m)
    if not flips:
        undiscriminated.append(kind)
    print(f"{'NO VECTOR ' if not flips else 'covered   '} {kind}: mutant changes {len(flips)} of {len(base)} rows; "
          f"{diverge}/{len(ce)} probes diverge, e.g. {ce[0][0]!r}: spec {ce[0][1]} vs mutant {ce[0][2]}")
pat = L.SSRF["public_dns_hostname_pattern"]
reg_len = bool(re.match(pat, long_host))
print(f"registry public_dns_hostname_pattern matches a {len(long_host)}-char host: {reg_len}; SPEC-01 Step 9b.2 '<= 253 chars': "
      f"{'<= 253' in read_text('spec/SPEC-01-wire-and-crypto.md')}")
write_json(os.path.join(LOGDIR, "poc_locator_ssrf_coverage.json"), {"rows": rows, "registry_pattern_unbounded": reg_len})
result(bool(undiscriminated) and control[0] == "PASS",
       f"{len(undiscriminated)} Step-9b.2 rule(s) with no discriminating vector: {undiscriminated}; registry pattern unbounded: {reg_len}")
