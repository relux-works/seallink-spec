#!/usr/bin/env python3
"""PoC (slice H): webauthn-fido2 MUSTs (SPEC-01 §4.1 rule 3, incl. the D23-FIX-07e expected_hosts text) that still
have NO discriminating vector in draft.23.

For each MUST a mutant of the clean-room classifier (sigcheck.py) drops exactly that rule.  The mutant is run over
EVERY FIDO2 vector context:
  * wire-jcs fido2_wire_checks (30 primitives, exact runner incl. the vector's expected_hosts);
  * wire-jcs negative_signaturesets / device_signature_algorithms FIDO2 envelopes + raw_wire FIDO2 security cases
    through the full SPEC-01 §7 pipeline (hwire.run_wire);
  * every FIDO2 signature entry of the 97 security cases carrying FIDO2 constructs (entry level, with the case's
    allowed_fido2_origins, explicit or SPEC-03 §5-derived expected_hosts, presence).
A MUST is "undiscriminated" iff the mutant's outcome equals the full classifier's outcome on every context.  For each
undiscriminated MUST a fresh, validly signed fido2-eddsa assertion (own key, hsign.py) shows the spec verdict and the
mutant verdict diverge.
RESULT: CONFIRMED iff >= 1 MUST is undiscriminated.  Run from the repo root with the venv python (-P -s)."""
import base64
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, jcs_bytes, h_tag, result, write_json, LOGDIR
import sigcheck as SC
import hwire as W
import hsign

MUTANTS = [
    ("expected_hosts default-port equivalence (':443' == omitted)  [D23-FIX-07e]", "eh-default-port"),
    ("expected_hosts exact scheme when the entry carries one          [D23-FIX-07e]", "expected-hosts-scheme"),
    ("web/dangerous schemes inside allowed_origins MUST be rejected", "origin-native-filter"),
    ("challenge is the EXACT 43-char unpadded base64url string", "challenge-exact-encoding"),
    ("origin: no fragment '#'", "origin-fragment"),
    ("origin: port 1..65535 without leading zero", "origin-port"),
    ("origin: strict lowercase (SPEC-01 names 'HTTPS://...')", "origin-case"),
    ("origin host == rp_id or *.rp_id (isolated from expected_hosts)", "origin-rp"),
]

# ------------------------------------------------------------------ all FIDO2 contexts
WJ = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
prims = []
for x in WJ["fido2_wire_checks"]:
    prims.append((x["id"], (x["alg"], x["pubkey_hex"], x["sig_hex"], bytes.fromhex(x["digest_hex"]),
                            {"authenticator_data_hex": x["authenticator_data_hex"], "client_data_hex": x["client_data_hex"]},
                            x["rp_id"]), {"expected_hosts": x.get("expected_hosts")},
                  ("ADMIT", None) if x["expected_valid"] else ("REFUSE", "WIRE_SIGNATURE")))
envs = []
for x in WJ["three_hashes_and_signatureset"]["negative_signaturesets"]:
    if x.get("module") == "webauthn-fido2":
        envs.append((x["id"], jcs_bytes(x["object"]), ("core", "webauthn-fido2")))
for k, e in WJ["device_signature_algorithms"].items():
    if k != "rule" and e.get("module") == "webauthn-fido2":
        envs.append((k, e["canonical_jcs"].encode(), ("core", "webauthn-fido2")))
with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    SCASES = json.load(f)["cases"]


def has_fido(x):
    if isinstance(x, dict):
        return any((k in ("alg", "auth_alg") and v in SC.FIDO_ALGS) or k in ("authenticator_data_hex", "client_data_hex")
                   or has_fido(v) for k, v in x.items())
    if isinstance(x, list):
        return any(has_fido(v) for v in x)
    return False


def find_key(n, key):
    out = []
    if isinstance(n, dict):
        for k, v in n.items():
            out += [v] if k == key else find_key(v, key)
    elif isinstance(n, list):
        for v in n:
            out += find_key(v, key)
    return out


entries = []
for c in SCASES:
    if not (c.get("module") == "webauthn-fido2" or has_fido(c.get("inputs"))):
        continue
    inp = c["inputs"]
    if c["runner"] == "raw_wire" and isinstance(inp.get("object"), dict):
        mods = tuple(inp.get("enabled_modules") or (["core"] if c["module"] == "core" else ["core", c["module"]]))
        envs.append((c["id"], jcs_bytes(inp["object"]), mods))
    allowed = tuple(o for l in find_key(inp, "allowed_fido2_origins") if isinstance(l, list) for o in l)
    ehs = [l for k in ("expected_hosts", "expected_origin_hosts") for l in find_key(inp, k) if isinstance(l, list)]
    erp = [v for v in find_key(inp, "expected_rp_id") if isinstance(v, str)]
    sids = [v for v in find_key(inp, "service_id") if isinstance(v, str)]
    stack = [inp]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            pl = n.get("payload")
            if isinstance(pl, dict) and isinstance(pl.get("type"), str) and isinstance(n.get("signatures"), dict):
                pol = n["signatures"].get("policy", {})
                if pol.get("alg") in SC.FIDO_ALGS:
                    try:
                        dg = h_tag(pl["type"], jcs_bytes(pl))
                    except Exception:
                        dg = None
                    for s in n["signatures"].get("sigs", []) if dg else []:
                        rpid = pol.get("rp_id")
                        eh = ehs[0] if ehs else None
                        if eh is None and c["runner"] in ("auth_challenge", "auth_upgrade") and sids:
                            m = re.fullmatch(r"(?:(https?)://)?([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?", sids[0])
                            if m and rpid and (m.group(2) == "localhost" or SC.HOST_RE.match(m.group(2))) \
                    and (m.group(2) == rpid or (rpid != "localhost" and m.group(2).endswith("." + rpid))):
                                eh = [sids[0]]
                        if eh is None and erp:
                            eh = [erp[0]]
                        entries.append((c["id"], (pol["alg"], s["pk"], s["sig"], dg, s, rpid),
                                        {"allowed_origins": allowed, "expected_hosts": eh},
                                        (c["expected_verdict"], c["expected_refusal"])))
            stack += list(n.values())
        elif isinstance(n, list):
            stack += n
del SCASES
print(f"FIDO2 contexts: {len(prims)} wire primitives, {len(envs)} full-pipeline envelopes, {len(entries)} security entries")


def outcome_all(skip):
    """Per context: the outcome the vector would observe.  Entry-level contexts only matter where the case outcome
    is decided by the FIDO2 entry: REFUSE/WIRE_SIGNATURE cases (entry invalid) and non-REFUSE cases (entry valid);
    entries of cases refused for another code (e.g. AUTH_CHALLENGE_INVALID before the signature) are not counted."""
    out = []
    for cid, a, kw, exp in prims + entries:
        v = SC.classify(*a, skip=skip, **kw)[0] == "valid"
        relevant = exp[0] != "REFUSE" or exp[1] == "WIRE_SIGNATURE"
        out.append(v if relevant else None)
    W.FIDO_SKIP = skip
    for cid, raw, mods in envs:
        out.append(W.run_wire(raw, enabled_modules=mods)[:2])
    W.FIDO_SKIP = frozenset()
    return out


base = outcome_all(frozenset())

# ------------------------------------------------------------------ fresh counterexamples (own fido2-eddsa key)
SEED = hashlib.sha256(b"slice-H counterexample key").digest()
PK, _ = hsign.ed25519_keypair(SEED)
DIGEST = hashlib.sha256(b"slice-H counterexample digest").digest()
CH = base64.urlsafe_b64encode(DIGEST).decode().rstrip("=")


def assertion(origin, rp_id="auth.example.org", challenge=CH):
    ad = hashlib.sha256(rp_id.encode()).digest() + b"\x05" + (1).to_bytes(4, "big")
    cdj = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}, separators=(",", ":")).encode()
    sig = hsign.ed25519_sign(SEED, ad + hashlib.sha256(cdj).digest())
    return ("fido2-eddsa", PK.hex(), sig.hex(), DIGEST, {"authenticator_data_hex": ad.hex(), "client_data_hex": cdj.hex()}, rp_id)


CE = {
    "eh-default-port": (assertion("https://auth.example.org:443"), {"expected_hosts": ["auth.example.org"]}),
    "expected-hosts-scheme": (assertion("https://auth.example.org"), {"expected_hosts": ["http://auth.example.org:443"]}),
    "origin-native-filter": (assertion("http://evil.example"), {"allowed_origins": ("http://evil.example",)}),
    "challenge-exact-encoding": (assertion("https://auth.example.org", challenge=CH + "="), {}),
    "origin-fragment": (assertion("https://auth.example.org#x"), {}),
    "origin-port": (assertion("https://auth.example.org:0443"), {}),
    "origin-case": (assertion("HTTPS://auth.example.org"), {}),
    "origin-rp": (assertion("https://evil.example"), {}),
}
rows, undiscriminated = [], []
for must, rule in MUTANTS:
    mut = outcome_all(frozenset({rule}))
    flips = sum(1 for x, y in zip(base, mut) if x != y)
    a, kw = CE[rule]
    spec = SC.classify(*a, **kw)
    m = SC.classify(*a, skip=frozenset({rule}), **kw)
    rows.append({"must": must, "rule": rule, "vectors_flipped": flips, "counterexample_spec": spec, "counterexample_mutant": m})
    if flips == 0:
        undiscriminated.append(rule)
    print(f"{'NO VECTOR ' if flips == 0 else 'covered   '} {must}: mutant changes {flips} vector outcome(s); "
          f"counterexample spec -> {spec[0]} ({spec[1]}), mutant -> {m[0]}")
rpids = sorted({a[5] for _, a, _, _ in prims + entries} | {v for cid, raw, mods in envs for v in re.findall(r'"rp_id":"([^"]*)"', raw.decode())})
odd = [r for r in rpids if r.endswith(".") or re.fullmatch(r"[0-9xa-f.]+", r or "")]
print(f"rp_id values used by FIDO2 vectors: {rpids}; trailing-dot / numeric (IPv4-like) rp_ids: {odd} "
      f"(D23-FIX-07e forms 'x.', '0177.0.0.1', '0x7f.0.0.1', '127.1', '2130706433' never appear as rp_id)")
write_json(os.path.join(LOGDIR, "poc_fido2_remaining_undiscriminated.json"), {"rows": rows, "rp_ids": rpids})
result(bool(undiscriminated), f"{len(undiscriminated)} webauthn-fido2 MUST(s) with no discriminating vector: {undiscriminated}")
