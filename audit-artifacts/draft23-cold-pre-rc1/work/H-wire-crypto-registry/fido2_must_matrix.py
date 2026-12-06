#!/usr/bin/env python3
"""Task 2 (prior H-4): for every webauthn-fido2 MUST of SPEC-01 §4.1 / CONFORMANCE §1.1, find the vector(s) that
discriminate it.  Method: single-rule-removal mutants of the clean-room classifier (sigcheck.py):
  * a vector DISCRIMINATES rule R iff the full classifier reproduces the vector's expected outcome AND the mutant
    that drops ONLY rule R gives the opposite outcome (invalid->valid for refusal vectors; valid->invalid for
    positive-path rules such as the native allowlist or default-port equivalence);
  * contexts: (a) wire-jcs fido2_wire_checks primitives (exact runner); (b) wire-jcs negative_signaturesets /
    device_signature_algorithms FIDO2 envelopes and security-conformance raw_wire FIDO2 cases through the full
    SPEC-01 §7 pipeline (hwire.run_wire); (c) every FIDO2 signature entry of every security-conformance case
    (entry level, with the case's allowed_fido2_origins / explicit expected_hosts / presence), counted only when the
    case expects REFUSE with WIRE_SIGNATURE (refusal rules) or a non-REFUSE verdict (positive-path rules).
security-conformance.json is parsed once.  Output: table + logs/fido2_must_matrix.json."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, LOGDIR, write_json, jcs_bytes, h_tag
import sigcheck as SC
import hwire as W

MUSTS = [
    ("rp_id syntax: is_valid_rp_id (schema RpIdStr) incl. trailing-dot / non-canonical IPv4 (D23-FIX-07e)", ["rp_id"]),
    ("authenticatorData[0:32] == SHA256(rp_id) (rpIdHash)", ["rpIdHash"]),
    ("UP = 1 unconditionally", ["UP"]),
    ("UV = 1 when presence 'uv'", ["UV"]),
    ("AT = 0", ["AT"]),
    ("ED = 0 => exactly 37 B", ["ED0-len"]),
    ("ED = 1 => exactly one CBOR map, no trailing bytes", ["cbor-root-map", "cbor-trailing"]),
    ("CBOR depth <= 16 (arrays, maps AND tags)", ["cbor-depth"]),
    ("CBOR indefinite-length forbidden", ["cbor-indef"]),
    ("CBOR shortest-form arguments", ["cbor-shortest"]),
    ("CBOR canonical (shortest) floats", ["cbor-float"]),
    ("CBOR duplicate map keys (incl. int/float numeric duplicates)", ["cbor-dupkey"]),
    ("CBOR deterministic key order (RFC 8949 §4.2.1)", ["cbor-sort"]),
    ("CBOR preferred bignum serialization (§4.2.1 -> §3.4.3)", ["cbor-bignum"]),
    ("clientDataJSON: no BOM", ["ij-bom"]),
    ("clientDataJSON: depth <= 16", ["ij-depth"]),
    ("clientDataJSON: no duplicate member names", ["ij-dup"]),
    ("clientDataJSON: no NaN/Infinity/overflowed exponent", ["ij-nonfinite"]),
    ("clientDataJSON: integers within +-(2^53-1)", ["ij-unsafe-int"]),
    ("clientDataJSON: no unpaired surrogates", ["ij-surrogate"]),
    ("clientDataJSON: no Unicode noncharacters", ["ij-nonchar"]),
    ("clientDataJSON: object root", ["ij-root"]),
    ("type == 'webauthn.get'", ["type"]),
    ("challenge == base64url_nopad(digest) (challenge-to-digest binding)", ["challenge"]),
    ("challenge: EXACT 43-char unpadded base64url string (no lenient decode)", ["challenge-exact-encoding"]),
    ("crossOrigin != true", ["crossOrigin"]),
    ("no topOrigin", ["topOrigin"]),
    ("origin: https:// only (http only for localhost local-dev)", ["origin-scheme"]),
    ("origin: no path", ["origin-path"]),
    ("origin: no query", ["origin-query"]),
    ("origin: no fragment", ["origin-fragment"]),
    ("origin: no backslash", ["origin-backslash"]),
    ("origin: no userinfo", ["origin-userinfo"]),
    ("origin: port 1..65535, no leading zero", ["origin-port"]),
    ("origin: strict lowercase", ["origin-case"]),
    ("origin: IP-literal host forbidden", ["origin-iphost"]),
    ("origin host == rp_id or *.rp_id", ["origin-rp"]),
    ("rp_id 'localhost' => host exactly 'localhost'", ["origin-localhost-exact"]),
    ("native allowlist entry honoured", ["origin-native"]),
    ("web/dangerous schemes inside allowed_origins rejected", ["origin-native-filter"]),
    ("expected_hosts: exact host", ["expected-hosts-host"]),
    ("expected_hosts: exact effective port (8443 != default 443)", ["expected-hosts-port"]),
    ("expected_hosts: default-port equivalence (':443' == omitted) (D23-FIX-07e)", ["eh-default-port"]),
    ("expected_hosts: exact scheme when the entry carries one (D23-FIX-07e)", ["expected-hosts-scheme"]),
    ("signature equation (fido2-es256 / fido2-eddsa)", ["math"]),
]
POSITIVE_PATH = {"origin-native", "eh-default-port"}  # mutants that REMOVE an admit path


def disc(full_valid, mut_valid, exp_valid):
    return full_valid == exp_valid and mut_valid != full_valid


hits = collections.defaultdict(list)
mismatch = []
# ------------------------------------------------------------------ (a) wire-jcs fido2_wire_checks primitives
WJ = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
for x in WJ["fido2_wire_checks"]:
    ent = {"authenticator_data_hex": x["authenticator_data_hex"], "client_data_hex": x["client_data_hex"]}
    args = (x["alg"], x["pubkey_hex"], x["sig_hex"], bytes.fromhex(x["digest_hex"]), ent, x["rp_id"])
    kw = {"expected_hosts": x.get("expected_hosts")}
    st, why = SC.classify(*args, **kw)
    if (st == "valid") != x["expected_valid"]:
        mismatch.append(("fido2_wire_checks#" + x["id"], st, why))
    for _, rules in MUSTS:
        for r in rules:
            st2, _ = SC.classify(*args, skip=frozenset({r}), **kw)
            if disc(st == "valid", st2 == "valid", x["expected_valid"]):
                hits[r].append("wire-jcs fido2_wire_checks#" + x["id"])

# ------------------------------------------------------------------ (b) full pipeline: wire-jcs envelopes + raw_wire cases
full_ctx = []
for x in WJ["three_hashes_and_signatureset"]["negative_signaturesets"]:
    if x.get("module") == "webauthn-fido2":
        full_ctx.append(("wire-jcs negative_signaturesets#" + x["id"], jcs_bytes(x["object"]),
                         ("core", "webauthn-fido2"), ("REFUSE", x["expected_refusal"])))
for k, e in WJ["device_signature_algorithms"].items():
    if k != "rule" and e.get("module") == "webauthn-fido2":
        full_ctx.append(("wire-jcs device_signature_algorithms#" + k, e["canonical_jcs"].encode(),
                         ("core", "webauthn-fido2"), ("PASS", None)))

with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    SCASES = json.load(f)["cases"]


def has_fido(x):
    if isinstance(x, dict):
        for k, v in x.items():
            if k in ("alg", "auth_alg") and v in SC.FIDO_ALGS:
                return True
            if k in ("authenticator_data_hex", "client_data_hex"):
                return True
            if has_fido(v):
                return True
    elif isinstance(x, list):
        return any(has_fido(v) for v in x)
    return False


fcases = [c for c in SCASES if c.get("module") == "webauthn-fido2" or has_fido(c.get("inputs"))]
del SCASES
for c in fcases:
    if c["runner"] == "raw_wire" and isinstance(c["inputs"].get("object"), dict):
        mods = tuple(c["inputs"].get("enabled_modules") or (["core"] if c["module"] == "core" else ["core", c["module"]]))
        full_ctx.append(("security " + c["id"], jcs_bytes(c["inputs"]["object"]), mods,
                         (c["expected_verdict"] if c["expected_verdict"] != "ADMIT" else "PASS", c["expected_refusal"])))
for cid, raw, mods, exp in full_ctx:
    W.FIDO_SKIP = frozenset()
    base = W.run_wire(raw, enabled_modules=mods)
    if (base[0], base[1] if base[0] == "REFUSE" else None) != (exp[0], exp[1]):
        mismatch.append((cid, base[:2], exp))
        continue
    for _, rules in MUSTS:
        for r in rules:
            if r == "math":
                W.MATH_SKIP, W.FIDO_SKIP = frozenset(SC.FIDO_ALGS), frozenset()
            else:
                W.MATH_SKIP, W.FIDO_SKIP = frozenset(), frozenset({r})
            mut = W.run_wire(raw, enabled_modules=mods)
            W.MATH_SKIP, W.FIDO_SKIP = frozenset(), frozenset()
            if mut[:2] != base[:2]:
                hits[r].append(cid + " (full pipeline)")


# ------------------------------------------------------------------ (c) entry level over every security FIDO2 case
def collect(n, out, path=""):
    if isinstance(n, dict):
        pl = n.get("payload")
        if isinstance(pl, dict) and isinstance(pl.get("type"), str) and isinstance(n.get("signatures"), dict):
            try:
                dg = h_tag(pl["type"], jcs_bytes(pl))
                pol = n["signatures"]["policy"]
                for s in n["signatures"]["sigs"]:
                    if pol.get("alg") in SC.FIDO_ALGS:
                        out.append((pol["alg"], s["pk"], s["sig"], dg, s, pol.get("rp_id"), path, pl.get("type")))
            except Exception:
                pass
        for k, v in n.items():
            collect(v, out, path + "/" + k)
    elif isinstance(n, list):
        for i, v in enumerate(n):
            collect(v, out, path + f"/{i}")


def find_key(n, key):
    out = []
    if isinstance(n, dict):
        for k, v in n.items():
            if k == key:
                out.append(v)
            else:
                out += find_key(v, key)
    elif isinstance(n, list):
        for v in n:
            out += find_key(v, key)
    return out


def presence_for(inputs, pk):
    pres = set()

    def w(n):
        if isinstance(n, dict):
            keys = {n.get("key"), n.get("pk"), n.get("auth_pubkey")}
            if pk in keys and n.get("presence") in ("up", "uv"):
                pres.add(n["presence"])
            if pk in keys and n.get("min_presence") in ("up", "uv"):
                pres.add(n["min_presence"])
            for v in n.values():
                w(v)
        elif isinstance(n, list):
            for v in n:
                w(v)
    w(inputs)
    return "uv" if "uv" in pres else ("up" if pres else None)


entry_rows = []
for c in fcases:
    inp = c["inputs"]
    ents = []
    collect(inp, ents)
    allowed = tuple(o for l in find_key(inp, "allowed_fido2_origins") if isinstance(l, list) for o in l)
    ehs = [l for k in ("expected_hosts", "expected_origin_hosts") for l in find_key(inp, k) if isinstance(l, list)]
    erp = [v for v in find_key(inp, "expected_rp_id") if isinstance(v, str)]
    sids = [v for v in find_key(inp, "service_id") if isinstance(v, str)]
    local_dev = any(v is True for v in find_key(inp, "allow_http_localhost"))
    for alg, pk, sig, dg, s, rpid, path, ptype in ents:
        pres = presence_for(inp, pk)
        # SPEC-01 §4.1 rule 3 / SPEC-03 §5: explicit expected_hosts, else {service_origin} (auth-challenge/-upgrade,
        # when service_id is a web origin/host matching rp_id or *.rp_id), else {expected_rp_id}
        eh, eh_src = (ehs[0], "explicit") if ehs else (None, "none")
        if eh is None and c["runner"] in ("auth_challenge", "auth_upgrade") and sids:
            import re as _re
            m = _re.fullmatch(r"(?:(https?)://)?([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?", sids[0])
            if m and rpid and (m.group(2) == "localhost" or SC.HOST_RE.match(m.group(2))) \
                    and (m.group(2) == rpid or (rpid != "localhost" and m.group(2).endswith("." + rpid))):
                eh, eh_src = [sids[0]], "derived:service_id"
        if eh is None and erp:
            eh, eh_src = [erp[0]], "derived:expected_rp_id"
        kw = dict(allowed_origins=allowed, expected_hosts=eh, presence=pres, local_dev=local_dev)
        st, why = SC.classify(alg, pk, sig, dg, s, rpid, **kw)
        row = {"case": c["id"], "runner": c["runner"], "exp": (c["expected_verdict"], c["expected_refusal"]),
               "path": path, "type": ptype, "status": st, "why": why, "presence": pres, "eh": eh, "eh_src": eh_src,
               "allowed": allowed}
        entry_rows.append(row)
        for _, rules in MUSTS:
            for r in rules:
                st2, _ = SC.classify(alg, pk, sig, dg, s, rpid, skip=frozenset({r}), **kw)
                fv, mv = st == "valid", st2 == "valid"
                if fv == mv:
                    continue
                if not fv and mv and c["expected_verdict"] == "REFUSE" and c["expected_refusal"] == "WIRE_SIGNATURE":
                    hits[r].append(f"security {c['id']} ({c['runner']}, entry {path}, expected_hosts {eh_src})")
                if fv and not mv and r in POSITIVE_PATH and c["expected_verdict"] != "REFUSE":
                    hits[r].append(f"security {c['id']} ({c['runner']}, ADMIT, entry {path})")

# ------------------------------------------------------------------ report
print(f"FIDO2 contexts: {len(WJ['fido2_wire_checks'])} wire primitives, {len(full_ctx)} full-pipeline envelopes/cases, "
      f"{len(fcases)} security cases with {len(entry_rows)} FIDO2 signature entries")
print("classifier vs vector mismatches:", mismatch)
none = []
for must, rules in MUSTS:
    hs = sorted(set(h for r in rules for h in hits[r]))
    if not hs:
        none.append(must)
    print(f"{'NONE ' if not hs else 'ok   '} {must}: {len(hs)} discriminating vector(s)")
    for h in hs[:6]:
        print("          ", h)
    if len(hs) > 6:
        print("           ...", len(hs) - 6, "more")
# entries in WIRE_SIGNATURE-refusing FIDO2 cases that are VALID at entry level (refusal must come from domain rules)
dom = collections.defaultdict(list)
for r in entry_rows:
    if r["status"] == "valid" and r["exp"][0] == "REFUSE":
        dom[r["exp"][1]].append(r["case"])
print("\nFIDO2 entries valid at entry level inside REFUSE cases (refusal comes from domain rules: eff_rp/presence/"
      "expected_hosts derivation/policy binding/...):")
for k, v in sorted(dom.items()):
    print(f"   {k}: {sorted(set(v))}")
print("\nMUSTs with NO discriminating vector:", len(none))
for n in none:
    print("   -", n)
write_json(os.path.join(LOGDIR, "fido2_must_matrix.json"),
           {"hits": {k: sorted(set(v)) for k, v in hits.items()}, "none": none, "mismatch": mismatch,
            "entry_rows": entry_rows})
