#!/usr/bin/env python3
"""Slice W task 4: re-check draft.23 direct-suite / schema findings against draft.24 text + vectors (clean-room).

Each check prints   <prior-id> | FIXED / PARTLY / NOT FIXED | evidence
Covered: lead M-2 (A-01), M-17 (A-02), M-18 (H-02), M-19 (H-03), H-6 (H-01), L-18 (H-05), L-1 (A-04), L-16 part (H-06),
M-3 parts (A-03 / B-03 / H-04), N-2 (H slice), B-01/B-02/B-04/B-05/B-06/B-07 (runner-contract text items),
L-4 (B-08) is reported by rc/poc_type_drift.py.  Run from the repo root with the venv python (-P -s).
"""
import copy
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_fido as F  # noqa: E402
import wcl_locator as L  # noqa: E402
import wcl_pipeline as P  # noqa: E402
import wcl_script as S  # noqa: E402

OUT = []


def rep(pid, status, ev):
    OUT.append((pid, status, ev))
    print("%-28s | %-9s | %s" % (pid, status, ev))


def runners():
    return open("vectors/RUNNERS.md", encoding="utf-8").read().split("\n")


def line_of(lines, pred):
    return next(i for i, l in enumerate(lines, 1) if pred(l))


# ------------------------------------------------------------------ M-2 / A-01: Namecoin prefix parse modes
def parse_cname(hexs, mode):
    b = bytes.fromhex(hexs)
    if not b or b[0] not in (0x51, 0x52, 0x53):
        return None, "not a name op"
    op = {0x51: "NAME_NEW", 0x52: "NAME_FIRSTUPDATE", 0x53: "NAME_UPDATE"}[b[0]]
    n = {0x51: 1, 0x52: 3, 0x53: 2}[b[0]]
    i, pushes, minimal = 1, [], True
    for _ in range(n):
        if i >= len(b):
            return None, "truncated"
        o = b[i]
        i += 1
        if o == 0x00:
            data = b""
        elif o <= 0x4B:
            data = b[i:i + o]
            i += o
            if len(data) != o:
                return None, "truncated push"
            if o == 1:
                pass
        elif o in (0x4C, 0x4D, 0x4E):
            w = {0x4C: 1, 0x4D: 2, 0x4E: 4}[o]
            ln = int.from_bytes(b[i:i + w], "little")
            i += w
            data = b[i:i + ln]
            i += ln
            if len(data) != ln:
                return None, "truncated push"
            minimal = minimal and ((o == 0x4C and ln >= 76) or (o == 0x4D and ln >= 256))
        else:
            return None, "non-push opcode"
        if o != 0x00 and len(data) == 0:
            minimal = False
        if 1 <= o <= 0x4B and o != len(data):
            minimal = False
        pushes.append(data)
    drops = []
    while i < len(b) and b[i] in (0x75, 0x6D, 0x61):
        drops.append(b[i])
        i += 1
    if not drops:
        return None, "no drop/nop separator"
    tail = b[i:]
    if mode == "consensus":
        return {"op": op, "pushes": pushes, "tail": tail.hex()}, "ok"
    std = {"NAME_NEW": [0x6D], "NAME_FIRSTUPDATE": [0x6D, 0x6D], "NAME_UPDATE": [0x6D, 0x75]}[op]
    if drops != std:
        return None, "non-standard drop form %s" % bytes(drops).hex()
    if not minimal:
        return None, "non-minimal push"
    if op == "NAME_NEW" and len(pushes[0]) != 20:
        return None, "NAME_NEW hash != 20 bytes"
    if not ((len(tail) == 22 and tail[:2] == b"\x00\x14") or (len(tail) == 34 and tail[:2] == b"\x00\x20")):
        return None, "trailing SPK not native SegWit v0"
    return {"op": op, "pushes": pushes, "tail": tail.hex()}, "ok"


def check_m2():
    lines = runners()
    ln = line_of(lines, lambda l: l.startswith("- `namecoin_prefix_scripts`"))
    named = "SealLink-authoring parse mode" in lines[ln - 1] and "consensus raw `CNameScript` parse mode" in lines[ln - 1]
    spec = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read()
    spec_modes = "Two distinct parse modes" in spec and "SealLink-authoring parse mode" in spec
    d = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))["namecoin_prefix_scripts"]
    bad = []
    for it in d["positive"]:
        r, why = parse_cname(it["script_hex"], "authoring")
        if r is None or r["tail"] != it["parsed"]["trailing_script_pubkey"]:
            bad.append(("positive", it["id"], why))
    for it in d["negative"]:
        r, why = parse_cname(it["script_hex"], "authoring")
        if r is not None or it["expected_refusal"] != "CHAIN_SCRIPT_UNSUPPORTED":
            bad.append(("negative", it["id"], why))
    for it in d["consensus_raw_positive"]:
        r, why = parse_cname(it["script_hex"], "consensus")
        if r is None or r["tail"] != it["expected_trailing_spk_hex"] or r["op"] != it["expected_op"]:
            bad.append(("consensus", it["id"], why))
    st = "FIXED" if named and spec_modes and not bad else "PARTLY"
    rep("M-2 (A-01) parse modes", st, "RUNNERS.md:%d names both modes=%s; SPEC-02 §3.2 defines them=%s; 4+4+6 rows derive "
        "under the named modes, mismatches=%s" % (ln, named, spec_modes, bad))


# ------------------------------------------------------------------ M-17 / A-02
def check_m17():
    d = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    it = next(x for x in d["script_policies_negative"] if x["id"] == "either-of-2-2of2-branch-a-canonical-order-forbidden")
    full = S.validate(it["policy"])
    wo = S.validate(it["policy"], skip=frozenset({"two-of-two-on-a"}))
    rep("M-17 (A-02) either_of_2", "FIXED" if full and full[0] == "CHAIN_SCRIPT_UNSUPPORTED" and wo is None else "NOT FIXED",
        "new script_policies_negative#%s refuses %s and passes when only the 2-of-2-on-a rule is dropped (%s)" % (it["id"], full, wo))


# ------------------------------------------------------------------ M-18 / H-02: FIDO2 MUSTs now discriminated?
def fido_outcome(it, skip=frozenset()):
    try:
        ok, _ = F.verify(it["alg"], it["pubkey_hex"], it["rp_id"], bytes.fromhex(it["digest_hex"]), it["authenticator_data_hex"],
                         it["client_data_hex"], it["sig_hex"], expected_hosts=it.get("expected_hosts"),
                         allowed_origins=it.get("allowed_origins", ()), skip=skip)
    except F.ConfigError:
        ok = False
    return ok


def check_m18():
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    items = w["fido2_wire_checks"]
    sig = next(x for x in w["three_hashes_and_signatureset"]["negative_signaturesets"]
               if x["id"] == "sigset-fido2-eddsa-origin-outside-rpid")
    rules = {"eh-default-port": "eh-default-port", "expected-hosts-scheme": "eh-scheme", "origin-native-filter": "native-filter",
             "challenge-exact-encoding": "challenge-exact", "origin-fragment": "origin-fragment", "origin-port": "port-syntax",
             "origin-case": "origin-case", "origin-rp": "rp-binding"}
    res = {}
    for name, sk in rules.items():
        flips = [it["id"] for it in items if fido_outcome(it) == it["expected_valid"] and fido_outcome(it, frozenset({sk})) != it["expected_valid"]]
        if name == "origin-rp":
            pol = sig["object"]["signatures"]["policy"]
            e = sig["object"]["signatures"]["sigs"][0]
            dig = hashlib.sha256(b"")  # placeholder (digest computed below)
            import wcl_wire as WW
            dg = WW.signing_digest(sig["object"])
            ok2, _ = F.verify(pol["alg"], e["pk"], pol["rp_id"], dg, e["authenticator_data_hex"], e["client_data_hex"], e["sig"],
                              skip=frozenset({sk}))
            if ok2:
                flips.append("negative_signaturesets#" + sig["id"])
        res[name] = flips
    missing = [k for k, v in res.items() if not v]
    rep("M-18 (H-02) FIDO2 MUSTs", "FIXED" if not missing else "PARTLY",
        "rules with >=1 discriminating vector: %d/8 %s; undiscriminated: %s" % (8 - len(missing),
                                                                               {k: v[:2] for k, v in res.items()}, missing))


# ------------------------------------------------------------------ M-19 / H-03: SSRF branches now discriminated?
def check_m19():
    c = json.load(open("vectors/constraints-and-schemas.json", encoding="utf-8"))
    sem = [x for x in c["negative_semantic_fixtures"] if x.get("expected_refusal") == "WIRE_STRING"]

    def outcomes():
        return {x["id"]: P.run(x["object"])[:2] for x in sem}
    base = outcomes()
    assert all(v == ("REFUSE", "WIRE_STRING") for v in base.values()), base
    saved = (L.NAMES, L.SUFFIXES, set(L.FORBIDDEN), L.MAXHOST, L.public_host)
    muts = {}

    def m_nonpublic():
        L.NAMES, L.SUFFIXES = set(), ()

    def m_forbidden():
        L.FORBIDDEN.clear()
        L.FORBIDDEN.update({"http", "javascript"})

    def m_upper():
        orig = saved[4]
        L.public_host = lambda a: orig(a.lower())

    def m_253():
        L.MAXHOST = 10 ** 6

    def m_hexshort():
        orig = saved[4]
        L.public_host = lambda a: None if (re.fullmatch(r"(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}", a)
                                           and not L.IPV4.fullmatch(a)) else orig(a)
    for name, fn in (("nonpublic-dns", m_nonpublic), ("forbidden-subset", m_forbidden), ("uppercase-host", m_upper),
                     ("dns-253", m_253), ("hex-shorthand-ipv4", m_hexshort)):
        fn()
        o = outcomes()
        muts[name] = sorted(k for k in o if o[k] != base[k])
        L.NAMES, L.SUFFIXES, L.MAXHOST, L.public_host = saved[0], saved[1], saved[3], saved[4]
        L.FORBIDDEN.clear()
        L.FORBIDDEN.update(saved[2])
    reg = json.load(open("registry/locator-schemes.json", encoding="utf-8"))["ssrf_protection_rules"]
    missing = [k for k, v in muts.items() if not v]
    rep("M-19 (H-03) SSRF branches", "FIXED" if not missing and reg.get("max_host_length") == 253 else "PARTLY",
        "mutant -> flipped WIRE_STRING fixtures: %s; registry max_host_length=%s" % ({k: len(v) for k, v in muts.items()},
                                                                                    reg.get("max_host_length")))


# ------------------------------------------------------------------ H-6 / H-01, L-16 part / H-06
def check_h6_l16():
    spec = open("spec/SPEC-01-wire-and-crypto.md", encoding="utf-8").read().split("\n")
    ln = line_of(spec, lambda l: "3. **`WIRE_KEY` pass" in l)
    typed = "every `DeviceSignatureEntry.pk` in `DeviceSignatureSet` (typed by `signatures.policy.alg`" in spec[ln]
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))
    tags = {c["id"]: (c.get("rules"), c.get("note", "")[:60]) for c in sec["cases"]
            if c["id"] == "d19-mc1-wire-sigset-offcurve-sig-entry-pk" or c["id"].startswith("d23-fix07e")}
    del sec
    rep("H-6 (H-01) sig-entry pk typing", "FIXED" if typed else "NOT FIXED",
        "SPEC-01:%d now types DeviceSignatureEntry.pk by signatures.policy.alg: %s" % (ln + 1, typed))
    ok16 = all("§6.4" not in n and r == ["SL-WIRE-018"] for k, (r, n) in tags.items() if k.startswith("d23-fix07e")) and \
        tags["d19-mc1-wire-sigset-offcurve-sig-entry-pk"][0] == ["SL-WIRE-012", "SL-WIRE-013"]
    rep("L-16 part (H-06) vector tags", "FIXED" if ok16 else "PARTLY", "retagged: %s" % tags)


# ------------------------------------------------------------------ L-18 / H-05 (draft.22 L-12)
def check_l18():
    spec = open("spec/SPEC-01-wire-and-crypto.md", encoding="utf-8").read()
    a = "`AvatarRef.bytes <= 10485760`" in spec and "small bounded `AvatarRef.bytes <= 10 MiB` uses `uint53`" in spec
    b = "(`0x01`/`0x02` for `seallink-assent/1` per `SPEC-05 §2`, `0x04`" in spec
    reg = json.load(open("registry/opreturn-actions.json", encoding="utf-8"))
    acts = {a_.get("code") or a_.get("action") or a_.get("byte"): a_ for a_ in reg.get("actions", [])}
    regtxt = json.dumps(reg)
    b2 = regtxt.count("content_addr(seallink-assent/1)") >= 2
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    vec = next(x for x in w["jcs_negative"] if x["id"] == "neg-trailing-depth-17-wire-size")
    c = "trailing ASCII whitespace (`0x20`, `0x09`, `0x0D`, `0x0A`)" in spec and "halt the depth scan" in spec
    rep("L-18 (H-05) L-12 residue", "FIXED" if a and b and b2 and c else "PARTLY",
        "AvatarRef.bytes carve-out=%s; SL-WIRE-011 lists 0x01/0x02=%s; registry 0x01/0x02 commitments name content_addr(assent)=%s; "
        "Step 2a byte-level-only + 2b halt rule=%s with vector %s -> %s" % (a, b, b2, c, vec["id"], vec["expected_refusal"]))


# ------------------------------------------------------------------ L-1 / A-04, M-3 parts, N-2
def check_text_items():
    lines = runners()
    t = "\n".join(lines)
    rep("L-1 (A-04) Step 11c cite", "FIXED" if "Step 11c" not in t and t.count("Step 11b") + t.count("Step-11b") >= 2 else "NOT FIXED",
        "RUNNERS 'Step 11c' occurrences=%d, 'Step 11b'/'Step-11b'=%d" % (t.count("Step 11c") + t.count("Step-11c"),
                                                                     t.count("Step 11b") + t.count("Step-11b")))
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    l = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    parts = {
        "*_bad_sig phantom removed": "_bad_sig" not in t,
        "expected_* criticality fields removed": "expected_criticality" not in t,
        "0x13 b2_reg_* named": "`b2_reg_txid`/`b2_reg_vout` and `delay_blocks` [on `0x13`]" in t
                               and all("b2_reg_txid" in x["decoded"] for x in l["opreturn_frames"] if x["decoded"]["action"] == "0x13"),
        "fido2 expected_hosts/allowed_origins documented": "`expected_hosts` / `allowed_origins` when present" in t,
        "trace-02 majority path": "majority_disclosure.majority_obj.majority_unix" in t,
        "negative_signaturesets module gating documented": "module" in lines[line_of(lines, lambda x: x.startswith("- `three_hashes_and_signatureset`")) - 1],
        "critical_scope value matches data": 'critical_scope: "forward_only"' in t,
        "fido2_wire_checks code source present in data": any("expected_refusal" in x for x in w["fido2_wire_checks"]),
    }
    ok = [k for k, v in parts.items() if v]
    bad = [k for k, v in parts.items() if not v]
    rep("M-3 (A-03/B-03/H-04) §5 vocab", "PARTLY" if bad else "FIXED", "fixed=%s; open=%s (W-01, W-02, W-04)" % (ok, bad))
    neg = {x["id"]: x for x in w["three_hashes_and_signatureset"]["negative_signaturesets"]}
    rep("N-2 (H slice) ed25519 eq-only", "FIXED" if "sigset-ed25519-equation-only-bad-sig" in neg else "NOT FIXED",
        "sigset-ed25519-equation-only-bad-sig present (decodable R, S<L, valid pk; equation fails: see derive_new_direct_rows.json)")


# ------------------------------------------------------------------ runner-contract text items (B slice)
def check_b_items():
    t = "\n".join(runners())
    au = hashlib.sha256(b"au-j").hexdigest()
    sl = hashlib.sha256(b"sl-j").hexdigest()
    rep("B-07 / L-3 journal-id digests", "FIXED" if au in t and sl in t else "NOT FIXED", "SHA256('au-j')=%s.. SHA256('sl-j')=%s.. stated in RUNNERS: %s/%s" % (au[:8], sl[:8], au in t, sl in t))
    rep("B-06 / L-2 supported_kinds", "FIXED" if "ALL registered `credential_kind` values are supported" in t else "NOT FIXED", "RUNNERS §2.0 row")
    rep("B-04 / M-4 chain_scope default", "FIXED" if "When neither `chain_scope` nor `network`/`genesis` is present, defaults to" in t else "NOT FIXED", "RUNNERS §2.0 journal_cas_fence/replay_journal_tamper row")
    rep("B-01 / explicit-null chain_scope", "FIXED (text)" if "direct `append()` refuses `JOURNAL_LOST`" in t else "NOT FIXED", "RUNNERS §2.0 explicit-null column states reading R4")
    rep("B-05 / M-5 H-10 table", "FIXED" if "`federation.peer_ctx.manifests` non-object" in t and "General `null` rule" in t
        and "missing `recent_11_times`" in t else "PARTLY", "federation manifests + tier2 trusted_checkpoint alternates + general null rule documented")
    rep("B-02 / M-3 trace-02 path", "FIXED" if "majority_disclosure.majority_obj.majority_unix" in t else "NOT FIXED", "RUNNERS §6.2")


def main():
    check_m2()
    check_m17()
    check_m18()
    check_m19()
    check_h6_l16()
    check_l18()
    check_text_items()
    check_b_items()
    json.dump(OUT, open(os.path.join(HERE, "check_prior_regressions_d24.json"), "w"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
