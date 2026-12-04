#!/usr/bin/env python3
"""
IDENTITY-01 (draft.20) — refusal codes for set-proof / manifest failures: published vectors, SPEC-03/06/07 prose
and the reference disagree. Re-established from scratch on v1.0.0-draft.20 (e28f381).

Method (no re-signing, read-only):
  A. "Prose-conformant implementation" simulation of SPEC-03:87's per-set mapping. We wrap the reference's single
     set-proof core (`Tier1Verifier._verify_set_entry_proof_core`) so that every missing-pin / set_kind / head /
     step-count / Merkle failure returns the code SPEC-03:87 mandates for that set (auth -> AUTH_KEY_UNPINNED,
     devices -> DEVICE_UNAUTHORIZED, certs/members -> MANIFEST_MISMATCH), then re-run EVERY published vector
     (security-conformance + refusal-coverage-matrix). Every vector that flips is a published vector whose expected
     refusal contradicts SPEC-03:87 (class (i)). Entry-field (entry.owner / entry.network) mismatches on `devices`
     are not named by :87 and are reported separately as ambiguous.
  B. D20-FIX-18 (SPEC-03:166): an explicitly presented `{}` or schema-invalid manifest MUST refuse MANIFEST_MISMATCH.
  C. Owner-command / device statement whose owner manifest is unavailable: SPEC-03:190 (DEVICE_UNAUTHORIZED) vs
     SPEC-03:166 + SPEC-07:75 (MANIFEST_UNAVAILABLE); the only vector named for it is masked.
  D. D20-FIX-16 (SPEC-07:44): MANIFEST_* incl. MANIFEST_UNAVAILABLE propagate verbatim out of verify_migration.
"""
import argparse
import copy
import json
import os
import sys
from collections import defaultdict


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402
import build_refusal_matrix as brm  # noqa: E402


def line(path: str, n: int) -> str:
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        return f.read().splitlines()[n - 1]


def must_quote(path: str, n: int, needle: str) -> None:
    ln = line(path, n)
    assert needle in ln, f"{path}:{n} no longer contains {needle!r}"
    print(f"  {path}:{n}: ...{needle}...")


print("== Prose (exact quotes asserted present)")
must_quote("spec/SPEC-03-identity-and-custody.md", 87, "domain-level missing set pin, `set_kind`, `head` mismatch, step-count, or Merkle inclusion failures map deterministically per set: `auth -> AUTH_KEY_UNPINNED`, `devices -> DEVICE_UNAUTHORIZED`, `certs -> MANIFEST_MISMATCH`, `members -> MANIFEST_MISMATCH`")
must_quote("spec/SPEC-03-identity-and-custody.md", 179, "`proof` MUST have exact length **`16`** steps and verify inclusion of `H_tag(\"seallink-auth-entry/1\", JCS(entry))` in `head.merkle_root` (`AUTH_KEY_UNPINNED` on mismatch)")
must_quote("spec/SPEC-06-grants-and-delegation.md", 24, "missing or mismatched `recipient_auth_proof` refuses **`AUTH_KEY_UNPINNED`**")
must_quote("spec/SPEC-03-identity-and-custody.md", 166, "so an explicitly presented empty `{}` MUST immediately refuse `MANIFEST_MISMATCH`")
must_quote("spec/SPEC-03-identity-and-custody.md", 166, "and fails its hash pin or schema validation, verifiers MUST refuse **`MANIFEST_MISMATCH`** immediately. Missing bytes refuse `MANIFEST_UNAVAILABLE`")
must_quote("spec/SPEC-03-identity-and-custody.md", 190, "(`DEVICE_UNAUTHORIZED` if `owner_manifest` or `sets.devices` is missing; `MANIFEST_MISMATCH` if hash/seq mismatches)")
must_quote("spec/SPEC-07-services-and-portability.md", 75, "missing manifest fails closed `MANIFEST_UNAVAILABLE`")
must_quote("spec/SPEC-07-services-and-portability.md", 44, "`MANIFEST_*` (including `MANIFEST_UNAVAILABLE` and `MANIFEST_ROLLBACK`)")
must_quote("spec/SPEC-07-services-and-portability.md", 44, "propagate verbatim — NEVER swallowed into `SERVICE_MIGRATION_INVALID`")

sec = json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]
mat = json.load(open(os.path.join(REPO, "vectors", "refusal-coverage-matrix.json")))["cases"]
by = {c["id"]: c for c in sec}

# ---------------------------------------------------------------- A. per-set mapping simulation
PROSE = {"auth": "AUTH_KEY_UNPINNED", "devices": "DEVICE_UNAUTHORIZED", "certs": "MANIFEST_MISMATCH", "members": "MANIFEST_MISMATCH"}
ORIG_CORE = sv.Tier1Verifier._verify_set_entry_proof_core
STATE = {"mode": "ref", "hits": []}


def patched_core(self, entry_proof, *, set_key, entry_type, owner_name, man, chain, unpinned_err, pin_mismatch_err):
    h, e, err = ORIG_CORE(self, entry_proof, set_key=set_key, entry_type=entry_type, owner_name=owner_name, man=man,
                          chain=chain, unpinned_err="__UNPINNED__", pin_mismatch_err="__PINMIS__")
    if err not in ("__UNPINNED__", "__PINMIS__"):
        return h, e, err
    if err == "__UNPINNED__":
        reason = "missing set pin" if not isinstance((man.get("sets") or {}).get(set_key), dict) else "missing proof"
        ref, prose = unpinned_err, PROSE[set_key]
    else:
        _, hh = self._verify_object_wire(entry_proof["head"], expected_type="seallink-set-head/1")
        _, ee = self._verify_object_wire(entry_proof["entry"], expected_type=entry_type)
        pin = man["sets"][set_key]
        bad = []
        if hh.get("set_kind") != set_key:
            bad.append("head.set_kind")
        if sl.content_addr(hh) != pin["sha256"]:
            bad.append("head sha256!=pin")
        if hh["seq"] != pin["seq"]:
            bad.append("head.seq!=pin")
        if hh["network"] != chain.network:
            bad.append("head.network")
        if hh["owner"] != owner_name:
            bad.append("head.owner")
        ebad = [k for k in ("network", "owner") if ee[k] != (chain.network if k == "network" else owner_name)]
        ref = pin_mismatch_err
        if bad:
            reason, prose = "+".join(bad), PROSE[set_key]
        elif ebad:
            reason = "entry." + "+".join(ebad)
            # SPEC-03:179 names AUTH_KEY_UNPINNED for auth entry mismatch; for devices :87 is silent (ambiguous)
            prose = "AUTH_KEY_UNPINNED" if set_key == "auth" else ("AMBIGUOUS" if set_key == "devices" else PROSE[set_key])
        else:
            reason, prose = "step-count/leaf/root/Merkle", PROSE[set_key]
    STATE["hits"].append((set_key, reason, ref, prose))
    if STATE["mode"] == "prose" and prose != "AMBIGUOUS":
        return None, None, prose
    return None, None, ref


sv.Tier1Verifier._verify_set_entry_proof_core = patched_core


def run_sec(c):
    try:
        return bss.execute_security_case(copy.deepcopy(c))
    except Exception as ex:  # noqa: BLE001
        return ("EXC", type(ex).__name__)


def run_mat(c):
    try:
        r = brm.execute_matrix_case(copy.deepcopy(c))
        return ("ADMIT", None) if r is None else ("REFUSE", r)
    except Exception as ex:  # noqa: BLE001
        return ("EXC", type(ex).__name__)


flips = []
ambiguous = []
for suite, cases, runf in (("security", sec, run_sec), ("matrix", mat, run_mat)):
    for c in cases:
        exp = (c.get("expected_verdict", "REFUSE"), c.get("expected_refusal"))
        if exp[0] != "REFUSE":
            continue
        STATE["mode"], STATE["hits"] = "ref", []
        got_ref = runf(c)
        hits = list(STATE["hits"])
        if not hits or got_ref != exp:
            continue
        last = hits[-1]
        if last[3] == "AMBIGUOUS" and got_ref[1] == last[2]:
            ambiguous.append((suite, c.get("id") or c.get("code"), c["runner"], last))
            continue
        STATE["mode"], STATE["hits"] = "prose", []
        got_prose = runf(c)
        if got_prose != got_ref:
            flips.append((suite, c.get("id") or c.get("code"), c["runner"], last, got_ref[1], got_prose[1]))
STATE["mode"] = "ref"

print("\n== A. Published vectors whose expected refusal contradicts SPEC-03:87 (prose-conformant simulation flips them)")
for s, cid, runner, (sk, reason, ref, prose), r, p in flips:
    print(f"  [{s}] {cid:58s} runner={runner:13s} set={sk:7s} defect={reason:32s} vector/ref={r:20s} SPEC-03:87 => {p}")
print("  ambiguous (devices entry.owner/network mismatch, :87 silent; :190 says DEVICE_UNAUTHORIZED 'otherwise'):")
for s, cid, runner, (sk, reason, ref, prose) in ambiguous:
    print(f"  [{s}] {cid:58s} runner={runner:13s} set={sk:7s} defect={reason:32s} vector/ref={ref}")

# ---------------------------------------------------------------- B. D20-FIX-18: `{}` / schema-invalid presented manifest
print("\n== B. SPEC-03:166 (D20-FIX-18): explicitly presented `{}` / schema-invalid manifest MUST refuse MANIFEST_MISMATCH")
b_rows = []
base = by["owner-command-ed25519-admit"]
assert run_sec(base) == ("ADMIT", None)
for tag, mut in (("{}", lambda m: {}), ("+unknown member", lambda m: {**m, "bogus": 1}), ("seq=0", lambda m: {**m, "seq": 0})):
    c = copy.deepcopy(base)
    c["inputs"]["owner_manifest"] = mut(copy.deepcopy(c["inputs"]["owner_manifest"]))
    b_rows.append((f"owner_command owner_manifest={tag}", run_sec(c)))
nb = by["bnd-manifest-seq-eq-prev-same-sha-admit"]
assert run_sec(nb) == ("ADMIT", None)
for tag, mut in (("{}", lambda m: {}), ("+unknown member", lambda m: {**m, "bogus": 1})):
    c = copy.deepcopy(nb)
    for k in c["inputs"]["manifests"]:
        c["inputs"]["manifests"][k] = mut(c["inputs"]["manifests"][k])
    b_rows.append((f"name_resolve(check_manifest) presented manifest={tag}", run_sec(c)))
for lab, got in b_rows:
    print(f"  {lab:55s} reference => {got[1] or got[0]:16s} SPEC-03:166 => MANIFEST_MISMATCH")
# Is any published vector pinning WIRE_* for a schema-invalid presented manifest?
schema_invalid_vecs = []
for c in sec:
    inp = c["inputs"]
    pres = []
    if isinstance(inp.get("owner_manifest"), dict):
        pres.append(inp["owner_manifest"])
    if isinstance(inp.get("manifests"), dict):
        pres.extend(v for v in inp["manifests"].values() if isinstance(v, dict))
    for m in pres:
        if m == {} or sv.validate_against_schema("manifest.schema.json", m, require_jsonschema=True) is not None:
            schema_invalid_vecs.append((c["id"], c.get("expected_verdict"), c.get("expected_refusal")))
            break
print(f"  published security vectors presenting a `{{}}` / schema-invalid manifest: {len(schema_invalid_vecs)} {schema_invalid_vecs[:6]}")

# ---------------------------------------------------------------- C. owner manifest unavailable
print("\n== C. Owner-command / device-signed statement with the owner manifest unavailable on every channel")


def strip_manifests(c):
    c = copy.deepcopy(c)
    for k in ("owner_manifest", "manifests"):
        c["inputs"].pop(k, None)
    c["inputs"]["chain"].pop("manifests", None)
    return c


c_rows = [
    ("owner_command (owner-command-ed25519-admit minus manifest)", run_sec(strip_manifests(base))),
    ("statement device path (d7-stmt-device-list-p256-admit minus manifest)", run_sec(strip_manifests(by["d7-stmt-device-list-p256-admit"]))),
]
for lab, got in c_rows:
    print(f"  {lab:70s} reference => {got[1]:22s} SPEC-03:190 => DEVICE_UNAUTHORIZED | SPEC-03:166, SPEC-07:75 => MANIFEST_UNAVAILABLE")
v = by["d13-h6-owner-command-missing-owner-manifest-refuse"]
vi = v["inputs"]
print(f"  published d13-h6-owner-command-missing-owner-manifest-refuse expects {v['expected_refusal']}; inputs={sorted(vi)}")
c = copy.deepcopy(v)
c["inputs"]["expected_target_executor"] = c["inputs"]["command"]["payload"]["target_executor"]
c["inputs"]["journal"] = {"journal_id": "ab" * 32}
_own = c["inputs"]["command"]["payload"]["owner"]
_nrec, _ = sv.Tier1Verifier().resolve_name(_own, sv.ChainView(copy.deepcopy(c["inputs"]["chain"])))
c["inputs"]["trust_root_pin"] = {"name": _own, "owner_policy": _nrec["owner_policy"], "registration": _nrec["registration"]}
masked_by = run_sec(v)
unmasked = run_sec(c)
print(f"  -> as published it exits at the target_executor gate (no expected_target_executor): {masked_by}; with the three mandatory local inputs added: {unmasked}")

# ---------------------------------------------------------------- D. migration propagation (D20-FIX-16)
print("\n== D. SPEC-07:44 (D20-FIX-16) MANIFEST_* propagate verbatim out of verify_migration")
mv = by["d17-mut-mig-missing-dest-manifest-refuse"]
mp = mv["inputs"]["migration"]["payload"]
ver = sv.Tier1Verifier(enabled_modules=["core", "service-migration"])
d_nrec, d_err = ver.resolve_name(mp["dest_executor"]["name"], sv.ChainView(copy.deepcopy(mv["inputs"]["chain"])))
d_h = d_nrec["_value_obj"]["m"]["h"]
avail = d_h in mv["inputs"].get("manifests", {}) or d_h in (mv["inputs"]["chain"].get("manifests") or {})
print(f"  published d17-mut-mig-missing-dest-manifest-refuse: dest m.h={d_h[:16]}.. available on any channel={avail}; "
      f"expected={mv['expected_refusal']}; reference={run_sec(mv)[1]}; SPEC-07:44 => MANIFEST_UNAVAILABLE")
d_rows = []
mb = by["d8-2a-migration-activate-full-proofs-admit"]
assert run_sec(mb) == ("ADMIT", None)
mpb = mb["inputs"]["migration"]["payload"]


def m_hash(c, who):
    nrec, _ = sv.Tier1Verifier(enabled_modules=["core", "service-migration"]).resolve_name(
        c["inputs"]["migration"]["payload"][who]["name"], sv.ChainView(copy.deepcopy(c["inputs"]["chain"])))
    return nrec["_value_obj"]["m"]["h"]


def edit_manifest(c, who, fn):
    c = copy.deepcopy(c)
    h = m_hash(c, who)
    for store in (c["inputs"].get("manifests") or {}, c["inputs"]["chain"].get("manifests") or {}):
        if h in store:
            r = fn(store[h])
            if r is None:
                store.pop(h)
            else:
                store[h] = r
    return c


d_rows.append(("dest manifest unavailable", run_sec(edit_manifest(mb, "dest_executor", lambda m: None)), "MANIFEST_UNAVAILABLE"))
d_rows.append(("dest manifest fails hash pin", run_sec(edit_manifest(mb, "dest_executor", lambda m: {**m, "seq": m["seq"] + 7})), "MANIFEST_MISMATCH"))
d_rows.append(("holder manifest unavailable", run_sec(edit_manifest(mb, "holder", lambda m: None)), "MANIFEST_UNAVAILABLE"))
d_rows.append(("source manifest unavailable (control)", run_sec(edit_manifest(mb, "source_executor", lambda m: None)), "MANIFEST_UNAVAILABLE"))
for lab, got, prose in d_rows:
    print(f"  {lab:40s} reference => {got[1]:26s} SPEC-07:44 => {prose}")

n_auth = sum(1 for f in flips if f[3][0] == "auth")
n_dev = sum(1 for f in flips if f[3][0] == "devices")
ok = (
    len(flips) >= 5
    and all(g[1] != "MANIFEST_MISMATCH" for _, g in b_rows)
    and all(g[1] == "MANIFEST_UNAVAILABLE" for _, g in c_rows)
    and mv["expected_refusal"] == "SERVICE_MIGRATION_INVALID" and not avail
    and d_rows[0][1][1] != "MANIFEST_UNAVAILABLE" and d_rows[2][1][1] != "MANIFEST_UNAVAILABLE"
)
if ok:
    print(f"CONFIRMED: {len(flips)} published vectors ({n_auth} auth-set, {n_dev} devices-set) pin MANIFEST_MISMATCH where SPEC-03:87 mandates the per-set code, "
          f"d17-mut-mig-missing-dest-manifest-refuse pins SERVICE_MIGRATION_INVALID against SPEC-07:44, and the reference contradicts SPEC-03:166 (WIRE_* for `{{}}`/schema-invalid manifests) "
          f"and SPEC-07:44 (holder/dest manifest errors swallowed) on paths no vector reaches")
    sys.exit(0)
print("NOT REPRODUCED: prose, vectors and reference agree on set-proof / manifest refusal codes")
sys.exit(1)
