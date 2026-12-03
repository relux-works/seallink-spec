#!/usr/bin/env python3
"""
IDENTITY-07 — refusal codes for manifest / set-proof failures: prose (SPEC-03 §3.1, §4, §6.1; SPEC-07 §2.2, §3)
disagrees with itself, with the reference and with published vectors.

Citations
---------
(a) per-set mapping
  * spec/SPEC-03-identity-and-custody.md:87 — "Unified chain-anchored set-entry verification (`verify_set_entry`) &
    per-set refusal-code mapping: ... domain-level missing set pin, `set_kind`, `head` mismatch, step-count, or
    Merkle inclusion failures map deterministically per set: `auth -> AUTH_KEY_UNPINNED`,
    `devices -> DEVICE_UNAUTHORIZED`, `certs -> MANIFEST_MISMATCH`, `members -> MANIFEST_MISMATCH`".
  * tools/seallink_verifier.py:3837-3838 — `verify_set_entry` uses MANIFEST_MISMATCH for all four sets;
    :4556-4557 / :11861-11862 (devices: missing pin DEVICE_UNAUTHORIZED, mismatch MANIFEST_MISMATCH);
    :12219-12220 (named recipient: AUTH_KEY_UNPINNED / MANIFEST_MISMATCH); :4209-4210 (auth-challenge: both
    AUTH_KEY_UNPINNED).
  * vectors: `d19-mc2-set-head-sha-mismatch`, `-seq-mismatch`, `-net-mismatch`, `d19-mc2-set-proof-leaf-mismatch`,
    `-root-mismatch` (set_kind = auth) expect MANIFEST_MISMATCH; `d7-oc-wrong-device-list-owner-refuse` expects
    MANIFEST_MISMATCH.
(b) schema-invalid manifest
  * spec/SPEC-03-identity-and-custody.md:166 — bytes are accepted iff the hash pin matches "and full JCS/schema
    validation passes (`MANIFEST_MISMATCH` otherwise). If an inline manifest ... fails its hash pin or schema
    validation, verifiers MUST refuse `MANIFEST_MISMATCH` immediately".
  * tools/seallink_verifier.py:3968-3970 — returns the wire code (WIRE_MEMBER / WIRE_STRING ...).
(c) owner-command without owner manifest
  * spec/SPEC-03-identity-and-custody.md:190 — "`DEVICE_UNAUTHORIZED` if `owner_manifest` or `sets.devices` is missing";
    spec/SPEC-07-services-and-portability.md:75 — "missing manifest fails closed `MANIFEST_UNAVAILABLE`".
(d) migration
  * spec/SPEC-07-services-and-portability.md:44 — "`MANIFEST_*` ... propagate verbatim; all other
    export/fence/assent/accept/duplicate failures map to `SERVICE_MIGRATION_INVALID`".
  * tools/seallink_verifier.py:15382-15384 — any dest-manifest error -> SERVICE_MIGRATION_INVALID
    (vector `d17-mut-mig-missing-dest-manifest-refuse`), while source (:15128-15132) and holder (:15361-15363)
    manifest errors propagate.
"""
import argparse
import copy
import json
import os
import sys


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

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

DIFFS: list = []


def row(label: str, prose: str, got: tuple, vector_expect: str | None = None) -> None:
    code = str(got[1])
    mark = "DIFF" if code != prose else "same"
    extra = f" | published vector expects {vector_expect}" if vector_expect else ""
    print(f"  [{mark}] {label:58s} prose={prose:24s} reference={code}{extra}")
    if code != prose:
        DIFFS.append(label)


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
    run = bss.execute_security_case

    print("(a) per-set mapping, SPEC-03:87")
    for cid in ("d19-mc2-set-head-sha-mismatch", "d19-mc2-set-head-seq-mismatch", "d19-mc2-set-head-net-mismatch",
                "d19-mc2-set-proof-leaf-mismatch", "d19-mc2-set-proof-root-mismatch"):
        c = cases[cid]
        assert c["inputs"]["set_kind"] == "auth"
        row(f"verify_set_entry(auth) {cid[8:]}", "AUTH_KEY_UNPINNED", run(copy.deepcopy(c)), c["expected_refusal"])

    def mut(cid: str, fn) -> tuple:
        c = copy.deepcopy(cases[cid])
        fn(c["inputs"])
        return run(c)

    def tamper(key: str):
        def f(i):
            i[key]["proof"]["steps"][3]["hash"] = "11" * 32
        return f

    def steps17(key: str):
        def f(i):
            i[key]["proof"]["steps"].append({"side": "L", "hash": "22" * 32})
        return f

    def headseq(key: str):
        def f(i):
            i[key]["head"]["seq"] += 1
        return f

    row("verify_set_entry(devices) tampered Merkle sibling", "DEVICE_UNAUTHORIZED",
        mut("d16-h07-verify-set-entry-devices-admit", tamper("entry_proof")))
    row("verify_set_entry(devices) 17 steps", "DEVICE_UNAUTHORIZED",
        mut("d16-h07-verify-set-entry-devices-admit", steps17("entry_proof")))
    row("owner-command: tampered Merkle sibling (devices)", "DEVICE_UNAUTHORIZED",
        mut("owner-command-ed25519-admit", tamper("device_proof")))
    row("owner-command: 17-step proof (devices)", "DEVICE_UNAUTHORIZED",
        mut("owner-command-ed25519-admit", steps17("device_proof")))
    row("owner-command: head.seq mismatch (devices)", "DEVICE_UNAUTHORIZED",
        mut("owner-command-ed25519-admit", headseq("device_proof")), "MANIFEST_MISMATCH (d7-oc-wrong-device-list-owner-refuse family)")
    row("auth-challenge: tampered Merkle sibling (auth)", "AUTH_KEY_UNPINNED",
        run(copy.deepcopy(cases["d13-c2-auth-proof-tampered-sibling-refuse"])), cases["d13-c2-auth-proof-tampered-sibling-refuse"]["expected_refusal"])

    print("(b) schema-invalid manifest, SPEC-03:166")
    base = cases["branch-manifest-hash-mismatch-only"]
    name = base["inputs"]["name"]
    nr = base["inputs"]["chain"]["names"][name]
    reg, opol = nr["registration"], nr["updates"][-1]["owner_policy"]
    cur = json.loads(sl.parse_name_output(bytes.fromhex(nr["updates"][-1]["output_script_hex"]))["value"])

    def with_manifest(man: dict, pinned: bool) -> dict:
        c = copy.deepcopy(base)
        if pinned:
            h = sl.sha256(json.dumps(man, sort_keys=True, separators=(",", ":")).encode()).hex()
            c["inputs"]["chain"]["names"][name] = sv.make_name_history(
                name, reg, opol, {"link": cur["link"], "m": {"h": h, "s": man["seq"]}})
            c["inputs"]["chain"] = rm.normalize_chain_fixture(c["inputs"]["chain"])
        c["inputs"]["manifests"] = {name: man}
        return c

    good = {"network": "main", "owner": name, "seq": 1, "type": "seallink-manifest/1"}
    row("control: hash-pinned valid manifest", "None", run(with_manifest(good, True)))
    row("hash-pinned manifest with unknown member", "MANIFEST_MISMATCH", run(with_manifest({**good, "bogus": 1}, True)))
    row("hash-pinned manifest, service.endpoint = loopback", "MANIFEST_MISMATCH",
        run(with_manifest({**good, "service": {"actions": [], "endpoint": "https://127.0.0.1/x", "receipt_key": cur["link"]["grant"],
                                             "service_type": "sso"}}, True)))
    row("inline manifest: unknown member AND not the pinned hash", "MANIFEST_MISMATCH", run(with_manifest({**good, "bogus": 1}, False)))

    print("(c) owner-command without any owner manifest, SPEC-03:190 vs SPEC-07:75")

    def drop_manifest(i):
        i.pop("owner_manifest", None)
        i.pop("manifests", None)
        i["chain"].get("manifests", {}).clear()

    row("owner-command: owner_manifest missing", "DEVICE_UNAUTHORIZED", mut("owner-command-ed25519-admit", drop_manifest))

    print("(d) migration activate, SPEC-07:44 ('MANIFEST_* propagate verbatim')")
    mig = cases["d8-2a-migration-activate-full-proofs-admit"]
    mp = mig["inputs"]["migration"]["payload"]

    def drop(nm: str):
        def f(i):
            for k in list(i["manifests"]):
                if i["manifests"][k].get("owner") == nm:
                    i["manifests"].pop(k)
            for k in list(i["chain"].get("manifests", {})):
                if i["chain"]["manifests"][k].get("owner") == nm:
                    i["chain"]["manifests"].pop(k)
        return f

    def bad(nm: str):
        def f(i):
            for k in list(i["manifests"]):
                if i["manifests"][k].get("owner") == nm:
                    i["manifests"][k] = {**i["manifests"][k], "seq": i["manifests"][k]["seq"] + 7}
            for k in list(i["chain"].get("manifests", {})):
                if i["chain"]["manifests"][k].get("owner") == nm:
                    i["chain"]["manifests"].pop(k)
        return f

    src, dst = mp["source_executor"]["name"], mp["dest_executor"]["name"]
    row("source manifest unavailable", "MANIFEST_UNAVAILABLE", mut(mig["id"], drop(src)))
    row("source manifest hash mismatch", "MANIFEST_MISMATCH", mut(mig["id"], bad(src)))
    row("dest manifest unavailable", "MANIFEST_UNAVAILABLE", mut(mig["id"], drop(dst)),
        cases["d17-mut-mig-missing-dest-manifest-refuse"]["expected_refusal"] + " (d17-mut-mig-missing-dest-manifest-refuse)")
    row("dest manifest hash mismatch", "MANIFEST_MISMATCH", mut(mig["id"], bad(dst)))

    want = {
        "verify_set_entry(auth) set-head-sha-mismatch", "verify_set_entry(auth) set-head-seq-mismatch",
        "verify_set_entry(auth) set-head-net-mismatch", "verify_set_entry(auth) set-proof-leaf-mismatch",
        "verify_set_entry(auth) set-proof-root-mismatch", "verify_set_entry(devices) tampered Merkle sibling",
        "verify_set_entry(devices) 17 steps", "owner-command: tampered Merkle sibling (devices)",
        "owner-command: 17-step proof (devices)", "owner-command: head.seq mismatch (devices)",
        "hash-pinned manifest with unknown member", "hash-pinned manifest, service.endpoint = loopback",
        "inline manifest: unknown member AND not the pinned hash", "owner-command: owner_manifest missing",
        "dest manifest unavailable", "dest manifest hash mismatch",
    }
    if set(DIFFS) == want:
        print(f"CONFIRMED: {len(DIFFS)} probes return a refusal code different from the one the cited prose sentence mandates "
              "(per-set mapping, schema-invalid manifest, owner-command missing manifest, migration dest manifest)")
        return 0
    print(f"NOT REPRODUCED: differing probes = {sorted(DIFFS)}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
