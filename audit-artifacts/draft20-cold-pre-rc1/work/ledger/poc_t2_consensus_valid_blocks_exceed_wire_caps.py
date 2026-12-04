#!/usr/bin/env python3
"""PoC LEDGER-01: Tier-2 SPV wire caps are tighter than Namecoin consensus -> a miner can make name histories
permanently un-carriable by ANY schema-valid `seallink-tier2-name-history/1` page.

Evidence is a fixture captured from a private, loopback-only Namecoin Core nc28.0 (`/Satoshi:28.0.0/`, version 280000)
regtest node (fixture_t2_caps_live_regtest.json.gz, built by the ledger slice; every block in it was ACCEPTED into the
active chain by nc28.0 consensus, see `live_evidence`):

  * block 124: ordinary block whose coinbase is 450,181 B (900,362 hex chars) and which confirms the victim's
    OP_NAME_UPDATE.  Schema / PROFILE cap: `coinbase_tx_hex <= 800000` hex chars.
  * block 130: AuxPoW block whose parent `coinbase_branch` has 33 entries (block 131: 1000 entries).
    Schema / PROFILE cap: `coinbase_branch <= 32`, presented in PROFILE-artifact §3.1 as part of `CAuxPow::check`.

The PoC (offline, read-only) shows for both: (1) the schema refuses the page, (2) the reference refuses the page,
(3) the SAME page is ADMITTED by the SAME reference once only the cap is lifted (schema enforcement off, and for the
branch case the one `len(coinbase_branch) > 32` test removed from `verify_namecoin_auxpow`) -- i.e. the proof is
otherwise a valid PoW/Merkle/witness-commitment/signature proof of a consensus-valid chain, and (4) a control page
over ordinary blocks is admitted unchanged.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import inspect
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("NOT REPRODUCED: repo root (tools/seallink_verifier.py) not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=None)
    args = ap.parse_args()
    here = Path(__file__).resolve().parent
    repo = args.repo.resolve() if args.repo else find_repo(here)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import seallink_ref as sl  # noqa: E402
    import seallink_verifier as sv  # noqa: E402
    import jsonschema  # noqa: E402
    from referencing import Registry, Resource  # noqa: E402

    fx = json.load(gzip.open(here / "fixture_t2_caps_live_regtest.json.gz", "rt"))
    ok = True

    # ---------------------------------------------------------------- normative text
    prof = (repo / "profiles/PROFILE-artifact-v1.md").read_text().splitlines()
    adr = (repo / "decisions/ADR-027-mandatory-spv-checkpoint-and-pruned-sidecar-pattern.md").read_text().splitlines()
    def cite(lines, path, needle):
        for i, ln in enumerate(lines, 1):
            if needle in ln:
                j = ln.index(needle)
                print(f"  {path}:{i}: ...{ln[max(0, j - 90): j + len(needle) + 60]}...")
                return True
        print(f"  MISSING in {path}: {needle!r}")
        return False
    print("(1) Normative caps and their stated rationale")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "`tx_hex`/`prevout_tx_hex`/`coinbase_tx_hex <= 800000` hex chars")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "**`len(coinbase_branch) <= 32`**")
    ok &= cite(prof, "profiles/PROFILE-artifact-v1.md", "When validating 80-byte Namecoin block header chains")
    ok &= cite(adr, "decisions/ADR-027", "enforce real Namecoin consensus wire caps")
    schema = json.loads((repo / "schemas/profile-artifact.schema.json").read_text())
    d = schema["$defs"]
    print(f"  schemas/profile-artifact.schema.json: SegWitNameUpdateProof.coinbase_tx_hex.maxLength="
          f"{d['SegWitNameUpdateProof']['properties']['coinbase_tx_hex']['maxLength']}, "
          f"AuxPowProof.coinbase_branch.maxItems={d['AuxPowProof']['properties']['coinbase_branch']['maxItems']}")

    # ---------------------------------------------------------------- live evidence (recorded)
    live = fx["live_evidence"]
    print(f"(2) Live nc28.0 evidence (node {live['node_subversion']} v{live['node_version']}, tip {live['tip_height']}):")
    for h in ("124", "129", "130", "131", "132"):
        e = live[h]
        print(f"  h={h} {e['block_hash'][:16]}.. confirmations={e['confirmations']} block={e['block_bytes']} B "
              f"coinbase={e['coinbase_bytes']} B auxpow.coinbase_branch={e['auxpow_coinbase_branch_len']}")
    ok &= live["124"]["confirmations"] >= 1 and live["124"]["coinbase_bytes"] * 2 > 800000
    ok &= live["130"]["confirmations"] >= 1 and live["130"]["auxpow_coinbase_branch_len"] == 33
    ok &= live["131"]["confirmations"] >= 1 and live["131"]["auxpow_coinbase_branch_len"] == 1000

    # ---------------------------------------------------------------- schema
    reg = Registry()
    for p in (repo / "schemas").glob("*.schema.json"):
        reg = reg.with_resource(p.name, Resource.from_contents(json.loads(p.read_text())))
    page_schema = {"$ref": "profile-artifact.schema.json#/$defs/Tier2NameHistoryPage"}
    val = jsonschema.Draft202012Validator(page_schema, registry=reg)

    def schema_errs(page):
        out = []
        for e in val.iter_errors(page):
            for sub in ([e] + list(e.context or [])):
                if sub.validator in ("maxLength", "maxItems"):
                    out.append(f"{'/'.join(str(x) for x in sub.absolute_path)} {sub.validator}={sub.validator_value}")
        return sorted(set(out)) or [e.message[:80] for e in val.iter_errors(page)]

    gen = fx["genesis"]
    pol = fx["owner_policy"]

    def verifier(**kw):
        return sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen,
                                enabled_modules=["core", "artifact-notarization"], **kw)

    def run(v, page, cp):
        r = v.verify_tier2_name_history_page(copy.deepcopy(page), pol, trusted_checkpoint=cp)
        det = r.details or {}
        return f"{r.verdict}/{r.refusal_code}" + (f" entries_seen={det.get('entries_seen')}" if det.get("entries_seen") else "") + (
            " bridged_pre_registration" if det.get("bridged_pre_registration") else "")

    # ---------------------------------------------------------------- case A: oversize coinbase (miner-controlled)
    pa, cpa = fx["page_A_big_coinbase"], fx["checkpoint_A"]
    print("(3) Page A: Page-1 history of id/ledger-victim, update #2 confirmed in block 124 (450 kB coinbase)")
    print(f"  coinbase_tx_hex lengths per update: {[len(u['coinbase_tx_hex']) for u in pa['updates']]}")
    ea = schema_errs(pa)
    print(f"  schema Tier2NameHistoryPage errors: {ea}")
    ra = run(verifier(), pa, cpa)
    ra_open = run(verifier(enforce_schemas=False), pa, cpa)
    print(f"  reference (as shipped)              : {ra}")
    print(f"  reference, only schema caps lifted  : {ra_open}")
    ok &= any("coinbase_tx_hex maxLength=800000" in x for x in ea) and ra.startswith("REFUSE") and ra_open.startswith("ADMIT")

    # ---------------------------------------------------------------- case B: deep AuxPoW coinbase branch
    pb, cpb = fx["page_B_bridge_over_deep_coinbase_branch"], fx["checkpoint_B"]
    pc_, cpc = fx["page_C_control_bridge"], fx["checkpoint_C"]
    print("(4) Page B: header-only bridge 129..132 (crosses AuxPoW coinbase_branch 33 @130 and 1000 @131)")
    eb = schema_errs(pb)
    print(f"  schema Tier2NameHistoryPage errors: {eb}")
    rb = run(verifier(), pb, cpb)
    rb_noschema = run(verifier(enforce_schemas=False), pb, cpb)
    src = inspect.getsource(sl.verify_namecoin_auxpow)
    needle = "if not isinstance(cb_br_ap, list) or len(cb_br_ap) > 32:"
    assert needle in src, "reference changed: coinbase_branch cap line not found"
    patched_src = src.replace(needle, "if not isinstance(cb_br_ap, list):")
    orig = sl.verify_namecoin_auxpow
    ns: dict = {}
    exec(compile(patched_src, "<verify_namecoin_auxpow without coinbase_branch<=32>", "exec"), sl.__dict__, ns)
    sl.verify_namecoin_auxpow = ns["verify_namecoin_auxpow"]
    try:
        rb_open = run(verifier(enforce_schemas=False), pb, cpb)
    finally:
        sl.verify_namecoin_auxpow = orig
    rc = run(verifier(), pc_, cpc)
    print(f"  reference (as shipped)                                   : {rb}")
    print(f"  reference, schema caps lifted                            : {rb_noschema}")
    print(f"  reference, schema caps lifted + `len(coinbase_branch)>32` removed: {rb_open}")
    print(f"  control bridge 132..134 (ordinary AuxPoW), as shipped    : {rc}")
    ok &= any("coinbase_branch maxItems=32" in x for x in eb) and rb.startswith("REFUSE") and rb_noschema.startswith("REFUSE")
    ok &= rb_open.startswith("ADMIT") and rc.startswith("ADMIT")

    # ---------------------------------------------------------------- consensus bounds (computed)
    print("(5) What nc28.0 consensus actually bounds (MAX_BLOCK_WEIGHT 4,000,000; stripped block incl. AuxPoW <= 1,000,000 B):")
    print("  coinbase_tx (miner): stripped <= ~1,000,000 B -> <= ~2,000,000 hex   (cap 800,000 = MAX_STANDARD_TX_WEIGHT relay policy)")
    print("  tx / prevout_tx (owner+miner, non-standard): total <= ~3,999,000 B -> <= ~8,000,000 hex (cap 800,000)")
    print("  AuxPoW coinbase_branch (miner): no CAuxPow::check bound; only block size -> <= ~31,000 entries (cap 32)")
    print("  AuxPoW chain_branch: <= 30 (consensus, matches cap); parent coinbase <= ~1,000,000 B (matches 2,000,000 hex cap)")

    if ok:
        print("CONFIRMED: nc28.0 accepted blocks (450 kB coinbase; AuxPoW coinbase_branch 33/1000) whose name-update / header "
              "proofs no schema-valid Tier-2 page can carry -- the reference refuses them only because of the 800000-hex and "
              "coinbase_branch<=32 caps, which are not Namecoin consensus rules")
        return 0
    print("NOT REPRODUCED: see output above")
    return 1


if __name__ == "__main__":
    sys.exit(main())
