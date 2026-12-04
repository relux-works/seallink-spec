#!/usr/bin/env python3
"""PoC LEDGER-03: D20-DEC-5 "observed alien script vs truncated history" classification is under-specified and the
reference adapter deviates from it -> conformant Tier-1 stacks reach different verdicts on the same confirmed chain,
and the reference permanently bricks a registration that a previous owner handed over through a consensus-valid
but non-"exact" name script.

Live evidence (private loopback-only Namecoin Core nc28.0 regtest, fixtures in this directory):
  S3 (fixture_noncanonical_cleanup_live_regtest.json.gz): owner D1 transfers `id/s3-drops` to D2 at h=280 with the name
     script  OP_NAME_UPDATE <name> <{}> OP_DROP OP_DROP OP_DROP <P2WPKH(D2)>  (CNameScript accepts any run of
     OP_DROP/OP_2DROP/OP_NOP); nc28.0 mined it, lists it in name_history, and D2 spent it normally at h=281 and h=282.
  S1 (fixture_tier1_tier2_split_live_regtest.json.gz): owner A transfers to B at h=214 with value bytes ff fe on a
     plain P2WPKH(B) output; B self-updates at h=215.

For each, the PoC evaluates Tier1Verifier.resolve_name (require_writer=true) on (a) the ChainView the reference adapter
(tools/nc_rpc_adapter.py ColdNamecoinObserver) actually produced, and (b) ChainViews that differ ONLY in how that one
observed entry is classified, following the literal prose (SPEC-02 §2.2 / §3.2: keep the entry, history_truncated =
false, owner_policy = unsupported_script) or the alternative reading (trailing script is a supported P2WPKH -> key).
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("NOT REPRODUCED: repo root not found")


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

    spec02 = (repo / "spec/SPEC-02-ledger-and-names.md").read_text().splitlines()

    def cite(needle):
        for i, ln in enumerate(spec02, 1):
            if needle in ln:
                j = ln.index(needle)
                print(f"  spec/SPEC-02-ledger-and-names.md:{i}: ...{ln[max(0, j - 70): j + len(needle) + 90]}...")
                return True
        print(f"  MISSING: {needle!r}")
        return False

    print("(1) Normative text")
    ok = cite("MUST match one of the three exact prefix forms")
    ok &= cite("`OP_NAME_UPDATE <name> <value> OP_2DROP OP_DROP <scriptPubKey>`")
    ok &= cite("**Namecoin `nc28.0` data-push & `CNameScript` strictness:**")
    ok &= cite("carrying a non-UTF-8 value, non-minimal push, legacy `P2PKH` output, or spent non-template `P2WSH`")
    ok &= cite("Observed consensus-valid hostile scripts (`unsupported_script`) MUST remain present in `updates[]` with `history_truncated = false`")
    ok &= cite("reserving `history_truncated = true` strictly for missing/truncated RPC history or broken spend chains")
    src = (repo / "tools/seallink_ref.py").read_text().splitlines()
    for i, ln in enumerate(src, 1):
        if "if script[pos : pos + 2] != bytes([OP_2DROP, OP_DROP]):" in ln:
            print(f"  tools/seallink_ref.py:{i}: parse_name_output_raw requires exactly OP_2DROP OP_DROP: {ln.strip()}")

    def lineages(c, name):
        nr = c["name_registrations"][name]
        return [c["names"][name]] + (nr if isinstance(nr, list) else [nr])

    def resolve(c, name, pol, genesis, upto):
        c = copy.deepcopy(c)
        for lin in lineages(c, name):
            lin["updates"] = [u for u in lin["updates"] if u["confirmed_height"] <= upto]
        v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=genesis, enabled_modules=["core", "artifact-notarization"])
        _, err = v.resolve_name(name, sv.ChainView(c), expected_owner_policy=pol, require_writer=True)
        return err or "ADMIT"

    # ------------------------------------------------------------------ S3
    s3 = json.load(gzip.open(here / "fixture_noncanonical_cleanup_live_regtest.json.gz", "rt"))
    name, pol, gen, cv = s3["name"], s3["expected_owner_policy"], s3["genesis"], s3["chain_view_reference_adapter"]
    print(f"(2) S3 live name_history of {name} (node {s3['node_subversion']}):")
    for h in s3["live_name_history"]:
        print(f"    h={h['height']} {h['txid'][:16]}.. script={h['script_hex']}")
    weird = next(h for h in s3["live_name_history"] if h["height"] == 280)
    ok &= "7575750014" in weird["script_hex"]
    nxt = sl.parse_raw_tx(bytes.fromhex(s3["next_tx_hex"]), allow_empty_vout=True)
    spends_weird = any(i["prev_txid"] == weird["txid"] and i["prev_vout"] == weird["vout"] and len(i["witness"]) == 2 for i in nxt["vin"])
    print(f"    h=281 spends the h=280 output with a 2-item P2WPKH witness: {spends_weird}")
    ok &= spends_weird
    lin = cv["names"][name]
    print(f"    reference adapter lineage: heights={[u['confirmed_height'] for u in lin['updates']]} "
          f"history_truncated={lin.get('history_truncated')} first_error_height={lin.get('first_error_height')}")
    ok &= lin.get("history_truncated") is True and 280 not in [u["confirmed_height"] for u in lin["updates"]]

    wt = cv["txs"][weird["txid"]]
    pk1 = s3["chain_view_reference_adapter"]["names"][name]["updates"][1]["owner_policy"]["pk"]
    pk2 = [u for u in lin["updates"] if u["confirmed_height"] == 281][0]["owner_policy"]["pk"]

    def s3_view(owner_pol):
        c = copy.deepcopy(cv)
        for ln in lineages(c, name):
            ln["history_truncated"] = False
            ln.pop("first_error_height", None)
            ups = ln["updates"]
            i279 = next(i for i, u in enumerate(ups) if u["confirmed_height"] == 279)
            ups.insert(i279 + 1, {
                "block_hash": wt["block_hash"], "block_time": wt["block_time"], "confirmed_height": 280, "op": "NAME_UPDATE",
                "output_script_hex": weird["script_hex"], "owner_policy": owner_pol,
                "prev_input": {"sighash_bytes": [1], "txid": ups[i279]["txid"], "vout": ups[i279]["vout"],
                               "witness_policy": {"kind": "key", "pk": pk1}},
                "txid": weird["txid"], "version": 28928, "vout": weird["vout"]})
            u281 = next(u for u in ups if u["confirmed_height"] == 281)
            u281["prev_input"] = {"sighash_bytes": [1], "txid": weird["txid"], "vout": weird["vout"],
                                  "witness_policy": {"kind": "key", "pk": pk2}}
        return c

    views = {"reference adapter (history_truncated=true)": cv,
             "prose: entry kept, unsupported_script": s3_view({"kind": "unsupported_script", "spk_hex": weird["script_hex"][-44:]}),
             "alt reading: entry kept, key(D2)": s3_view({"kind": "key", "pk": pk2})}
    print("(3) S3 Tier-1 resolve_name verdicts (require_writer=true):")
    s3res = {}
    for lab, c in views.items():
        s3res[lab] = [resolve(c, name, pol, gen, h) for h in (280, 281, 282)]
        print(f"    {lab:44s} tip 280/281/282 -> {s3res[lab]}")
    ok &= s3res["reference adapter (history_truncated=true)"] == ["NAME_HISTORY_UNAVAILABLE"] * 3
    ok &= len({tuple(v) for v in s3res.values()}) == 3

    # ------------------------------------------------------------------ S1
    s1 = json.load(gzip.open(here / "fixture_tier1_tier2_split_live_regtest.json.gz", "rt"))["S1_nonutf8_value_on_transfer"]
    n1, p1, g1, c1 = s1["name"], s1["expected_owner_policy"], s1["genesis"], s1["chain_view"]
    e214 = [u for u in c1["names"][n1]["updates"] if u["confirmed_height"] == 214][0]
    raw = sl.parse_name_output_raw(bytes.fromhex(e214["output_script_hex"]))
    print(f"(4) S1 h=214 transfer output: value={raw['value_bytes'].hex()} trailing={raw['trailing_script_pubkey']} "
          f"reference adapter owner_policy={e214['owner_policy']['kind']}")
    c1p = copy.deepcopy(c1)
    for ln in lineages(c1p, n1):
        for u in ln["updates"]:
            if u["confirmed_height"] == 214:
                u["owner_policy"] = {"kind": "unsupported_script", "spk_hex": raw["trailing_script_pubkey"]}
    r_ref = [resolve(c1, n1, p1, g1, h) for h in (214, 215)]
    r_pro = [resolve(c1p, n1, p1, g1, h) for h in (214, 215)]
    print(f"    reference adapter (key)                      tip 214/215 -> {r_ref}")
    print(f"    prose SPEC-02 §2.2/§3.2 (unsupported_script) tip 214/215 -> {r_pro}")
    ok &= e214["owner_policy"]["kind"] == "key" and raw["value_bytes"] == b"\xff\xfe" and r_ref[1] == "ADMIT" and r_pro[1] != "ADMIT"

    if ok:
        print("CONFIRMED: the same confirmed name histories get different Tier-1 verdicts depending on how one observed name "
              "output is classified (reference adapter vs literal SPEC-02 §2.2/§3.2), and the reference adapter turns a "
              "consensus-valid OP_DROP-run transfer into permanent NAME_HISTORY_UNAVAILABLE for the new owner")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())
