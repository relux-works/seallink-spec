#!/usr/bin/env python3
"""PC-08 (= S2-H08(b) = S2 contradiction C4): `history_truncated` is mandatory in prose, optional in
the schema, omitted by the reference adapter and silently defaulted to `false` by the verifier.

Class: II (prose vs schema vs reference ABI producer/consumer)
Severity: LOW-MEDIUM (cross-implementation determinism; fail-open default for any ChainView
          producer that omits the flag on a truncated lineage)

Claim
-----
SPEC-02:69 defines every lineage as `{registration, history_truncated, first_error_height?,
updates, mempool_updates?}` with "per-registration `history_truncated: bool`" (only
`first_error_height` and `mempool_updates` are marked optional), and SPEC-02:56 says every
adapter "MUST supply the following exact fields ... (omitted or malformed fields fail closed
as indicated)".  conformance/schemas/chainview.schema.json#/$defs/ChainViewLineage requires only
["registration", "updates"].

The reference implements neither reading strictly:
  * the reference cold observer (tools/nc_rpc_adapter.py ColdNamecoinObserver.build_chain_view)
    emits `history_truncated` ONLY when it is true and omits it for a clean lineage;
  * the reference verifier treats an omitted flag exactly like an explicit `false`
    (`rec.get("history_truncated", False)`), never failing closed.
So a clean-room verifier that implements SPEC-02:56/69 as written refuses every ChainView
the reference adapter produces for a clean name (and the 32 ADMIT name_resolve vectors that
omit the flag), while a clean-room adapter that follows the schema and omits the flag on a
truncated lineage gets a fail-open "complete history" from the reference verifier.

This PoC drives the public ColdNamecoinObserver API with an injected in-process fake
namecoind (dependency injection of the read_rpc callable), and the public Tier1Verifier API.

Control (same code path): a lineage whose name_history contains an unparseable entry makes
the adapter emit `history_truncated: true`, and the verifier refuses NAME_HISTORY_UNAVAILABLE;
an explicit `false` and an omitted flag give the identical verdict.

Spec anchors
  spec/SPEC-02-ledger-and-names.md:56   (MUST supply exact fields; omitted fields fail closed)
  spec/SPEC-02-ledger-and-names.md:69   (`history_truncated: bool` is a non-optional lineage member)
  conformance/schemas/chainview.schema.json:155-158 (ChainViewLineage.required = [registration, updates])
Code anchors
  tools/nc_rpc_adapter.py:1860-1868     (lin_rec omits history_truncated unless truncated)
  tools/seallink_verifier.py:4526, 4556, 5146, 7299 (`.get("history_truncated", False)` default)

Proposed minimal fix
  Make the flag required everywhere: add "history_truncated" to ChainViewLineage.required,
  always emit it from the adapter (`lin_rec["history_truncated"] = bool(lin_truncated[l_idx])`),
  and make the verifier fail closed (NAME_HISTORY_UNAVAILABLE / ORIGIN_STATUS_INCOMPLETE) when it
  is absent; migrate the vectors.  Alternatively, amend SPEC-02:69 to `history_truncated?`
  with "omitted means false" so the documents agree with the reference.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-08"
NAME = "id/pc08"


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


class FakeNamecoind:
    """Minimal deterministic regtest node: NAME_NEW -> self-funded FIRSTUPDATE -> SIGHASH_ALL self-update."""

    def __init__(self, *, corrupt_history: bool) -> None:
        sk = sl.deterministic_privkey("pc08-owner")
        self.pk = sl.compressed_pubkey(sk)
        self.owner_policy = {"kind": "key", "pk": self.pk}
        spk = sl.compile_script_policy(self.owner_policy)[0]
        sig = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"   # placeholder DER, SIGHASH_ALL
        rand = b"\x07" * 20
        name_b = NAME.encode()
        self.genesis = h("pc08-genesis")
        self.tip = 110
        self.hashes = {0: self.genesis, **{i: h(f"pc08-block-{i}") for i in range(90, self.tip + 1)}}
        self.by_hash = {bh: hh for hh, bh in self.hashes.items()}
        self.new_txid, self.fu_txid, self.up_txid, self.bad_txid = h("pc08-new"), h("pc08-fu"), h("pc08-up"), h("pc08-bad")

        def tx(txid: str, height: int, vin: list, vout: list) -> dict[str, Any]:
            return {"txid": txid, "version": 0x7100, "blockhash": self.hashes[height],
                    "confirmations": self.tip - height + 1, "vin": vin, "vout": vout}

        self.txs = {
            self.new_txid: tx(self.new_txid, 100, [], [
                {"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": sl.encode_name_output(
                    "NAME_NEW", spk, hash20=sl.hash160(rand + name_b)).hex()}}]),
            self.fu_txid: tx(self.fu_txid, 101, [
                {"txid": self.new_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [sig, self.pk]}], [
                {"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": sl.encode_name_output(
                    "NAME_FIRSTUPDATE", spk, name=name_b, rand=rand, value=b"").hex()}}]),
            self.up_txid: tx(self.up_txid, 102, [
                {"txid": self.fu_txid, "vout": 0, "sequence": 0xFFFFFFFF, "scriptSig": {"hex": ""}, "txinwitness": [sig, self.pk]}], [
                {"n": 0, "value_sat": 1_000_000, "scriptPubKey": {"hex": sl.encode_name_output(
                    "NAME_UPDATE", spk, name=name_b, value=b"").hex()}}]),
            # Unparseable history entry (garbage name script) used only by the truncated control.
            self.bad_txid: tx(self.bad_txid, 103, [], [{"n": 0, "value_sat": 0, "scriptPubKey": {"hex": "53ff"}}]),
        }
        self.history = [
            {"txid": self.fu_txid, "vout": 0, "height": 101},
            {"txid": self.up_txid, "vout": 0, "height": 102},
        ] + ([{"txid": self.bad_txid, "vout": 0, "height": 103}] if corrupt_history else [])

    def header(self, bh: str) -> dict[str, Any]:
        hh = self.by_hash[bh]
        return {"hash": bh, "height": hh, "time": 1_800_000_000 + 600 * hh,
                "mediantime": 1_800_000_000 + 600 * hh - 300, "confirmations": self.tip - hh + 1}

    def __call__(self, method: str, *args: Any) -> Any:
        if method == "getblockchaininfo":
            return {"chain": "regtest", "blocks": self.tip, "headers": self.tip, "bestblockhash": self.hashes[self.tip],
                    "initialblockdownload": False, "mediantime": self.header(self.hashes[self.tip])["mediantime"]}
        if method == "getblockhash":
            if args[0] in self.hashes:
                return self.hashes[args[0]]
            raise RuntimeError("error code: -8\nerror message:\nBlock height out of range")
        if method == "getblockheader":
            return self.header(args[0])
        if method == "getindexinfo":
            return {"txindex": {"synced": True, "best_block_height": self.tip}}
        if method == "getrawmempool":
            return []
        if method == "getrawtransaction":
            if args[0] in self.txs:
                return copy.deepcopy(self.txs[args[0]])
            raise RuntimeError("error code: -5\nerror message:\nNo such mempool or blockchain transaction.")
        if method == "name_history":
            if args[0] == NAME:
                return copy.deepcopy(self.history)
            raise RuntimeError("error code: -4\nerror message:\nname not found")
        raise RuntimeError(f"error code: -32601\nerror message:\nMethod not found ({method})")


def observe(corrupt: bool) -> tuple[dict[str, Any], FakeNamecoind]:
    node = FakeNamecoind(corrupt_history=corrupt)
    obs = nca.ColdNamecoinObserver(node, [], network="regtest", clock_mode="regtest_deterministic",
                                   allow_local_clock_for_testing=True)
    return obs.build_chain_view(extra_names=[NAME]), node


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))

    # ---- 1. Reference adapter output for a clean name: the "MUST supply" member is absent ----
    view, node = observe(corrupt=False)
    lineage = view["names"][NAME]
    schema_ok = sv.validate_against_schema(cv_schema, view) is None
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=node.genesis, enforce_schemas=True, require_jsonschema=True)
    rec, err = v.resolve_name(NAME, sv.ChainView(view), expected_owner_policy=node.owner_policy)
    print(f"adapter clean lineage keys = {sorted(lineage)}  schema_ok={schema_ok}  resolve_name -> {err or 'ADMIT'}")
    defect_adapter = "history_truncated" not in lineage and schema_ok and err is None and rec is not None

    # Explicit false and omitted flag are indistinguishable to the verifier.
    view_false = copy.deepcopy(view)
    view_false["names"][NAME]["history_truncated"] = False
    view_false["name_registrations"][NAME][-1]["history_truncated"] = False
    _, err_false = v.resolve_name(NAME, sv.ChainView(view_false), expected_owner_policy=node.owner_policy)
    print(f"same view with explicit history_truncated=false -> {err_false or 'ADMIT'}")

    # ---- 2. Control on the same path: a corrupt history entry makes the adapter emit true ----
    view_t, node_t = observe(corrupt=True)
    lin_t = view_t["names"][NAME]
    schema_ok_t = sv.validate_against_schema(cv_schema, view_t) is None
    v_t = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=node_t.genesis, enforce_schemas=True, require_jsonschema=True)
    _, err_t = v_t.resolve_name(NAME, sv.ChainView(view_t), expected_owner_policy=node_t.owner_policy)
    print(f"adapter corrupt lineage: history_truncated={lin_t.get('history_truncated')} first_error_height={lin_t.get('first_error_height')} schema_ok={schema_ok_t} resolve_name -> {err_t}")
    control_ok = lin_t.get("history_truncated") is True and schema_ok_t and err_t == "NAME_HISTORY_UNAVAILABLE" and err_false is None

    # ---- 3. The conformance corpus itself depends on "omitted == false" ----
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    admits = [c for c in doc["cases"] if c["runner"] == "name_resolve" and c["expected_verdict"] == "ADMIT"]
    omit = [c for c in admits if "history_truncated" not in c["inputs"]["chain"]["names"][c["inputs"]["name"]]]
    sample = next(c for c in omit if c["id"] == "bnd-name-history-exact-max-steps-admit")
    got = bss.execute_security_case(sample)
    print(f"corpus: {len(omit)}/{len(admits)} ADMIT name_resolve vectors omit the flag; e.g. {sample['id']} -> {got}")
    corpus_ok = len(omit) == len(admits) and got == ("ADMIT", None)

    if defect_adapter and control_ok and corpus_ok:
        print("SPEC-02:56/69 mandatory member is omitted by the reference producer and defaulted to false by the reference consumer.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"defect_adapter={defect_adapter} control_ok={control_ok} corpus_ok={corpus_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
