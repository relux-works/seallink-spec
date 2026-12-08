#!/usr/bin/env python3
"""Supplemental, read-only RUNNERS §2.2 fixture audit. Independent of the Rust runner."""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def name_trailing_script(encoded):
    """Skip the Namecoin prefix and consensus drop sequence to recover the locking script."""
    try:
        script = bytes.fromhex(encoded)
        count = {0x51: 1, 0x52: 3, 0x53: 2}.get(script[0])
        if count is None:
            return None
        offset = 1
        for _ in range(count):
            length = script[offset]
            offset += 1
            if 0x4C <= length <= 0x4E:
                width = 1 << (length - 0x4C)
                length = int.from_bytes(script[offset : offset + width], "little")
                offset += width
            elif length > 75:
                return None
            offset += length
        if script[offset] not in (0x61, 0x6D, 0x75):
            return None
        while script[offset] in (0x61, 0x6D, 0x75):
            offset += 1
        return script[offset:]
    except (ValueError, IndexError):
        return None


def snapshots(node, path=()):
    if isinstance(node, list):
        for index, child in enumerate(node):
            yield from snapshots(child, (*path, index))
    if isinstance(node, dict):
        if {"blocks", "tip_hash", "tip_height"} <= node.keys():
            yield path, node
            return
        for key, child in node.items():
            yield from snapshots(child, (*path, key))


def indexed_frame(tx, script):
    return any(
        output.get("script_pubkey_hex") == script and output.get("value_sat") == 0
        for output in tx.get("outputs", {}).values()
    )


def transaction_defects(txs, blocks, positive):
    confirmed_spends = {}
    for txid, tx in txs.items():
        height = tx.get("confirmed_height")
        if height is None:
            continue
        if blocks.get(tx.get("block_hash")) != height:
            yield "confirmed transaction active block", txid
        if (
            positive
            and tx.get("opreturn_hex")
            and not indexed_frame(tx, tx["opreturn_hex"])
        ):
            yield "unbacked transaction opreturn_hex", txid
        for prev in tx.get("inputs", []):
            key = (prev["prev_txid"], prev["prev_vout"])
            if key in confirmed_spends and confirmed_spends[key] != txid:
                yield "competing confirmed spends", key
            confirmed_spends[key] = txid
            parent = txs.get(key[0], {})
            parent_height = parent.get("confirmed_height")
            if parent_height is not None and parent_height > height:
                yield "parent after child", key
            output = parent.get("outputs", {}).get(str(key[1]), {})
            if output.get("spent_by_txid") not in (None, txid):
                yield "spent_by_txid conflicts with confirmed spend", key
    for txid, tx in txs.items():
        for vout, output in tx.get("outputs", {}).items():
            spender = txs.get(output.get("spent_by_txid"), {})
            if "inputs" in spender and not any(
                prev["prev_txid"] == txid and prev["prev_vout"] == int(vout)
                for prev in spender["inputs"]
            ):
                yield "indexed spender omits referenced input", (txid, vout)


def lineage_defects(lineage, txs, blocks, positive):
    previous_height = -1
    for update in lineage.get("updates", []):
        height = update.get("confirmed_height")
        if height is None:
            continue
        txid = update["txid"]
        if previous_height > height:
            yield "out-of-order confirmed lineage", txid
        previous_height = height
        block_hash = update.get("block_hash")
        if blocks.get(block_hash) != height:
            yield "lineage active block", txid
        tx = txs.get(txid, {})
        if tx and (
            tx.get("confirmed_height") != height or tx.get("block_hash") != block_hash
        ):
            yield "transaction vs lineage confirmation", txid
        if (
            positive
            and update.get("opreturn_hex")
            and not indexed_frame(tx, update["opreturn_hex"])
        ):
            yield "unbacked lineage opreturn_hex", txid
        vout = update.get("vout")
        script = tx.get("outputs", {}).get(str(vout), {}).get("script_pubkey_hex", "")
        frames = update.get("opreturns", []) + tx.get("opreturns", [])
        if script.startswith("6a") or any(
            frame.get("vout") == vout for frame in frames
        ):
            yield "shared name and OP_RETURN vout", txid
        if update.get("firstupdate_self_funded") and tx:
            name_new = []
            for entry in tx.get("inputs", []):
                prev = (
                    txs.get(entry["prev_txid"], {})
                    .get("outputs", {})
                    .get(str(entry["prev_vout"]), {})
                )
                script = entry.get(
                    "prevout_script_pubkey_hex", prev.get("script_pubkey_hex", "")
                )
                if script.startswith("51"):
                    name_new.append(name_trailing_script(script))
            if (
                name_new
                and name_trailing_script(update.get("output_script_hex", ""))
                not in name_new
            ):
                yield "NAME_NEW vs self-funded FIRSTUPDATE locking script", txid


def defects(chain, positive):
    tip, blocks, txs = chain["tip_height"], chain["blocks"], chain.get("txs", {})
    if any(height > tip for height in blocks.values()):
        yield "active block above tip", tip
    if chain["tip_hash"] in blocks and blocks[chain["tip_hash"]] != tip:
        yield "active tip height", tip
    for side in ("start", "end"):
        ref = chain.get("observation_bracket", {}).get(side)
        if ref and (ref.get("height") != tip or ref.get("hash") != chain["tip_hash"]):
            yield "observation bracket vs tip", side
    yield from transaction_defects(txs, blocks, positive)
    for lineage in chain.get("names", {}).values():
        yield from lineage_defects(lineage, txs, blocks, positive)
    for history in chain.get("name_registrations", {}).values():
        for lineage in history:
            yield from lineage_defects(lineage, txs, blocks, positive)


def main():
    counts = Counter()
    vector_root = ROOT / "vectors"
    floor = json.loads((ROOT / "conformance/floor.json").read_text())
    suites = [
        p
        for p in floor["required_vector_suites"]
        if p.startswith("security-conformance-")
        or p.startswith("refusal-coverage-matrix")
    ]
    if len(suites) != 4:
        raise ValueError("expected the matrix and three pinned security suites")
    for filename in suites:
        path = vector_root / filename
        with path.open() as source:
            cases = json.load(source)["cases"]
        for case in cases:
            if case.get("allow_malformed_chain"):
                counts["exempt_cases"] += 1
                continue
            positive = case.get("expected_verdict", "REFUSE") != "REFUSE"
            for location, chain in snapshots(case["inputs"]):
                counts["snapshots_checked"] += 1
                for check, subject in defects(chain, positive):
                    counts["findings"] += 1
                    print(
                        json.dumps(
                            {
                                "suite": filename,
                                "case": case.get("id", case.get("code")),
                                "location": location,
                                "check": check,
                                "subject": subject,
                            }
                        )
                    )
    print(
        json.dumps(
            {
                key: counts[key]
                for key in ("snapshots_checked", "exempt_cases", "findings")
            }
        )
    )
    return int(counts["findings"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
