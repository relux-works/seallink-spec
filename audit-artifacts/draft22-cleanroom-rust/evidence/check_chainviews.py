#!/usr/bin/env python3
"""Audit supplied ChainView snapshots, independently of the Rust outcome evaluator."""
import collections
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[3]
TRACE_SUITES = (
    "trace-01-mail-offline-revoke",
    "trace-02-guardian-succession-assent",
    "trace-03-delegation-pool-single-use",
    "trace-04-agent-guardian-intake",
)
CASE_SUITES = ("security-conformance", "refusal-coverage-matrix")


def snapshots(value, path, owner=None):
    if isinstance(value, dict):
        if {"txs", "blocks", "names", "genesis", "tip_height"} <= value.keys():
            yield path, value, owner
            return
        for key, child in value.items():
            yield from snapshots(child, f"{path}/{key}", value)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            yield from snapshots(child, f"{path}/{idx}", None)


def cases(suite):
    file = ROOT / "vectors" / f"{suite}.json"
    doc = json.loads(file.read_bytes())
    if suite in TRACE_SUITES:
        yield suite[:8], None, "TRACE", False, doc
        return
    # Security uses compact cases. The matrix uses indented per-case code fields.
    lines = {}
    key = "code" if suite == "refusal-coverage-matrix" else "id"
    for line_no, line in enumerate(file.read_text().splitlines(), start=1):
        entry = line.strip().removesuffix(",")
        if suite == "refusal-coverage-matrix" and line.startswith('      "code": '):
            lines[json.loads(entry.split(":", 1)[1])] = line_no
        elif entry.startswith("{") and entry.endswith("}"):
            row = json.loads(entry)
            if key in row:
                lines[row[key]] = line_no
    for row in doc["cases"]:
        identifier = row[key]
        yield (identifier, lines.get(identifier), row.get("expected_verdict", "REFUSE"),
               row.get("allow_malformed_chain", False), row["inputs"])


def name_tail(hex_script, opcode, arity):
    """Extract the trailing script from a recognized binary name prefix."""
    raw = bytes.fromhex(hex_script or "")
    if not raw or raw[0] != opcode:
        return None
    at = 1
    for _ in range(arity):
        if at >= len(raw):
            return None
        length = raw[at]
        at += 1
        if 76 <= length <= 78:
            width = (1, 2, 4)[length - 76]
            if at + width > len(raw):
                return None
            length = int.from_bytes(raw[at:at + width], "little")
            at += width
        elif length > 75:
            return None
        at += length
        if at > len(raw):
            return None
    start = at
    while at < len(raw) and raw[at] in (0x61, 0x6d, 0x75):
        at += 1
    if not any(byte in (0x6d, 0x75) for byte in raw[start:at]):
        return None
    return raw[at:]


def check_registration(update, txs):
    if update.get("op") != "NAME_FIRSTUPDATE" or not update.get("firstupdate_self_funded"):
        return
    inputs = txs.get(update["txid"], {}).get("inputs")
    if not inputs:
        return
    first_tail = name_tail(update.get("output_script_hex"), 0x52, 3)
    if first_tail is None:
        return
    # Only independent materialization of every actual prevout can disprove
    # the asserted funding source. Witness-program projections may omit a name prefix.
    prevouts = [txs.get(i["prev_txid"], {}).get("outputs", {}).get(str(i["prev_vout"]), {})
                .get("script_pubkey_hex") for i in inputs]
    if None not in prevouts and all(name_tail(spk, 0x51, 1) != first_tail for spk in prevouts):
        yield "contradiction", "self-funded-without-matching-name-new", {
            "registration": update["txid"], "input_count": len(inputs),
        }


def check_assent_mtp(context, chain):
    """Check explicitly paired contract/seal and assent containers only."""
    bundle = context.get("bundle", {})
    for holder, pairs in ((context, (("contract", "assents"), ("contract", "assent"),
                                     ("contract_env", "contract_assents"),
                                     ("framework_contract_env", "framework_assents"))),
                          (bundle, (("contract", "contract_assents"),
                                    ("framework_contract", "framework_assents")))):
        if not isinstance(holder, dict):
            continue
        for contract_key, assent_key in pairs:
            contract = holder.get(contract_key)
            if not isinstance(contract, dict):
                continue
            seal = contract.get("seal", {})
            if not isinstance(seal, dict):
                continue
            tx = chain["txs"].get(seal.get("txid"), {})
            if "confirmed_height" not in tx or "block_time" not in tx:
                continue
            assents = holder.get(assent_key, [])
            if isinstance(assents, dict):
                assents = [assents]
            digest = hashlib.sha256(json.dumps(contract, separators=(",", ":"), sort_keys=True,
                                              ensure_ascii=False).encode()).hexdigest()
            for assent in assents or []:
                if not isinstance(assent, dict):
                    continue
                payload = assent.get("payload", {})
                if payload.get("target_id") != digest or payload.get("target_type") != "seallink-contract/1":
                    continue
                issued = payload.get("issued_at")
                if isinstance(issued, int) and tx["block_time"] > issued:
                    yield "contradiction", "contract-seal-mtp-after-assent-issued-at", {
                        "contract_field": contract_key, "seal_txid": seal["txid"],
                        "block_time": tx["block_time"], "issued_at": issued,
                    }


def anomalies(chain):
    """Separate contradiction from missing reverse-link evidence in sparse views."""
    txs = chain["txs"]
    blocks = chain["blocks"]
    tip = chain["tip_height"]
    if any(height > tip for height in blocks.values()):
        yield "contradiction", "active-block-above-tip", {"tip": tip, "max": max(blocks.values())}
    if len(set(blocks.values())) < len(blocks):
        yield "contradiction", "nonunique-active-height", {}
    for end in ("start", "end"):
        point = chain["observation_bracket"].get(end, {})
        if point.get("height") != tip or point.get("hash") != chain["tip_hash"]:
            yield "contradiction", f"bracket-{end}-differs-from-tip", {
                "tip": [tip, chain["tip_hash"]], "observed": point,
            }
    spends = {}
    for txid, tx in txs.items():
        height = tx.get("confirmed_height")
        if height is None:
            continue
        if blocks.get(tx.get("block_hash")) != height:
            yield "contradiction", "confirmed-height-not-in-active-map", {"txid": txid, "height": height}
        if tx.get("opreturn_hex") and not tx.get("opreturns"):
            yield "representation", "bare-opreturn-on-confirmed-tx", {"txid": txid}
        for inp in tx.get("inputs", []):
            prev, vout = inp["prev_txid"], inp["prev_vout"]
            outpoint = f"{prev}:{vout}"
            first_spender = spends.setdefault(outpoint, txid)
            if first_spender != txid:
                yield "contradiction", "competing-confirmed-spends", {
                    "outpoint": outpoint, "spenders": [first_spender, txid],
                }
            parent = txs.get(prev)
            if parent is None:
                continue
            parent_height = parent.get("confirmed_height")
            if parent_height is not None and parent_height > height:
                yield "contradiction", "spender-before-parent", {
                    "parent": prev, "spender": txid, "heights": [parent_height, height],
                }
            elif parent_height is None and (parent.get("in_mempool") or parent.get("mempool")):
                yield "contradiction", "confirmed-spend-of-mempool-parent", {"outpoint": outpoint, "spender": txid}
            output = parent.get("outputs", {}).get(str(vout))
            if output is not None and output.get("spent_by_txid") != txid:
                yield "reverse-link", "confirmed-spend-missing-or-wrong-output-marker", {
                    "outpoint": outpoint, "spender": txid, "marker": output.get("spent_by_txid"),
                }
        for vi, output in tx.get("outputs", {}).items():
            spender = output.get("spent_by_txid")
            if not spender:
                continue
            evidence = {"outpoint": f"{txid}:{vi}", "spender": spender}
            if spender not in txs:
                yield "incomplete-evidence", "marked-spender-not-in-tx-table", evidence
                continue
            if "inputs" not in txs[spender]:
                yield "incomplete-evidence", "marked-spender-omits-inputs", evidence
                continue
            if not any(i["prev_txid"] == txid and i["prev_vout"] == int(vi) for i in txs[spender]["inputs"]):
                yield "contradiction", "marked-spender-input-list-does-not-spend-output", evidence
    lineages = list(chain["names"].values())
    for registrations in chain.get("name_registrations", {}).values():
        lineages.extend(registrations)
    checked_updates = set()
    for lineage in lineages:
        for update in lineage.get("updates", []):
            txid = update["txid"]
            entry = (txid, update["vout"])
            if entry not in checked_updates:
                checked_updates.add(entry)
                yield from check_registration(update, txs)
            indexed = txs.get(txid, {}).get("outputs", {}).get(str(update["vout"]), {})
            if indexed.get("script_pubkey_hex", "").startswith("6a"):
                yield "contradiction", "name-vout-is-opreturn-script", {"outpoint": f'{txid}:{update["vout"]}'}
            frames = txs.get(txid, {}).get("opreturns", []) + update.get("opreturns", [])
            if any(frame.get("vout") == update["vout"] for frame in frames):
                yield "contradiction", "name-and-opreturn-share-vout", {"outpoint": f'{txid}:{update["vout"]}'}


def main():
    counts = collections.Counter()
    flags = collections.Counter()
    observations = []
    for suite in (*CASE_SUITES, *TRACE_SUITES):
        for case_id, line, verdict, exempt, value in cases(suite):
            def record(kind, issue, evidence, path):
                observations.append(dict(suite=suite, line=line, id=case_id, verdict=verdict, path=path,
                                         classification=kind, observation=issue, details=evidence))

            if exempt:
                flags["case_optouts"] += 1
                if verdict != "REFUSE":
                    record("scope", "malformed-chain-optout-on-positive-case", {}, "")
                continue
            for path, chain, owner in snapshots(value, ""):
                counts[suite] += 1
                if isinstance(owner, dict) and owner.get("chain") is chain:
                    for kind, issue, evidence in check_assent_mtp(owner, chain):
                        record(kind, issue, evidence, path)
                for kind, issue, evidence in anomalies(chain):
                    record(kind, issue, evidence, path)
    summary = {
        "nonexempt_full_snapshots": dict(sorted(counts.items())),
        "optouts": flags["case_optouts"],
        "checks": ["block height ceiling and uniqueness", "bracket start/end equality to tip",
                   "confirmed block membership", "competing confirmed spends", "parent/spender height order",
                   "reverse spent_by_txid linkage", "indexed name/opreturn output collisions", "bare confirmed opreturn_hex",
                   "self-funded FIRSTUPDATE name tails with all prevout scripts materialized",
                   "materialized contract seal MTP and explicitly paired assent times"],
        "scope": ("Stored full snapshots in case inputs and traces. Each appearance counts, including nested journal steps. "
                  "Bare opreturn_hex is disallowed on positives. A missing tx or input list in a sparse view is separately "
                  "classified from contradictory listed inputs. This scan does not replay patches, reconstruct transaction "
                  "scripts from serialized transactions, check private evidence, or verify signatures. MTP/assent checks use supplied times and explicit pairings."),
        "observations": observations,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
