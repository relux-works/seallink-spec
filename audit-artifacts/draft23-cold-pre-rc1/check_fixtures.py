"""Read-only independent cross-check of vector facts. Run from the repository root."""

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path


def objects(value, path=()):
    if isinstance(value, dict):
        yield path, value
        for key, item in value.items():
            yield from objects(item, path + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from objects(item, path + (str(index),))


def merge(base, patch):
    if not isinstance(patch, dict):
        return patch
    result = dict(base) if isinstance(base, dict) else {}
    for key, val in patch.items():
        if val is None:
            result.pop(key, None)
        else:
            result[key] = merge(result.get(key), val)
    return result


def name_tail(script):
    """Parse the consensus name prefix (argument pushes then DROP/2DROP/NOP)."""
    buf = bytes.fromhex(script)
    if not buf or buf[0] not in (0x51, 0x52, 0x53):
        return None
    i = 1
    for _ in range({0x51: 1, 0x52: 3, 0x53: 2}[buf[0]]):
        if i >= len(buf):
            return None
        op = buf[i]
        i += 1
        if op <= 75:
            n = op
        elif op in (76, 77, 78):
            width = 1 << (op - 76)
            if i + width > len(buf):
                return None
            n = int.from_bytes(buf[i : i + width], "little")
            i += width
        else:
            return None
        i += n
    end = i
    while end < len(buf) and buf[end] in (0x6D, 0x75, 0x61):
        end += 1
    return buf[end:] if end > i else None


def contexts(doc):
    """Enumerate full ChainViews including alternate step states and merged traces."""
    if "cases" in doc:
        for case in doc["cases"]:
            label = case.get("id", case.get("code"))
            verdict = case.get("expected_verdict", "REFUSE")
            exc = case.get("allow_malformed_chain") is True
            if exc:
                counts["explicit_exemption_" + verdict] += 1
                if verdict != "REFUSE":
                    errors["positive_optout"].append(label)
            for path, obj in objects(case["inputs"]):
                if path[-1:] == ("chain",):
                    # For a step-local chain, use the corresponding step's contract objects.
                    scope = case["inputs"]
                    for component in path[:-1]:
                        scope = (
                            scope[int(component)]
                            if isinstance(scope, list)
                            else scope[component]
                        )
                    yield label + "/" + "/".join(path), obj, scope, exc, verdict
        return
    for path, obj in objects(doc):
        if path[-1:] == ("chain_state",):
            yield "/".join(path), obj, doc, False, "trace"
        if path[-1:] == ("initial_chain_state",):
            yield "/".join(path), obj, doc, False, "trace"
            if "confirm_use_tx_patch" in doc:
                obj = merge(obj, doc["confirm_use_tx_patch"])
                yield "confirm_use_tx_patch", obj, doc, False, "trace"
                patch = doc["child_1_trace"]["step_f_new_nonce_replay"]["chain_patch"]
                yield "step_f_new_nonce_replay", merge(obj, patch), doc, False, "trace"
            for i, step in enumerate(doc.get("steps", [])):
                if "chain_patch" in step:
                    obj = merge(obj, step["chain_patch"])
                    yield f"steps/{i}/chain_patch", obj, doc, False, "trace"
        if path[:1] == ("negative_chainview_schema_fixtures",) and path[-1:] == (
            "object",
        ):
            yield doc[path[0]][int(path[1])]["id"], obj, {}, False, "schema-negative"


def check(label, chain, scope, verdict):
    schema_probe = verdict == "schema-negative"

    # These purpose-built direct ABI rejection probes can have deliberately ill-typed fields.
    # Keep their diagnostics visible as a separate population.
    def test(rule, condition, detail=""):
        counts[("schema_evaluated/" if schema_probe else "evaluated/") + rule] += 1
        if not condition:
            errors[("schema_probe/" if schema_probe else "") + rule].append(
                f"{label} {detail}".rstrip()
            )

    txs = chain.get("txs", {})
    blocks = chain["blocks"]
    tip = chain["tip_height"]
    bracket = chain.get("observation_bracket")
    expected_tip = (chain["tip_hash"], tip)
    if isinstance(bracket, dict):
        test(
            "tip_bracket",
            bracket.get("consistent") is True
            and all(
                (bracket.get(edge, {}).get("hash"), bracket.get(edge, {}).get("height"))
                == expected_tip
                for edge in ("start", "end")
            ),
        )
    else:
        test("tip_bracket", False, "missing or ill-typed")
    recheck = chain.get("rebracket_tip")
    if isinstance(recheck, dict):
        test(
            "rebracket_tip",
            (recheck.get("hash"), recheck.get("height")) == expected_tip,
        )
    if recheck is not None and not isinstance(recheck, dict):
        test("rebracket_tip", False, "ill-typed")
    for block, height in blocks.items():
        test("block_within_tip", height <= tip, block)
    test("block_height_unique", len(blocks) == len(set(blocks.values())))
    confirmed = {
        txid: t["confirmed_height"]
        for txid, t in txs.items()
        if isinstance(t.get("confirmed_height"), int)
    }
    names = []
    for lineage in chain.get("names", {}).values():
        names.extend(lineage.get("updates", []))
    for lineages in chain.get("name_registrations", {}).values():
        for lineage in lineages:
            names.extend(lineage.get("updates", []))
    pending_names = [
        u for l in chain.get("names", {}).values() for u in l.get("mempool_updates", [])
    ]
    pending_names.extend(
        u
        for ls in chain.get("name_registrations", {}).values()
        for l in ls
        for u in l.get("mempool_updates", [])
    )
    claims = defaultdict(set)
    slots = defaultdict(set)
    hints = {}
    inputs = {}
    for u in names:
        txid = u["txid"]
        if "confirmed_height" not in u:
            continue
        confirmed.setdefault(txid, u["confirmed_height"])
        test(
            "name_active_height",
            blocks.get(u.get("block_hash")) == u["confirmed_height"] <= tip,
            txid,
        )
        prev = u.get("prev_input")
        if prev:
            claims[(prev["txid"], prev["vout"])].add(txid)
            counts["name_prev_inputs"] += 1
        slots[(txid, u["vout"])].add(u["output_script_hex"])
    for u in pending_names:
        if "output_script_hex" in u and "txid" in u and "vout" in u:
            slots[(u["txid"], u["vout"])].add(u["output_script_hex"])
    for txid, tx in txs.items():
        rows = tx.get("inputs")
        if isinstance(rows, list):
            inputs[txid] = {(r["prev_txid"], r["prev_vout"]) for r in rows}
        if txid in confirmed:
            if isinstance(rows, list):
                test("duplicate_tx_input", len(rows) == len(inputs[txid]), txid)
            test(
                "tx_active_height",
                blocks.get(tx.get("block_hash")) == confirmed[txid] <= tip,
                txid,
            )
            for coin in inputs.get(txid, set()):
                claims[coin].add(txid)
        for n, out in tx.get("outputs", {}).items():
            coin = (txid, int(n))
            slots[coin].add(out["script_pubkey_hex"])
            if out.get("spent_by_txid") is not None:
                hints[coin] = out["spent_by_txid"]
    for txid, source in [(k, t) for k, t in txs.items()] + [
        (u["txid"], u) for u in [*names, *pending_names] if "txid" in u
    ]:
        explicit = source.get("opreturns", [])
        indexed = txs.get(txid, {}).get("outputs", {})
        alias = source.get("opreturn_hex")
        if alias:
            test(
                "bare_opreturn_hex",
                any(o["script_pubkey_hex"] == alias for o in explicit)
                or any(o["script_pubkey_hex"] == alias for o in indexed.values()),
                txid,
            )
        seen_vouts = set()
        for op in explicit:
            if "vout" in op:
                idx = op["vout"]
                test("duplicate_opreturn_vout", idx not in seen_vouts, txid)
                seen_vouts.add(idx)
                slots[(txid, idx)].add(op["script_pubkey_hex"])
            else:
                counts["opreturn_omits_vout"] += 1
    for u in names:
        prev = u.get("prev_input")
        if prev and u["txid"] in inputs:
            test(
                "history_prevout_matches_inputs",
                (prev["txid"], prev["vout"]) in inputs[u["txid"]],
                u["txid"],
            )
    for txid, tx in txs.items():
        rows = tx.get("inputs")
        if isinstance(rows, list):
            for row in rows:
                parent = (
                    txs.get(row["prev_txid"], {})
                    .get("outputs", {})
                    .get(str(row["prev_vout"]), {})
                )
                if "script_pubkey_hex" in parent and "prevout_script_pubkey_hex" in row:
                    test(
                        "input_prevout_script_matches_output",
                        parent["script_pubkey_hex"] == row["prevout_script_pubkey_hex"],
                        txid,
                    )
    for coin, scripts in slots.items():
        test("vout_collision", len(scripts) == 1, str(coin))
    for coin, spenders in claims.items():
        test("competing_confirmed_spends", len(spenders) == 1, str(coin))
        for s in spenders:
            if coin[0] in confirmed and s in confirmed:
                test("parent_height", confirmed[coin[0]] <= confirmed[s], str(coin))
        parent = txs.get(coin[0], {})
        if parent:
            test(
                "confirmed_spends_mempool_parent",
                not (parent.get("in_mempool") is True or parent.get("mempool") is True),
                str(coin),
            )
        if coin in hints:
            test("hint_matches_confirmed", spenders == {hints[coin]}, str(coin))
    for coin, spender in hints.items():
        if spender in inputs:
            test("hint_matches_inputs", coin in inputs[spender], str(coin))
        else:
            reason = (
                "spender_absent" if spender not in txs else "spender_inputs_unobserved"
            )
            counts[reason + "/" + verdict] += 1
    for u in names:
        if u.get("firstupdate_self_funded") is not True:
            continue
        txid = u["txid"]
        rows = txs.get(txid, {}).get("inputs")
        if not isinstance(rows, list):
            counts["self_funding_inputs_unobserved/" + verdict] += 1
            continue
        scripts = []
        for row in rows:
            parent = (
                txs.get(row["prev_txid"], {})
                .get("outputs", {})
                .get(str(row["prev_vout"]), {})
            )
            scripts.extend(
                raw
                for raw in [
                    row.get("prevout_script_pubkey_hex"),
                    parent.get("script_pubkey_hex"),
                ]
                if isinstance(raw, str) and raw.startswith("51")
            )
        if scripts:
            try:
                suffix = name_tail(u["output_script_hex"])
                test(
                    "self_funded_scripts",
                    bool(suffix) and all(name_tail(raw) == suffix for raw in scripts),
                    txid,
                )
            except ValueError:
                test("self_funded_scripts", False, "ill-typed hex")
        else:
            counts["self_funding_name_new_unobserved"] += 1
    # BIP-113 MTP is a property of the block and is non-decreasing along the active chain.
    times = defaultdict(set)
    for height, mtp in chain.get("block_times", {}).items():
        times[int(height)].add(mtp)
    for record in [*txs.values(), *names]:
        height, mtp = record.get("confirmed_height"), record.get("block_time")
        if (
            height is not None
            and mtp is not None
            and blocks.get(record.get("block_hash")) == height
        ):
            times[height].add(mtp)
    if "tip_median_time_past" in chain:
        times[tip].add(chain["tip_median_time_past"])
    previous_max = None
    for height, mtps in sorted(times.items()):
        test("one_mtp_per_block", len(mtps) == 1, f"h={height} mtp={sorted(mtps)}")
        if previous_max is not None:
            test(
                "monotone_block_mtp",
                min(mtps) >= previous_max,
                f"h={height} mtp={min(mtps)} prev={previous_max}",
            )
        previous_max = max(mtps)
    contracts = {}
    assents = []
    for _, obj in objects(scope):
        if obj.get("type") == "seallink-contract/1" and "seal" in obj:
            # Fixture contract IDs hash the restricted JCS of these unsigned objects.
            raw = json.dumps(
                obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            contracts[hashlib.sha256(raw).hexdigest()] = obj["seal"]["txid"]
        if (
            obj.get("type") == "seallink-assent/1"
            and obj.get("target_type") == "seallink-contract/1"
        ):
            assents.append(obj)
    for a in assents:
        tx = txs.get(contracts.get(a["target_id"]), {})
        if isinstance(tx.get("block_time"), int):
            test(
                "seal_time_vs_assent",
                tx["block_time"] <= a["issued_at"],
                a["target_id"],
            )
        else:
            reason = (
                "target_absent"
                if a["target_id"] not in contracts
                else "seal_mtp_absent"
            )
            counts["assent_" + reason + "/" + verdict] += 1


def impossible_witness_example():
    """Check a P2WPKH witness actually used by the trace's positive issuance check."""
    doc = json.loads(Path("vectors/trace-01-mail-offline-revoke.json").read_bytes())
    step = doc["steps"][0]
    assert step["expected_verdict"] == "ADMIT"
    issuance = step["invocation"]["object"]["payload"]["proof_path"][0]["issuance_txid"]
    tx = doc["initial_chain_state"]["txs"][issuance]
    vin = tx["inputs"][0]
    sig, pk = map(bytes.fromhex, vin["witness"])
    spk = bytes.fromhex(vin["prevout_script_pubkey_hex"])
    assert (
        spk
        == b"\x00\x14" + hashlib.new("ripemd160", hashlib.sha256(pk).digest()).digest()
    )
    assert sig == bytes.fromhex("30440220" + "11" * 32 + "0220" + "22" * 32 + "01")
    field = 2**256 - 2**32 - 977
    order = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
    r = int.from_bytes(sig[4:36], "big")
    nonresidue = pow((r**3 + 7) % field, (field - 1) // 2, field) == field - 1
    if r + order >= field and nonresidue:
        errors["positive_mineability"].append(
            f"trace-01#step-1 h={tx['confirmed_height']} issuance={issuance} vin=0 "
            "r+n >= p and Legendre(r^3+7,p) = -1"
        )
    return vin["witness"][0]


counts = Counter()
errors = defaultdict(list)
placeholder_signature = impossible_witness_example()
for filename in sorted(Path("vectors").glob("*.json")):
    doc = json.loads(filename.read_bytes())
    population = Counter()
    for path, chain, scope, excluded, verdict in contexts(doc):
        population["exempt" if excluded else verdict] += 1
        if not excluded:
            check(f"{filename.stem}/{path}", chain, scope, verdict)
            if verdict in {"ADMIT", "ADMIT_AUTONOMOUS", "ADMIT_WARD", "UNCERTAIN"}:
                has_placeholder = any(
                    tx.get("confirmed_height") is not None
                    and isinstance(tx.get("inputs"), list)
                    and any(
                        vin.get("prevout_script_pubkey_hex", "").startswith("0014")
                        and vin.get("witness", [None])[0:1] == [placeholder_signature]
                        for vin in tx["inputs"]
                    )
                    for tx in chain.get("txs", {}).values()
                )
                if has_placeholder:
                    counts["positive_with_impossible_p2wpkh/" + verdict] += 1
    print(filename.name, dict(sorted(population.items())))
print("Counts", json.dumps(counts, sort_keys=True))
for code, examples in sorted(errors.items()):
    print(code, len(examples), json.dumps(examples[:5]))
raise SystemExit(any(not k.startswith("schema_probe/") for k in errors))
