"""Positive interoperability controls and draft.15 regression checks, layered over public fixtures."""

from __future__ import annotations

from collections import Counter
import copy

from observations import Review, canonical, result, sha, tag


def sparse(r: Review) -> dict:
    """Independent typed leaf/root and slot computation on each of the four published set kinds."""
    seed = bytes(range(32))
    out = {}
    for kind, depth in [("auth", 16), ("devices", 16), ("certs", 20), ("members", 34)]:
        inp = r.inputs(f"d16-h07-verify-set-entry-{kind}-admit")
        entry = inp["entry_proof"]["entry"]
        leaf_digest = tag(entry["type"], canonical(entry))
        t = tag("seallink-set-slot/1", seed + leaf_digest + bytes(4))
        slot = int.from_bytes(t[:8], "big") & ((1 << depth) - 1)
        cur = tag("seallink-merkle-leaf/1", leaf_digest)
        index = slot
        for level in range(depth):
            sib = tag(
                "seallink-set-mask/1",
                seed + bytes([level]) + (index ^ 1).to_bytes(8, "big"),
            )
            cur = tag("seallink-merkle-node/1", sib + cur if index & 1 else cur + sib)
            index >>= 1
        ref, proofs = r.sl.build_salted_set_merkle([entry], depth=depth, mask_seed=seed)
        proof = proofs[leaf_digest.hex()]
        head = inp["entry_proof"]["head"]
        out[kind] = {
            "depth": depth,
            "slot": slot,
            "independent_root": cur.hex(),
            "matches": ref == cur.hex(),
            "steps": len(proof["steps"]),
            "head_type": head["type"],
            "head_owner_field": "owner" in head,
            "head_kind": head["set_kind"],
        }
    return out


def authority(r: Review) -> dict:
    """A legal identity attribute label and a strictly stronger child posture should not cause false refusals."""
    sl, sv = r.sl, r.sv
    v = sv.Tier1Verifier()
    fo = r.rm._base_origin_fixture()
    commitment = sl.clause_commit(
        sha(b"public standards review salt").hex(), {"ref": "archived-key"}
    )
    labels = {}
    for name in ("registry_ref", "guardian_seal_pk"):
        p = copy.deepcopy(fo["origin_bundle"]["origin"]["payload"])
        p["claims"]["identity_commitments"] = {name: commitment}
        env = sl.sign_envelope(p, [fo["_keys"]["reg_cred"]["sk"]])
        ok, err = v.verify_wire_bytes(sl.jcs_encode(env))
        labels[name] = "ADMIT" if ok else err
    sk = sl.deterministic_p256_privkey("public test fixture: review only")
    spec = {
        "alg": "fido2-es256",
        "key": sl.p256_compressed_pubkey(sk),
        "rp_id": "station.example.org",
    }
    f = r.rm._delegation_fx()
    p, c = [copy.deepcopy(g["payload"]) for g in f["bundle"]["grants"]]
    p["delegate"]["groups"][0]["template"]["recipient_rule"] = {
        **spec,
        "mode": "exact_key",
        "presence": "up",
    }
    parent = sl.sign_envelope(p, [f["_keys"]["alice_gr"]["sk"]])
    c["parent"]["grant_id"] = sl.object_id(p)
    c["recipient"] = {**spec, "mode": "key", "presence": "uv"}
    child = sl.sign_envelope(c, [f["_del_k"]["sk"]])
    f["bundle"]["grants"] = [parent, child]
    ip = copy.deepcopy(f["invocation"]["payload"])
    for step, g in zip(ip["proof_path"], [parent, child]):
        step["grant_id"] = sl.object_id(g["payload"])
        f["chain"]["txs"][step["issuance_txid"]]["opreturn_hex"] = sl.encode_opreturn(
            1, r.ds._issuance_digest(g)
        ).hex()
    iv = sl.sign_envelope(
        ip,
        [sk],
        alg="fido2-es256",
        rp_id=spec["rp_id"],
        origin="https://station.example.org",
        fido2_flags=5,
    )
    enabled = sv.Tier1Verifier(enabled_modules=["core", "webauthn-fido2"])
    z = enabled.admit_and_reserve(
        iv,
        f["bundle"],
        sv.ChainView(f["chain"]),
        sv.FencedJournal.from_dict(f["journal"]),
        f["executor_cfg"],
        actual_message_meta=f.get("actual_message_meta"),
    )
    return {"identity_attributes": labels, "stronger_child": result(z)}


def quorum(r: Review) -> dict:
    """Exhaust the bounded revision-denominated arithmetic, not the entire guardian state machine."""
    n = 0
    for size in range(1, 33):
        for den in range(1, 33):
            for num in range(1, den + 1):
                for floor in range(1, size + 1):
                    # Smallest integer whose denominator-times-count meets the threshold.
                    needed = max(floor, 1 + (num * size - 1) // den)
                    assert (
                        r.sl.required_guardian_slots(
                            {"min": floor, "num": num, "den": den}, size
                        )
                        == needed
                    )
                    n += 1
    return {"comparisons": n, "all_match": True}


def credentials(r: Review) -> dict:
    """Read, revoke and reinstate through one journal on the release's authenticated ordinary item history."""
    j = r.sv.FencedJournal("bc" * 32)
    v = r.sv.Tier1Verifier()
    out = {}
    for phase, ident in [
        ("issued", "d15-cred-log-tracked-valid-admit"),
        ("revoked", "d15-cred-log-tracked-revoked-refuse"),
        ("reinstated", "d15-cred-log-tracked-reinstated-admit"),
    ]:
        i = r.inputs(ident)
        z = v.verify_credential(
            i["credential"],
            None,
            r.sv.ChainView(i["chain"]),
            journal=j,
            log_ctx=i["log_ctx"],
        )
        out[phase] = {**result(z), "closures": len(j.closures), "journal_pos": j.pos}
    return out


def forward_range(r: Review) -> dict:
    """Use the release's valid owner-authored confirmed history, changing only the reserved action selector.

    This is a declarative verifier-unit control, not eleven independently mined transactions.
    """
    base = r.inputs("d10-f3-name-history-0x15-critical-reserved-incomplete")
    rows = {}
    v = r.sv.Tier1Verifier()
    for action in range(0x15, 0x20):
        data = copy.deepcopy(base["chain"])
        update = data["names"][base["name"]]["updates"][-1]
        frame = bytearray.fromhex(update["opreturn_hex"])
        assert frame[:6] == bytes.fromhex("6a05534c4e4b") and frame[6] == 0x15
        frame[6] = action
        update["opreturn_hex"] = frame.hex()
        h = update["confirmed_height"]
        ch = r.sv.ChainView(data)
        row = []
        for height in (h - 1, h, h + 1, None):
            _, error = v.resolve_name(base["name"], ch, at_height=height)
            row.append(error or "ADMIT")
        rows[f"0x{action:02x}"] = row
    return rows


def gates(r: Review) -> dict:
    """Rerun retained case inputs at their declared module settings; no top-level expected verdict is passed to dispatch."""
    by_module = Counter()
    mismatch = []
    for c in r.cases.values():
        if not c["id"].startswith("d16-"):
            continue
        bare = {k: v for k, v in c.items() if not k.startswith("expected")}
        got = r.sec.execute_security_case(bare, require_jsonschema=True)
        by_module[c["module"]] += 1
        if got != (c["expected_verdict"], c["expected_refusal"]):
            mismatch.append(c["id"])
    return {
        "counts": dict(sorted(by_module.items())),
        "total": sum(by_module.values()),
        "disagreements": mismatch,
    }
