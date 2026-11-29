#!/usr/bin/env python3
"""Recompute the bounded standards-review observations. Offline; no wallet, network or external effect.

Run with the candidate checkout as --repo (the containing checkout is the default).
The published fixtures provide legitimate inputs, not the oracle for the independent comparisons.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import inspect
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any

HERE = Path(__file__).resolve().parent
GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def canonical(x: Any) -> bytes:
    """Independent encoder only for these ASCII-member, integer-bounded fixtures; not a full RFC 8785 parser."""
    return json.dumps(
        x, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tag(name: str, b: bytes) -> bytes:
    h = sha(name.encode("ascii"))
    return sha(h + h + b)


def result(r: Any) -> dict:
    return {"verdict": r.verdict, "code": r.refusal_code}


class Review:
    def __init__(self, root: Path) -> None:
        sys.path.insert(0, str(root / "tools"))
        import seallink_ref as sl
        import seallink_verifier as sv
        import build_refusal_matrix as rm
        import build_draft16_suite as ds
        import build_draft11_suite as logs
        import build_security_suite as sec

        self.sl, self.sv, self.rm, self.ds, self.logs, self.sec = (
            sl,
            sv,
            rm,
            ds,
            logs,
            sec,
        )
        self.root = root
        data = json.loads((root / "vectors/security-conformance.json").read_text())
        self.cases = {c["id"]: c for c in data["cases"]}

    def inputs(self, name: str) -> dict:
        return copy.deepcopy(self.cases[name]["inputs"])

    def quotas(self) -> dict:
        """One permitted read must fit two independent one-unit caps; compare singles and an ordinary pair."""
        sl, sv = self.sl, self.sv

        def one(labels: list[tuple[str, str]]) -> dict:
            fx = self.rm._base_invocation_fixture()
            p = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
            p["capabilities"][0]["quotas"] = [
                {
                    "kind": "seallink/count",
                    "resource": r,
                    "unit": u,
                    "max": "1",
                    "window": "term",
                }
                for r, u in labels
            ]
            g = sl.sign_envelope(p, [fx["_keys"]["alice_gr"]["sk"]])
            iv = copy.deepcopy(fx["invocation"]["payload"])
            link = iv["proof_path"][0]
            link["grant_id"] = sl.object_id(p)
            fx["chain"]["txs"][link["issuance_txid"]]["opreturn_hex"] = (
                sl.encode_opreturn(1, self.ds._issuance_digest(g)).hex()
            )
            fx["bundle"]["grants"] = [g]
            inv = sl.sign_envelope(iv, [fx["_keys"]["agent_req"]["sk"]])
            v, j = sv.Tier1Verifier(), sv.FencedJournal.from_dict(fx["journal"])
            z = v.admit_and_reserve(
                inv,
                fx["bundle"],
                sv.ChainView(fx["chain"]),
                j,
                fx["executor_cfg"],
                actual_message_meta=fx.get("actual_message_meta"),
            )
            return {
                **result(z),
                "labels": labels,
                "entries": len(j.entries),
                "both_wire_valid": all(
                    v.verify_wire_bytes(sl.jcs_encode(o))[0] for o in (g, inv)
                ),
            }

        a, b, c = (
            ("book|volume", "pages"),
            ("book", "volume|pages"),
            ("book", "illustrations"),
        )
        return {
            k: one(q)
            for k, q in [("a", [a]), ("b", [b]), ("ab", [a, b]), ("ac", [a, c])]
        }

    def restart(self) -> dict:
        """Round-trip one nonce on the *same* chain, with its exact external witness. No cross-chain operation."""
        sv = self.sv
        j = sv.FencedJournal("ab" * 32)
        assert j.bind_chain("main", GENESIS) is None
        j.append(
            "nonce",
            {
                "scope": "auth",
                "nonce": "3a" * 32,
                "invocation_id": "4b" * 32,
                "expires_at": 1800000000,
            },
        )
        r = sv.FencedJournal.replay_persisted_entries(
            j.journal_id,
            copy.deepcopy(j.entries),
            witness_pos=j.witness_pos,
            witness_commitment=j.witness_commitment,
        )
        return {
            "before": j.chain_scope,
            "after": r.chain_scope,
            "nonce_kept": j.nonces == r.nonces,
            "commitment_kept": j.commitment == r.commitment,
            "continuity": r.check_continuity(),
            "pos": r.pos,
        }

    def manifest(self) -> dict:
        """Both branches have already removed auth. A legitimate reorg should not erase that removal mark."""
        sl, sv = self.sl, self.sv
        i = self.inputs("d16-h07-verify-set-entry-auth-admit")
        v, ch = sv.Tier1Verifier(), sv.ChainView(i["chain"])
        name = i["owner_name"]
        nr, err = v.resolve_name(name, ch)
        assert nr is not None and err is None
        reg = nr["registration"]
        j = sv.FencedJournal("ac" * 32)
        # This correctly shaped, previously witnessed manifest-head is from the old, now orphaned branch.
        j.append(
            "manifest-head",
            {
                "name": name,
                "registration": reg,
                "seq": 4,
                "manifest_sha256": sha(b"previous confirmed manifest").hex(),
                "anchoring_txid": sha(b"old branch anchor").hex(),
                "removed_sets": {"auth": 3},
            },
        )
        old = next(iter(j.manifest_heads.values()))
        assert (
            old["removed_sets"] == {"auth": 3}
            and ch.get_tx(old["anchoring_txid"]) is None
        )
        man = self.rm.bind_sets_manifest(
            i["chain"], name, nr["owner_policy"], reg, seq=5
        )
        ch = sv.ChainView(i["chain"])
        nr, err = v.resolve_name(name, ch)
        assert err is None and not man.get("sets", {}).get("auth")
        m, err = v.resolve_manifest(name, nr, {name: man}, ch, j, record_head=True)
        new = next(iter(j.manifest_heads.values()))
        # Separate default-path control: an ordinary named login starts with an empty journal.
        ai = self.inputs("d15-hw-auth-challenge-ssh-ed25519-admit")
        aj = sv.FencedJournal.from_dict(ai["journal"])
        login = v.verify_auth_challenge(
            ai["challenge"],
            sv.ChainView(ai["chain"]),
            aj,
            ai["service_id"],
            ai.get("manifests"),
            auth_proof=ai["auth_proof"],
        )
        return {
            "replacement_accepted": err is None and m == man,
            "removed_before": old.get("removed_sets", {}),
            "removed_after": new.get("removed_sets", {}),
            "replacement_contains_auth": "auth" in man.get("sets", {}),
            "positive_login": result(login),
            "login_journal_kinds": [e["kind"] for e in aj.entries],
            "login_heads_recorded": len(aj.manifest_heads),
        }

    def rbf(self) -> dict:
        """Pure hash identity experiment: replan the fees of three legitimate checkpoints; do not submit fraud or close a log."""
        sl = self.sl
        ec = self.logs._build_log_ecosystem(
            "standards-review", role="cred", with_4_checkpoints=True
        )
        a, b, c = [ec[k]["payload"] for k in ("cp1_env", "cp2_env", "cp3_env")]
        oid = lambda x: sha(canonical(x)).hex()
        assert oid(a) == b["prev_checkpoint_id"] and oid(b) == c["prev_checkpoint_id"]

        def history(p: dict, q: dict) -> str:
            return sl.rfc9162_mth(
                [sl.ckpt_leaf(1, oid(p)), sl.ckpt_leaf(2, oid(q))]
            ).hex()

        assert c["checkpoints_root"] == history(a, b)
        # T1 changes fee input / txid, not P1. Its descendants must spend the new physical outputs.
        b2 = {
            **b,
            "prev_log_outpoint": {"txid": sha(b"replacement T1").hex(), "vout": 1},
        }
        c2 = {
            **c,
            "prev_log_outpoint": {"txid": sha(b"replacement T2").hex(), "vout": 1},
            "prev_checkpoint_id": oid(b2),
            "checkpoints_root": history(a, b2),
        }

        def compare(x: dict, y: dict) -> dict:
            strip = lambda z: {
                k: val for k, val in z.items() if k != "prev_log_outpoint"
            }
            state_equal = oid(strip(x)) == oid(strip(y))
            assert state_equal == (
                sl.checkpoint_state_id(x) == sl.checkpoint_state_id(y)
            )
            return {
                "state_id_equal": state_equal,
                "batch_equal": x["batch_root"] == y["batch_root"],
                "denials_equal": x["denials_root"] == y["denials_root"],
                "changed_fields": sorted(k for k in x if x[k] != y[k]),
            }

        return {"seq2": compare(b, b2), "seq3": compare(c, c2)}

    def budget(self) -> dict:
        """Observe debits on the unchanged, small positive two-handover case with the default limit; no stress test."""
        fn = self.sv.Tier1Verifier._verify_0x14_utxo_chain
        ls, start = inspect.getsourcelines(fn)
        debit = start + next(
            i for i, line in enumerate(ls) if "steps_left -= 1" in line
        )
        frames, events = {}, []

        def watch(frame, event, arg):
            if frame.f_code is not fn.__code__:
                return None
            if event == "call":
                entry = {
                    "seq": frame.f_locals["seq"],
                    "visits": 0,
                    "starting_budget": None,
                }
                events.append(entry)
                frames[id(frame)] = entry
            elif event == "line" and frame.f_lineno == debit:
                entry = frames[id(frame)]
                if entry["visits"] == 0:
                    entry["starting_budget"] = frame.f_locals["steps_left"]
                entry["visits"] += 1
            elif event == "return":
                frames.pop(id(frame), None)
            return watch

        c = self.cases["d14-b07-log-handover-2hop-iterative-admit"]
        prior = sys.gettrace()
        sys.settrace(watch)
        try:
            verdict, code = self.sec.execute_security_case(
                {k: v for k, v in c.items() if not k.startswith("expected")}
            )
        finally:
            sys.settrace(prior)
        return {"verdict": verdict, "code": code, "walks": events}

    def spv(self) -> dict:
        """Only genuine accepted mainnet headers; compare cold bootstrap, paging and authenticated MTP coverage."""
        sv = self.sv
        archive = json.loads((HERE / "fixtures/namecoin-mainnet.json").read_text())[
            "headers"
        ]
        bs = {x["h"]: x for x in archive}
        for k in range(13):
            hdr = bytes.fromhex(bs[k]["hex"])
            assert len(hdr) == 80 and sha(sha(hdr))[::-1].hex() == bs[k]["hash"]
            if k:
                assert hdr[4:36][::-1].hex() == bs[k - 1]["hash"]
        i = self.inputs("d16-b09-tier2-mainnet-height0-exact-work-admit")
        verifier = sv.Tier1Verifier(enabled_modules=["core", "artifact-notarization"])
        fn = sv.Tier1Verifier.verify_tier2_name_history_page
        ls, n = inspect.getsourcelines(fn)
        median_line = n + next(j for j, l in enumerate(ls) if "mtp11 = sorted(" in l)

        def page(lo, hi, minimum, trusted=None):
            p = copy.deepcopy(i["page"])
            p["headers"] = [
                {"height": k, "header_hex": bs[k]["hex"]} for k in range(lo, hi + 1)
            ]
            p["next_header_checkpoint"].update(
                block_hash=bs[hi]["hash"], height=hi, nbits_hex=bs[hi]["bits"]
            )
            checked = []

            def count(frame, event, arg):
                if frame.f_code is not fn.__code__:
                    return None
                if event == "line" and frame.f_lineno == median_line:
                    checked.append(frame.f_locals["h_num"])
                return count

            prior = sys.gettrace()
            sys.settrace(count)
            try:
                r = verifier.verify_tier2_name_history_page(
                    p,
                    i["expected_owner_policy"],
                    minimum_chainwork=minimum,
                    current_time=bs[12]["time"] + 7200,
                    trusted_checkpoint=trusted,
                )
            finally:
                sys.settrace(prior)
            return {
                **result(r),
                "returned_checkpoint": bool(
                    (r.details or {}).get("next_header_checkpoint")
                ),
                "median_checks_at": checked,
            }

        bound = int(bs[2]["chainwork"], 16)
        chk = {
            "height": 10,
            "block_hash": bs[10]["hash"],
            "nbits_hex": bs[10]["bits"],
            "epoch_start_time": bs[0]["time"],
        }
        return {
            "work_at_height_2": bound,
            "whole_0_2": page(0, 2, bound),
            "first_0_1": page(0, 1, bound),
            "control_0_1": page(0, 1, int(bs[1]["chainwork"], 16)),
            "full_mtp": page(
                10,
                12,
                bound,
                {**chk, "recent_11_times": [bs[k]["time"] for k in range(11)]},
            ),
            "short_mtp": page(
                10, 12, bound, {**chk, "recent_11_times": [bs[10]["time"]]}
            ),
            "work_4999": bs[4999]["chainwork"],
            "work_5000": bs[5000]["chainwork"],
        }

    def membership_gate(self) -> dict:
        """An unsigned public image card contains no authentication algorithm, proof or assertion."""
        sv, sl = self.sv, self.sl
        card = self.inputs("d13-c2-card-avatar-and-links-admit")["object"]

        def check(label):
            c = copy.deepcopy(card)
            av = c["avatar"]
            c["avatars"] = {label: av}
            err = sv.validate_against_schema(
                "schemas/card.schema.json", c, require_jsonschema=True
            )
            ok, code = sv.Tier1Verifier().verify_wire_bytes(sl.jcs_encode(c))
            return {"schema_pass": err is None, "wire": "ADMIT" if ok else code}

        return {
            "ordinary": check("developer"),
            "opaque_context_label": check("client_data_hex"),
        }

    def ssh(self) -> dict:
        """Use OpenSSH itself on an unchanged public fixture (verification only)."""
        obj = self.inputs("d15-hw-auth-challenge-ssh-ed25519-admit")["challenge"]
        z = obj["signatures"]["sigs"][0]
        pk = bytes.fromhex(z["pk"])
        sig = bytes.fromhex(z["sig"])
        d = tag(obj["payload"]["type"], canonical(obj["payload"]))
        field = lambda x: struct.pack(">I", len(x)) + x
        pk_blob = field(b"ssh-ed25519") + field(pk)
        sig_blob = field(b"ssh-ed25519") + field(sig)
        ns, alg = b"seallink-v1", b"sha512"
        message = (
            b"SSHSIG"
            + field(ns)
            + field(b"")
            + field(alg)
            + field(hashlib.sha512(d).digest())
        )
        assert message == self.sl.sshsig_preimage(d)
        path = shutil.which("ssh-keygen")
        if not path:
            return {"preimage_bytes": len(message), "openssh_exit": None}
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "signers").write_text(
                "fixture ssh-ed25519 " + base64.b64encode(pk_blob).decode() + "\n"
            )
            wrapper = (
                b"SSHSIG"
                + struct.pack(">I", 1)
                + field(pk_blob)
                + field(ns)
                + field(b"")
                + field(alg)
                + field(sig_blob)
            )
            encoded = base64.b64encode(wrapper).decode()
            (t / "signature").write_text(
                "-----BEGIN SSH SIGNATURE-----\n"
                + "\n".join(encoded[i : i + 70] for i in range(0, len(encoded), 70))
                + "\n-----END SSH SIGNATURE-----\n"
            )
            p = subprocess.run(
                [
                    path,
                    "-Y",
                    "verify",
                    "-f",
                    str(t / "signers"),
                    "-I",
                    "fixture",
                    "-n",
                    ns.decode(),
                    "-s",
                    str(t / "signature"),
                ],
                input=d,
                capture_output=True,
                timeout=10,
            )
        return {"preimage_bytes": len(message), "openssh_exit": p.returncode}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=HERE.parents[1])
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    r = Review(args.repo.resolve())
    out = {
        f: getattr(r, f)()
        for f in (
            "quotas",
            "restart",
            "manifest",
            "rbf",
            "budget",
            "spv",
            "membership_gate",
            "ssh",
        )
    }
    from interop import authority, credentials, forward_range, gates, quorum, sparse

    out["controls"] = {
        "authority": authority(r),
        "credentials": credentials(r),
        "gates": gates(r),
        "forward_range": forward_range(r),
        "quorum": quorum(r),
        "sparse": sparse(r),
    }
    doc = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(doc)
    else:
        print(doc, end="")


if __name__ == "__main__":
    main()
