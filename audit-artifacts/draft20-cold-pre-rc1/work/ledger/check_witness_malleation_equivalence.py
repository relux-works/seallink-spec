#!/usr/bin/env python3
"""D20-DEC-4 systems check — is third-party witness malleation verifier-invisible for every template?

Under SegWit v0 CONSENSUS (MINIMALIF, LOW_S, NULLFAIL, MINIMALDATA are relay policy only) a block producer can,
without changing the txid or invalidating any signature:
  (a) re-encode every OP_IF selector to any other byte string with the same CastToBool value (<= 520 B),
  (b) flip every ECDSA signature (r, s) -> (r, n - s)  (high-S, still strict BIP-66 DER).
Witness item COUNT cannot be changed (P2WPKH exact 2 items; P2WSH cleanstack + NULLDUMMY are consensus).

For every canonical SealLink template / branch this script builds the canonical witness and every malleated
variant and requires the reference to give byte-identical verifier-visible results:
  * tools/seallink_ref.extract_witness_signature_items  -> sighash_bytes fed into ChainViewPrevInput (name authorship)
  * Tier1Verifier._tx_satisfies_witness_w                -> Witness Profile W
  * Tier1Verifier._extract_single_use_branch             -> SPEC-02 §6.2 branch attribution
  * Tier1Verifier._is_0x0e_guardian_csv_branch           -> 0x0e CSV branch
  * Tier1Verifier._verify_0x08_witness_branch            -> contract termination branch attribution
It also checks the negative direction: a selector whose CastToBool value differs, a selector > 520 B and a
selector re-used as a signature position must NOT be equivalent.

Last line: `CLEAN: ...` exit 0, or `MALLEABLE: ...` exit 1.
"""
from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found")


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def der(r: int, s: int, sht: int = 1) -> str:
    def enc(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    body = enc(r) + enc(s)
    return (b"\x30" + bytes([len(body)]) + body + bytes([sht])).hex()


def sig_pair(label: str) -> tuple[str, str]:
    h = hashlib.sha256(label.encode()).digest()
    r = int.from_bytes(hashlib.sha256(h + b"r").digest(), "big") % (N - 1) + 1
    s = int.from_bytes(hashlib.sha256(h + b"s").digest(), "big") % (N // 2 - 1) + 1  # low-S
    return der(r, s), der(r, N - s)  # (low-S, high-S)


TRUE_SEL = ["01", "02", "81", "0001", "ff" * 520]
FALSE_SEL = ["", "00", "80", "0000", "0080", "00" * 520]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo) if a.repo else find_repo(Path(__file__).resolve().parent)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import seallink_ref as sl
    import seallink_verifier as sv

    vec = json.loads((repo / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
    pol = {c["id"]: c["policy"] for c in vec["script_policies"]}
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis="00" * 32)
    bad: list[str] = []
    n_var = 0

    def sigs_of(spec, tag):
        """-> list of alternative encodings for each stack item of sigs_of(spec)."""
        if isinstance(spec, str):
            return [list(sig_pair(tag + spec))]
        return [[""]] + [list(sig_pair(tag + pk)) for pk in spec["pks"][: spec["m"]]]

    def variants(items: list[list[str]]):
        return [list(t) for t in itertools.product(*items)]

    def profile(policy, wit, *, version=2, sequence=0xFFFFFFFD):
        spk, ws = sl.compile_script_policy(policy)
        full = wit + ([ws.hex()] if ws else [])
        prev = {"txid": "aa" * 32, "vout": 0}
        tx = {"version": version, "inputs": [{"prev_txid": prev["txid"], "prev_vout": 0, "script_sig_hex": "", "sequence": sequence,
                                              "witness": full, "prevout_script_pubkey_hex": spk.hex()}]}
        sig_items = sl.extract_witness_signature_items(full, prevout_spk_hex=spk.hex())
        sh = None if sig_items is None else [it[-1] for it in sig_items]
        res = {"sighash_bytes": sh, "profile_w": v._tx_satisfies_witness_w(tx, None)}
        tpl = policy.get("template")
        if tpl == "single_use_1_of_2":
            res["su_branch"] = v._extract_single_use_branch({"txid": prev["txid"], "vout": 0, "script_policy": policy}, tx)
        if tpl == "guardian_slot_pending":
            res["csv_0x0e"] = v._is_0x0e_guardian_csv_branch(tx, prev, policy, policy["delay_blocks"])
        if policy["kind"] in ("key", "multisig") or tpl in ("either_of_2", "both_of_2", "arbiter_or_both"):
            seal = {"txid": prev["txid"], "vout": 0, "script_policy": policy}
            for br in ("issuer_only", "either_party", "both_together", "arbiter"):
                if v._seal_allows_termination_branch(policy, br):
                    res["term_" + br] = v._verify_0x08_witness_branch(seal, tx, br, ws)
        return res

    def check(label, policy, canonical_items, malleated_item_sets, **kw):
        nonlocal n_var
        base = profile(policy, canonical_items, **kw)
        if not base["profile_w"] or not base["sighash_bytes"] or any(b != 1 for b in base["sighash_bytes"]):
            bad.append(f"{label}: canonical witness not accepted ({base})")
            return
        for wit in variants(malleated_item_sets):
            n_var += 1
            got = profile(policy, wit, **kw)
            if got != base:
                bad.append(f"{label}: malleated witness {[w[:8] + '..' if len(w) > 10 else w for w in wit]} -> {got} != canonical {base}")
        print(f"  {label:58s} {len(variants(malleated_item_sets)):4d} consensus-equivalent witnesses == canonical {base}")

    def canon(item_sets):
        return [alts[0] for alts in item_sets]

    # key (P2WPKH): [sig, pk]
    p = pol["p2wpkh-key"]
    s = [list(sig_pair("k"))]
    check("key P2WPKH", p, canon(s) + [p["pk"]], s + [[p["pk"]]])
    # multisig 2-of-3
    p = pol["p2wsh-multisig-2of3"]
    s = [[""]] + [list(sig_pair("m" + k)) for k in p["pks"][:2]]
    check("multisig 2-of-3", p, canon(s), s)
    # either_of_2 single keys (1-of-2 CHECKMULTISIG)
    p = pol["p2wsh-either-of-2"]
    s = [[""], list(sig_pair("e"))]
    check("either_of_2 single keys", p, canon(s), s)
    # both_of_2 single keys
    p = pol["p2wsh-both-of-2"]
    s = [[""], list(sig_pair("b1")), list(sig_pair("b2"))]
    check("both_of_2 single keys", p, canon(s), s)
    # either_of_2 BranchKeySpec: branch a (single), branch b (2-of-3)
    p = pol["p2wsh-either-of-2-branch-mofn"]
    s = sigs_of(p["keys"]["a"], "ea")
    check("either_of_2 BranchKeySpec branch a", p, canon(s) + ["01"], s + [TRUE_SEL])
    s = sigs_of(p["keys"]["b"], "eb")
    check("either_of_2 BranchKeySpec branch b", p, canon(s) + [""], s + [FALSE_SEL])
    # both_of_2 BranchKeySpec
    p = pol["p2wsh-both-of-2-branch-mofn"]
    s = sigs_of(p["keys"]["b"], "bb") + sigs_of(p["keys"]["a"], "ba")
    check("both_of_2 BranchKeySpec", p, canon(s), s)
    # arbiter_or_both (single arbiter and m-of-n arbiter)
    for pid in ("p2wsh-arbiter-or-both", "p2wsh-arbiter-or-both-branch-mofn"):
        p = pol[pid]
        s = [[""], list(sig_pair("aa")), list(sig_pair("ab"))]
        check(f"arbiter_or_both both-branch ({pid[6:]})", p, canon(s) + ["01"], s + [TRUE_SEL])
        s = sigs_of(p["keys"]["arbiter"], "ar")
        check(f"arbiter_or_both arbiter-branch ({pid[6:]})", p, canon(s) + [""], s + [FALSE_SEL])
    # single_use_1_of_2
    p = pol["p2wsh-single-use"]
    s = [list(sig_pair("si"))]
    check("single_use_1_of_2 issuer (revoke)", p, canon(s) + ["01"], s + [TRUE_SEL])
    s = [list(sig_pair("sg"))]
    check("single_use_1_of_2 grantee (use)", p, canon(s) + [""], s + [FALSE_SEL])
    # guardian_slot_pending
    for pid in ("p2wsh-guardian-pending", "p2wsh-guardian-pending-branch-mofn"):
        p = pol[pid]
        s = sigs_of(p["keys"]["disposer"], "gd")
        check(f"guardian_slot_pending disposer ({pid[6:]})", p, canon(s) + ["01"], s + [TRUE_SEL])
        s = sigs_of(p["keys"]["challenger"], "gc")
        check(f"guardian_slot_pending challenger ({pid[6:]})", p, canon(s) + ["01", ""], s + [TRUE_SEL, FALSE_SEL])
        s = [list(sig_pair("gg"))]
        check(f"guardian_slot_pending CSV guardian ({pid[6:]})", p, canon(s) + ["", ""], s + [FALSE_SEL, FALSE_SEL],
              sequence=p["delay_blocks"])

    # negative direction: these MUST change the verifier-visible result
    p = pol["p2wsh-single-use"]
    sg = sig_pair("neg")[0]
    base = profile(p, [sg, ""])
    neg = {
        "selector truthiness flipped": profile(p, [sg, "01"]),
        "selector 521 bytes": profile(p, [sg, "00" * 521]),
        "selector is a DER blob at signature position": profile(p, ["01", sg]),
        "signature SIGHASH_NONE": profile(p, [sg[:-2] + "02", ""]),
    }
    for k, r in neg.items():
        same = r == base
        print(f"  negative control: {k:48s} differs from canonical: {not same}")
        if same:
            bad.append(f"negative control not detected: {k}")

    print(f"malleated witnesses evaluated: {n_var}")
    if bad:
        for b in bad:
            print("  MALLEABLE:", b)
        print(f"MALLEABLE: {len(bad)} template branches change verifier-visible state under consensus-equivalent witness rewriting")
        return 1
    print("CLEAN: selector re-encoding and high-S flips are verifier-invisible for all 17 template branches "
          "(sighash_bytes, Profile W, single-use branch, 0x0e CSV branch, 0x08 termination branch)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
