"""PC-05 -- the Mode-4 conclusive error set is "the authorship set minus CRED_ISSUER_CLOSED" (6 codes) and an
"8-code Mode-4 conclusive allowlist" at the same time.

ID(s):     PC-05 (same finding as S4-H23 and the S4 section's C4)
Class:     II  (two normative texts contradict; the reference follows the 7/6-code reading)
Severity:  LOW (the explicit enumeration is unambiguous; the stale "8-code" wording is a clean-room hazard
           whose plausible completion -- the draft.27 set -- would turn an owner-mismatch-only successor
           into a false LOG_COMPROMISED conviction; the reference is safe)

Claim.  SPEC-05:240 enumerates the conclusive authorship failures (7 codes: WIRE_SIGNATURE, WIRE_DUPLICATE,
CHAIN_SCRIPT_UNSUPPORTED, NAME_ROLE_CHANGED, CRED_ISSUER_CLOSED, NAME_NOT_FOUND, NAME_VALUE_INVALID) and
states "An owner mismatch alone is inconclusive".  SPEC-05:248 defines the Mode-4 set as "the authorship
set above minus CRED_ISSUER_CLOSED" (= 6) and, two sentences later, as the "8-code Mode-4 conclusive
allowlist"; RUNNERS.md:256 repeats "8-code".  Eight is the size of the draft.27 Mode-4 set (the draft.27
9-code list, which also contained NAME_OWNER_MISMATCH and NAME_WRITER_UNVERIFIED, minus CRED_ISSUER_CLOSED):
the count is stale.  The reference uses one 7-code set for all modes and disables the cutoff for
checkpoints (tools/seallink_verifier.py:14757-14765, :14818-14824), i.e. the 6-code reading.  Below, a raw
Mode 4 successor that is lawful except that its issuer pin's owner_policy never matches the name history
is refused non-conclusively (NAME_OWNER_MISMATCH, zero closures); an implementation that restores the two
"missing" codes convicts the log.  Control: the same successor signed by an unrelated key (WIRE_SIGNATURE,
conclusive under every reading) is convicted, and the lawful successor is refused CHAIN_FRAME_INVALID.

Spec anchors:  spec/SPEC-05-contracts-and-credentials.md:240, :248; vectors/RUNNERS.md:256.
Code anchors:  tools/seallink_verifier.py:14757-14765, :14767-14829, :15679-15684 (raw Mode 4 sig window).
Minimal fix:   Delete "8-code" in SPEC-05:248 and RUNNERS.md:256 (or say "6-code") and list the six codes
               explicitly next to the non-conclusive examples.
"""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-05"
BASE = "d20-dec1-mode4-nonterminal-cp-prev-raw-hex-closes-l1-admit"
ROLE_SK = sl.deterministic_privkey("d11:d20-dec1-role")  # public test-vector KDF label of this fixture
DRAFT27_MODE4 = {"WIRE_SIGNATURE", "WIRE_DUPLICATE", "CHAIN_SCRIPT_UNSUPPORTED", "NAME_OWNER_MISMATCH",
                 "NAME_ROLE_CHANGED", "NAME_WRITER_UNVERIFIED", "NAME_NOT_FOUND", "NAME_VALUE_INVALID"}


def text_counts():
    spec = (ROOT / "spec/SPEC-05-contracts-and-credentials.md").read_text().splitlines()
    l240, l248 = spec[239], spec[247]
    tail = l240.split("These are ", 1)[1].split(". A custody", 1)[0]
    codes = [t.strip("` ,.") for t in tail.replace(" and ", ", ").split(",") if t.strip()]
    mode4 = set(codes) - {"CRED_ISSUER_CLOSED"}
    runners = (ROOT / "vectors/RUNNERS.md").read_text().splitlines()[255]
    return codes, mode4, "minus `CRED_ISSUER_CLOSED`" in l248, "8-code Mode-4 conclusive allowlist" in l248, "8-code Mode-4 conclusive" in runners, "An owner mismatch alone is inconclusive" in l240


def successor(cp_prev, *, owner_policy=None, sk=ROLE_SK):
    pp = cp_prev["payload"]
    sid = sl.checkpoint_state_id(pp)
    p = {k: copy.deepcopy(v) for k, v in pp.items() if k not in ("prev_checkpoint_id",)}
    # Lawful seq-2 continuation (SPEC-05:200): C_0 = ckpt_leaf(1, sid(cp_1)) is the whole RFC 9162 tree.
    p.update(seq=2, prev_checkpoint_id=sid, checkpoints_root=sl.rfc9162_mth([sl.ckpt_leaf(1, sid)]).hex(),
             batch_count=0, batch_root=sl.EMPTY_BATCH_ROOT, cumulative_entries_count=pp["cumulative_entries_count"],
             prev_log_outpoint={"txid": None, "vout": 1})
    if owner_policy is not None:
        p["issuer"] = {**p["issuer"], "owner_policy": owner_policy}
    return p, sk


def build(case, payload, sk, *, zero_closures):
    case = copy.deepcopy(case)
    inp = case["inputs"]
    f = inp["fraud"]
    payload = copy.deepcopy(payload)
    payload["prev_log_outpoint"] = {"txid": f["cp_prev_txid"], "vout": 1}
    env = sl.sign_envelope(payload, [sk])
    raw = sl.jcs_encode(env)
    inp["chain"]["txs"][f["cp_next_txid"]]["outputs"]["0"]["script_pubkey_hex"] = sl.encode_opreturn(0x14, sl.sha256(raw).hex()).hex()
    f["cp_next_raw_hex"] = raw.hex()
    if zero_closures:
        inp["expect_zero_closures"] = True  # runner fails the case if any closure is written
    return case, env


def main() -> int:
    codes, mode4, minus, says8, runners8, owner_inconclusive = text_counts()
    print(f"SPEC-05:240 conclusive set ({len(codes)}): {codes}")
    print(f"SPEC-05:248 'minus CRED_ISSUER_CLOSED' => Mode-4 set has {len(mode4)} codes; same paragraph says '8-code': {says8}; RUNNERS.md:256 says '8-code': {runners8}")
    ok = len(codes) == 7 and minus and len(mode4) == 6 and says8 and runners8 and owner_inconclusive
    print(f"draft.27 Mode-4 set had {len(DRAFT27_MODE4)} codes; the two codes it adds to today's 6: {sorted(DRAFT27_MODE4 - mode4)}")
    ok &= len(DRAFT27_MODE4) == 8 and DRAFT27_MODE4 - mode4 == {"NAME_OWNER_MISMATCH", "NAME_WRITER_UNVERIFIED"}

    doc = json.loads((ROOT / "vectors/security-conformance-02-logs-contracts-spv.json").read_text())
    base = copy.deepcopy(next(c for c in doc["cases"] if c["id"] == BASE))
    cp_prev = base["inputs"]["fraud"]["cp_prev"]
    assert sl.xonly_pubkey(ROLE_SK) == cp_prev["payload"]["issuer"]["role_policy"]["pks"][0]
    wrong_owner = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("audit-pc05-not-the-owner"))}

    results = {}
    for label, kw in (("lawful", {}), ("owner-mismatch-only", {"owner_policy": wrong_owner}),
                      ("unrelated-signer", {"sk": sl.deterministic_privkey("audit-pc05-stranger")})):
        payload, sk = successor(cp_prev, **{k: v for k, v in kw.items() if k == "owner_policy"})
        case, env = build(base, payload, kw.get("sk", sk), zero_closures=(label != "unrelated-signer"))
        assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", env, require_jsonschema=True) is None
        assert sv.validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", case["inputs"]["fraud"], require_jsonschema=True) is None
        results[label] = bss.execute_security_case(case)
        print(f"raw Mode 4 successor [{label}]: {results[label]}")

    # (a) Defect: the owner-mismatch-only successor is non-conclusive in the reference (no closure), whereas
    #     the stale 8-code (draft.27) allowlist classifies NAME_OWNER_MISMATCH as conclusive => conviction.
    defect = results["owner-mismatch-only"] == ("REFUSE", "NAME_OWNER_MISMATCH") and "NAME_OWNER_MISMATCH" in DRAFT27_MODE4 and "NAME_OWNER_MISMATCH" not in mode4
    print(f"(a) reading-dependent outcome for owner-mismatch-only successor (6-code: no closure / 8-code: convict): {defect}")
    # (b) Controls: lawful successor never convicts; a conclusive WIRE_SIGNATURE successor convicts.
    control = results["lawful"] == ("REFUSE", "CHAIN_FRAME_INVALID") and results["unrelated-signer"] == ("ADMIT", None)
    print(f"(b) controls: lawful -> CHAIN_FRAME_INVALID and unrelated signer -> conviction: {control}")
    ok &= defect and control
    print(f"\nRESULT: {'CONFIRMED' if ok else 'NOT-REPRODUCED'} {ID}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
