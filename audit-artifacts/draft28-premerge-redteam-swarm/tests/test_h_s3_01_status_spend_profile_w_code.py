"""H-S3-01 — Badge I, tier-3: a status-seal spend that fails Witness Profile W has two normative refusal codes.

Statement. SPEC-04 §2.1(6) says "A status spend outside Witness Profile W
returns `CHAIN_TX_CONSTRUCTION`." SPEC-04 §3.2(3) says "Invalid Witness Profile
W on a `status_seal` or `roster_seal` spine yields `ORIGIN_STATUS_INCOMPLETE`
during live evaluation." For the same constructible input (a confirmed `0x09`
spend of the live `status_seal` carrying a valid, matching `seallink-end/1`
whose only defect is a `SIGHASH_ALL|ANYONECANPAY` (0x81) input signature),
the two sentences require different codes. The reference applies the §2.1(6)
code to the status spine (`CHAIN_TX_CONSTRUCTION`) but the §3.2(3) code to the
roster spine (`ORIGIN_STATUS_INCOMPLETE`), so the single §3.2(3) sentence is
honoured for one spine and contradicted for the other. Four published vectors
pin `CHAIN_TX_CONSTRUCTION` for status spends (`d21-fix28-orig-sseal-spend-non-w-refuse`,
`d28-capacity-spend-sighash`, `d28-terminal-status-partial-sighash`,
`d28-end-after-capacity-profile-w`), so the outcome is fixed by vectors
(tier-3); the §3.2(3) sentence is stale for status spends (SPEC-00 §1(1)).
SPEC-04 §2.1(6) table row 4 / §7 ("malformed spend of status_seal transitions
... to terminal incomplete") is a third, looser reading of the same input.

Rulebook citations:
- spec/SPEC-04-origin-and-guardianship.md:49 — "A status spend outside Witness Profile W returns `CHAIN_TX_CONSTRUCTION`."
- spec/SPEC-04-origin-and-guardianship.md:96 — "Invalid Witness Profile W on a `status_seal` or `roster_seal` spine yields `ORIGIN_STATUS_INCOMPLETE` during live evaluation."
- spec/SPEC-04-origin-and-guardianship.md:56 — table row: spend "... or malformed `next_status_vout` / unauthorized issuer" -> `incomplete` / `ORIGIN_STATUS_INCOMPLETE`
- spec/SPEC-04-origin-and-guardianship.md:277 — "a non-`0x09` or malformed spend of `status_seal` transitions the status spine to terminal `incomplete`"
- spec/SPEC-00-architecture.md:113 — "If prose, schemas, registries, and test vectors disagree, the specification release is defective."
Code citations:
- tools/seallink_verifier.py:7907-7908 (status spend: `_tx_satisfies_witness_w(stx)` false -> `CHAIN_TX_CONSTRUCTION`)
- tools/seallink_verifier.py:10689-10695 (roster spend: `_tx_satisfies_witness_w(rtx)` false -> `ORIGIN_STATUS_INCOMPLETE`)

Inputs: published vectors only. DEMONSTRATION runs `d28-terminal-status-partial-sighash`
(end/1 status spend with a 0x81 signature) and `d28-revision-spend-sighash`
(0x0f roster spend with a 0x81 signature). CONTROL runs the unmutated parent
`d7-bnd-status-spend-depth-eq-2-subject-ended` (same end/1 spend, 0x01) -> SUBJECT_ENDED.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

SPEC4 = "spec/SPEC-04-origin-and-guardianship.md"
h.assert_text(SPEC4, 49, "A status spend outside Witness Profile W returns `CHAIN_TX_CONSTRUCTION`.")
h.assert_text(SPEC4, 96, "Invalid Witness Profile W on a `status_seal` or `roster_seal` spine yields `ORIGIN_STATUS_INCOMPLETE` during live evaluation.")
h.assert_text(SPEC4, 277, "a non-`0x09` or malformed spend of `status_seal` transitions the status spine to terminal `incomplete`")
h.assert_text("spec/SPEC-00-architecture.md", 113, "If prose, schemas, registries, and test vectors disagree, the specification release is defective.")

status_case = h.find_case("d28-terminal-status-partial-sighash")
inp = status_case["inputs"]
status = inp["origin_bundle"]["origin"]["payload"]["status_seal"]
txs = inp["chain"]["txs"]
end_id = txs[status["txid"]]["outputs"][str(status["vout"])]["spent_by_txid"]
wit = txs[end_id]["inputs"][0]["witness"]
h.check(any(w.endswith("81") and len(w) > 140 for w in wit) and "at_height" not in inp, "SETUP",
        "live evaluation; the end/1 status spend carries a 0x81 (ANYONECANPAY) DER signature")

got_status = h.run_case(status_case)
h.check(got_status == ("REFUSE", "CHAIN_TX_CONSTRUCTION"), "DEMONSTRATION",
        f"status_seal spend outside Profile W -> {got_status}; SPEC-04:96 requires ORIGIN_STATUS_INCOMPLETE "
        "for the status_seal spine during live evaluation, SPEC-04:49 requires CHAIN_TX_CONSTRUCTION")

roster_case = h.find_case("d28-revision-spend-sighash")
got_roster = h.run_case(roster_case)
h.check(got_roster == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and roster_case["expected_refusal"] == "ORIGIN_STATUS_INCOMPLETE",
        "DEMONSTRATION",
        f"roster_seal spend outside Profile W -> {got_roster}: the same SPEC-04:96 sentence is applied to the roster spine only")

for cid in ("d21-fix28-orig-sseal-spend-non-w-refuse", "d28-capacity-spend-sighash", "d28-end-after-capacity-profile-w"):
    pub = h.find_case(cid)
    got = h.run_case(pub)
    h.check(pub["expected_refusal"] == "CHAIN_TX_CONSTRUCTION" and got == ("REFUSE", "CHAIN_TX_CONSTRUCTION"), "DEMONSTRATION",
            f"published vector {cid} pins the SPEC-04:49 code for status spends -> {got}")

control = h.find_case("d7-bnd-status-spend-depth-eq-2-subject-ended")
c_inp = control["inputs"]
c_status = c_inp["origin_bundle"]["origin"]["payload"]["status_seal"]
c_end = c_inp["chain"]["txs"][c_inp["chain"]["txs"][c_status["txid"]]["outputs"][str(c_status["vout"])]["spent_by_txid"]]
h.check(c_end["inputs"][0]["witness"] != wit and all(not w.endswith("81") or len(w) <= 140 for w in c_end["inputs"][0]["witness"]),
        "SETUP", "control is the same end/1 spend with SIGHASH_ALL (0x01) signatures")
got_ctrl = h.run_case(control)
h.check(got_ctrl == ("REFUSE", "SUBJECT_ENDED"), "CONTROL", f"the same status spend inside Profile W -> {got_ctrl}")

h.done("H-S3-01")
