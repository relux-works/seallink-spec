"""H-S2-10 -- Badge I, tier-2: the published `chain_obs` rebracket runner admits a stale tip
when the REQUIRED `tip_header_time` / `tip_first_sight` fields are omitted.

Statement. SPEC-02 §2.2 makes `now`, `tip_first_sight` and `clock_watermark` REQUIRED
(`CHAIN_CLOCK_ERROR` if omitted) and requires `rebracket_tip` to enforce the closing-bracket
clock bounds. RUNNERS §(chain_obs) defines the published runner contract: with `rebracket: true`
it calls `check_rebracket(chain, risk_class)` directly. When both `rebracket_tip.header_time` /
`first_sight` and the snapshot's `tip_header_time` / `tip_first_sight` are absent, the reference
`check_rebracket` fabricates `header_time = now - 60` and `first_sight = header_time`, so the
tip-age gate sees a 60-second-old tip. Deleting the two required fields from the published
`branch-rebracket-tip-stale` vector (tip age 10005 s, CHAIN_TIP_STALE) therefore flips it to
ADMIT, while the full observation path refuses the same snapshot with CHAIN_CLOCK_ERROR.
Separately, omitting `now` makes `check_rebracket` raise an uncaught KeyError (the
`rb.get("now", chain.now)` default is evaluated eagerly even when `rebracket_tip.now` is set)
instead of returning CHAIN_CLOCK_ERROR. Production pipelines call `check_chain_observation`
first (which refuses), so the fail-open is confined to the public method and the published
runner mode: tier-2 (breaks dual-implementation NDJSON identity), not tier-1.

Rulebook: spec/SPEC-02-ledger-and-names.md:64 (REQUIRED, CHAIN_CLOCK_ERROR if omitted);
spec/SPEC-02-ledger-and-names.md:66 (rebracket_tip clock bounds); vectors/RUNNERS.md:219
(chain_obs runner calls check_rebracket when `rebracket`);
conformance/schemas/chainview.schema.json:266-267 (tip_header_time, tip_first_sight required).
The same defaulting also replaces an omitted REQUIRED `clock_watermark` with 0
(`base_wm = chain.raw.get("clock_watermark", 0)`), so the published fresh rebracket vector
`d17-mut-rebracket-now-eq-watermark-admit` stays ADMIT without its watermark.
Code: tools/seallink_verifier.py:3840 (eager `chain.now`), :3841 (watermark default 0),
:3843-3844 (fabricated header_time = now - 60, first_sight = header_time), :3863-3866 (tip-age
gate); tools/seallink_verifier.py:3746-3760 (full path refuses CHAIN_CLOCK_ERROR);
tools/build_security_suite.py:426-432 (runner dispatch).
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h

h.setup()

h.assert_text("spec/SPEC-02-ledger-and-names.md", 64,
              "`now`, `tip_first_sight`, and `clock_watermark` are ALL REQUIRED (`CHAIN_CLOCK_ERROR` if omitted)")
h.assert_text("spec/SPEC-02-ledger-and-names.md", 66,
              "`rebracket_tip` MUST enforce `rebracket_tip.now >= clock_watermark`")
h.assert_text("vectors/RUNNERS.md", 219,
              "Calls `check_rebracket(chain, risk_class)` if `rebracket` else `check_chain_observation(chain, risk_class)`")

base = h.find_case("branch-rebracket-tip-stale")
assert base["runner"] == "chain_obs" and base["inputs"].get("rebracket") is True
assert base["expected_verdict"] == "REFUSE" and base["expected_refusal"] == "CHAIN_TIP_STALE"
rb = base["inputs"]["chain"]["rebracket_tip"]
assert "header_time" not in rb and "first_sight" not in rb  # published vector relies on snapshot tip times

# CONTROL: the published vector, and the same vector missing only ONE of the two fields, stay stale.
h.check(h.run_case(base) == ("REFUSE", "CHAIN_TIP_STALE"), "CONTROL", "published stale rebracket -> CHAIN_TIP_STALE")
for field in ("tip_first_sight", "tip_header_time"):
    c1 = h.find_case("branch-rebracket-tip-stale")
    del c1["inputs"]["chain"][field]
    h.check(h.run_case(c1) == ("REFUSE", "CHAIN_TIP_STALE"), "CONTROL", f"only {field} omitted -> CHAIN_TIP_STALE")

# DEMONSTRATION 1: delete both REQUIRED tip clock fields -> fabricated fresh tip -> ADMIT.
c2 = h.find_case("branch-rebracket-tip-stale")
del c2["inputs"]["chain"]["tip_header_time"]
del c2["inputs"]["chain"]["tip_first_sight"]
got = h.run_case(c2)
h.check(got == ("ADMIT", None), "DEMONSTRATION",
        f"rebracket runner admits a 10005 s stale tip once tip_header_time+tip_first_sight are omitted: {got}")

# CONTROL: the same snapshot through the full observation path fails closed as SPEC-02:64 requires.
c3 = h.find_case("branch-rebracket-tip-stale")
del c3["inputs"]["chain"]["tip_header_time"]
del c3["inputs"]["chain"]["tip_first_sight"]
c3["inputs"]["rebracket"] = False
h.check(h.run_case(c3) == ("REFUSE", "CHAIN_CLOCK_ERROR"), "CONTROL", "full observation path -> CHAIN_CLOCK_ERROR")

# DEMONSTRATION 2: omitting REQUIRED `now` crashes check_rebracket instead of CHAIN_CLOCK_ERROR,
# even though rebracket_tip.now is present.
c4 = h.find_case("branch-rebracket-tip-stale")
del c4["inputs"]["chain"]["now"]
assert isinstance(c4["inputs"]["chain"]["rebracket_tip"].get("now"), int)
try:
    got4 = h.run_case(c4)
    crashed = False
except KeyError as exc:
    got4 = f"KeyError({exc})"
    crashed = True
h.check(crashed, "DEMONSTRATION", f"rebracket runner with `now` omitted -> {got4} (SPEC-02:64 requires CHAIN_CLOCK_ERROR)")

# DEMONSTRATION 3: omitted REQUIRED clock_watermark is defaulted to 0 by check_rebracket.
c5 = h.find_case("d17-mut-rebracket-now-eq-watermark-admit")
assert c5["inputs"].get("rebracket") is True and "clock_watermark" not in c5["inputs"]["chain"]["rebracket_tip"]
h.check(h.run_case(c5) == ("ADMIT", None), "CONTROL", "published fresh rebracket vector -> ADMIT")
del c5["inputs"]["chain"]["clock_watermark"]
got5 = h.run_case(c5)
h.check(got5 == ("ADMIT", None), "DEMONSTRATION",
        f"rebracket runner with clock_watermark omitted -> {got5} (SPEC-02:64 requires CHAIN_CLOCK_ERROR)")
c5["inputs"]["rebracket"] = False
h.check(h.run_case(c5) == ("REFUSE", "CHAIN_CLOCK_ERROR"), "CONTROL", "full path without clock_watermark -> CHAIN_CLOCK_ERROR")

h.done("H-S2-10")
