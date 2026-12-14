"""H-S5-13 (sub-issue: stage-mode check order) -- Badge II, tier-3: in a `verify_migration(mode="stage")`
request that has both a chain mismatch and a mismatched `local_executor_pin`, the rulebook allows two first
refusals.

Statement. For staging, SPEC-07 §2.2 step 1 says `mode = "stage"` verifies "wire format, `network`/`genesis`
(`CHAIN_MISMATCH`), `local_executor_pin` if supplied (`GRANT_EXECUTOR_MISMATCH`), ..." (SPEC-07:36): scope
before the optional pin. Only activation is told to check `local_executor_pin` **FIRST** (SPEC-07:39). The
RUNNERS summary row for `verify_migration` fixes "module, wire, local executor, scope, ..." for both modes
(RUNNERS:191). RUNNERS:178 says the owning SPEC sections are authoritative over that table. So for one
staging request (pinned chain differs from the migration's `(network, genesis)`, and the supplied pin names
another executor), SPEC-07:36 read in order gives CHAIN_MISMATCH, while the RUNNERS table gives
GRANT_EXECUTOR_MISMATCH. The reference runs the pin check first in both modes and returns
GRANT_EXECUTOR_MISMATCH. A clean-room build that follows the authoritative SPEC-07:36 listing would emit a
different NDJSON `refusal_code`. No published stage vector combines the two defects. Tier-3, because SPEC-07:36
does not say "in exact order". Both outcomes are fail-closed with zero writes.

Rulebook: spec/SPEC-07-services-and-portability.md:36 (stage list: CHAIN_MISMATCH, then the optional pin),
:39 (activation: pin FIRST), vectors/RUNNERS.md:191 (summary order: local executor before scope), :178 (SPEC
sections are authoritative over the summary table).
Code: tools/seallink_verifier.py:23770-23776 (pin check precedes the (network, genesis) check in every mode).

Construction: published stage vector d10-l1-migration-benign-prose-filename-stage-admit. The chain mismatch is
induced through the runner's `pinned_genesis` input, which leaves the signed migration untouched. The pin
mismatch renames the supplied local_executor_pin.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl

SPEC07 = "spec/SPEC-07-services-and-portability.md"
RUNNERS = "vectors/RUNNERS.md"
h.assert_text(SPEC07, 36, "`network`/`genesis` (`CHAIN_MISMATCH`), `local_executor_pin` if supplied (`GRANT_EXECUTOR_MISMATCH`)")
h.assert_text(SPEC07, 39, "MUST check `local_executor_pin` **FIRST**")
h.assert_text(RUNNERS, 191, "Check module, wire, local executor, scope, observation and journal.")
h.assert_text(RUNNERS, 178, "sections are authoritative over this summary table")

BASE_ID = "d10-l1-migration-benign-prose-filename-stage-admit"
base = h.find_case(BASE_ID)
assert base["inputs"]["mode"] == "stage" and base["inputs"].get("local_executor_pin") is not None
OTHER_GENESIS = sl.sha256(b"h-s5-13:foreign-genesis").hex()


def stage(*, foreign_chain: bool, wrong_pin: bool) -> dict:
    case = copy.deepcopy(base)
    inp = case["inputs"]
    inp["expect_zero_writes"] = True
    if foreign_chain:
        inp["pinned_genesis"] = OTHER_GENESIS
    if wrong_pin:
        inp["local_executor_pin"] = {**inp["local_executor_pin"], "name": "id/other-host"}
    return case


# DEMONSTRATION: both defects -> reference reports the pin first (RUNNERS order); SPEC-07:36 lists scope first.
got_both = h.run_case(stage(foreign_chain=True, wrong_pin=True))
h.check(got_both == ("REFUSE", "GRANT_EXECUTOR_MISMATCH"), "DEMONSTRATION",
        f"stage with chain mismatch AND wrong local_executor_pin -> {got_both} (SPEC-07:36 order gives CHAIN_MISMATCH)")

# CONTROL: each defect alone yields its own code with zero writes; the clean stage admits.
h.check(h.run_case(stage(foreign_chain=True, wrong_pin=False)) == ("REFUSE", "CHAIN_MISMATCH"), "CONTROL", "chain mismatch alone")
h.check(h.run_case(stage(foreign_chain=False, wrong_pin=True)) == ("REFUSE", "GRANT_EXECUTOR_MISMATCH"), "CONTROL", "pin mismatch alone")
h.check(h.run_case(stage(foreign_chain=False, wrong_pin=False)) == ("ADMIT", None), "CONTROL", BASE_ID)

h.done("H-S5-13")
