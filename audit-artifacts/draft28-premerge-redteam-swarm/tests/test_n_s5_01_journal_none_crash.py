"""N-S5-01 -- Badge I, tier-2: three of the seven journal-required entrypoints crash with an uncaught
AttributeError when `journal = None`, instead of refusing JOURNAL_LOST.

Statement. RUNNERS §2.2 classifies `invocation`, `auth_challenge`, `auth_upgrade`, `owner_command`,
`bearer_session`, `migration` and `federation` as "(a) journal-required entrypoints" that "refuse
**`JOURNAL_LOST`** when `journal = None`". The same section says "Omitting `inputs.journal` passes
`journal = None`" (RUNNERS:103). SPEC-07 §3 states the same for federation (SPEC-07:70).
The reference returns REFUSE JOURNAL_LOST for owner_command, federation, auth_challenge and auth_upgrade. For
the other three it never refuses:
- `verify_invocation` / `admit_and_reserve`: `_check_journal(None)` returns no error; the `@_journal_decision`
  wrapper passes None straight through; the code then dereferences `journal.unsettled_reservations`.
- `verify_bearer_session`: dereferences `journal.sessions`.
- `verify_migration` (stage and activate): builds `ReadOnlyJournalOverlay(None)`.
Each raises AttributeError, so no verdict or NDJSON row exists for an input the runner contract defines. No
published vector omits the journal for these runners; the public runner would raise KeyError. The failure is
fail-closed (no effect, no write), hence tier-2. `verify_session_open` crashes in the same way, although
session_lifecycle builds its own journal (RUNNERS:103 (c)).

Rulebook: vectors/RUNNERS.md:103 ((a) journal-required entrypoints refuse JOURNAL_LOST when journal = None),
spec/SPEC-07-services-and-portability.md:70 (JOURNAL_LOST if journal is omitted).
Code: tools/seallink_verifier.py:2988-2990 (_check_journal(None) -> None), :2596-2598 (decision wrapper passes
None through), :20289 (admit_and_reserve dereferences journal), :23182 (bearer dereferences journal),
:23793 (verify_migration builds an overlay over None); contrast :6669-6670 (owner command refuses
JOURNAL_LOST).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import seallink_verifier as sv

RUNNERS = "vectors/RUNNERS.md"
h.assert_text(RUNNERS, 103, "(a) **journal-required entrypoints** (`invocation`, `auth_challenge`, `auth_upgrade`, `owner_command`, `bearer_session`, `migration`, `federation`) refuse **`JOURNAL_LOST`** when `journal = None`")
h.assert_text(RUNNERS, 103, "Omitting `inputs.journal` passes `journal = None`")
h.assert_text("spec/SPEC-07-services-and-portability.md", 70, "`JOURNAL_LOST` if `journal` is omitted")

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def verifier(case: dict) -> sv.Tier1Verifier:
    mods = ["core", case["module"]] if case.get("module") in sv.ALL_OPTIONAL_MODULES else None
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True,
                            require_jsonschema=True, enabled_modules=mods)


def outcome(fn) -> tuple:
    try:
        r = fn()
        return (r.verdict, r.refusal_code)
    except Exception as exc:  # the point of the test: an exception is not a refusal
        return ("EXCEPTION", type(exc).__name__)


inv = h.find_case("d7-b10-issuance-prep-without-assent-addrs-admit")
ii = inv["inputs"]
v_inv = verifier(inv)
got_inv = outcome(lambda: v_inv.verify_invocation(ii["invocation"], ii["bundle"], sv.ChainView(ii["chain"]), None, ii["executor_cfg"]))

bs = h.find_case("d17-mut-bearer-session-nbh-eq-recent-admit")
bi = bs["inputs"]
v_bs = verifier(bs)
got_bs = outcome(lambda: v_bs.verify_bearer_session(
    bi["token"], bi["slot_binding"], sv.ChainView(bi["chain"]), None, grant_env=bi.get("grant_env"),
    parent_grant_env=bi.get("parent_grant_env"), presented_manifests=bi.get("manifests"), action=bi.get("action"),
    target=bi.get("target"), arguments=bi.get("arguments"), actual_message_meta=bi.get("actual_message_meta"),
    executor_cfg=bi.get("executor_cfg")))

mig = h.find_case("d10-l1-migration-benign-prose-filename-stage-admit")
mi = mig["inputs"]
v_mig = verifier(mig)
got_mig = {mode: outcome(lambda mode=mode: v_mig.verify_migration(
    mi["migration"], mi["export_bundle"], None, sv.ChainView(mi["chain"]), mi.get("manifests"),
    local_executor_pin=mi["local_executor_pin"], mode=mode)) for mode in ("stage", "activate")}

# DEMONSTRATION: journal-required entrypoints raise instead of refusing JOURNAL_LOST.
h.check(got_inv == ("EXCEPTION", "AttributeError"), "DEMONSTRATION", f"verify_invocation(journal=None) -> {got_inv}")
h.check(got_bs == ("EXCEPTION", "AttributeError"), "DEMONSTRATION", f"verify_bearer_session(journal=None) -> {got_bs}")
h.check(all(g == ("EXCEPTION", "AttributeError") for g in got_mig.values()), "DEMONSTRATION",
        f"verify_migration(journal=None) -> {got_mig}")

# CONTROL: sibling journal-required entrypoints refuse JOURNAL_LOST as RUNNERS:103 requires.
oc = h.find_case("d20-fix22-own-host-session-terminate-admit")
oi = oc["inputs"]
v_oc = verifier(oc)
got_oc = outcome(lambda: v_oc.verify_owner_command(
    oi["command"], oi.get("device_proof"), oi["is_foreign_service"], sv.ChainView(oi["chain"]),
    trust_root_pin=oi.get("trust_root_pin"), owner_manifest=oi.get("owner_manifest"), journal=None,
    expected_target_executor=oi.get("expected_target_executor")))
h.check(got_oc == ("REFUSE", "JOURNAL_LOST"), "CONTROL", f"verify_owner_command(journal=None) -> {got_oc}")
fed = h.find_case("d26m-s7-fed-p2-valid-admit")
fi = fed["inputs"]
v_fed = verifier(fed)
got_fed = outcome(lambda: v_fed.verify_federation_disclosure(
    fi["policy"], fi["peer_ctx"], fi["grant"], chain=sv.ChainView(fi["chain"]), presented_manifests=fi.get("manifests"), journal=None))
h.check(got_fed == ("REFUSE", "JOURNAL_LOST"), "CONTROL", f"verify_federation_disclosure(journal=None) -> {got_fed}")
ac = h.find_case("bnd-auth-challenge-ttl-exact-120-admit")
ac["inputs"]["journal"] = None
h.check(h.run_case(ac) == ("REFUSE", "JOURNAL_LOST"), "CONTROL", "auth_challenge runner with journal=None -> JOURNAL_LOST")
# CONTROL: with a journal the crashing inputs are valid (the published vectors admit).
h.check(h.run_case(h.find_case("d7-b10-issuance-prep-without-assent-addrs-admit")) == ("ADMIT", None), "CONTROL", "invocation with journal admits")
h.check(h.run_case(h.find_case("d10-l1-migration-benign-prose-filename-stage-admit")) == ("ADMIT", None), "CONTROL", "migration stage with journal admits")

h.done("N-S5-01")
