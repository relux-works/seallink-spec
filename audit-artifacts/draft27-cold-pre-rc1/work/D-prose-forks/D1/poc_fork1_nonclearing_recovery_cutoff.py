"""D1 PoC (D27-FORK-1 boundary semantics): non-clearing `recovery` entries never advance recovery_boundary_height.

Text (SPEC-06:215, `H5-04`): "both `recovery` and `boundary` entries advance recovery_boundary_height and
recovery_boundary_header_time strictly via max(existing, new) (never lowering an established recovery cutoff...)";
the JournalSeed path initialises recovery_boundary_height from recovery_epoch_cutoff even while
recovery_boundary_cleared == false.
Code (FencedJournal._apply ~L2100-2110, L2128-2134): a `recovery` entry updates the cutoff ONLY when
boundary_header_time > fenced_at + 7200 (clearing); a `boundary` entry ONLY when header_time > fenced_at + 7200.
Variant of S3 `d19-mc2-su-recovery-boundary-eq` (matching 0x11 spend @750005): journal = [recovery(fenced_at=F,
boundary_height=750008, boundary_header_time=F+7100 -> NOT clearing), boundary(block 749998, header_time=F+7300 ->
clearing)] (schema-valid; replayed through FencedJournal.from_dict).
Text: cutoff = max(750008, 749998) = 750008 >= 750005 -> SEAL_SPENT.  CONFIRMED iff code uses 749998 and ADMITs while
the same state seeded via JournalSeed.recovery_epoch_cutoff keeps 750008 and refuses SEAL_SPENT (representation-dependent).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc_common as pc  # noqa: E402

idx, c = pc.case("S3", "d19-mc2-su-recovery-boundary-eq")
F = c["inputs"]["journal"]["initial_entries"][0]["body"]["fenced_at"]
rec = {"kind": "recovery", "body": {"fenced_at": F, "prev_write_token": 1, "new_write_token": 2,
                                    "boundary_height": 750008, "boundary_header_time": F + 7100}}
blk = {h: bh for bh, h in c["inputs"]["chain"]["blocks"].items()}
bnd = {"kind": "boundary", "body": {"block_height": 749998, "block_hash": blk[749998], "header_time": F + 7300}}
v = copy.deepcopy(c)
v["inputs"]["journal"]["initial_entries"] = [rec, bnd]
j = pc.sv.FencedJournal.from_dict(v["inputs"]["journal"], default_chain_scope=("main", c["inputs"]["chain"]["genesis"]))
print(f"S3:{idx} variant journal: store_readable={j.store_readable} cleared={j.recovery_boundary_cleared} "
      f"code cutoff_height={j.recovery_boundary_height} (text: max(750008, 749998) = 750008)")
r = pc.run(v)
print(f"  0x11 spend @750005 -> {r}")
# Same logical state expressed as a JournalSeed `recovery_epoch_cutoff` (RUNNERS.md:100: fenced, cutoff 750008) followed by
# the same clearing `boundary` entry appended afterwards (replay-mode append, as from_dict does for initial_entries):
seed_cfg = copy.deepcopy(c["inputs"]["journal"])
seed_cfg["initial_entries"] = []
seed_cfg["recovery_epoch_cutoff"] = {"fenced_at": F, "boundary_height": 750008, "boundary_header_time": F + 7100}
scope = ("main", c["inputs"]["chain"]["genesis"])
js = pc.sv.FencedJournal.from_dict(seed_cfg, default_chain_scope=scope)
js.append("boundary", copy.deepcopy(bnd["body"]), check_external_witness=False)
_orig_from_dict = pc.sv.FencedJournal.from_dict
pc.sv.FencedJournal.from_dict = classmethod(lambda cls, cfg, **kw: copy.deepcopy(js))  # inject the seeded journal
try:
    r_seed = pc.run(c)
finally:
    pc.sv.FencedJournal.from_dict = _orig_from_dict
print(f"  same state via JournalSeed cutoff + boundary append: cutoff_height={js.recovery_boundary_height} cleared={js.recovery_boundary_cleared} -> {r_seed}")
t = pc.text_has("spec/SPEC-06-grants-and-delegation.md", "both `recovery` and `boundary` entries advance `recovery_boundary_height` and `recovery_boundary_header_time` strictly via **`max(existing, new)`**", 215)
print(f"  SPEC-06:215 unconditional max() rule present: {t}")
pc.verdict(t and j.store_readable and j.recovery_boundary_height == 749998 and r == ("ADMIT", None)
           and js.recovery_boundary_height == 750008 and r_seed == ("REFUSE", "SEAL_SPENT"),
           "code ignores a non-clearing recovery entry's boundary_height (ADMIT) although the equivalent JournalSeed keeps it "
           "(SEAL_SPENT); SPEC-06:215 max() rule says SEAL_SPENT for both")
