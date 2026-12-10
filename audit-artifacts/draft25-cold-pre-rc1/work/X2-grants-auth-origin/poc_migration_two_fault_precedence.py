"""PoC X2-06 (d): verify_migration error precedence vs the two normative orders.
RUNNERS.md:187 (fixed order, RUNNERS:170): Wire -> local_executor_pin -> network/genesis -> chain obs -> journal ->
closed bundle -> "source & dest forbid_ward=true + source receipt_key sig" -> MigrationInventory allowlist/bindings +
inventory_sha256 -> ... ; SPEC-07:36 lists network/genesis (CHAIN_MISMATCH) BEFORE local_executor_pin.
Probes (one-field faults on d8-2a-migration-stage-zero-writes-admit, each single fault shown first):
 P1 (informational) network change + local_executor_pin mismatch: the signed payload changes, so wire signature
    verification (before both) answers WIRE_SIGNATURE — not discriminating without the source receipt key.
 P2 dest_executor name absent from chain + tampered inventory item: RUNNERS:187 lists "source & dest forbid_ward=true
    + source receipt_key sig + MigrationInventory allowlist ... + inventory_sha256" inside ONE '->' stage joined by '+',
    SPEC-07:36 lists signature/gates then inventory; neither fixes the order, the reference answers the inventory first.
Usage: python poc_migration_two_fault_precedence.py [checkout]
"""
import copy, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x2lib as X

BASE = "d8-2a-migration-stage-zero-writes-admit"


def main():
    X.mods()
    print(X.quote("vectors/RUNNERS.md", "Optional-module gate (`ACTION_UNSUPPORTED`) -> Wire -> `local_executor_pin`", 330))
    print(X.quote("spec/SPEC-07-services-and-portability.md", "`mode = \"stage\"` verifies `seallink-migration/1` wire format", 330))
    base = X.case(BASE)
    print(f"baseline {BASE}: {X.run(base)}")

    def f_net(c):
        c["inputs"]["migration"]["payload"]["network"] = "regtest"

    def f_pin(c):
        p = copy.deepcopy(c["inputs"]["migration"]["payload"]["dest_executor"])
        p["name"] = "id/someone-else"
        c["inputs"]["local_executor_pin"] = p

    def f_dest(c):
        c["inputs"]["chain"]["names"].pop(c["inputs"]["migration"]["payload"]["dest_executor"]["name"])

    def f_inv(c):
        c["inputs"]["export_bundle"]["inventory"]["items"][0]["size_bytes"] = "129"

    res = {}
    for lbl, fs in [("net", [f_net]), ("pin", [f_pin]), ("net+pin", [f_net, f_pin]), ("dest", [f_dest]), ("inv", [f_inv]), ("dest+inv", [f_dest, f_inv])]:
        c = copy.deepcopy(base)
        for f in fs:
            f(c)
        c["inputs"].pop("expect_zero_writes", None)
        res[lbl] = X.run(c)
        print(f"  {lbl:9s} -> {res[lbl]}")
    p1 = res["net+pin"][1]
    p2 = res["dest+inv"][1]
    print(f"P1 net+pin: reference {p1}; SPEC-07:36 list order -> {res['net'][1]}; RUNNERS:187 -> {res['pin'][1]}")
    print(f"P2 dest+inv: reference {p2}; RUNNERS:187 (dest forbid_ward gate before inventory) -> {res['dest'][1]}")
    div = []
    if res["net"][1] == "CHAIN_MISMATCH" and p1 != res["net"][1]:
        div.append("P1 (reference follows RUNNERS:187 local_executor_pin-first, contradicting the SPEC-07:36 listing)")
    if p2 != res["dest"][1]:
        div.append("P2: (dest-gate fault, inventory fault) -> reference SERVICE_MIGRATION_INVALID (inventory first) while RUNNERS:187 lists the dest forbid_ward gate first (-> NAME_NOT_FOUND); the '+'-joined stage leaves the first refusal undetermined")
    X.result(bool(div), "; ".join(div) if div else "no divergence")


X.main_guard(main)
