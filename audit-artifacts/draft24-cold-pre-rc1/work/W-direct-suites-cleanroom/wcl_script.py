"""Clean-room ScriptPolicy semantic validation (slice W, draft.24).

Sources: spec/SPEC-02-ledger-and-names.md §3.1 (lines 77-101) and spec/SPEC-01-wire-and-crypto.md Step 9b.6 (line 251).
validate(policy, skip=()) -> None or (code, reason).  `skip` drops one named rule (to show a vector isolates it).
"""
import wcl_ec as EC
import wcl_wire as W


def _keys_of_spec(spec):
    return [spec] if isinstance(spec, str) else list(spec.get("pks", []))


def _canon(spec):
    return spec if isinstance(spec, str) else W.jcs(spec)


def _branch_spec_ok(spec):
    """BranchKeySpec object: 2 <= n <= 5, 1 <= k <= n, strictly ascending, 1-of-1 forbidden (SPEC-02:91)."""
    if isinstance(spec, str):
        return True
    pks, m = spec.get("pks", []), spec.get("m")
    return 2 <= len(pks) <= 5 and isinstance(m, int) and 1 <= m <= len(pks) and pks == sorted(set(pks))


def _all_keys(policy):
    kind = policy.get("kind")
    if kind == "key":
        return [policy["pk"]]
    if kind == "multisig":
        return list(policy["pks"])
    out = []
    for spec in policy.get("keys", {}).values():
        out += _keys_of_spec(spec)
    return out


def validate(policy, skip=frozenset()):
    # Step 9b.3 (WIRE_KEY) precedes Step 9b.6 (CHAIN_SCRIPT_UNSUPPORTED) in SPEC-01 §7; SPEC-02:79 -> WIRE_KEY.
    for k in _all_keys(policy):
        if not EC.secp_compressed_valid(k):
            return ("WIRE_KEY", "invalid secp256k1 point %s" % k[:10])
    kind = policy.get("kind")
    keys = []
    if kind == "key":
        keys = [policy["pk"]]
    elif kind == "multisig":
        keys = policy["pks"]
        if not (1 <= policy["m"] <= len(keys) <= 15):
            return ("CHAIN_SCRIPT_UNSUPPORTED", "multisig bounds")
        if keys != sorted(set(keys)):
            return ("CHAIN_SCRIPT_UNSUPPORTED", "multisig pks order")
    elif kind == "branch":
        t, ks = policy["template"], policy["keys"]
        for role, spec in ks.items():
            keys += _keys_of_spec(spec)
            if not _branch_spec_ok(spec):
                return ("CHAIN_SCRIPT_UNSUPPORTED", "BranchKeySpec %s malformed" % role)
        if t in ("either_of_2", "both_of_2", "arbiter_or_both"):
            a, b = ks["a"], ks["b"]
            if "pair-order" not in skip and not _canon(a) < _canon(b):
                return ("CHAIN_SCRIPT_UNSUPPORTED", "pair order a < b (SPEC-02:81)")
        if t == "either_of_2" and "two-of-two-on-a" not in skip:
            a = ks["a"]
            if isinstance(a, dict) and a.get("m") == 2 and len(a.get("pks", [])) == 2:
                return ("CHAIN_SCRIPT_UNSUPPORTED", "either_of_2 with 2-of-2 BranchKeySpec on branch a (SPEC-02:97)")
    xs = [k[2:] for k in keys]
    if "distinct-x" not in skip and len(xs) != len(set(xs)):
        return ("CHAIN_SCRIPT_UNSUPPORTED", "duplicate x-coordinate")
    return None
