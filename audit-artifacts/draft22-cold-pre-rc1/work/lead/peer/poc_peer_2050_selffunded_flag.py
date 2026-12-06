#!/usr/bin/env python3
"""Peer-corroborated row 2: `d19-mc3-cand-fin-bad-owner-policy-refuse` (vectors/security-conformance.json:2050).
Go and Rust clean-room both return ADMIT_AUTONOMOUS; the vector expects REFUSE ORIGIN_BINDING_INVALID.
Facts checked here (no interpretation needed):
  F1  names['id/alice-v2'].updates[0] (the B_2 registration FIRSTUPDATE 83b80aba…) declares firstupdate_self_funded=true;
  F2  the SAME tx is materialized in chain.txs and its only input's prevout_script_pubkey_hex is a plain P2WPKH
      (0014…), not an OP_NAME_NEW output => by SPEC-02:149 it is NOT self-funded;
  F3  RUNNERS.md:122 requires non-exempt negative fixtures to obey "exact NAME_NEW == FIRSTUPDATE trailing SPK on
      firstupdate_self_funded == true"; this case is negative and not allow_malformed_chain => fixture violates it;
  F4  the reference verdict flips to the Go/Rust verdict when the flag is set to what the tx data says (false):
      the canonical row is decided by the contradictory flag, not derivable from coherent chain facts.
  F5  tools/speclint.py runs its name-history cross-checks (incl. this one) only `if is_positive:` (line ~2424),
      so the D22-FIX-18 gate never examines negative fixtures for this invariant.
"""
import sys
from ref_probe_lib import cases, run, variant, ROOT
cid = "d19-mc3-cand-fin-bad-owner-policy-refuse"
c = cases()[cid]; ch = c["inputs"]["chain"]
u0 = ch["names"]["id/alice-v2"]["updates"][0]
fu = ch["txs"][u0["txid"]]
ins = fu["inputs"]
f1 = u0.get("firstupdate_self_funded") is True
pspk = [i.get("prevout_script_pubkey_hex") for i in ins]
f2 = len(ins) == 1 and isinstance(pspk[0], str) and pspk[0].startswith("0014") and len(pspk[0]) == 44
f3 = c["expected_verdict"] == "REFUSE" and not c.get("allow_malformed_chain", False)
print(f"F1 flag firstupdate_self_funded={u0.get('firstupdate_self_funded')} on {u0['txid'][:16]}… h={u0['confirmed_height']}")
print(f"F2 materialized inputs prevout scripts={pspk} (P2WPKH, no OP_NAME_NEW)")
print(f"F3 expected={c['expected_verdict']} {c.get('expected_refusal')} allow_malformed_chain={c.get('allow_malformed_chain', False)}")
ref = run(c)
flip = variant(cid, lambda x: x["inputs"]["chain"]["names"]["id/alice-v2"]["updates"][0].__setitem__("firstupdate_self_funded", False))
print(f"F4 reference published={ref}; with flag=false (what the tx says) -> {flip}")
src = (ROOT / "tools/speclint.py").read_text(encoding="utf-8").splitlines()
gate_line = next(i + 1 for i, l in enumerate(src) if "Cross-check names & name_registrations against txs" in l)
f5 = src[gate_line].strip().startswith("if is_positive:")
print(f"F5 tools/speclint.py:{gate_line + 1}: {src[gate_line].strip()!r}")
conf = f1 and f2 and f3 and ref == ("REFUSE", "ORIGIN_BINDING_INVALID") and flip[0].startswith("ADMIT")
print(f"RESULT: {'CONFIRMED' if conf else 'NOT-CONFIRMED'} canonical row depends on a self-funded flag contradicted by the fixture's own tx data (flag=false -> {flip})")
sys.exit(0 if conf else 1)
