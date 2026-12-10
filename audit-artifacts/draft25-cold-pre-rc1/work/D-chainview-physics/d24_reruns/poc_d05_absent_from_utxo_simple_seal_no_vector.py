#!/usr/bin/env python3
"""D-05: no vector exercises absent_from_utxo=true on a simple revocable seal (SPEC-02 §6.1 row (b): adapter MUST report
absent_from_utxo=true, verifier -> revoked + durable closure -> SEAL_SPENT; D24-FIX-09 extended exactly this to unhinted simple
seals spent > 256 blocks after creation, SPEC-02:68) nor on an active guardian slot (SPEC-04 §3.4: absent active seal -> halted +
durable SEAL_SPENT). Classifies every absent_from_utxo output in all 9 suites by the object that names the outpoint."""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from poc_common import *  # noqa
FILES = ["wire-jcs-and-hashes.json", "ledger-scripts-and-opreturn.json", "constraints-and-schemas.json", "trace-01-mail-offline-revoke.json",
         "trace-02-guardian-succession-assent.json", "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json",
         "refusal-coverage-matrix.json", "security-conformance-01-wire-identity-origin.json", "security-conformance-02-logs-contracts-spv.json", "security-conformance-03-grants-sessions-modules.json"]  # draft.25 shards

def refs(o, path, out):
    if isinstance(o, dict):
        if isinstance(o.get("txid"), str) and "vout" in o:
            out.append(((o["txid"], o["vout"]), path))
        for k, v in o.items():
            if k != "chain": refs(v, path + "/" + k, out)
    elif isinstance(o, list):
        for v in o: refs(v, path, out)

def main():
    uses = []
    for fn in FILES:
        d = json.load(open("vectors/" + fn))
        cases = d.get("cases") if isinstance(d, dict) and isinstance(d.get("cases"), list) else [d]
        for c in cases:
            blob = json.dumps(c)
            if '"absent_from_utxo"' not in blob: continue
            inp = c.get("inputs", c)
            r = []; refs(inp, "", r)
            chains = [inp.get("chain")] + [s.get("chain") for s in (inp.get("steps") or []) if isinstance(s, dict)]
            for ch in chains:
                if not isinstance(ch, dict): continue
                for txid, t in (ch.get("txs") or {}).items():
                    for vk, o in (t.get("outputs") or {}).items():
                        if o.get("absent_from_utxo") is True:
                            named = sorted(set(p.split("/")[-1] for (op, p) in r if op == (txid, int(vk))))
                            uses.append((fn, c.get("id", c.get("code")), c.get("expected_refusal"), "%s:%s" % (txid[:10], vk), named))
    for u in uses: print("  ", u)
    SIMPLE = ("seal", "revocation", "stop", "notary_seal", "credential_seal", "auth_seal", "device_seal", "member_seal")
    simple = [u for u in uses if any(any(s in n for s in SIMPLE) and n not in ("status_seal", "roster_seal", "recovery_seal", "binding_seal") for n in u[4])]
    print("absent_from_utxo=true occurrences: %d; on simple revocable seals or active guardian slots: %d" % (len(uses), len(simple)))
    print("anchors: SPEC-02:%s (row b), SPEC-02:%s (D24-FIX-09 >256-block simple seal), SPEC-04:%s (absent active seal -> halted)" % (
        line_of("spec/SPEC-02-ledger-and-names.md", "confirmed simple-seal output is absent from node's UTXO set"),
        line_of("spec/SPEC-02-ledger-and-names.md", "spent `> 256` blocks after creation"),
        line_of("spec/SPEC-04-origin-and-guardianship.md", "AND whenever `active_outpoint` is observed **`absent_from_utxo`**")))
    finish(len(uses) == 4 and not simple,
           "absent_from_utxo=true appears in only %d fixtures (status/roster/recovery seals, log head vout 1); 0 vectors exercise the "
           "simple-seal -> SEAL_SPENT (closing) mapping or the active-slot -> halted mapping, so a verifier ignoring the flag passes the suite" % len(uses))

guard(main)
