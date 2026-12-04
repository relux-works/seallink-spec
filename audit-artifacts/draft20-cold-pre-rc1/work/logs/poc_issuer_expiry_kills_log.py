#!/usr/bin/env python3
"""LOGS-08 PoC — issuer-name expiry is an unstated, unrecoverable deadline for a `0x14` log.

Once the issuer's name expires (missed renewal; Namecoin `name_expiry_blocks`), (1) no new checkpoint can ever be
admitted (`NAME_EXPIRED`), so every verifier that enforces `heartbeat_max_blocks` refuses every item of the log; and
(2) the operator can no longer end the log cleanly: a post-expiry EOL terminal is refused `NAME_EXPIRED`, yet its
matured `0x14` spend of `(cp_txid, 1)` supersedes the last valid head, so ALL items then refuse for EVERY verifier
(with or without heartbeat). A third party cannot cause the expiry (it needs a missed owner renewal), so this is an
operator-liveness trap, not an attack; SPEC-05 §6 never mentions it (only `0x0b` scanning "independent of NAME_EXPIRED").
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab  # noqa: E402
from loglab import Lab, finish, res_str  # noqa: E402


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    exp_blocks = lab.chain().name_expiry_blocks
    iss = lab.issuer("exp", ("notary",), first_height=700000, update_height=710000)
    print(f"name_expiry_blocks = {exp_blocks}; issuer last update 710000 -> expires at {710000 + exp_blocks}; tip = {lab.tip}")
    log = lab.new_log(iss, "notary", "exp-L0", gen_height=745000)
    it = lab.notary_act(log, "exp-item")
    cp1 = log.checkpoint(745100, entries=[it["leaf"]])
    cp2 = log.checkpoint(745900)  # last checkpoint before expiry
    v = lab.verifier()
    ch = lab.chain()
    ctx = lab.item_log_ctx(log, it, cp1, log, cp2)
    r0 = v.verify_notary_act(copy.deepcopy(it["env"]), None, ch, log_ctx=copy.deepcopy(ctx))
    r1 = v.verify_notary_act(copy.deepcopy(it["env"]), None, ch, log_ctx=copy.deepcopy(ctx), heartbeat_max_blocks=1000)
    print(f"[1] after expiry, head cp2 (745900): no heartbeat -> {res_str(r0)} ; heartbeat_max_blocks=1000 -> {res_str(r1)}")
    cp3 = log.checkpoint(747000, terminal=True)  # operator tries to retire the log after expiry
    ch = lab.chain()
    r2 = v.verify_log_checkpoint(copy.deepcopy(cp3.env), cp3.txid, ch)
    r3 = v.verify_notary_act(copy.deepcopy(it["env"]), None, ch, log_ctx=lab.item_log_ctx(log, it, cp1, log, cp2))
    r4 = v.verify_notary_act(copy.deepcopy(it["env"]), None, ch, log_ctx=lab.item_log_ctx(log, it, cp1, log, cp3))
    print(f"[2] post-expiry EOL terminal cp3 (747000) -> {res_str(r2)}")
    print(f"[3] item vs old head cp2 (vout 1 now spent by matured 0x14 cp3), no heartbeat -> {res_str(r3)} ; vs cp3 -> {res_str(r4)}")
    sp = open(os.path.join(repo, "spec", "SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read().split("\n")
    sec6 = "\n".join(sp[147:221])
    other = [i + 1 for i, l in enumerate(sp) if "NAME_EXPIRED" in l]
    print(f"[4] SPEC-05 §6 (lines 148-221) mentions NAME_EXPIRED {sec6.count('NAME_EXPIRED')}x and 'renew' {sec6.lower().count('renew')}x; "
          f"NAME_EXPIRED elsewhere in SPEC-05 at lines {other} (0x0b-frame scanning only)")
    ok = (
        r0.verdict == "ADMIT" and r1.verdict == "REFUSE"
        and r2.verdict == "REFUSE" and r2.refusal_code == "NAME_EXPIRED"
        and r3.verdict == "REFUSE" and r4.verdict == "REFUSE"
    )
    finish(ok, "after issuer-name expiry a log can never checkpoint again (heartbeat verifiers refuse all items) and a post-expiry "
               "EOL attempt is refused NAME_EXPIRED while superseding the last head, killing every item for every verifier.")


if __name__ == "__main__":
    main()
