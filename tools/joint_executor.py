"""Process boundaries for a single local dispatch. Exit at a durable cut without acknowledgement."""

import hashlib
import hmac
import os
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from joint_authority import admission
from joint_common import encoded, equal, parse, read, require, sha, write
from joint_exchange import EFFECTS, publish, reopen, retain, settle, snapshot
from joint_transport import _peer, message, receive

FOLDER = Path.cwd()


def reserve():
    expected = sys.stdin.buffer.read(32)
    config = parse(sys.stdin.buffer.read())
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(config["address"])
        os.chmod(config["address"], 0o700)
        listener.listen(1)
        listener.settimeout(20)
        print("listening", flush=True)
        with listener.accept()[0] as peer:
            os.unlink(config["address"])
            peer.settimeout(20)
            require(_peer(peer, config["caller_pid"]), "unrecognized broker process")
            require(hmac.compare_digest(expected, hashlib.sha256(receive(peer, 32)).digest()), "unbound broker")
            raw = message(peer)
            (row,) = snapshot(FOLDER)["operations"]
            equal(
                [row["state"], row["dispatch_count"], row["operation_id"], row["invocation_content_addr"]],
                ["reserved_or_unknown", 1, config["operation_id"], sha(raw)],
                "missing durable dispatch",
            )
            env = parse(raw)
            require(encoded(env) == raw, "submitted bytes")
            j = reopen(FOLDER)
            q = dict(config["request"], invocation=env)
            out = admission(q, j)
            equal(
                [out.verdict, out.refusal_code, len(out.journal_writes), j.pos],
                ["ADMIT", None, 1, 1],
                "executor reservation",
            )
            equal(j.entries[0]["kind"], "reservation", "phase one kind")
            require("receipt" not in out.details and not read(FOLDER / EFFECTS)["effects"], "premature effect")
            retain(FOLDER, env)
            publish(FOLDER, j)
            write(
                FOLDER.parent / "phase1.json",
                encoded(
                    dict(
                        verdict=out.verdict,
                        refusal_code=out.refusal_code,
                        writes=len(out.journal_writes),
                        details=out.details,
                    )
                ),
            )
            os._exit(71)


def effect():
    # This continuation of the already reserved operation cannot submit an invocation.
    j = reopen(FOLDER)
    (row,) = snapshot(FOLDER)["operations"]
    hold = j.entries[-1]["body"]
    require(
        j.pos == 1 and row["state"] == "reserved_or_unknown" and hold["invocation_id"] == row["invocation_id"],
        "no original hold",
    )
    require(read(FOLDER / EFFECTS) == {"effects": []}, "effect already recorded")
    event = dict(
        operation_id=row["operation_id"],
        invocation_id=hold["invocation_id"],
        result_sha256=sha(b"completed local qualification job"),
        effect_seq=1,
    )
    write(FOLDER / EFFECTS, encoded(dict(effects=[event])))
    print("durable", flush=True)
    receipt = parse(sys.stdin.buffer.read())
    equal(receipt["payload"]["result_sha256"], event["result_sha256"], "signed effect")
    retain(FOLDER, receipt)
    os._exit(72)


def acknowledge():
    inputs = parse(sys.stdin.buffer.read())
    reply = settle(FOLDER, inputs["receipt"], inputs["chain"])
    require(reply.verdict == "ADMIT" and len(reply.journal_writes) == 1, "settlement failed")
    os._exit(73)


if __name__ == "__main__":
    {"reserve": reserve, "effect": effect, "ack": acknowledge}[sys.argv[1]]()
