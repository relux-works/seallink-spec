"""Calls to pinned local programs. A process exit is never a protocol verdict."""

from __future__ import annotations

import subprocess
from pathlib import Path

from joint_common import ROOT, J, encoded, equal, parse, require


class Host:
    def __init__(self, work: Path, curator: Path, python: Path, f7: Path, executor_socket="executor.sock"):
        self.executor_socket = executor_socket
        self.work, self.curator, self.python, self.f7 = work, curator, python, f7
        self.adapter = curator / "tools/seallink_v2_adapter.py"

    def __enter__(self):
        self.provider = subprocess.Popen(
            [self.python, "-IB", ROOT / "tools/joint_provider.py"],
            cwd=self.curator,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        return self

    def __exit__(self, kind, error, tb):
        self.provider.stdin.close()
        self.provider.stdout.close()
        rc = self.provider.wait(timeout=30)
        if error is None:
            require(rc == 0, "Curator provider exit")

    def api(self, method: str, request: J):
        self.provider.stdin.write(encoded([method, request]) + b"\n")
        self.provider.stdin.flush()
        line = self.provider.stdout.readline()
        require(line.endswith(b"\n"), f"Curator {method} did not return JSON")
        return parse(line)

    def cli(self, command: str, request: J, *args) -> J:
        # Use the real CLI with its script directory on sys.path, in a clean environment.
        result = subprocess.run(
            [self.python, "-B", self.adapter, command, "--input", "-", *args],
            cwd=self.curator,
            input=encoded(request),
            capture_output=True,
            timeout=120,
        )
        require(result.returncode in (0, 1) and bool(result.stdout), f"{command} failed")
        reply = parse(result.stdout)
        require(encoded(reply) == result.stdout, f"{command} response is not canonical")
        if command == "sign-v2" and "verdict" not in reply:
            require(result.returncode == 0 and set(reply) == {"payload", "policy", "sigs"}, "sign-v2 output")
        else:
            require(reply["verdict"] in ("admit", "refuse", "close", "pending_close"), "unknown verdict")
            equal(result.returncode, int(reply["verdict"] != "admit"), f"{command} exit mismatch")
        return reply

    def go(self, mode: str, *args) -> J:
        result = subprocess.run([self.f7, mode, *args, "--json"], cwd=self.work, capture_output=True, timeout=60)
        require(result.returncode == 0, f"Go {mode} exit")
        value = parse(result.stdout)
        require(
            value["verdict"] in ("ADMIT", "REFUSE") and value["allow_resubmit"] is False,
            f"Go {mode} invalid verdict or resubmit",
        )
        return value
