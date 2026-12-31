#!/usr/bin/env python3
"""Offline draft.29 joint qualification. See REPLAY.md in the external review handoff."""

from __future__ import annotations

import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.dont_write_bytecode = True

from joint_common import REPORT, ROOT, Invalid, Results, encoded, equal, parse, read, require, sha
from joint_pins import INITIAL_B, B, inputs


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--curator-root", type=Path, required=True, help="Clean, approved 14B checkout")
    parser.add_argument("--f7-reader", type=Path, required=True, help="Clean C checkout or approved executable")
    parser.add_argument(
        "--curator-python",
        type=Path,
        default=os.getenv("CURATOR_PYTHON", sys.executable),
        help="Python with the staged Curator requirements",
    )
    parser.add_argument("--f7-trust", type=Path, help="Trusted OpenSSH allowed signers for the source checkout")
    parser.add_argument("--executor-socket", default="executor.sock", help="Operator-selected private UDS basename")
    parser.add_argument(
        "--baseline-ndjson", type=Path, help="Optional independently regenerated Stream A transcript"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--captures", type=Path, help="Retained public signed envelopes for replay")
    group.add_argument("--record", action="store_true", help="First recording only, requires an external --output")
    parser.add_argument(
        "--output", type=Path, help="New report outside the checkout. Default compares with the handoff"
    )
    parser.add_argument("--fresh-output", type=Path, help="Separate new file for randomized public signing samples")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}\.sock", args.executor_socket):
        parser.error("a private socket basename ending in .sock is required")
    if args.record and not args.output:
        parser.error("--record requires --output")
    if not args.f7_trust and args.f7_reader.is_dir():
        result = subprocess.run(
            ["git", "-C", args.f7_reader, "config", "--path", "--get", "gpg.ssh.allowedSignersFile"],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            args.f7_trust = Path(result.stdout.strip())
    args.curator_python = args.curator_python.absolute()  # Keep a venv's interpreter symlink.
    for name in ("curator_root", "f7_reader", "f7_trust", "baseline_ndjson", "captures", "output", "fresh_output"):
        item = getattr(args, name)
        if item is not None:
            outside = name in ("output", "fresh_output")
            if outside:
                require(not item.is_symlink() and not item.exists(), "output must be new")
            value = item.resolve(strict=not outside)
            if outside:
                require(
                    not value.is_relative_to(ROOT) or value.is_relative_to(ROOT / ".temp"), "output in checkout"
                )
            setattr(args, name, value)
    require(not args.output or args.output != args.fresh_output, "distinct fresh sample path required")
    for destination in (args.output, args.fresh_output):
        if destination:
            require(destination.parent.is_dir(), "missing output directory")
            require(
                not destination.is_relative_to(args.curator_root)
                and not destination.is_relative_to(args.f7_reader),
                "output inside an external input",
            )
    return args


def isolated(root):
    work = root / "work"
    dirs = dict(
        HOME="home",
        USERPROFILE="home",
        XDG_CACHE_HOME="cache",
        XDG_CONFIG_HOME="config",
        XDG_DATA_HOME="data",
        GOCACHE="go-build",
        GOMODCACHE="go-mod",
        GOPATH="go-path",
        TMPDIR="tmp",
        TEMP="tmp",
        TMP="tmp",
    )
    for directory in {*dirs.values(), "work"}:
        (root / directory).mkdir(mode=0o700)
    env = {
        k: os.environ[k] for k in ("PATH", "SEALLINK_PQC_BACKEND", "SEALLINK_OPENSSL_LIBCRYPTO") if k in os.environ
    }
    env.update({key: str(root / value) for key, value in dirs.items()})
    env.update(
        GOTOOLCHAIN="local",
        GOWORK="off",
        GOPROXY="off",
        GOSUMDB="off",
        GOENV="off",
        GOFLAGS="-trimpath",
        CGO_ENABLED="1",
        GOARM64="v8.0",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="file",
        GIT_CEILING_DIRECTORIES=str(root),
        PYTHONNOUSERSITE="1",
        TZ="UTC",
        LC_ALL="C",
    )
    os.environ.clear()
    os.environ.update(env)
    tempfile.tempdir = str(root / "tmp")
    os.chdir(work)
    require(Path.cwd() == work and Path.home().resolve() == root / "home", "unresolved scratch paths")

    def offline(event, args):
        if event == "socket.__new__" and args[1] != socket.AF_UNIX:
            raise Invalid("qualification permits only local UDS")
        if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
            raise Invalid("no resolver calls during qualification")

    sys.addaudithook(offline)
    return work


def qualify(args, work):
    import joint_inputs as sources
    from joint_host import Host

    # Reject drift before the expensive transcript build. The exporter checks
    # the checkout again immediately before taking its own immutable snapshot.
    sources.checkout(args.curator_root, B)
    pins = inputs()
    sources.seallink(work, args.baseline_ndjson)
    print("A verified, including both provenance maps and 7,401 rows", flush=True)
    binary = sources.reader(args.f7_reader, args.f7_trust, work)
    print("C executable and source binding verified", flush=True)
    curator = sources.curator(args.curator_root, args.curator_python, work)
    print("B verified, including all three canonical transcripts", flush=True)

    import joint_artifacts
    import joint_authority
    import joint_broker
    import joint_prerequisites
    import joint_recovery
    from joint_custody import Signer
    from joint_exchange import OP
    from joint_report import build, controls, serialize, validate

    prior = None if args.record else read(args.captures or ROOT / REPORT)
    captures = None if args.record else prior["captures"]
    results = Results()
    with Host(work, curator, args.curator_python, binary, args.executor_socket) as host:
        joint_prerequisites.names(host, results)
        joint_prerequisites.signatures(host, results, initial=B == INITIAL_B)
        print("Nested names and frozen wire signatures checked", flush=True)
        joint_artifacts.run(host, results)
        print("191 Suite 16 histories and 15 recorded Trace 11 observations checked", flush=True)
        joint_authority.run(host, results)
        with tempfile.TemporaryDirectory() as keys:
            signer = Signer(host, OP, Path(keys), captures)
            exchange = joint_broker.run(host, results, signer)
            joint_broker.fresh(host, results, signer)
        joint_recovery.run(host, results, exchange)
    equal(inputs(), pins, "harness changed during execution")
    if captures is not None:
        equal(signer.captures, captures, "retained signing inputs")
    report = build(results, signer.captures, pins)
    validate(report, ROOT, final=B != INITIAL_B)
    raw = serialize(report)
    controls(parse(raw), ROOT, final=B != INITIAL_B)
    if args.output:
        with args.output.open("xb") as fp:
            fp.write(raw)
    else:
        require(raw == (ROOT / REPORT).read_bytes(), "qualification replay differs from the published bytes")
    if args.fresh_output:
        with args.fresh_output.open("xb") as fp:
            fp.write(encoded(signer.fresh) + b"\n")
    print(report["status"], "sha256=" + sha(raw))
    return 2 if B == INITIAL_B else 0


def main():
    require(__debug__, "reference checks require enabled assertions")
    args = arguments()
    os.umask(0o077)
    previous = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="seal-joint-", dir=Path(tempfile.gettempdir()).resolve()) as td:
        try:
            return qualify(args, isolated(Path(td).resolve(strict=True)))
        finally:
            os.chdir(previous)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Invalid, OSError, subprocess.SubprocessError, AssertionError) as exc:
        print(
            "Qualification stopped:", str(exc) if isinstance(exc, Invalid) else type(exc).__name__, file=sys.stderr
        )
        sys.exit(1)
