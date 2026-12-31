"""A private, operator-selected UDS for the qualification host, isolated from network services."""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import subprocess
import sys
from pathlib import Path

from joint_authority import MODULES
from joint_common import J, encoded, equal, parse, require
from joint_custody import BROKER


def receive(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        data = connection.recv(count - len(chunks))
        require(bool(data), "truncated local transfer")
        chunks.extend(data)
    return bytes(chunks)


def send(connection, data: bytes):
    connection.sendall(len(data).to_bytes(4, "big") + data)


def message(connection):
    length = int.from_bytes(receive(connection, 4), "big")
    require(0 < length <= 524288, "invalid local length")
    return receive(connection, length)


def _profile(path: Path) -> str:
    import json

    # macOS PROFILE-service-broker-v1 §4. LOCAL_PEERPID alone is insufficient.
    return (
        "(version 1) (allow default) (deny network*) "
        "(allow network-outbound (remote unix-socket (path " + json.dumps(str(path)) + "))) "
        '(deny sysctl-read (sysctl-name "kern.procargs2"))'
    )


def _peer(connection, pid: int):
    # SOL_LOCAL, LOCAL_PEERPID on Darwin. This check is advisory in addition to cap_k.
    return connection.getsockopt(0, 2) == pid


def broker_peer(host, frame: J, *, wrong=False) -> J:
    """Check actual caller capability, kernel peer and UDS sandbox before authorizing a signer."""
    require(sys.platform == "darwin", "the reviewed local IPC and binary lane requires darwin/arm64")
    name = "denied" if wrong else "admitted"
    folder = host.work / name
    folder.mkdir(mode=0o700)
    digest = hashlib.sha256(os.urandom(32)).digest() if wrong else None
    secret = os.urandom(32)
    trusted = digest or hashlib.sha256(secret).digest()
    op = frame["operation_id"]
    # Relative addresses avoid sockaddr_un truncation for long task-owned scratch paths.
    prior = Path.cwd()
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as decoy:
        try:
            os.chdir(folder)
            listener.bind("broker.sock")
            decoy.bind("unregistered.sock")
            os.chmod("broker.sock", 0o700)
            os.chmod("unregistered.sock", 0o700)
            listener.listen(1)
            decoy.listen(1)
            listener.settimeout(10)
            decoy.setblocking(False)
            endpoint = dict(
                endpoint_id="sb-" + op,
                service_id=frame["payload"]["service_id"],
                broker_kind=BROKER,
                transport="uds",
                endpoint_address="broker.sock",
            )
            require(
                host.api("schema", dict(name="ServiceBrokerAcquireEndpointResponse", value=endpoint)),
                "bound endpoint response",
            )
            cmd = [
                "/usr/bin/sandbox-exec",
                "-p",
                _profile(folder / "broker.sock"),
                sys.executable,
                "-IB",
                Path(__file__).with_name("joint_peer.py"),
            ]
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
                worker.stdin.write(secret + encoded(dict(operation_id=op, binding=frame["binding"])))
                worker.stdin.close()
                with listener.accept()[0] as connection:
                    connection.settimeout(10)
                    caller = _peer(connection, worker.pid)
                    presented = receive(connection, 32)
                    bound = parse(message(connection))
                    equal(bound, dict(operation_id=op, binding=frame["binding"]), "IPC operation binding")
                    matches = hmac.compare_digest(hashlib.sha256(presented).digest(), trusted)
                    result = host.api(
                        "profile",
                        dict(
                            op="service_broker",
                            action="peer_bind",
                            platform="macos",
                            endpoint_bound=caller,
                            cap_hash_matches=matches,
                            enabled_modules=MODULES,
                        ),
                    )
                    connection.sendall(b"1" if result["verdict"] == "admit" else b"0")
                equal(worker.wait(timeout=10), 0, "sandboxed caller")
                require(worker.stdout.read() == (b"denied\n" if wrong else b"accepted\n"), "peer response")
            try:
                outside, _ = decoy.accept()
            except BlockingIOError:
                pass
            else:
                outside.close()
                raise ValueError("sandbox allowed a second endpoint")
            require(caller and matches is not wrong, "UDS identity or capability")
            return result
        finally:
            os.chdir(prior)


def deliver(host, directory: Path, payload: bytes, op: str, configuration: J):
    """The host has already durably fenced dispatch. No loop, timeout retry or fallback."""
    cap = os.urandom(32)
    config = dict(configuration, address=host.executor_socket, operation_id=op, caller_pid=os.getpid())
    cmd = [sys.executable, "-IB", Path(__file__).with_name("joint_executor.py"), "reserve"]
    with subprocess.Popen(cmd, cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        child.stdin.write(hashlib.sha256(cap).digest() + encoded(config))
        child.stdin.close()
        require(child.stdout.readline() == b"listening\n", "executor unavailable")
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(60)
            prior = Path.cwd()
            try:
                os.chdir(directory)
                connection.connect(host.executor_socket)
            finally:
                os.chdir(prior)
            require(_peer(connection, child.pid), "executor peer")
            connection.sendall(cap)
            send(connection, payload)
            require(connection.recv(1) == b"", "unexpected executor reply at L1")
        equal(child.wait(timeout=30), 71, "reservation interruption")
