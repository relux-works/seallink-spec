"""Single-use client of the qualification broker. Runs inside the macOS endpoint sandbox."""

import socket
import sys


def main():
    secret, body = sys.stdin.buffer.read(32), sys.stdin.buffer.read()
    with socket.socket(socket.AF_UNIX) as outside:
        try:
            outside.connect("unregistered.sock")
        except PermissionError:
            pass
        else:
            raise SystemExit("unregistered endpoint was reachable")
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(10)
        connection.connect("broker.sock")
        connection.sendall(secret + len(body).to_bytes(4, "big") + body)
        result = connection.recv(1)
        if result not in (b"0", b"1"):
            raise SystemExit("missing peer verdict")
        print("accepted" if result == b"1" else "denied")


if __name__ == "__main__":
    main()
