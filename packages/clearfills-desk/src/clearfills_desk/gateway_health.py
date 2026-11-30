"""Read-only IB API handshake for a local IB Gateway (used by the open gateway Docker recipe).

Connects with the API's READONLY option, waits for ``managedAccounts``, and checks the account type matches the
expected mode (paper accounts start with ``DU``). Account ids are always masked to their last three characters.

    python -m clearfills_desk.gateway_health --host 127.0.0.1 --port 4002
Exit codes: 0 ok, 1 handshake failed, 2 account type does not match the mode.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import time

START_API = 71
MANAGED_ACCOUNTS = 15
ERR_MSG = 4
API_PREFIX = "v100..176 +READONLY"
DEFAULT_CLIENT_ID = 999


def mask_account(account: str) -> str:
    acct = (account or "").strip()
    return "***" if len(acct) <= 3 else "***" + acct[-3:]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _recv_msg(sock: socket.socket) -> bytes:
    length = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if length <= 0 or length > 1_000_000:
        raise ConnectionError(f"implausible message length {length}")
    return _recv_exact(sock, length)


def _send_msg(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _fields(msg: bytes) -> list[str]:
    parts = msg.decode("utf-8", errors="replace").split("\x00")
    return parts[:-1] if parts and parts[-1] == "" else parts


def handshake(host: str, port: int, client_id: int = DEFAULT_CLIENT_ID, timeout: float = 15.0) -> list[str]:
    """Return the managed account ids (unmasked; callers must mask before printing)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        prefix = API_PREFIX.encode("ascii")
        sock.sendall(b"API\x00" + struct.pack(">I", len(prefix)) + prefix)
        hello = _fields(_recv_msg(sock))
        if not hello:
            raise ConnectionError("empty server hello")
        try:
            server_version = int(hello[0])
        except ValueError as exc:
            raise ConnectionError(f"bad server version: {hello[0][:20]!r}") from exc
        parts = [str(START_API), "2", str(client_id)]
        if server_version >= 142:
            parts.append("")
        _send_msg(sock, ("\x00".join(parts) + "\x00").encode("ascii"))
        deadline = time.monotonic() + timeout
        errors: list[str] = []
        while time.monotonic() < deadline:
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            try:
                fields = _fields(_recv_msg(sock))
            except (TimeoutError, socket.timeout):
                break
            if not fields:
                continue
            try:
                mid = int(fields[0])
            except ValueError:
                continue
            if mid == MANAGED_ACCOUNTS and len(fields) >= 3:
                return [a for a in fields[2].split(",") if a]
            if mid == ERR_MSG and len(fields) >= 5:
                errors.append((fields[4] or fields[3])[:200])
        raise ConnectionError("no managedAccounts in handshake" + (f"; server errors: {errors}" if errors else ""))


def check(accounts: list[str], *, live: bool = False) -> tuple[int, str]:
    if not accounts:
        return 1, "handshake ok but no managed accounts"
    bad = [a for a in accounts if a.startswith("DU")] if live else [a for a in accounts if not a.startswith("DU")]
    if bad:
        kind = "paper account on a live gateway" if live else "non-paper account on a paper gateway"
        return 2, f"{kind}: " + ", ".join(mask_account(a) for a in bad)
    return 0, "handshake ok (read-only, {}): {}".format(
        "live" if live else "paper", ", ".join(mask_account(a) for a in accounts)
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Read-only IB Gateway API handshake (masks account ids).")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=4002)
    p.add_argument("--client-id", type=int, default=DEFAULT_CLIENT_ID)
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--live", action="store_true", help="Expect live (non-DU) accounts.")
    p.add_argument("--quiet", action="store_true")
    args = p.parse_args(argv)
    try:
        accounts = handshake(args.host, args.port, args.client_id, args.timeout)
    except OSError as exc:
        print(f"API handshake failed: {exc}", file=sys.stderr)
        return 1
    code, msg = check(accounts, live=args.live)
    if code or not args.quiet:
        print(msg, file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
