"""Open gateway recipe: read-only handshake against a fake IB Gateway."""

from __future__ import annotations

import socket
import struct
import threading

import pytest

from clearfills_desk.gateway_health import check, handshake, main, mask_account


def _fake_gateway(accounts: str, *, send_accounts: bool = True) -> tuple[int, threading.Thread, dict]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    seen: dict = {}

    def run() -> None:
        conn, _ = srv.accept()
        with conn:
            head = conn.recv(4)
            assert head == b"API\x00"
            n = struct.unpack(">I", conn.recv(4))[0]
            seen["prefix"] = conn.recv(n).decode()
            hello = b"176\x0020261130 09:00:00 EST\x00"
            conn.sendall(struct.pack(">I", len(hello)) + hello)
            n = struct.unpack(">I", conn.recv(4))[0]
            seen["start"] = conn.recv(n).decode().split("\x00")
            if send_accounts:
                msg = f"15\x001\x00{accounts}\x00".encode()
                conn.sendall(struct.pack(">I", len(msg)) + msg)
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t, seen


def test_handshake_is_read_only_and_returns_accounts() -> None:
    port, t, seen = _fake_gateway("DU0000001,DU0000002")
    assert handshake("127.0.0.1", port, client_id=7, timeout=5) == ["DU0000001", "DU0000002"]
    t.join(5)
    assert "+READONLY" in seen["prefix"] and seen["start"][:3] == ["71", "2", "7"]


def test_paper_mode_rejects_live_accounts_and_masks(capsys: pytest.CaptureFixture[str]) -> None:
    port, t, _ = _fake_gateway("U0000123")
    assert main(["--port", str(port), "--timeout", "5"]) == 2
    err = capsys.readouterr().err
    assert "***123" in err and "U0000123" not in err


def test_check_modes() -> None:
    assert check(["DU0000001"])[0] == 0
    assert check(["DU0000001"], live=True)[0] == 2
    assert check([])[0] == 1
    assert mask_account("ab") == "***"


def test_no_accounts_times_out() -> None:
    port, t, _ = _fake_gateway("", send_accounts=False)
    with pytest.raises(ConnectionError):
        handshake("127.0.0.1", port, timeout=1)


def test_connection_refused_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    assert main(["--port", str(port), "--timeout", "1"]) == 1
