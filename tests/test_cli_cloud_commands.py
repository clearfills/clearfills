"""Tests for `clearfills rules` and `clearfills audit` (ClearFills Cloud read-only commands)."""

from __future__ import annotations

import io
import json
import urllib.error
from typing import Any

import pytest

from clearfills import cli
from clearfills.cli import main as cli_main

ME = {
    "mode": "enforce", "tier": "pro", "email": "x@example.com", "max_order_notional_usd": 50000.0,
    "max_risk_per_trade_pct": 1.0, "max_daily_loss_pct": 2.0, "max_total_heat_pct": 12.0,
    "max_open_positions": 10, "require_stop_loss": True, "allow_shorting": False, "kill_switch_tripped": False,
}


def _entry(seq: int, actor: str) -> dict[str, Any]:
    return {
        "seq": seq, "timestamp": "2026-11-30T03:05:33.123456Z", "event_type": "PROPOSAL_VETOED", "actor": actor,
        "payload": {"side": "BUY", "quantity": 500.0, "symbol": "NVDA", "limit_price": 200.0,
                    "reason_codes": ["MAX_ORDER_NOTIONAL_EXCEEDED", "MISSING_STOP_LOSS"]},
        "prev_hash": "0" * 64, "entry_hash": "ab" * 32,
    }


AUDIT = {"chain_valid": True, "error": None, "entry_count": 28, "latest_hash": "ff1f88b98f4e" + "0" * 52,
         "entries": [_entry(27, "grok-build"), _entry(28, "claude-code")]}


class _Resp(io.BytesIO):
    status = 200

    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@pytest.fixture
def fake_cloud(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    seen: list[Any] = []

    def urlopen(req: Any, timeout: float = 0) -> _Resp:
        seen.append(req)
        body = ME if req.full_url.endswith("/api/v1/cloud/me") else AUDIT
        return _Resp(json.dumps(body).encode())

    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_sk_test")
    monkeypatch.delenv("CLEARFILLS_API_URL", raising=False)
    monkeypatch.setattr(cli.urllib.request, "urlopen", urlopen)
    return seen


def test_rules_table(fake_cloud: list[Any], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "ClearFills rules (enforce mode)" in out
    assert "max order size         $50,000" in out
    assert "stop-loss required     yes" in out
    assert "short selling allowed  no" in out
    req = fake_cloud[0]
    assert req.full_url == "https://clearfills-api.fly.dev/api/v1/cloud/me"
    assert req.get_header("Authorization") == "Bearer cf_sk_test"


def test_rules_json_omits_account_details(fake_cloud: list[Any], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["rules", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["max_order_notional_usd"] == 50000.0
    assert "email" not in data and "tier" not in data


def test_audit_table_and_chain(fake_cloud: list[Any], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["audit", "--last", "2"]) == 0
    out = capsys.readouterr().out
    assert "  27  2026-11-30 03:05:33  grok-build   VETOED   BUY 500 NVDA @ 200  2 rules" in out
    assert "claude-code" in out
    assert "hash chain: valid (28 entries, head ff1f88b98f4e)" in out
    assert fake_cloud[0].full_url.endswith("/api/v1/cloud/audit?limit=2")


def test_audit_shows_recorded_client_over_agent_label(monkeypatch: pytest.MonkeyPatch,
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    claude = _entry(29, "my-trading-bot")
    claude["payload"]["principal"] = {"auth": "agent_key", "client": {"name": "claude-code", "version": "2.1.305"}}
    grok = _entry(30, "nvda-agent")
    grok["payload"]["principal"] = {"auth": "agent_key", "client": {"name": "grok-shell-clearfills"}}
    oauth = _entry(31, "web-agent")
    oauth["payload"]["principal"] = {"auth": "oauth", "oauth_app": "Claude"}
    body = {**AUDIT, "entries": [claude, grok, oauth]}
    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_agk_test")
    monkeypatch.setattr(cli.urllib.request, "urlopen", lambda req, timeout=0: _Resp(json.dumps(body).encode()))
    assert cli_main(["audit"]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert "  29  2026-11-30 03:05:33  claude-code  VETOED" in rows[1]
    assert "  30  2026-11-30 03:05:33  grok         VETOED" in rows[2]
    assert "  31  2026-11-30 03:05:33  Claude       VETOED" in rows[3]


def test_audit_invalid_chain_exits_nonzero(fake_cloud: list[Any], monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setitem(AUDIT, "chain_valid", False)
    monkeypatch.setitem(AUDIT, "error", "Entry hash tamper detected at seq 3")
    assert cli_main(["audit"]) == 1
    assert "hash chain: INVALID (Entry hash tamper detected at seq 3)" in capsys.readouterr().out


def test_audit_last_is_clamped(fake_cloud: list[Any]) -> None:
    cli_main(["audit", "--last", "9999"])
    assert fake_cloud[0].full_url.endswith("limit=500")


def test_missing_api_key(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("CLEARFILLS_API_KEY", raising=False)
    with pytest.raises(SystemExit) as exc:
        cli_main(["rules"])
    assert exc.value.code == 2
    assert "CLEARFILLS_API_KEY is not set" in capsys.readouterr().err


def test_http_error_is_reported(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def urlopen(req: Any, timeout: float = 0) -> Any:
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)  # type: ignore[arg-type]

    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_sk_bad")
    monkeypatch.setattr(cli.urllib.request, "urlopen", urlopen)
    assert cli_main(["audit"]) == 1
    assert "HTTP 401" in capsys.readouterr().err
