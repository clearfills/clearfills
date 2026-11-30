"""The stdio MCP server forwards the MCP client's name to ClearFills Cloud for the audit log."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from clearfills_firewall import mcp_server
from clearfills_firewall.mcp_server import (
    CloudMCPClient,
    client_header_value,
    client_info_from_initialize,
    handle_jsonrpc_request,
)


class _Resp(io.BytesIO):
    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def test_initialize_records_client_and_requests_carry_it(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []

    def urlopen(req: Any, timeout: float = 0) -> _Resp:
        seen.append(req)
        return _Resp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", urlopen)
    cloud = CloudMCPClient(api_key="cf_agk_test")
    cloud.request("GET", "/api/v1/cloud/me")
    assert seen[-1].get_header("X-clearfills-client") is None  # unknown before initialize

    handle_jsonrpc_request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"clientInfo": {"name": "claude-code", "version": "2.1.305"}}},
        None,
        cloud_client=cloud,
    )
    cloud.request("GET", "/api/v1/cloud/me")
    assert seen[-1].get_header("X-clearfills-client") == "claude-code/2.1.305"


def test_client_info_is_sanitized() -> None:
    info = client_info_from_initialize({"clientInfo": {"name": "a/b\x1b[2J\n" + "x" * 100, "version": "1.0\x00"}})
    assert info is not None
    assert "/" not in info["name"] and "\x1b" not in info["name"] and len(info["name"]) == 64
    assert info["version"] == "1.0"
    assert client_info_from_initialize({"clientInfo": {"name": " "}}) is None
    assert client_info_from_initialize({}) is None
    assert client_header_value({"name": "grok-shell-clearfills"}) == "grok-shell-clearfills"
    assert client_header_value(None) == ""


def test_principal_is_recorded_in_the_signed_ledger_entry(tmp_path: Any) -> None:
    from test_custom_guards import _sample_portfolio, _valid_proposal

    from clearfills_firewall import FirewallService

    fw = FirewallService.from_data_dir(tmp_path, initialize_armed=True)
    principal = {"auth": "agent_key", "key": "cf_agk_26b1a2", "client": {"name": "claude-code"}}
    fw.propose(_valid_proposal("AAPL", qty=20, limit_price=200.0), _sample_portfolio(), principal=principal)
    fw.propose(_valid_proposal("AAPL", qty=20, limit_price=200.0), _sample_portfolio())
    with_p, without_p = fw.ledger.read_entries(limit=2)
    assert with_p.payload["principal"] == principal
    assert "principal" not in without_p.payload
    assert fw.verify_audit().valid is True
