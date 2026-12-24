"""Unit tests for BrokerMCPServer, preview->execute flow, human confirm gate, cancel guards, and Tailnet validation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from clearfills_desk import (
    BrokerMCPServer,
    DeskConfig,
    DeskRuntime,
    IBKRConnectionConfig,
    IBKRExecutionAdapter,
    LiveExecutionSafetyError,
    validate_ibkr_connection,
)
from clearfills_firewall import RiskPolicy, default_allocation_sleeves

_FRIDAY_DT = datetime(2026, 11, 27, 19, 0, tzinfo=timezone.utc)
_MONDAY_DT = datetime(2026, 11, 23, 15, 0, tzinfo=timezone.utc)
_FRIDAY_ET = _FRIDAY_DT.isoformat()
_MONDAY_ET = _MONDAY_DT.isoformat()


class _FakeIB:
    """In-memory mock of ib_async.IB for deterministic end-to-end broker MCP testing."""

    def __init__(self, accounts: list[str]) -> None:
        self._accounts = accounts
        self._connected = False
        self.placed: list[tuple[Any, Any]] = []
        self.cancelled: list[int] = []
        self._next_oid = 100
        self._open_trades: list[Any] = [
            SimpleNamespace(
                order=SimpleNamespace(
                    orderId=501,
                    parentId=0,
                    action="BUY",
                    orderType="LMT",
                    totalQuantity=50,
                    lmtPrice=100.0,
                    auxPrice=0.0,
                    tif="DAY",
                    orderRef="clearfills:abc123",
                ),
                contract=SimpleNamespace(symbol="NVDA", currency="USD"),
                orderStatus=SimpleNamespace(status="Submitted"),
            ),
            SimpleNamespace(
                order=SimpleNamespace(
                    orderId=502,
                    parentId=501,
                    action="SELL",
                    orderType="STP",
                    totalQuantity=50,
                    lmtPrice=0.0,
                    auxPrice=95.0,
                    tif="GTC",
                    orderRef="clearfills:stop:abc123",
                ),
                contract=SimpleNamespace(symbol="NVDA", currency="USD"),
                orderStatus=SimpleNamespace(status="PreSubmitted"),
            ),
        ]

    def isConnected(self) -> bool:
        return self._connected

    def connect(self, host: str, port: int, clientId: int = 1, readonly: bool = False) -> None:
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False

    def managedAccounts(self) -> list[str]:
        return list(self._accounts)

    def accountSummary(self, account: str = "") -> list[Any]:
        return [
            SimpleNamespace(tag="NetLiquidation", currency="USD", value="500000.00"),
            SimpleNamespace(tag="BuyingPower", currency="USD", value="1000000.00"),
            SimpleNamespace(tag="SettledCash", currency="USD", value="225000.00"),
            SimpleNamespace(tag="SettledCash", currency="CAD", value="14500.00"),
            SimpleNamespace(tag="DailyPnL", currency="USD", value="420.50"),
        ]

    def portfolio(self, account: str = "") -> list[Any]:
        return [
            SimpleNamespace(
                contract=SimpleNamespace(symbol="VT", currency="USD"),
                position=400.0,
                averageCost=115.0,
                marketPrice=120.0,
                marketValue=48000.0,
                unrealizedPNL=2000.0,
            )
        ]

    def openTrades(self) -> list[Any]:
        return list(self._open_trades)

    def qualifyContracts(self, *contracts: Any) -> list[Any]:
        return list(contracts)

    def reqTickers(self, *contracts: Any) -> list[Any]:
        return [SimpleNamespace(bid=100.24, ask=100.26, last=100.25, close=100.20, vwap=100.25)]

    def whatIfOrder(self, contract: Any, order: Any) -> Any:
        return SimpleNamespace(
            initMarginChange="25000.0",
            maintMarginChange="25000.0",
            equityWithLoanAfter="499998.0",
            commission=1.05,
            minCommission=1.00,
            maxCommission=2.00,
            commissionCurrency="USD",
            warningText="",
        )

    def placeOrder(self, contract: Any, order: Any) -> Any:
        oid = self._next_oid
        self._next_oid += 1
        self.placed.append((contract, order))
        return SimpleNamespace(order=SimpleNamespace(orderId=oid))

    def cancelOrder(self, order: Any) -> None:
        oid = int(getattr(order, "orderId", 0))
        self.cancelled.append(oid)
        self._open_trades = [t for t in self._open_trades if t.order.orderId != oid]


def _make_live_server(tmp_path: Path) -> tuple[BrokerMCPServer, _FakeIB]:
    cfg = DeskConfig(
        desk_id="live-desk",
        desk_name="ClearFills Live Desk",
        execution_mode="live",
        human_confirm_above_usd=25_000.0,
        ibkr=IBKRConnectionConfig(
            host="clearfills-ib-live.example.ts.net",
            port=4001,
            account_id="U0000001",
            allow_live=True,
            allow_tailnet_relay=True,
        ),
        risk=RiskPolicy(
            max_risk_per_trade_pct=1.0,
            max_total_heat_pct=12.0,
            max_daily_loss_pct=2.0,
            max_order_notional_usd=50_000.0,
            require_stop_loss=True,
            max_entries_per_session=4,
            block_last_session_of_week=True,
            sleeves=default_allocation_sleeves(),
        ),
    )
    runtime = DeskRuntime(cfg, state_dir=tmp_path / "desk", clock=lambda: _MONDAY_DT)
    fake_ib = _FakeIB(accounts=["U0000001"])
    adapter = IBKRExecutionAdapter(runtime, ib_client=fake_ib, env={"CLEARFILLS_ALLOW_LIVE": "1"})
    return BrokerMCPServer(adapter), fake_ib


def _call_tool(server: BrokerMCPServer, name: str, arguments: dict[str, Any] | None = None) -> tuple[dict[str, Any], bool]:
    resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}
    )
    assert resp is not None and "result" in resp
    res = resp["result"]
    payload = json.loads(res["content"][0]["text"])
    return payload, bool(res["isError"])


def test_get_portfolio_and_get_quote_sanitized(tmp_path: Path) -> None:
    server, _ = _make_live_server(tmp_path)
    pf, is_err = _call_tool(server, "get_portfolio")
    assert not is_err
    assert pf["account_masked"] == "***001"
    assert "U0000001" not in json.dumps(pf)
    assert pf["nav_usd"] == 500_000.0
    assert pf["settled_cash_usd"] == 225_000.0
    assert pf["settled_cash_cad"] == 14_500.0
    assert pf["positions"][0]["symbol"] == "VT"
    assert len(pf["open_orders"]) == 2

    q, q_err = _call_tool(server, "get_quote", {"symbol": "SGOV"})
    assert not q_err
    assert q["symbol"] == "SGOV"
    assert q["bid"] == 100.24
    assert q["ask"] == 100.26
    assert q["vwap"] == 100.25


def test_large_cash_equivalent_sleeve_blocks_llm_confirm_and_requires_out_of_band_approval(tmp_path: Path) -> None:
    import base64
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from clearfills_desk.webauthn_verifier import canonical_order_digest

    def _b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    cfg = DeskConfig(
        desk_id="live-desk",
        desk_name="ClearFills Live Desk",
        execution_mode="live",
        human_confirm_above_usd=25_000.0,
        operator_passkey_spki_b64=[spki_b64],
        ibkr=IBKRConnectionConfig(
            host="clearfills-ib-live.example.ts.net",
            port=4001,
            account_id="U0000001",
            allow_live=True,
            allow_tailnet_relay=True,
        ),
        risk=RiskPolicy(
            max_risk_per_trade_pct=1.0,
            max_total_heat_pct=12.0,
            max_daily_loss_pct=2.0,
            max_order_notional_usd=50_000.0,
            require_stop_loss=True,
            max_entries_per_session=4,
            block_last_session_of_week=True,
            sleeves=default_allocation_sleeves(),
        ),
    )
    runtime = DeskRuntime(cfg, state_dir=tmp_path / "desk", clock=lambda: _MONDAY_DT)
    fake_ib = _FakeIB(accounts=["U0000001"])
    adapter = IBKRExecutionAdapter(runtime, ib_client=fake_ib, env={"CLEARFILLS_ALLOW_LIVE": "1"})
    server = BrokerMCPServer(adapter)

    proposal = {
        "agent_id": "allocator-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 1000,
        "limit_price": 100.25,  # $100,250 >= $25,000 human_confirm_above_usd
        "created_at": _FRIDAY_ET,
    }
    preview, p_err = _call_tool(server, "preview_order", {"proposal": proposal})
    assert not p_err
    assert preview["approved"] is True
    assert preview["simulation_only"] is False
    assert preview["metrics"]["sleeve"] == "cash_equivalent"
    assert preview["requires_human_confirmation"] is True
    assert preview["what_if"]["available"] is True
    assert preview["what_if"]["commission"] == 1.05
    att_id = preview["attestation_id"]

    # Blocked without out-of-band approval
    blocked, b_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": proposal, "attestation_id": att_id, "human_confirmed": False},
    )
    assert b_err is True
    assert blocked["error"] == "HOLD_FOR_HUMAN_APPROVAL"
    assert len(fake_ib.placed) == 0

    # LLM passing human_confirmed=True MUST STILL BE BLOCKED (trust-boundary bypass closed!)
    bypass_blocked, bb_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": proposal, "attestation_id": att_id, "human_confirmed": True},
    )
    assert bb_err is True
    assert bypass_blocked["error"] == "HOLD_FOR_HUMAN_APPROVAL"
    assert len(fake_ib.placed) == 0

    # Succeeds once backed by a real Touch ID / WebAuthn passkey assertion signed with the pinned key
    order_hash = canonical_order_digest({**proposal, "venue": "ibkr"})
    nonce = "passkey_nonce_001"
    challenge = _b64u(hashlib.sha256(f"{nonce}:{order_hash}".encode("utf-8")).digest())
    auth_data = hashlib.sha256(b"clearfills.com").digest() + bytes([0x05]) + (1).to_bytes(4, "big")
    client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": "https://clearfills.com"}).encode("utf-8")
    sig = priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    assertion = {
        "credential_id": "cred_broker_1",
        "challenge": challenge,
        "challenge_nonce": nonce,
        "approval_hash": order_hash,
        "authenticator_data": _b64u(auth_data),
        "client_data_json": _b64u(client_data),
        "signature": _b64u(sig),
    }

    receipt, r_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": proposal, "attestation_id": att_id, "passkey_assertion": assertion},
    )
    assert not r_err
    assert receipt["execution_mode"] == "live"
    assert receipt["symbol"] == "SGOV"
    assert len(fake_ib.placed) == 1

    # Single-use attestation cannot be replayed
    replay, rep_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": proposal, "attestation_id": att_id, "passkey_assertion": assertion},
    )
    assert rep_err is True
    assert replay["error"] == "UNKNOWN_ATTESTATION_ID"


def test_preview_order_blocks_portfolio_override_and_refuses_simulation_attestation(tmp_path: Path) -> None:
    # 1. Connected broker adapter MUST ignore caller-supplied arguments["portfolio"]
    server, fake_ib = _make_live_server(tmp_path / "connected")
    # Real _FakeIB settled cash is $225,000; attacker tries to spoof $100M cash/NAV to buy $300k SGOV
    oversized_proposal = {
        "agent_id": "injected-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 3000,
        "limit_price": 100.0,  # $300,000 > $225,000 real settled cash!
        "created_at": _FRIDAY_ET,
    }
    spoofed_portfolio = {
        "account_id": "SPOOFED-WHALE",
        "nav_usd": 100_000_000.0,
        "cash_usd": 100_000_000.0,
    }
    res, is_err = _call_tool(
        server,
        "preview_order",
        {"proposal": oversized_proposal, "portfolio": spoofed_portfolio},
    )
    assert not is_err
    assert res["approved"] is False
    assert res["simulation_only"] is False
    assert "INSUFFICIENT_CASH" in res["reason_codes"]
    assert res["metrics"]["nav_usd"] == pytest.approx(500_000.0)
    assert len(fake_ib.placed) == 0

    # 2. Disconnected / None adapter runs simulation_only=True and refuses to mint live attestation
    cfg = DeskConfig(
        desk_id="sim-desk",
        desk_name="Sim Desk",
        execution_mode="paper",
        risk=RiskPolicy(sleeves=default_allocation_sleeves()),
    )
    sim_runtime = DeskRuntime(cfg, state_dir=tmp_path / "sim")
    sim_server = BrokerMCPServer(adapter=None, runtime=sim_runtime)

    # Without portfolio when disconnected -> fails closed
    no_pf, no_pf_err = _call_tool(sim_server, "preview_order", {"proposal": oversized_proposal})
    assert no_pf_err is True
    assert no_pf["error"] == "BROKER_NOT_CONNECTED"
    assert no_pf["simulation_only"] is True

    # With portfolio when disconnected -> simulation_only=True, NO attestation minted!
    sim_ok, sim_ok_err = _call_tool(
        sim_server,
        "preview_order",
        {"proposal": oversized_proposal, "portfolio": spoofed_portfolio},
    )
    assert not sim_ok_err
    assert sim_ok["approved"] is True
    assert sim_ok["simulation_only"] is True
    assert sim_ok["attestation_minted"] is False
    assert sim_ok["attestation_id"] is None
    assert len(sim_server._attestation_cache) == 0


def test_active_swing_under_threshold_executes_without_human_gate(tmp_path: Path) -> None:
    server, fake_ib = _make_live_server(tmp_path)
    proposal = {
        "agent_id": "swing-bot",
        "venue": "ibkr",
        "symbol": "NVDA",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 100,
        "limit_price": 130.0,  # $13,000 < $25,000
        "stop_price": 120.0,  # $1,000 risk = 0.2% NAV
        "created_at": _MONDAY_ET,
    }
    preview, p_err = _call_tool(server, "preview_order", {"proposal": proposal})
    assert not p_err
    assert preview["approved"] is True
    assert preview["requires_human_confirmation"] is False

    receipt, r_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": proposal, "attestation_id": preview["attestation_id"]},
    )
    assert not r_err
    assert receipt["symbol"] == "NVDA"
    assert len(fake_ib.placed) == 2  # Parent + protective stop


def test_cancel_order_protects_stop_loss_by_default(tmp_path: Path) -> None:
    from clearfills_desk.mcp_server import BROKER_TOOL_DEFINITIONS

    cancel_def = next(t for t in BROKER_TOOL_DEFINITIONS if t["name"] == "cancel_order")
    assert "force_cancel_stop" not in cancel_def["inputSchema"]["properties"]

    server, fake_ib = _make_live_server(tmp_path)

    # Refuses to cancel protective stop 502
    blocked, b_err = _call_tool(server, "cancel_order", {"order_id": 502})
    assert b_err is True
    assert blocked["error"] == "SAFETY_GUARD_BLOCKED"
    assert 502 not in fake_ib.cancelled

    # Allows cancelling normal limit order 501
    ok, ok_err = _call_tool(server, "cancel_order", {"order_id": 501})
    assert not ok_err
    assert ok["cancelled"] is True
    assert 501 in fake_ib.cancelled

    # LLM supplying force_cancel_stop=True MUST STILL BE BLOCKED (bypass closed)
    forced, f_err = _call_tool(server, "cancel_order", {"order_id": 502, "force_cancel_stop": True})
    assert f_err is True
    assert forced["error"] == "SAFETY_GUARD_BLOCKED"
    assert 502 not in fake_ib.cancelled


def test_tailnet_relay_validation_paper_and_live() -> None:
    # Paper over Tailnet port 4004 succeeds when allow_tailnet_relay=True
    validate_ibkr_connection(
        IBKRConnectionConfig(host="ib-paper.example.ts.net", port=4004, account_id="DU0000001", allow_tailnet_relay=True),
        "paper",
    )
    # Paper refuses 4004 when allow_tailnet_relay=False
    with pytest.raises(LiveExecutionSafetyError, match="refuses port 4004"):
        validate_ibkr_connection(
            IBKRConnectionConfig(host="127.0.0.1", port=4004, account_id="DU0000001", allow_tailnet_relay=False),
            "paper",
        )
    # Live over Tailnet port 4001 succeeds with two-key opt-in
    validate_ibkr_connection(
        IBKRConnectionConfig(
            host="100.100.10.20", port=4001, account_id="U0000001", allow_live=True, allow_tailnet_relay=True
        ),
        "live",
        env={"CLEARFILLS_ALLOW_LIVE": "1"},
    )
    # Live refuses public IP even when allow_tailnet_relay=True
    with pytest.raises(LiveExecutionSafetyError, match="non-loopback"):
        validate_ibkr_connection(
            IBKRConnectionConfig(
                host="8.8.8.8", port=4001, account_id="U0000001", allow_live=True, allow_tailnet_relay=True
            ),
            "live",
            env={"CLEARFILLS_ALLOW_LIVE": "1"},
        )
    # Live refuses paper tailnet port 4004
    with pytest.raises(LiveExecutionSafetyError, match="refuses port 4004"):
        validate_ibkr_connection(
            IBKRConnectionConfig(
                host="clearfills-ib-live.example.ts.net",
                port=4004,
                account_id="U0000001",
                allow_live=True,
                allow_tailnet_relay=True,
            ),
            "live",
            env={"CLEARFILLS_ALLOW_LIVE": "1"},
        )


def _make_live_server_with_cloud(
    tmp_path: Path,
    cloud_transport: Any,
    api_key: str = "cf_sk_test_cloud",
) -> tuple[BrokerMCPServer, _FakeIB]:
    server, fake_ib = _make_live_server(tmp_path)
    cloud_server = BrokerMCPServer(
        server.adapter,
        cloud_api_key=api_key,
        cloud_api_url="https://clearfills-api.fly.dev",
        cloud_transport=cloud_transport,
    )
    return cloud_server, fake_ib


def test_preview_order_auto_submits_cloud_approval_above_threshold(tmp_path: Path) -> None:
    calls: list[tuple[str, str, Any]] = []

    def fake_transport(method: str, path: str, body: Any) -> dict[str, Any]:
        calls.append((method, path, body))
        if method == "POST" and path == "/api/v1/cloud/approvals":
            return {
                "approval_id": "apr_001",
                "status": "pending",
                "approval_url": "https://clearfills.com/approvals/apr_001",
            }
        raise AssertionError(f"Unexpected cloud call: {method} {path}")

    server, _ = _make_live_server_with_cloud(tmp_path, fake_transport)

    # Above threshold ($100,250 >= $25,000) auto-submits pending approval
    large_proposal = {
        "agent_id": "allocator-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 1000,
        "limit_price": 100.25,
        "created_at": _FRIDAY_ET,
    }
    preview, p_err = _call_tool(server, "preview_order", {"proposal": large_proposal})
    assert not p_err
    assert preview["approved"] is True
    assert preview["requires_human_confirmation"] is True
    assert preview["cloud_approval"] == {
        "approval_id": "apr_001",
        "status": "pending",
        "approval_url": "https://clearfills.com/approvals/apr_001",
    }
    assert len(calls) == 1
    assert calls[0][0] == "POST"
    assert calls[0][1] == "/api/v1/cloud/approvals"
    assert calls[0][2]["symbol"] == "SGOV"
    assert calls[0][2]["quantity"] == 1000

    # Below threshold ($13,000 < $25,000) does NOT submit cloud approval
    small_proposal = {
        "agent_id": "swing-bot",
        "venue": "ibkr",
        "symbol": "NVDA",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 100,
        "limit_price": 130.0,
        "stop_price": 120.0,
        "created_at": _MONDAY_ET,
    }
    small_preview, sp_err = _call_tool(server, "preview_order", {"proposal": small_proposal})
    assert not sp_err
    assert small_preview["approved"] is True
    assert "cloud_approval" not in small_preview
    assert len(calls) == 1

    # Offline / failing cloud transport never breaks preview_order
    def offline_transport(method: str, path: str, body: Any) -> dict[str, Any]:
        raise OSError("network unreachable")

    offline_server, _ = _make_live_server_with_cloud(tmp_path / "offline", offline_transport)
    off_preview, off_err = _call_tool(offline_server, "preview_order", {"proposal": large_proposal})
    assert not off_err
    assert off_preview["approved"] is True
    assert "cloud_approval" not in off_preview


def test_execute_approved_order_fails_closed_when_not_approved_or_mismatched(tmp_path: Path) -> None:
    approval_state: dict[str, Any] = {
        "approval_id": "apr_pending",
        "status": "pending",
        "symbol": "SGOV",
        "side": "BUY",
        "quantity": 1000,
    }

    def fake_transport(method: str, path: str, body: Any) -> Any:
        if method == "POST" and path == "/api/v1/cloud/approvals":
            return {"approval_id": "apr_pending", "status": "pending"}
        if method == "GET" and path == "/api/v1/cloud/approvals":
            return [dict(approval_state)]
        raise AssertionError(f"Unexpected cloud call: {method} {path}")

    server, fake_ib = _make_live_server_with_cloud(tmp_path, fake_transport)
    proposal = {
        "agent_id": "allocator-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 1000,
        "limit_price": 100.25,
        "created_at": _FRIDAY_ET,
    }
    preview, p_err = _call_tool(server, "preview_order", {"proposal": proposal})
    assert not p_err
    att_id = preview["attestation_id"]

    # Pending -> fails closed
    res_pending, err_pending = _call_tool(
        server,
        "execute_approved_order",
        {"approval_id": "apr_pending", "attestation_id": att_id},
    )
    assert err_pending is True
    assert res_pending["error"] == "APPROVAL_NOT_GRANTED"
    assert res_pending["status"] == "pending"
    assert len(fake_ib.placed) == 0

    # Rejected -> fails closed
    approval_state["status"] = "rejected"
    res_rej, err_rej = _call_tool(
        server,
        "execute_approved_order",
        {"approval_id": "apr_pending", "attestation_id": att_id},
    )
    assert err_rej is True
    assert res_rej["error"] == "APPROVAL_NOT_GRANTED"
    assert res_rej["status"] == "rejected"
    assert len(fake_ib.placed) == 0

    # Approved but mismatched quantity -> fails closed
    approval_state["status"] = "approved"
    approval_state["quantity"] = 500
    res_mis, err_mis = _call_tool(
        server,
        "execute_approved_order",
        {"approval_id": "apr_pending", "attestation_id": att_id},
    )
    assert err_mis is True
    assert res_mis["error"] == "APPROVAL_NOT_GRANTED"
    assert len(fake_ib.placed) == 0


def test_execute_approved_order_succeeds_and_reports_receipt_when_approved(tmp_path: Path) -> None:
    import base64
    import hashlib
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from clearfills_desk.webauthn_verifier import canonical_order_digest

    def _b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    # 1. Fail closed in live mode when operator_passkey_spki_b64 is empty
    def unpinned_transport(method: str, path: str, body: Any) -> Any:
        if method == "POST" and path == "/api/v1/cloud/approvals":
            return {"approval_id": "apr_unpinned", "status": "pending"}
        if method == "GET" and path == "/api/v1/cloud/approvals":
            return [{"approval_id": "apr_unpinned", "status": "approved", "symbol": "SGOV", "side": "BUY", "quantity": 1000}]
        raise AssertionError(f"Unexpected cloud call: {method} {path}")

    unpinned_server, unpinned_ib = _make_live_server_with_cloud(tmp_path / "unpinned_live", unpinned_transport)
    proposal = {
        "agent_id": "allocator-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 1000,
        "limit_price": 100.25,
        "created_at": _FRIDAY_ET,
    }
    unpinned_preview, up_err = _call_tool(unpinned_server, "preview_order", {"proposal": proposal})
    assert not up_err
    unpinned_res, unpinned_err = _call_tool(
        unpinned_server,
        "execute_approved_order",
        {"approval_id": "apr_unpinned", "attestation_id": unpinned_preview["attestation_id"]},
    )
    assert unpinned_err is True
    assert unpinned_res["error"] == "APPROVAL_NOT_GRANTED"
    assert unpinned_res["reason_code"] == "LIVE_PASSKEY_PIN_REQUIRED"
    assert len(unpinned_ib.placed) == 0

    # 2. Pinned live server + valid signed WebAuthn proof succeeds and reports receipt
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    calls: list[tuple[str, str, Any]] = []

    def fake_transport(method: str, path: str, body: Any) -> Any:
        calls.append((method, path, body))
        if method == "POST" and path == "/api/v1/cloud/approvals":
            return {
                "approval_id": "apr_ok_42",
                "status": "pending",
                "approval_url": "https://clearfills.com/approvals/apr_ok_42",
            }
        if method == "GET" and path == "/api/v1/cloud/approvals":
            rec: dict[str, Any] = {
                "approval_id": "apr_ok_42",
                "status": "approved",
                "venue": "ibkr",
                "symbol": "SGOV",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 1000,
                "limit_price": 100.25,
                "webauthn_verified": True,
            }
            order_hash = canonical_order_digest(rec)
            nonce = "live_exec_nonce_001"
            challenge = _b64u(hashlib.sha256(f"{nonce}:{order_hash}".encode("utf-8")).digest())
            auth_data = hashlib.sha256(b"clearfills.com").digest() + bytes([0x05]) + (1).to_bytes(4, "big")
            client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": "https://clearfills.com"}).encode("utf-8")
            sig = priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
            rec["webauthn_proof"] = {
                "credential_id": "cred_live_1",
                "challenge": challenge,
                "challenge_nonce": nonce,
                "approval_hash": order_hash,
                "authenticator_data": _b64u(auth_data),
                "client_data_json": _b64u(client_data),
                "signature": _b64u(sig),
            }
            return {"approvals": [rec]}
        if method == "POST" and path == "/api/v1/cloud/approvals/apr_ok_42/executed":
            return {"approval_id": "apr_ok_42", "status": "executed"}
        raise AssertionError(f"Unexpected cloud call: {method} {path}")

    pinned_cfg = DeskConfig(
        desk_id="live-desk-pinned",
        desk_name="ClearFills Live Desk Pinned",
        execution_mode="live",
        human_confirm_above_usd=25_000.0,
        operator_passkey_spki_b64=[spki_b64],
        ibkr=IBKRConnectionConfig(
            host="clearfills-ib-live.example.ts.net",
            port=4001,
            account_id="U0000001",
            allow_live=True,
            allow_tailnet_relay=True,
        ),
        risk=RiskPolicy(
            max_risk_per_trade_pct=1.0,
            max_total_heat_pct=12.0,
            max_daily_loss_pct=2.0,
            max_order_notional_usd=50_000.0,
            require_stop_loss=True,
            max_entries_per_session=4,
            block_last_session_of_week=True,
            sleeves=default_allocation_sleeves(),
        ),
    )
    pinned_rt = DeskRuntime(pinned_cfg, state_dir=tmp_path / "pinned_desk")
    fake_ib = _FakeIB(accounts=["U0000001"])
    pinned_adapter = IBKRExecutionAdapter(pinned_rt, ib_client=fake_ib, env={"CLEARFILLS_ALLOW_LIVE": "1"})
    server = BrokerMCPServer(
        pinned_adapter,
        cloud_api_key="cf_sk_test_cloud",
        cloud_api_url="https://clearfills-api.fly.dev",
        cloud_transport=fake_transport,
    )

    preview, p_err = _call_tool(server, "preview_order", {"proposal": proposal})
    assert not p_err
    att_id = preview["attestation_id"]
    approval_id = preview["cloud_approval"]["approval_id"]
    assert approval_id == "apr_ok_42"

    receipt, r_err = _call_tool(
        server,
        "execute_approved_order",
        {"approval_id": approval_id, "attestation_id": att_id},
    )
    assert not r_err
    assert receipt["execution_mode"] == "live"
    assert receipt["symbol"] == "SGOV"
    assert receipt["cloud_approval_id"] == "apr_ok_42"
    assert receipt["cloud_execution_reported"] is True
    assert receipt["cloud_execution_response"] == {"approval_id": "apr_ok_42", "status": "executed"}
    assert len(fake_ib.placed) == 1

    # Verify the executed callback was sent with the fill receipt
    exec_calls = [c for c in calls if c[0] == "POST" and c[1] == "/api/v1/cloud/approvals/apr_ok_42/executed"]
    assert len(exec_calls) == 1
    assert exec_calls[0][2]["attestation_id"] == att_id
    assert exec_calls[0][2]["execution_receipt"]["symbol"] == "SGOV"

    # 3. Exact boundary notional == human_confirm_above_usd ($25,000) holds (>=)
    exact_prop = {
        "agent_id": "allocator-agent",
        "venue": "ibkr",
        "symbol": "SGOV",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 250,
        "limit_price": 100.0,  # exactly $25,000 == threshold
        "created_at": _FRIDAY_ET,
    }
    exact_prev, ep_err = _call_tool(server, "preview_order", {"proposal": exact_prop})
    assert not ep_err
    assert exact_prev["requires_human_confirmation"] is True
    exact_exec, ee_err = _call_tool(
        server,
        "execute_attested_order",
        {"proposal": exact_prop, "attestation_id": exact_prev["attestation_id"]},
    )
    assert ee_err is True
    assert exact_exec["error"] == "HOLD_FOR_HUMAN_APPROVAL"


def test_cloud_requests_carry_the_mcp_client_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from clearfills_desk import mcp_server as desk_mcp

    seen: list[Any] = []

    class _Resp(io.BytesIO):
        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    def urlopen(req: Any, timeout: float = 0) -> _Resp:
        seen.append(req)
        return _Resp(b"{}")

    monkeypatch.setattr(desk_mcp.urllib.request, "urlopen", urlopen)
    server, _ = _make_live_server(tmp_path)
    cloud_server = BrokerMCPServer(server.adapter, cloud_api_key="cf_agk_test", cloud_api_url="https://example.test")
    cloud_server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"clientInfo": {"name": "grok-shell-clearfills-ibkr", "version": "1.0.92"}}})
    cloud_server._cloud_request("GET", "/api/v1/cloud/approvals")
    assert seen[-1].get_header("X-clearfills-client") == "grok-shell-clearfills-ibkr/1.0.92"
