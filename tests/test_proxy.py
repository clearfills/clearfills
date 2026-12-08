"""Unit and stdio integration tests for `clearfills proxy` and `clearfills.proxy`."""

from __future__ import annotations

import json
import math
import os
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import pytest

from clearfills import FirewallService, OrderType, RiskPolicy, Side, VenueType
from clearfills.cli import main as cli_main
from clearfills.proxy import (
    AlpacaMCPAdapter,
    HeldOrderStore,
    MCPProxyEngine,
    OrderNormalizationError,
    PassivePortfolioProvider,
    get_adapter,
    load_proxy_policy,
)

# Standalone mock `alpaca-mcp-server` script executed as a real stdio subprocess in integration tests.
_MOCK_ALPACA_SERVER_SCRIPT = """\
import json
import os
import sys
from pathlib import Path

LOG_PATH = Path(os.environ["MOCK_UPSTREAM_LOG"])
ACCOUNT_EQUITY = os.environ.get("MOCK_ACCOUNT_EQUITY", "1000000.00")
ACCOUNT_CASH = os.environ.get("MOCK_ACCOUNT_CASH", "500000.00")
LAST_EQUITY = os.environ.get("MOCK_LAST_EQUITY", "998000.00")
POSITIONS_JSON = os.environ.get("MOCK_POSITIONS_JSON", "[]")


def log_event(entry: dict) -> None:
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\\n")


TOOLS = [
    {"name": "get_account_info", "description": "Account balance", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_all_positions", "description": "Open positions", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "place_stock_order", "description": "Place stock order", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "get_stock_quote", "description": "Get quote", "inputSchema": {"type": "object", "properties": {}}},
]

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}
    log_event({"method": method, "id": req_id, "params": params})

    if method and method.startswith("notifications/"):
        continue

    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-alpaca-mcp-server", "version": "2.0.0"},
            },
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "get_account_info":
            acct = {
                "id": "alpaca-paper-001",
                "account_number": "PA1234567",
                "equity": ACCOUNT_EQUITY,
                "cash": ACCOUNT_CASH,
                "last_equity": LAST_EQUITY,
                "buying_power": ACCOUNT_CASH,
            }
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(acct)}]}}
        elif name == "get_all_positions":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": POSITIONS_JSON}]}}
        elif name in ("place_stock_order", "place_order"):
            order = {
                "id": "ord_mock_001",
                "status": "accepted",
                "symbol": str(args.get("symbol", "")).upper(),
                "qty": args.get("quantity") or args.get("qty"),
                "side": args.get("side"),
                "type": args.get("order_type") or args.get("type"),
                "limit_price": args.get("limit_price"),
            }
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(order)}]}}
        elif name == "get_stock_quote":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"symbol": args.get("symbol", "AAPL"), "bid": 224.9, "ask": 225.1})}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


class InMemoryUpstreamMock:
    """In-memory fake upstream MCP server recording every forwarded request."""

    def __init__(
        self,
        *,
        equity: str = "1000000.00",
        cash: str = "500000.00",
        last_equity: str = "1000000.00",
        positions: Optional[list[dict[str, Any]]] = None,
        expose_account_tools: bool = True,
        account_as_text: bool = False,
    ) -> None:
        self.equity = equity
        self.cash = cash
        self.last_equity = last_equity
        self.positions = list(positions) if positions is not None else []
        self.expose_account_tools = expose_account_tools
        self.account_as_text = account_as_text
        self.requests: list[dict[str, Any]] = []
        self.notifications: list[dict[str, Any]] = []

    @property
    def forwarded_orders(self) -> list[dict[str, Any]]:
        return [
            r
            for r in self.requests
            if r.get("method") == "tools/call"
            and (r.get("params") or {}).get("name") in {"place_stock_order", "place_order", "place_crypto_order", "place_option_order", "submit_order"}
        ]

    def send_notification(self, notification: dict[str, Any]) -> None:
        self.notifications.append(notification)

    def send_request(
        self,
        request: dict[str, Any],
        *,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        del on_notification
        self.requests.append(request)
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-alpaca", "version": "2.0"},
                },
            }
        if method == "tools/list":
            tools = [{"name": "place_stock_order"}, {"name": "get_stock_quote"}]
            if self.expose_account_tools:
                tools.extend([{"name": "get_account_info"}, {"name": "get_all_positions"}])
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if name in ("get_account_info", "get_account"):
                if self.account_as_text:
                    txt = (
                        f"Account ID: PA99999\n"
                        f"Equity: ${self.equity}\n"
                        f"Cash: ${self.cash}\n"
                        f"Last Equity: ${self.last_equity}\n"
                    )
                else:
                    txt = json.dumps(
                        {
                            "account_number": "PA99999",
                            "equity": self.equity,
                            "cash": self.cash,
                            "last_equity": self.last_equity,
                        }
                    )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": txt}]}}
            if name in ("get_all_positions", "get_positions"):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(self.positions)}]},
                }
            if name in ("place_stock_order", "place_order", "place_crypto_order", "place_option_order", "submit_order"):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"id": "ord_live_1", "status": "accepted", "symbol": args.get("symbol")}),
                            }
                        ]
                    },
                }
            if name == "get_stock_quote":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"symbol": args.get("symbol"), "price": 135.0})}]},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method/tool: {method}"}}

    def close(self) -> None:
        return None


def _tool_json(resp: dict[str, Any]) -> dict[str, Any]:
    return json.loads(resp["result"]["content"][0]["text"])


# ---------------------------------------------------------------------------
# Unit tests: AlpacaMCPAdapter & Policy Loader
# ---------------------------------------------------------------------------


def test_alpaca_adapter_classification_and_order_variants() -> None:
    adapter = get_adapter("alpaca")
    assert isinstance(adapter, AlpacaMCPAdapter)

    for order_tool in ("place_stock_order", "place_order", "place_crypto_order", "place_option_order", "submit_order"):
        assert adapter.classify_tool(order_tool) == "order"
    for acct_tool in ("get_account_info", "get_account", "get_account_details"):
        assert adapter.classify_tool(acct_tool) == "account_read"
    for pos_tool in ("get_all_positions", "get_positions", "list_positions"):
        assert adapter.classify_tool(pos_tool) == "positions_read"
    assert adapter.classify_tool("get_stock_quote") == "passthrough"

    # Bracket style v2 place_stock_order
    p1 = adapter.normalize_order(
        "place_stock_order",
        {
            "symbol": "nvda",
            "side": "buy",
            "qty": "25",
            "type": "limit",
            "limit_price": "135.0",
            "stop_loss": {"stop_price": "130.0"},
            "take_profit": {"limit_price": "155.0"},
            "time_in_force": "day",
            "extended_hours": False,
        },
        agent_id="mcp:claude-code",
    )
    assert p1.symbol == "NVDA"
    assert p1.side == Side.BUY
    assert p1.order_type == OrderType.LIMIT
    assert p1.quantity == 25.0
    assert p1.limit_price == 135.0
    assert p1.stop_price == 130.0
    assert p1.target_price == 155.0
    assert p1.time_in_force == "DAY"
    assert p1.outside_rth is False
    assert p1.venue == "alpaca"
    assert p1.venue_type == VenueType.EQUITY

    # Crypto & Options venue_type mapping
    p_crypto = adapter.normalize_order(
        "place_crypto_order",
        {"symbol": "btc/usd", "side": "buy", "notional": 1000.0, "order_type": "limit", "limit_price": 50000.0},
        agent_id="mcp:test",
    )
    assert p_crypto.venue_type == VenueType.CRYPTO
    assert p_crypto.quantity == pytest.approx(0.02)

    p_opt = adapter.normalize_order(
        "place_option_order",
        {"symbol": "AAPL260116C00220000", "side": "buy", "quantity": 2, "order_type": "limit", "limit_price": 5.0, "stop_price": 3.0},
        agent_id="mcp:test",
    )
    assert p_opt.venue_type == VenueType.OPTIONS

    # Omitted order_type without limit_price fails closed to MARKET
    p_default_mkt = adapter.normalize_order(
        "place_order",
        {"symbol": "AAPL", "side": "buy", "qty": 10},
        agent_id="mcp:test",
    )
    assert p_default_mkt.order_type == OrderType.MARKET

    # Unsupported / non-finite / negative quantity fail closed with clear reason codes
    with pytest.raises(OrderNormalizationError) as exc_type:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "AAPL", "side": "buy", "qty": 10, "order_type": "trailing_stop", "trail_percent": 2.0},
            agent_id="mcp:test",
        )
    assert exc_type.value.code == "UNSUPPORTED_ORDER_TYPE"

    with pytest.raises(OrderNormalizationError) as exc_nan:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "AAPL", "side": "buy", "qty": math.nan, "order_type": "limit", "limit_price": 200.0},
            agent_id="mcp:test",
        )
    assert exc_nan.value.code == "RFC8785_NON_FINITE_REJECTED"

    with pytest.raises(OrderNormalizationError) as exc_neg:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "AAPL", "side": "buy", "qty": -5, "order_type": "limit", "limit_price": 200.0},
            agent_id="mcp:test",
        )
    assert exc_neg.value.code == "INVALID_ORDER_QUANTITY"

    with pytest.raises(OrderNormalizationError) as exc_mkt_notional:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "AAPL", "side": "buy", "notional": 10000, "order_type": "market"},
            agent_id="mcp:test",
        )
    assert exc_mkt_notional.value.code == "MARKET_ORDER_FORBIDDEN"


def test_alpaca_adapter_parses_json_and_text_account_and_short_positions() -> None:
    adapter = AlpacaMCPAdapter()
    now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)

    # Negative cash clamped to 0.0 (no margin leakage)
    snap_neg_cash = adapter.parse_account_response(
        "get_account_info",
        {"content": [{"type": "text", "text": json.dumps({"id": "acc1", "equity": "100000", "cash": "-5000", "last_equity": "101000"})}]},
        None,
        now=now,
    )
    assert snap_neg_cash is not None
    assert snap_neg_cash.nav_usd == 100_000.0
    assert snap_neg_cash.cash_usd == 0.0
    assert snap_neg_cash.daily_pnl_usd == -1_000.0

    # Key-value text response fallback
    snap_txt = adapter.parse_account_response(
        "get_account_info",
        {"content": [{"type": "text", "text": "Account ID: PA-TEXT\nEquity: $250,000.00\nCash: $125,000.00\nLast Equity: $248,500.00"}]},
        None,
        now=now,
    )
    assert snap_txt is not None
    assert snap_txt.account_id == "PA-TEXT"
    assert snap_txt.nav_usd == 250_000.0
    assert snap_txt.cash_usd == 125_000.0
    assert snap_txt.daily_pnl_usd == 1_500.0

    # Positions with short side normalized to negative signed qty
    positions = adapter.parse_positions_response(
        "get_all_positions",
        {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        [
                            {"symbol": "aapl", "qty": "100", "side": "long", "avg_entry_price": "210", "current_price": "220"},
                            {"symbol": "tsla", "qty": "10", "side": "short", "avg_entry_price": "250", "current_price": "240"},
                        ]
                    ),
                }
            ]
        },
        snap_txt,
        now=now,
    )
    assert positions is not None
    assert len(positions) == 2
    assert positions[0].symbol == "AAPL" and positions[0].quantity == 100.0
    assert positions[1].symbol == "TSLA" and positions[1].quantity == -10.0


def test_load_proxy_policy_formats_and_fail_closed_missing(tmp_path: Path) -> None:
    # 1. Default
    default_cfg = load_proxy_policy(None)
    assert default_cfg.source_format == "default"
    assert default_cfg.policy.allow_market_orders is False

    # 2. Raw RiskPolicy YAML
    raw_policy_path = tmp_path / "risk.yaml"
    RiskPolicy(max_order_notional_usd=12_345.0, blocked_symbols=["TQQQ"]).to_yaml(raw_policy_path)
    loaded_raw = load_proxy_policy(raw_policy_path)
    assert loaded_raw.source_format == "risk_policy"
    assert loaded_raw.policy.max_order_notional_usd == 12_345.0
    assert loaded_raw.policy.blocked_symbols == ["TQQQ"]

    # 3. DeskConfig YAML (.clearfills.yaml from `clearfills init`)
    desk_yaml = tmp_path / ".clearfills.yaml"
    assert cli_main(["init", "--output", str(desk_yaml)]) == 0
    loaded_desk = load_proxy_policy(desk_yaml)
    assert loaded_desk.source_format == "desk_config"
    assert loaded_desk.human_confirm_above_usd == 25_000.0
    assert "SGOV" in loaded_desk.policy.sleeves["cash_equivalent"].symbols

    # --no-confirm overrides file threshold
    loaded_no_confirm = load_proxy_policy(desk_yaml, disable_confirm=True)
    assert loaded_no_confirm.human_confirm_above_usd is None

    # 4. clearfills.desk/v1 spec
    v1_yaml = tmp_path / "desk_v1.yaml"
    assert cli_main(["desk", "init", "--output", str(v1_yaml)]) == 0
    loaded_v1 = load_proxy_policy(v1_yaml)
    assert loaded_v1.source_format == "desk_spec_v1"

    # 5. Missing file fails closed
    with pytest.raises(FileNotFoundError):
        load_proxy_policy(tmp_path / "does_not_exist.yaml")


# ---------------------------------------------------------------------------
# Engine tests: passive hydration, sub-ms veto, forwarding, confirmation, fail-closed
# ---------------------------------------------------------------------------


def _build_engine(
    tmp_path: Path,
    upstream: InMemoryUpstreamMock,
    *,
    policy: Optional[RiskPolicy] = None,
    confirm_above_usd: Optional[float] = None,
    auto_hydrate: bool = True,
    allow_unhydrated: bool = False,
) -> tuple[MCPProxyEngine, FirewallService]:
    provider = PassivePortfolioProvider()
    service = FirewallService.from_data_dir(
        data_dir=tmp_path / "state",
        policy=policy or RiskPolicy(),
        initialize_armed=True,
        portfolio_provider=provider,
    )
    engine = MCPProxyEngine(
        service=service,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        held_store=HeldOrderStore(tmp_path / "state" / "held_orders.json"),
        confirm_above_usd=confirm_above_usd,
        auto_hydrate=auto_hydrate,
        allow_unhydrated=allow_unhydrated,
    )
    return engine, service


def test_proxy_passive_hydration_veto_under_1ms_and_forward(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock(
        equity="1000000.00",
        cash="500000.00",
        positions=[{"symbol": "AAPL", "qty": "100", "side": "long", "avg_entry_price": "210", "current_price": "220"}],
    )
    engine, service = _build_engine(tmp_path, upstream)

    init_resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "claude-code", "version": "2.1.305"}},
        }
    )
    assert init_resp is not None and "result" in init_resp

    list_resp = engine.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None

    # Passive hydration: call get_positions first, then get_account_info
    pos_resp = engine.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_all_positions", "arguments": {}}}
    )
    assert pos_resp is not None and not pos_resp["result"].get("isError")

    acct_resp = engine.handle_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_account_info", "arguments": {}}}
    )
    assert acct_resp is not None and not acct_resp["result"].get("isError")

    # 1. Rogue MARKET order -> vetoed locally, upstream NEVER sees it!
    veto_mkt = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NVDA", "side": "buy", "qty": 50000, "type": "market"},
            },
        }
    )
    assert veto_mkt is not None
    assert veto_mkt["result"]["isError"] is True
    payload_mkt = _tool_json(veto_mkt)
    assert payload_mkt["clearfills_status"] == "VETOED"
    assert "MARKET_ORDER_FORBIDDEN" in payload_mkt["reason_codes"]
    assert payload_mkt["latency_ms"] < 5.0
    assert upstream.forwarded_orders == []

    # 2. Missing stop-loss LIMIT order -> vetoed locally
    veto_stop = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "MSFT", "side": "buy", "qty": 20, "type": "limit", "limit_price": 400.0},
            },
        }
    )
    assert veto_stop is not None
    assert veto_stop["result"]["isError"] is True
    assert "MISSING_STOP_LOSS" in _tool_json(veto_stop)["reason_codes"]
    assert upstream.forwarded_orders == []

    # 3. Shorting unheld ticker TSLA -> vetoed locally
    veto_short = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "TSLA",
                    "side": "sell",
                    "qty": 10,
                    "type": "limit",
                    "limit_price": 250.0,
                    "stop_price": 260.0,
                },
            },
        }
    )
    assert veto_short is not None and veto_short["result"]["isError"] is True
    assert "SHORTING_NOT_ALLOWED" in _tool_json(veto_short)["reason_codes"]
    assert upstream.forwarded_orders == []

    # 4. Compliant LIMIT + stop-loss -> approved, Ed25519 nonce consumed, forwarded to upstream!
    ok_resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "quantity": 50,
                    "order_type": "limit",
                    "limit_price": 135.0,
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert ok_resp is not None
    assert not ok_resp["result"].get("isError")
    assert len(upstream.forwarded_orders) == 1
    meta = ok_resp["result"]["_meta"]["clearfills"]
    assert meta["status"] == "APPROVED_AND_FORWARDED"
    assert meta["attestation_id"].startswith("att_")
    assert meta["latency_ms"] < 5.0

    # Passive snapshot was invalidated after forwarding so stale cash cannot be reused blindly
    assert engine.portfolio_provider.needs_hydration(service.now(), 30.0) is True

    # Verify audit chain integrity & principal recording
    audit = service.verify_audit()
    assert audit.valid is True
    assert audit.entry_count >= 6
    entries = service.ledger.read_entries()
    assert any(
        e.event_type == "PROPOSAL_VETOED" and e.payload.get("principal", {}).get("client", {}).get("name") == "claude-code"
        for e in entries
    )


def test_proxy_reducing_sell_uses_hydrated_positions_and_auto_hydrates_when_cold(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock(
        equity="500000.00",
        cash="200000.00",
        last_equity="500000.00",
        positions=[{"symbol": "AAPL", "qty": "100", "side": "long", "avg_entry_price": "200", "current_price": "220"}],
        account_as_text=True,
    )
    engine, _ = _build_engine(tmp_path, upstream, auto_hydrate=True)

    # Jump straight to SELL of held AAPL without calling get_account/get_positions first -> auto-hydrates!
    sell_resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_order",
                "arguments": {"symbol": "AAPL", "side": "sell", "qty": 50, "type": "limit", "limit_price": 220.0},
            },
        }
    )
    assert sell_resp is not None
    assert not sell_resp["result"].get("isError")
    assert len(upstream.forwarded_orders) == 1
    # Verify auto-hydration called get_account_info and get_all_positions
    called_tools = [
        (r.get("params") or {}).get("name")
        for r in upstream.requests
        if r.get("method") == "tools/call"
    ]
    assert "get_account_info" in called_tools
    assert "get_all_positions" in called_tools


def test_proxy_detects_daily_loss_from_alpaca_last_equity(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock(
        equity="970000.00",
        cash="500000.00",
        last_equity="1000000.00",  # -3.0% vs 2.0% default daily loss cap
    )
    engine, _ = _build_engine(tmp_path, upstream, auto_hydrate=True)
    resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 20,
                    "type": "limit",
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                },
            },
        }
    )
    assert resp is not None and resp["result"]["isError"] is True
    assert "DAILY_LOSS_LIMIT_BREACHED" in _tool_json(resp)["reason_codes"]
    assert upstream.forwarded_orders == []


def test_proxy_fails_closed_when_unhydrated_and_no_auto_hydrate(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock()
    engine, service = _build_engine(tmp_path, upstream, auto_hydrate=False, allow_unhydrated=False)

    resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "limit", "limit_price": 135.0, "stop_price": 130.0},
            },
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is True
    assert "PORTFOLIO_SNAPSHOT_UNAVAILABLE" in _tool_json(resp)["reason_codes"]
    assert upstream.forwarded_orders == []
    assert service.verify_audit().valid is True


def test_proxy_hold_for_confirmation_and_out_of_band_confirm_reject(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    engine, service = _build_engine(tmp_path, upstream, confirm_above_usd=5_000.0)

    # Order notional = 100 * 135 = $13,500 > $5,000 -> HELD_FOR_CONFIRMATION
    hold_resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                },
            },
        }
    )
    assert hold_resp is not None
    assert hold_resp["result"]["isError"] is False
    body = _tool_json(hold_resp)
    assert body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert body["forwarded"] is False
    hold_id = body["hold_id"]
    assert upstream.forwarded_orders == []

    # Verify held_orders.json exists with 0600 permissions
    held_path = tmp_path / "state" / "held_orders.json"
    assert held_path.exists()
    assert stat.S_IMODE(held_path.stat().st_mode) == 0o600

    # Out-of-band confirmation fails closed if kill-switch was tripped in the meantime
    service.trip_kill_switch(reason="test halt", actor="operator")
    blocked_confirm = engine.confirm_held_order(hold_id)
    assert blocked_confirm["confirmed"] is False
    assert "KILL_SWITCH_TRIPPED" in blocked_confirm["reason_codes"]
    assert upstream.forwarded_orders == []

    # Reset kill switch -> confirmation succeeds and forwards to upstream
    service.reset_kill_switch(reason="all clear", approver="operator")
    ok_confirm = engine.confirm_held_order(hold_id)
    assert ok_confirm["confirmed"] is True
    assert len(upstream.forwarded_orders) == 1

    # Second confirm on same hold_id is refused
    with pytest.raises(ValueError, match="already confirmed"):
        engine.confirm_held_order(hold_id)

    # Second held order rejected out-of-band never touches upstream
    hold_resp_2 = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "AAPL",
                    "side": "buy",
                    "qty": 50,
                    "type": "limit",
                    "limit_price": 200.0,
                    "stop_price": 195.0,
                },
            },
        }
    )
    hold_id_2 = _tool_json(hold_resp_2)["hold_id"]
    rejected = engine.reject_held_order(hold_id_2, reason="manual cancel")
    assert rejected.status == "rejected"
    assert len(upstream.forwarded_orders) == 1
    assert service.verify_audit().valid is True


# ---------------------------------------------------------------------------
# End-to-end stdio subprocess integration test (`clearfills proxy` CLI)
# ---------------------------------------------------------------------------


def test_cli_proxy_stdio_integration_with_mock_alpaca_subprocess(tmp_path: Path) -> None:
    mock_script = tmp_path / "mock_alpaca_mcp.py"
    mock_script.write_text(_MOCK_ALPACA_SERVER_SCRIPT, encoding="utf-8")
    upstream_log = tmp_path / "upstream_calls.jsonl"
    state_dir = tmp_path / "proxy_state"
    policy_path = tmp_path / "policy.yaml"
    RiskPolicy(
        max_order_notional_usd=50_000.0,
        max_risk_per_trade_pct=1.0,
        max_daily_loss_pct=2.0,
        require_stop_loss=True,
        allow_market_orders=False,
        allow_shorting=False,
    ).to_yaml(policy_path)

    env = os.environ.copy()
    env["MOCK_UPSTREAM_LOG"] = str(upstream_log)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(Path(__file__).resolve().parents[1] / "src"),
            str(Path(__file__).resolve().parents[1] / "packages" / "risk-firewall" / "src"),
            str(Path(__file__).resolve().parents[1] / "packages" / "clearfills-desk" / "src"),
        ]
    )

    upstream_cmd = f'"{sys.executable}" "{mock_script}"'
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "clearfills.cli",
            "proxy",
            "--policy",
            str(policy_path),
            "--upstream",
            upstream_cmd,
            "--state-dir",
            str(state_dir),
            "--confirm-above-usd",
            "10000",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(msg: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"Proxy exited early; stderr={proc.stderr.read() if proc.stderr else ''}"
        return json.loads(line)

    try:
        r_init = rpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "cursor", "version": "1.0"}},
            }
        )
        assert r_init["result"]["serverInfo"]["name"] == "mock-alpaca-mcp-server"

        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        proc.stdin.flush()

        r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tool_names = [t["name"] for t in r_tools["result"]["tools"]]
        assert "place_stock_order" in tool_names

        # Passive hydration via read tools
        r_acct = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_account_info", "arguments": {}}})
        assert not r_acct["result"].get("isError")

        r_pos = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_all_positions", "arguments": {}}})
        assert not r_pos["result"].get("isError")

        # Non-trading read tool passes through
        r_quote = rpc(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_stock_quote", "arguments": {"symbol": "AAPL"}}}
        )
        assert json.loads(r_quote["result"]["content"][0]["text"])["symbol"] == "AAPL"

        # 1. Rogue market order -> blocked locally (<1ms), upstream NEVER sees place_stock_order
        r_bad = rpc(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {"symbol": "NVDA", "side": "buy", "qty": 50000, "type": "market"},
                },
            }
        )
        assert r_bad["result"]["isError"] is True
        bad_body = json.loads(r_bad["result"]["content"][0]["text"])
        assert "MARKET_ORDER_FORBIDDEN" in bad_body["reason_codes"]

        # 2. Compliant order <= $10k ($6,750) -> approved & forwarded to mock upstream
        r_ok = rpc(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {
                        "symbol": "NVDA",
                        "side": "buy",
                        "qty": 50,
                        "type": "limit",
                        "limit_price": 135.0,
                        "stop_price": 130.0,
                    },
                },
            }
        )
        assert not r_ok["result"].get("isError")
        ok_order = json.loads(r_ok["result"]["content"][0]["text"])
        assert ok_order["status"] == "accepted"
        assert ok_order["symbol"] == "NVDA"

        # 3. Compliant order > $10k ($13,500) -> held for confirmation (auto-hydrates after r_ok dirtied cache!)
        r_held = rpc(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {
                        "symbol": "NVDA",
                        "side": "buy",
                        "qty": 100,
                        "type": "limit",
                        "limit_price": 135.0,
                        "stop_price": 130.0,
                    },
                },
            }
        )
        held_body = json.loads(r_held["result"]["content"][0]["text"])
        assert held_body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
        hold_id = held_body["hold_id"]
    finally:
        proc.stdin.close()
        rc = proc.wait(timeout=5)
        stderr_out = proc.stderr.read() if proc.stderr else ""
        assert rc == 0, f"clearfills proxy exited with {rc}: {stderr_out}"

    # Verify upstream log recorded ONLY the 1 forwarded place_stock_order (never the rogue market order or held order)
    upstream_events = [json.loads(line) for line in upstream_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    order_calls = [
        ev for ev in upstream_events if ev.get("method") == "tools/call" and (ev.get("params") or {}).get("name") == "place_stock_order"
    ]
    assert len(order_calls) == 1
    assert order_calls[0]["params"]["arguments"]["qty"] == 50

    # Test CLI --list-held and --confirm out-of-band using subprocess env
    prev_env = os.environ.get("MOCK_UPSTREAM_LOG")
    os.environ["MOCK_UPSTREAM_LOG"] = str(upstream_log)
    try:
        rc_list = cli_main(["proxy", "--state-dir", str(state_dir), "--list-held"])
        assert rc_list == 0

        rc_confirm = cli_main(
            [
                "proxy",
                "--policy",
                str(policy_path),
                "--upstream",
                upstream_cmd,
                "--state-dir",
                str(state_dir),
                "--confirm",
                hold_id,
            ]
        )
        assert rc_confirm == 0
    finally:
        if prev_env is None:
            os.environ.pop("MOCK_UPSTREAM_LOG", None)
        else:
            os.environ["MOCK_UPSTREAM_LOG"] = prev_env

    # Now upstream log must show 2 place_stock_order calls (initial 50-share + confirmed 100-share)
    upstream_events_after = [json.loads(line) for line in upstream_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    order_calls_after = [
        ev for ev in upstream_events_after if ev.get("method") == "tools/call" and (ev.get("params") or {}).get("name") == "place_stock_order"
    ]
    assert len(order_calls_after) == 2
    assert order_calls_after[1]["params"]["arguments"]["qty"] == 100

    # Verify the SHA-256 hash-chained ledger across both proxy process & confirm CLI process
    audit = FirewallService.from_data_dir(state_dir).verify_audit()
    assert audit.valid is True
    assert audit.entry_count >= 7
