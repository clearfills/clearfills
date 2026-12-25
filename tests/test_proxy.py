"""Unit and stdio integration tests for `clearfills proxy` and `clearfills.proxy`."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import stat
import subprocess
import sys
import threading
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from clearfills import FirewallService, OrderType, PortfolioSnapshot, Position, RiskPolicy, Side, VenueType
from clearfills.cli import main as cli_main
from clearfills.proxy import (
    AlpacaMCPAdapter,
    HeldOrderStore,
    MCPProxyEngine,
    OrderNormalizationError,
    PassivePortfolioProvider,
    build_proxy_report,
    format_proxy_report,
    get_adapter,
    load_proxy_policy,
)
from clearfills.proxy import engine as proxy_engine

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
            sym = str(args.get("symbol") or "AAPL").upper()
            qmap = {"NVDA": (134.9, 135.0), "AAPL": (224.9, 225.0), "MSFT": (399.9, 400.0)}
            bid, ask = qmap.get(sym, (134.9, 135.0))
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"symbol": sym, "bid": bid, "ask": ask})}]}}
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
                sym = str(args.get("symbol") or "NVDA").strip().upper()
                default_quotes = {"NVDA": 135.0, "AAPL": 200.0, "MSFT": 400.0, "SGOV": 100.0, "SPY": 500.0, "TSLA": 250.0}
                px = default_quotes.get(sym, 135.0)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"symbol": sym, "price": px})}]},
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
    assert payload_mkt["latency_ms"] < 100.0
    if "eval_latency_ms" in payload_mkt:
        assert payload_mkt["eval_latency_ms"] < 50.0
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
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 260.0},
                },
            },
        }
    )
    assert veto_short is not None and veto_short["result"]["isError"] is True
    assert "SHORTING_NOT_ALLOWED" in _tool_json(veto_short)["reason_codes"]
    assert upstream.forwarded_orders == []

    # 4. Compliant LIMIT + bracket stop-loss -> approved, Ed25519 nonce consumed, forwarded to upstream!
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
                    "order_class": "bracket",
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
    # Full local proxy latency includes SQLite WAL fsync + Ed25519 sign + audit ledger write
    assert meta["latency_ms"] < 100.0
    if "eval_latency_ms" in meta:
        assert meta["eval_latency_ms"] < 50.0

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
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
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
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 10,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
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
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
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
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 195.0},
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
                        "order_class": "bracket",
                        "stop_loss": {"stop_price": 130.0},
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
                        "order_class": "bracket",
                        "stop_loss": {"stop_price": 130.0},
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
                "--allow-non-interactive",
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


# ---------------------------------------------------------------------------
# Security Hardening Tests (v0.9.4)
# ---------------------------------------------------------------------------


def test_default_deny_blocked_mutations_and_allowlisted_reads(tmp_path: Path) -> None:
    adapter = AlpacaMCPAdapter()

    # Explicitly blocked risk-altering tools
    blocked_tools = [
        "replace_order",
        "modify_order",
        "cancel_all_orders",
        "close_position",
        "close_all_positions",
        "exercise_options_position",
        "place_multi_leg_option_order",
    ]
    for tool in blocked_tools:
        assert adapter.classify_tool(tool) == "blocked"
    assert adapter.classify_tool("cancel_order") == "cancel"
    assert adapter.classify_tool("cancel_order_by_id") == "cancel"

    # Explicitly allowlisted read-only tools
    for ro_tool in [
        "get_account_activities",
        "get_account_configurations",
        "get_orders",
        "get_asset",
        "get_clock",
        "get_calendar",
        "get_latest_quote",
        "get_latest_bar",
        "get_stock_quote",
        "get_stock_bars",
        "get_bars",
    ]:
        assert adapter.classify_tool(ro_tool) == "passthrough"

    # Unrecognized tools default-deny as "unknown"
    assert adapter.classify_tool("transfer_funds") == "unknown"
    assert adapter.classify_tool("update_watchlist") == "unknown"

    # Engine blocks BOTH blocked mutations AND unknown tools by default
    upstream = InMemoryUpstreamMock(equity="500000", cash="500000")
    engine, service = _build_engine(tmp_path / "strict", upstream)

    for tool in [*blocked_tools, "transfer_funds"]:
        resp = engine.handle_message(
            {
                "jsonrpc": "2.0",
                "id": f"id_{tool}",
                "method": "tools/call",
                "params": {"name": tool, "arguments": {"symbol": "AAPL", "order_id": "ord_1"}},
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is True
        body = _tool_json(resp)
        assert body["clearfills_status"] == "VETOED"
        if tool == "transfer_funds":
            assert body["reason_codes"] == ["BLOCKED_UNKNOWN_TOOL"]
        elif tool == "place_multi_leg_option_order":
            assert body["reason_codes"] == ["MULTI_LEG_ORDER_FORBIDDEN"]
        else:
            assert body["reason_codes"] == ["BLOCKED_MUTATION_TOOL"]

    # Upstream never received ANY blocked or unknown tool call!
    called = [(r.get("params") or {}).get("name") for r in upstream.requests if r.get("method") == "tools/call"]
    assert called == []
    assert service.verify_audit().valid is True

    # With allow_passthrough=True, unknown tools pass through, while blocked mutations STILL fail closed!
    upstream_pt = InMemoryUpstreamMock(equity="500000", cash="500000")
    provider_pt = PassivePortfolioProvider()
    service_pt = FirewallService.from_data_dir(
        data_dir=tmp_path / "pt" / "state",
        policy=RiskPolicy(),
        initialize_armed=True,
        portfolio_provider=provider_pt,
    )
    engine_pt = MCPProxyEngine(
        service=service_pt,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_pt,
        portfolio_provider=provider_pt,
        allow_passthrough=True,
    )
    for tool in blocked_tools:
        r_blk = engine_pt.handle_message(
            {"jsonrpc": "2.0", "id": f"pt_{tool}", "method": "tools/call", "params": {"name": tool, "arguments": {}}}
        )
        assert r_blk is not None and r_blk["result"]["isError"] is True

    r_unk = engine_pt.handle_message(
        {"jsonrpc": "2.0", "id": "pt_unk", "method": "tools/call", "params": {"name": "custom_read_ping", "arguments": {}}}
    )
    # InMemoryUpstreamMock received custom_read_ping and returned -32601 (forwarded!)
    assert r_unk is not None and r_unk["error"]["code"] == -32601
    called_pt = [(r.get("params") or {}).get("name") for r in upstream_pt.requests if r.get("method") == "tools/call"]
    assert called_pt == ["custom_read_ping"]


def test_market_fake_limit_price_unpriced_confirm_and_multileg_bypasses_blocked(tmp_path: Path) -> None:
    adapter = AlpacaMCPAdapter()

    # 1. market + limit_price=0.01 rejected at normalization (both qty and notional)
    with pytest.raises(OrderNormalizationError) as exc_mkt_lmt:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "NVDA", "side": "buy", "qty": 10000, "order_type": "market", "limit_price": 0.01, "stop_price": 0.005},
            agent_id="mcp:attacker",
        )
    assert exc_mkt_lmt.value.code == "MARKET_ORDER_FORBIDDEN"

    with pytest.raises(OrderNormalizationError) as exc_mkt_notional_lmt:
        adapter.normalize_order(
            "place_stock_order",
            {"symbol": "NVDA", "side": "buy", "notional": 100, "order_type": "market", "limit_price": 0.01},
            agent_id="mcp:attacker",
        )
    assert exc_mkt_notional_lmt.value.code == "MARKET_ORDER_FORBIDDEN"

    # Even if RiskPolicy(allow_market_orders=True, require_stop_loss=False), proxy blocks market+limit_price=0.01!
    upstream = InMemoryUpstreamMock(equity="1000000", cash="1000000")
    engine, _ = _build_engine(
        tmp_path,
        upstream,
        policy=RiskPolicy(allow_market_orders=True, require_stop_loss=False),
        confirm_above_usd=5_000.0,
    )
    resp_spoof = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "BRK.A", "side": "buy", "qty": 100, "type": "market", "limit_price": 0.01},
            },
        }
    )
    assert resp_spoof is not None and resp_spoof["result"]["isError"] is True
    assert "MARKET_ORDER_FORBIDDEN" in _tool_json(resp_spoof)["reason_codes"]
    assert upstream.forwarded_orders == []

    # 2. Multi-leg option orders rejected cleanly (rather than only inspecting legs[0])
    with pytest.raises(OrderNormalizationError) as exc_mleg_1:
        adapter.normalize_order(
            "place_option_order",
            {
                "order_type": "limit",
                "limit_price": 2.50,
                "legs": [
                    {"symbol": "AAPL260116C00220000", "side": "buy", "ratio_qty": 1},
                    {"symbol": "AAPL260116C00230000", "side": "sell", "ratio_qty": 1},
                ],
            },
            agent_id="mcp:test",
        )
    assert exc_mleg_1.value.code == "MULTI_LEG_ORDER_FORBIDDEN"

    with pytest.raises(OrderNormalizationError) as exc_mleg_2:
        adapter.normalize_order(
            "place_option_order",
            {"symbol": "AAPL260116C00220000", "side": "buy", "qty": 1, "order_class": "mleg", "order_type": "limit", "limit_price": 2.50},
            agent_id="mcp:test",
        )
    assert exc_mleg_2.value.code == "MULTI_LEG_ORDER_FORBIDDEN"

    # 3a. When upstream exposes get_stock_quote and allow_market_orders=True, MARKET order resolves live quote (no deadlock!)
    from clearfills import TradeProposal
    from clearfills_firewall import DecisionStatus, RiskDecision

    orig_propose = engine.service.propose

    def _mock_propose(proposal: TradeProposal, **kwargs: Any) -> RiskDecision:
        att = engine.service.authority.issue(proposal)
        return RiskDecision(
            proposal_id=proposal.proposal_id,
            status=DecisionStatus.APPROVED,
            approved=True,
            attestation=att,
        )

    engine.service.propose = _mock_propose  # type: ignore[method-assign]
    try:
        resp_quoted = engine.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "place_stock_order",
                    "arguments": {"symbol": "NVDA", "side": "buy", "qty": 100, "type": "market"},
                },
            }
        )
    finally:
        engine.service.propose = orig_propose  # type: ignore[method-assign]

    assert resp_quoted is not None and resp_quoted["result"]["isError"] is False
    quoted_body = _tool_json(resp_quoted)
    assert quoted_body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert quoted_body["order_notional_usd"] == pytest.approx(13_635.0)
    assert upstream.forwarded_orders == []

    # 3b. confirm_above_usd STILL fails closed if a proposal cannot be deterministically priced (no quote & no ref_price)
    class _NoQuoteUpstream(InMemoryUpstreamMock):
        def send_request(
            self,
            request: dict[str, Any],
            *,
            on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
        ) -> dict[str, Any]:
            if request.get("method") == "tools/call" and (request.get("params") or {}).get("name") == "get_stock_quote":
                return {
                    "jsonrpc": "2.0",
                    "id": request.get("id"),
                    "result": {"isError": True, "content": [{"type": "text", "text": "no quote"}]},
                }
            return super().send_request(request, on_notification=on_notification)

    noq_upstream = _NoQuoteUpstream(equity="1000000", cash="1000000")
    noq_engine, _ = _build_engine(
        tmp_path / "noq_state",
        noq_upstream,
        policy=RiskPolicy(allow_market_orders=True, require_stop_loss=False),
        confirm_above_usd=5_000.0,
    )
    noq_engine.service.propose = lambda proposal, **kwargs: RiskDecision(  # type: ignore[method-assign]
        proposal_id=proposal.proposal_id,
        status=DecisionStatus.APPROVED,
        approved=True,
        attestation=noq_engine.service.authority.issue(proposal),
    )
    resp_unpriced = noq_engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NOQUOTE", "side": "buy", "qty": 100, "type": "market"},
            },
        }
    )

    assert resp_unpriced is not None and resp_unpriced["result"]["isError"] is True
    assert "MISSING_REFERENCE_PRICE" in _tool_json(resp_unpriced)["reason_codes"]
    assert noq_upstream.forwarded_orders == []


def test_partial_hydration_and_margin_buying_power_fail_closed(tmp_path: Path) -> None:
    now = datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)

    # 1. PassivePortfolioProvider stays dirty if ONLY account or ONLY positions hydrates
    prov = PassivePortfolioProvider()
    snap = PortfolioSnapshot(account_id="ACC", nav_usd=100_000.0, cash_usd=100_000.0, timestamp=now)
    pos = Position(symbol="AAPL", venue="alpaca", quantity=10.0, avg_entry_price=200.0, current_price=210.0)

    prov.update_account(snap)
    assert prov.needs_hydration(now, 30.0) is True
    with pytest.raises(RuntimeError):
        prov.get_snapshot()

    prov.update_positions([pos])
    assert prov.needs_hydration(now, 30.0) is False
    assert len(prov.get_snapshot().open_positions) == 1

    # Reverse order after mark_dirty(): positions only -> still dirty!
    prov.mark_dirty()
    assert prov.needs_hydration(now, 30.0) is True
    prov.update_positions([pos])
    assert prov.needs_hydration(now, 30.0) is True
    prov.update_account(snap)
    assert prov.needs_hydration(now, 30.0) is False

    # 2. Engine fails closed when upstream returns get_account_info but get_all_positions errors
    class _PartialHydrationUpstream(InMemoryUpstreamMock):
        def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
            if request.get("method") == "tools/call" and (request.get("params") or {}).get("name") == "get_all_positions":
                self.requests.append(request)
                return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"isError": True, "content": [{"type": "text", "text": "positions outage"}]}}
            return super().send_request(request, on_notification=on_notification)

    upstream_partial = _PartialHydrationUpstream(equity="500000", cash="500000")
    engine_partial, _ = _build_engine(tmp_path / "partial", upstream_partial, auto_hydrate=True)
    resp_partial = engine_partial.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 10,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_partial is not None and resp_partial["result"]["isError"] is True
    assert "PORTFOLIO_SNAPSHOT_UNAVAILABLE" in _tool_json(resp_partial)["reason_codes"]
    assert upstream_partial.forwarded_orders == []

    # 3. Margin buying_power MUST NOT be used as cash_usd
    adapter = AlpacaMCPAdapter()
    snap_bp_only = adapter.parse_account_response(
        "get_account_info",
        {"content": [{"type": "text", "text": json.dumps({"equity": "100000", "buying_power": "400000"})}]},
        None,
        now=now,
    )
    assert snap_bp_only is None

    snap_non_margin = adapter.parse_account_response(
        "get_account_info",
        {"content": [{"type": "text", "text": json.dumps({"equity": "100000", "buying_power": "400000", "non_marginable_buying_power": "15000"})}]},
        None,
        now=now,
    )
    assert snap_non_margin is not None
    assert snap_non_margin.cash_usd == 15_000.0


def test_held_order_store_tamper_detection_and_concurrent_confirm_race(tmp_path: Path) -> None:
    upstream = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    engine, _ = _build_engine(tmp_path, upstream, confirm_above_usd=5_000.0)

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
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    hold_id = _tool_json(hold_resp)["hold_id"]

    # 1. Tampering held.arguments in held_orders.json is caught by HeldOrderStore AND confirm_held_order
    held_path = tmp_path / "state" / "held_orders.json"
    raw_store = json.loads(held_path.read_text(encoding="utf-8"))
    orig_store_text = held_path.read_text(encoding="utf-8")
    raw_store[hold_id]["arguments"]["qty"] = 50_000
    raw_store[hold_id]["arguments"]["type"] = "market"
    held_path.write_text(json.dumps(raw_store), encoding="utf-8")

    with pytest.raises(ValueError, match="integrity check failed"):
        engine.held_store.get(hold_id)
    with pytest.raises(ValueError, match="integrity check failed"):
        engine.confirm_held_order(hold_id)
    assert upstream.forwarded_orders == []

    # Even if an attacker also forged arguments_hash, confirm_held_order re-normalizes arguments against canonical_order_hash!
    from clearfills.proxy import compute_arguments_hash

    raw_store[hold_id]["arguments_hash"] = compute_arguments_hash(
        raw_store[hold_id]["tool_name"], raw_store[hold_id]["arguments"]
    )
    held_path.write_text(json.dumps(raw_store), encoding="utf-8")
    with pytest.raises(ValueError, match="failed normalization|tampering"):
        engine.confirm_held_order(hold_id)
    assert upstream.forwarded_orders == []

    # Restore clean held_orders.json and test concurrent --confirm race across threads / independent store instances
    held_path.write_text(orig_store_text, encoding="utf-8")

    class _SlowOrderUpstream(InMemoryUpstreamMock):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.order_entered = threading.Event()
            self.allow_order_exit = threading.Event()

        def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
            if request.get("method") == "tools/call" and (request.get("params") or {}).get("name") == "place_stock_order":
                self.order_entered.set()
                self.allow_order_exit.wait(timeout=3.0)
            return super().send_request(request, on_notification=on_notification)

    slow_up = _SlowOrderUpstream(equity="1000000.00", cash="500000.00")
    svc_a = FirewallService.from_data_dir(tmp_path / "state", policy=RiskPolicy(), initialize_armed=True)
    svc_b = FirewallService.from_data_dir(tmp_path / "state", policy=RiskPolicy(), initialize_armed=True)
    eng_a = MCPProxyEngine(
        service=svc_a,
        adapter=AlpacaMCPAdapter(),
        upstream=slow_up,
        held_store=HeldOrderStore(held_path),
    )
    eng_b = MCPProxyEngine(
        service=svc_b,
        adapter=AlpacaMCPAdapter(),
        upstream=slow_up,
        held_store=HeldOrderStore(held_path),
    )

    results: list[Any] = []
    errors: list[Exception] = []

    def _run_a() -> None:
        try:
            results.append(eng_a.confirm_held_order(hold_id, actor="cli_a"))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    t_a = threading.Thread(target=_run_a)
    t_a.start()
    assert slow_up.order_entered.wait(timeout=2.0)

    # Concurrent second --confirm while first is in-flight MUST fail atomically!
    with pytest.raises(ValueError, match="already confirming|already confirmed"):
        eng_b.confirm_held_order(hold_id, actor="cli_b")

    slow_up.allow_order_exit.set()
    t_a.join(timeout=3.0)
    assert errors == []
    assert len(results) == 1 and results[0]["confirmed"] is True
    assert len(slow_up.forwarded_orders) == 1


def test_observe_shadow_mode_and_report_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    upstream = InMemoryUpstreamMock(
        equity="1000000.00",
        cash="500000.00",
        positions=[{"symbol": "AAPL", "qty": "100", "side": "long", "avg_entry_price": "200", "current_price": "220"}],
    )
    state_dir = tmp_path / "observe_state"
    provider = PassivePortfolioProvider()
    service = FirewallService.from_data_dir(
        data_dir=state_dir,
        policy=RiskPolicy(),
        initialize_armed=True,
        portfolio_provider=provider,
    )
    engine = MCPProxyEngine(
        service=service,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        observe=True,
    )

    # Fetch quote first so passive price cache sees NVDA=$135
    q_resp = engine.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_stock_quote", "arguments": {"symbol": "NVDA"}}}
    )
    assert q_resp is not None and not q_resp["result"].get("isError")

    # 1. Dangerous MARKET order (500 NVDA @ cached $135 * 1.01 slippage buffer = $68,175) -> OBSERVE_WOULD_VETO, still forwarded upstream!
    r_mkt = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "place_stock_order", "arguments": {"symbol": "NVDA", "side": "buy", "qty": 500, "type": "market"}},
        }
    )
    assert r_mkt is not None and not r_mkt["result"].get("isError")
    assert r_mkt["result"]["_meta"]["clearfills"]["status"] == "OBSERVE_WOULD_VETO"
    assert r_mkt["result"]["_meta"]["clearfills"]["estimated_exposure_usd"] == pytest.approx(68_175.0)
    assert "MARKET_ORDER_FORBIDDEN" in r_mkt["result"]["_meta"]["clearfills"]["reason_codes"]

    # 2. Missing stop-loss LIMIT order ($10,000) -> OBSERVE_WOULD_VETO, still forwarded upstream!
    r_nostop = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "place_stock_order", "arguments": {"symbol": "MSFT", "side": "buy", "qty": 25, "type": "limit", "limit_price": 400.0}},
        }
    )
    assert r_nostop is not None
    assert r_nostop["result"]["_meta"]["clearfills"]["status"] == "OBSERVE_WOULD_VETO"
    assert r_nostop["result"]["_meta"]["clearfills"]["estimated_exposure_usd"] == pytest.approx(10_000.0)

    # 3. Blocked mutation tool (close_position AAPL = 100 * $220 = $22,000) -> OBSERVE_WOULD_VETO, still forwarded upstream!
    r_close = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "close_position", "arguments": {"symbol": "AAPL"}},
        }
    )
    assert r_close is not None
    # InMemoryUpstreamMock doesn't implement close_position so returns JSON-RPC error, proving it WAS forwarded upstream
    assert "error" in r_close

    # 4. Compliant order -> OBSERVE_WOULD_ALLOW, forwarded upstream!
    r_ok = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 50,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert r_ok is not None
    assert r_ok["result"]["_meta"]["clearfills"]["status"] == "OBSERVE_WOULD_ALLOW"
    assert len(upstream.forwarded_orders) == 3
    assert service.verify_audit().valid is True

    report = build_proxy_report(state_dir)
    assert report["chain_valid"] is True
    assert report["observe_would_veto_count"] == 3
    assert report["observe_would_allow_count"] == 1
    assert report["observe_would_veto_exposure_usd"] == pytest.approx(100_175.0)
    assert report["enforced_vetoed_count"] == 0
    assert "MARKET_ORDER_FORBIDDEN" in report["reason_code_counts"]
    assert "MISSING_STOP_LOSS" in report["reason_code_counts"]
    assert "BLOCKED_MUTATION_TOOL" in report["reason_code_counts"]

    # CLI --report works cleanly in text and --json modes
    assert cli_main(["proxy", "--state-dir", str(state_dir), "--report"]) == 0
    txt_out = capsys.readouterr().out
    assert "100,175.00" in txt_out
    assert "3 dangerous orders caught" in txt_out

    assert cli_main(["proxy", "--state-dir", str(state_dir), "--report", "--json"]) == 0
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["observe_would_veto_count"] == 3


def _b64u_bytes(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_cloud_webauthn(
    priv: ec.EllipticCurvePrivateKey,
    record: dict[str, Any],
    *,
    nonce: str,
    sign_count: int = 0,
) -> dict[str, Any]:
    from clearfills_desk.webauthn_verifier import canonical_order_digest

    order_hash = canonical_order_digest(record)
    challenge = _b64u_bytes(hashlib.sha256(f"{nonce}:{order_hash}".encode("utf-8")).digest())
    auth_data = hashlib.sha256(b"clearfills.com").digest() + bytes([0x05]) + int(sign_count).to_bytes(4, "big")
    client_data = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": "https://clearfills.com"}).encode("utf-8")
    sig = priv.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "credential_id": "cred_cloud_touchid",
        "challenge": challenge,
        "challenge_nonce": nonce,
        "approval_hash": order_hash,
        "authenticator_data": _b64u_bytes(auth_data),
        "client_data_json": _b64u_bytes(client_data),
        "signature": _b64u_bytes(sig),
    }


def test_proxy_cloud_approval_bridge_mocked_http_approve_reject_timeout_and_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    class _FakeHTTPResp(io.BytesIO):
        status = 200

        def __enter__(self) -> "_FakeHTTPResp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    # Scenario 1: Pending -> Approved with signed WebAuthn assertion -> automatically dispatches upstream!
    poll_count = [0]
    http_calls: list[tuple[str, str, Any]] = []

    def _fake_urlopen_approve(req: Any, timeout: float = 0) -> _FakeHTTPResp:
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        http_calls.append((req.get_method(), req.full_url, body))
        assert req.get_header("Authorization") == "Bearer cf_sk_cloud_test"
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals"):
            return _FakeHTTPResp(
                json.dumps(
                    {
                        "approval_id": "apr_cloud_01",
                        "status": "pending",
                        "approval_url": "https://clearfills.com/approvals/apr_cloud_01",
                    }
                ).encode()
            )
        if req.get_method() == "GET" and req.full_url.endswith("/api/v1/cloud/approvals/apr_cloud_01"):
            poll_count[0] += 1
            if poll_count[0] == 1:
                return _FakeHTTPResp(json.dumps({"approval_id": "apr_cloud_01", "status": "pending"}).encode())
            approved_rec = {
                "approval_id": "apr_cloud_01",
                "status": "approved",
                "venue": "alpaca",
                "symbol": "NVDA",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 100,
                "limit_price": 135.0,
                "stop_price": 130.0,
                "order_hash": http_calls[0][2]["order_hash"],
                "webauthn_verified": True,
            }
            approved_rec["webauthn_proof"] = _sign_cloud_webauthn(
                priv,
                approved_rec,
                nonce="cloud_nonce_001",
                sign_count=0,
            )
            return _FakeHTTPResp(json.dumps(approved_rec).encode())
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals/apr_cloud_01/executed"):
            return _FakeHTTPResp(json.dumps({"ok": True}).encode())
        raise AssertionError(f"Unexpected HTTP call: {req.get_method()} {req.full_url}")

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen_approve)
    stderr_buf = io.StringIO()
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    provider = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(tmp_path / "c1", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=provider)
    eng = MCPProxyEngine(
        service=svc,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_cloud_test",
        cloud_timeout_seconds=2.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=stderr_buf,
    )
    resp_ok = eng.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_ok is not None
    assert not resp_ok["result"].get("isError")
    assert resp_ok["result"]["_meta"]["clearfills"]["status"] == "CLOUD_APPROVED_AND_FORWARDED"
    assert resp_ok["result"]["_meta"]["clearfills"]["approval_id"] == "apr_cloud_01"
    assert http_calls[0][2]["execution_target"] == "local_proxy"
    assert "https://clearfills.com/approvals/apr_cloud_01" in stderr_buf.getvalue()
    assert len(upstream.forwarded_orders) == 1
    assert any(c[0] == "POST" and c[1].endswith("/executed") for c in http_calls)
    assert svc.verify_audit().valid is True

    # Scenario 2: Human rejects -> blocked, never forwarded upstream
    def _fake_urlopen_reject(req: Any, timeout: float = 0) -> _FakeHTTPResp:
        if req.get_method() == "POST":
            return _FakeHTTPResp(json.dumps({"approval_id": "apr_rej_02", "status": "pending"}).encode())
        return _FakeHTTPResp(json.dumps({"approval_id": "apr_rej_02", "status": "rejected", "reason": "Operator declined"}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen_reject)
    upstream_rej = InMemoryUpstreamMock(equity="1000000", cash="500000")
    prov_rej = PassivePortfolioProvider()
    svc_rej = FirewallService.from_data_dir(tmp_path / "c2", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=prov_rej)
    eng_rej = MCPProxyEngine(
        service=svc_rej,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_rej,
        portfolio_provider=prov_rej,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_cloud_test",
        cloud_timeout_seconds=1.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=io.StringIO(),
    )
    resp_rej = eng_rej.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_rej is not None and resp_rej["result"]["isError"] is True
    assert _tool_json(resp_rej)["clearfills_status"] == "CLOUD_REJECTED"
    assert upstream_rej.forwarded_orders == []

    # Scenario 3: Timeout -> blocked, never forwarded upstream
    def _fake_urlopen_timeout(req: Any, timeout: float = 0) -> _FakeHTTPResp:
        if req.get_method() == "POST":
            return _FakeHTTPResp(json.dumps({"approval_id": "apr_to_03", "status": "pending"}).encode())
        return _FakeHTTPResp(json.dumps({"approval_id": "apr_to_03", "status": "pending"}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen_timeout)
    upstream_to = InMemoryUpstreamMock(equity="1000000", cash="500000")
    prov_to = PassivePortfolioProvider()
    svc_to = FirewallService.from_data_dir(tmp_path / "c3", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=prov_to)
    eng_to = MCPProxyEngine(
        service=svc_to,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_to,
        portfolio_provider=prov_to,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_cloud_test",
        cloud_timeout_seconds=0.06,
        cloud_poll_interval_seconds=0.02,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=io.StringIO(),
    )
    resp_to = eng_to.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_to is not None and resp_to["result"]["isError"] is True
    assert _tool_json(resp_to)["clearfills_status"] == "CLOUD_TIMEOUT"
    assert upstream_to.forwarded_orders == []

    # Scenario 4: Approved with webauthn_verified=False or bad SPKI proof -> blocked, never forwarded!
    def _fake_urlopen_bad_webauthn(req: Any, timeout: float = 0) -> _FakeHTTPResp:
        if req.get_method() == "POST":
            return _FakeHTTPResp(json.dumps({"approval_id": "apr_bad_04", "status": "pending"}).encode())
        return _FakeHTTPResp(
            json.dumps(
                {
                    "approval_id": "apr_bad_04",
                    "status": "approved",
                    "symbol": "NVDA",
                    "side": "BUY",
                    "quantity": 100,
                    "webauthn_verified": False,
                }
            ).encode()
        )

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen_bad_webauthn)
    upstream_bad = InMemoryUpstreamMock(equity="1000000", cash="500000")
    prov_bad = PassivePortfolioProvider()
    svc_bad = FirewallService.from_data_dir(tmp_path / "c4", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=prov_bad)
    eng_bad = MCPProxyEngine(
        service=svc_bad,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_bad,
        portfolio_provider=prov_bad,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_cloud_test",
        cloud_timeout_seconds=1.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=io.StringIO(),
    )
    resp_bad = eng_bad.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_bad is not None and resp_bad["result"]["isError"] is True
    assert _tool_json(resp_bad)["clearfills_status"] == "CLOUD_VERIFICATION_FAILED"
    assert upstream_bad.forwarded_orders == []

    # Scenario 5: Replayed sign_count=0 WebAuthn proof across proxy session is rejected by spent_passkey_challenges.json
    replayed_proof = _sign_cloud_webauthn(
        priv,
        {
            "approval_id": "apr_replay_05",
            "status": "approved",
            "venue": "alpaca",
            "symbol": "NVDA",
            "side": "BUY",
            "order_type": "LIMIT",
            "quantity": 100,
            "limit_price": 135.0,
            "stop_price": 130.0,
        },
        nonce="cloud_nonce_001",  # already spent in Scenario 1!
        sign_count=0,
    )

    def _fake_urlopen_replay(req: Any, timeout: float = 0) -> _FakeHTTPResp:
        if req.get_method() == "POST":
            return _FakeHTTPResp(json.dumps({"approval_id": "apr_replay_05", "status": "pending"}).encode())
        return _FakeHTTPResp(
            json.dumps(
                {
                    "approval_id": "apr_replay_05",
                    "status": "approved",
                    "venue": "alpaca",
                    "symbol": "NVDA",
                    "side": "BUY",
                    "order_type": "LIMIT",
                    "quantity": 100,
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                    "webauthn_verified": True,
                    "webauthn_proof": replayed_proof,
                }
            ).encode()
        )

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen_replay)
    upstream_rep = InMemoryUpstreamMock(equity="1000000", cash="500000")
    # Reuse tmp_path / "c1" state dir (simulating proxy restart with persisted spent_passkey_challenges.json)
    prov_rep = PassivePortfolioProvider()
    svc_rep = FirewallService.from_data_dir(tmp_path / "c1", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=prov_rep)
    eng_rep = MCPProxyEngine(
        service=svc_rep,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_rep,
        portfolio_provider=prov_rep,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_cloud_test",
        cloud_timeout_seconds=1.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=io.StringIO(),
    )
    resp_rep = eng_rep.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert resp_rep is not None and resp_rep["result"]["isError"] is True
    rep_body = _tool_json(resp_rep)
    assert rep_body["clearfills_status"] == "CLOUD_VERIFICATION_FAILED"
    assert "replayed" in rep_body["reasons"][0].lower()
    assert upstream_rep.forwarded_orders == []


# ---------------------------------------------------------------------------
# v0.9.5 Upgrade Tests: Fail-Closed Cloud Pinning, Alpaca Bracket/Cancel, Demo, Config Adapter
# ---------------------------------------------------------------------------


def test_proxy_cloud_fail_closed_unpinned_spki_and_allow_unpinned_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    provider = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(tmp_path / "unpinned", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=provider)

    # 1. Fail closed when cloud=True without trusted_passkey_spki_b64
    with pytest.raises(ValueError, match="CLOUD_PASSKEY_NOT_PINNED: run clearfills link-desk --verify-cloud or pass --passkey-spki"):
        MCPProxyEngine(
            service=svc,
            adapter=AlpacaMCPAdapter(),
            upstream=upstream,
            portfolio_provider=provider,
            confirm_above_usd=5_000.0,
            cloud=True,
            cloud_api_key="cf_sk_test",
        )

    # 2. Explicit paper/dev override allow_unpinned_cloud=True succeeds
    eng_dev = MCPProxyEngine(
        service=svc,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_test",
        allow_unpinned_cloud=True,
    )
    assert eng_dev.allow_unpinned_cloud is True

    # 3. CLI proxy --cloud without SPKI in policy or --passkey-spki fails with exit code 2
    policy_path = tmp_path / "no_spki.yaml"
    RiskPolicy().to_yaml(policy_path)
    mock_script = tmp_path / "mock.py"
    mock_script.write_text(_MOCK_ALPACA_SERVER_SCRIPT, encoding="utf-8")
    rc = cli_main(
        [
            "proxy",
            "--policy",
            str(policy_path),
            "--upstream",
            f'"{sys.executable}" "{mock_script}"',
            "--state-dir",
            str(tmp_path / "cli_unpinned"),
            "--cloud",
            "--api-key",
            "cf_sk_test",
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "CLOUD_PASSKEY_NOT_PINNED" in err


def test_alpaca_bracket_stop_loss_enforcement_and_safe_cancel_order(tmp_path: Path) -> None:
    # 1. Bracket enforcement when policy.require_stop_loss=True
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    engine, service = _build_engine(tmp_path / "bracket", upstream, policy=RiskPolicy(require_stop_loss=True))

    # 1a. Bare unbracketed stop_price rejected
    r_bare = engine.handle_message(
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
    assert r_bare is not None and r_bare["result"]["isError"] is True
    assert "UNBRACKETED_STOP_LOSS" in _tool_json(r_bare)["reason_codes"]

    # 1b. Nested stop_loss without order_class="bracket" rejected
    r_no_cls = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "limit", "limit_price": 135.0, "stop_loss": {"stop_price": 130.0}},
            },
        }
    )
    assert r_no_cls is not None and r_no_cls["result"]["isError"] is True
    assert "UNBRACKETED_STOP_LOSS" in _tool_json(r_no_cls)["reason_codes"]

    # 1c. order_class="bracket" without nested stop_loss dict rejected
    r_no_nested = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "limit", "limit_price": 135.0, "order_class": "bracket", "stop_price": 130.0},
            },
        }
    )
    assert r_no_nested is not None and r_no_nested["result"]["isError"] is True
    assert "UNBRACKETED_STOP_LOSS" in _tool_json(r_no_nested)["reason_codes"]

    # 1d. Real Alpaca bracket order passes
    r_good = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 10,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
            },
        }
    )
    assert r_good is not None and not r_good["result"].get("isError")
    assert len(upstream.forwarded_orders) == 1

    # 2. Safe cancel_order on unfilled order vs protective stop-loss vs filled order
    class _CancelAwareUpstream(InMemoryUpstreamMock):
        def __init__(self) -> None:
            super().__init__(equity="1000000", cash="500000")
            self.orders_by_id = {
                "ord_unfilled": {"id": "ord_unfilled", "symbol": "NVDA", "type": "limit", "status": "new"},
                "ord_stop": {"id": "ord_stop", "symbol": "NVDA", "type": "stop", "status": "held"},
                "ord_filled": {"id": "ord_filled", "symbol": "NVDA", "type": "limit", "status": "filled"},
            }
            self.cancelled_ids: list[str] = []

        def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
            if request.get("method") == "tools/list":
                base = super().send_request(request, on_notification=on_notification)
                base["result"]["tools"].extend([{"name": "get_order_by_id"}, {"name": "cancel_order"}, {"name": "cancel_all_orders"}])
                return base
            if request.get("method") == "tools/call":
                name = (request.get("params") or {}).get("name")
                args = (request.get("params") or {}).get("arguments") or {}
                if name == "get_order_by_id":
                    self.requests.append(request)
                    oid = str(args.get("order_id") or "")
                    if oid in self.orders_by_id:
                        return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"content": [{"type": "text", "text": json.dumps(self.orders_by_id[oid])}]}}
                    return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"isError": True, "content": [{"type": "text", "text": "not found"}]}}
                if name == "cancel_order":
                    self.requests.append(request)
                    oid = str(args.get("order_id") or "")
                    self.cancelled_ids.append(oid)
                    return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"content": [{"type": "text", "text": json.dumps({"id": oid, "status": "canceled"})}]}}
            return super().send_request(request, on_notification=on_notification)

    cancel_up = _CancelAwareUpstream()
    cancel_eng, cancel_svc = _build_engine(tmp_path / "cancel", cancel_up)

    # Unfilled limit order -> ALLOWED!
    c_ok = cancel_eng.handle_message(
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "cancel_order", "arguments": {"order_id": "ord_unfilled"}}}
    )
    assert c_ok is not None and not c_ok["result"].get("isError")
    assert c_ok["result"]["_meta"]["clearfills"]["status"] == "CANCEL_APPROVED_AND_FORWARDED"
    assert cancel_up.cancelled_ids == ["ord_unfilled"]

    # Protective stop order -> BLOCKED!
    c_stop = cancel_eng.handle_message(
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "cancel_order", "arguments": {"order_id": "ord_stop"}}}
    )
    assert c_stop is not None and c_stop["result"]["isError"] is True
    assert "PROTECTIVE_STOP_CANCEL_BLOCKED" in _tool_json(c_stop)["reason_codes"]

    # Already filled order -> BLOCKED!
    c_fill = cancel_eng.handle_message(
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "cancel_order", "arguments": {"order_id": "ord_filled"}}}
    )
    assert c_fill is not None and c_fill["result"]["isError"] is True
    assert "ORDER_NOT_CANCELLABLE" in _tool_json(c_fill)["reason_codes"]

    # cancel_all_orders stays BLOCKED!
    c_all = cancel_eng.handle_message(
        {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "cancel_all_orders", "arguments": {}}}
    )
    assert c_all is not None and c_all["result"]["isError"] is True
    assert "BLOCKED_MUTATION_TOOL" in _tool_json(c_all)["reason_codes"]
    assert cancel_up.cancelled_ids == ["ord_unfilled"]
    assert cancel_svc.verify_audit().valid is True


def test_proxy_demo_6_scenarios_and_report_exposure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state_dir = tmp_path / "demo_state"
    rc = cli_main(["proxy", "--demo", "--state-dir", str(state_dir)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "6/6 scenarios passed" in out
    assert "MARKET_ORDER_FORBIDDEN" in out
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in out
    assert "MISSING_STOP_LOSS" in out
    assert "SYMBOL_BLOCKED" in out
    assert "BLOCKED_UNKNOWN_TOOL" in out
    assert "sent to simulated broker" in out
    assert "Orders sent to simulated broker: 1/6" in out
    assert "$315,270.00 blocked" in out
    assert "$6,750.00 allowed" in out
    assert (state_dir / "audit_ledger.jsonl").exists()
    assert FirewallService.from_data_dir(state_dir).verify_audit().valid is True

    # Also test --demo --json on fresh state dir
    state_dir_2 = tmp_path / "demo_state_json"
    assert cli_main(["proxy", "--demo", "--state-dir", str(state_dir_2), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["scenarios_passed"] == 6
    assert payload["upstream_orders_forwarded"] == 1
    assert payload["report"]["enforced_vetoed_count"] == 5
    assert payload["report"]["enforced_dispatched_count"] == 1
    assert payload["report"]["enforced_vetoed_exposure_usd"] == pytest.approx(315_270.0)
    assert payload["report"]["enforced_dispatched_exposure_usd"] == pytest.approx(6_750.0)


_MOCK_CUSTOM_BROKER_SCRIPT = """\
import json
import sys

TOOLS = [
    {
        "name": "get_balance",
        "description": "Account balance",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_buying_power",
        "description": "Account buying power",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_margin",
        "description": "Account margin info",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_positions",
        "description": "Open positions",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_order",
        "description": "Get single order by id",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
    },
    {
        "name": "get_orders",
        "description": "List open orders",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_quote",
        "description": "Get market quote",
        "inputSchema": {"type": "object", "properties": {"ticker": {"type": "string"}}},
    },
    {
        "name": "place_order",
        "description": "Place custom order",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticker": {"type": "string"},
                "action": {"type": "string"},
                "count": {"type": "number"},
                "price": {"type": "number"},
                "stop": {"type": "number"},
                "type": {"type": "string"},
            },
        },
    },
    {
        "name": "cancel_order",
        "description": "Cancel order",
        "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}},
    },
    {
        "name": "withdraw_funds",
        "description": "Withdraw funds",
        "inputSchema": {"type": "object", "properties": {"amount_usd": {"type": "number"}}},
    },
]

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}
    if method and method.startswith("notifications/"):
        continue
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "custom-kalshi-fastmcp", "version": "1.0"},
            },
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "get_balance":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"nav_usd": 200000.0, "cash_usd": 100000.0})}]}}
        elif name == "get_buying_power":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"buying_power": 100000.0})}]}}
        elif name == "get_margin":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"margin_used": 0.0})}]}}
        elif name == "get_positions":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
        elif name == "get_order":
            oid = args.get("id")
            if oid == "cust_ord_1":
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": "cust_ord_1", "type": "limit", "status": "new"})}]}}
            else:
                resp = {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": "not found"}]}}
        elif name == "get_orders":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps([{"id": "cust_ord_1", "type": "limit", "status": "new"}])}]}}
        elif name == "get_quote":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"symbol": args.get("ticker"), "price": 50.0})}]}}
        elif name == "place_order":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": "cust_ord_1", "status": "accepted", **args})}]}}
        elif name == "cancel_order":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"id": args.get("order_id"), "status": "canceled"})}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"ok": True})}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


def test_proxy_config_adapter_and_cli_inspect(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import yaml
    from clearfills.proxy import ConfigMCPAdapter

    custom_script = tmp_path / "custom_broker_mcp.py"
    custom_script.write_text(_MOCK_CUSTOM_BROKER_SCRIPT, encoding="utf-8")
    cmd = f'"{sys.executable}" "{custom_script}"'

    # 1. `clearfills proxy --inspect <cmd>` emits valid starter YAML
    rc_inspect = cli_main(["proxy", "--inspect", cmd])
    assert rc_inspect == 0
    starter_yaml = capsys.readouterr().out
    parsed_cfg = yaml.safe_load(starter_yaml)
    assert parsed_cfg["tools"]["place_order"] == {
        "symbol": "ticker",
        "side": "action",
        "qty": "count",
        "limit_price": "price",
        "stop_price": "stop",
        "order_type": "type",
    }
    assert parsed_cfg["read_tools"]["account"] == "get_balance"
    assert parsed_cfg["read_tools"]["positions"] == "get_positions"
    assert parsed_cfg["read_tools"]["order_lookup"] == "get_order"
    assert parsed_cfg["read_tools"]["order_id_arg"] == "id"
    assert parsed_cfg["read_tools"]["orders"] == "get_orders"
    assert "get_order" not in parsed_cfg["read_tools"]["passthrough"]
    assert "get_orders" not in parsed_cfg["read_tools"]["passthrough"]
    assert "get_buying_power" in parsed_cfg["read_tools"]["passthrough"]
    assert "get_margin" in parsed_cfg["read_tools"]["passthrough"]
    assert "get_quote" in parsed_cfg["read_tools"]["passthrough"]
    assert "cancel_order" in parsed_cfg["cancel_tools"]

    adapter_yaml_path = tmp_path / "custom_adapter.yaml"
    adapter_yaml_path.write_text(starter_yaml, encoding="utf-8")

    # 2. Missing --adapter-config with --adapter config fails closed
    with pytest.raises(ValueError, match="--adapter-config"):
        get_adapter("config")

    # 3. ConfigMCPAdapter enforces firewall & default-deny on unmapped tools
    cfg_adapter = get_adapter("config", adapter_config=adapter_yaml_path)
    assert isinstance(cfg_adapter, ConfigMCPAdapter)
    assert cfg_adapter.classify_tool("place_order") == "order"
    assert cfg_adapter.classify_tool("get_balance") == "account_read"
    assert cfg_adapter.classify_tool("get_positions") == "positions_read"
    assert cfg_adapter.classify_tool("get_buying_power") == "passthrough"
    assert cfg_adapter.classify_tool("get_margin") == "passthrough"
    assert cfg_adapter.classify_tool("get_quote") == "passthrough"
    assert cfg_adapter.classify_tool("cancel_order") == "cancel"
    assert cfg_adapter.classify_tool("withdraw_funds") == "unknown"

    # 4. Run real stdio proxy via subprocess using --adapter config --adapter-config <yaml>
    policy_path = tmp_path / "policy.yaml"
    RiskPolicy(max_order_notional_usd=10_000.0, require_stop_loss=True, allow_market_orders=False).to_yaml(policy_path)
    state_dir = tmp_path / "cfg_proxy_state"
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(Path(__file__).resolve().parents[1] / "src"),
            str(Path(__file__).resolve().parents[1] / "packages" / "risk-firewall" / "src"),
            str(Path(__file__).resolve().parents[1] / "packages" / "clearfills-desk" / "src"),
        ]
    )
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "clearfills.cli",
            "proxy",
            "--adapter",
            "config",
            "--adapter-config",
            str(adapter_yaml_path),
            "--policy",
            str(policy_path),
            "--upstream",
            cmd,
            "--state-dir",
            str(state_dir),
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
        assert line
        return json.loads(line)

    try:
        rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "test", "version": "1.0"}}})
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        proc.stdin.flush()

        # Unmapped withdraw_funds -> BLOCKED_UNKNOWN_TOOL
        r_unk = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "withdraw_funds", "arguments": {"amount_usd": 5000}}})
        assert r_unk["result"]["isError"] is True
        assert "BLOCKED_UNKNOWN_TOOL" in json.loads(r_unk["result"]["content"][0]["text"])["reason_codes"]

        # Market order on custom schema -> MARKET_ORDER_FORBIDDEN
        r_mkt = rpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "place_order", "arguments": {"ticker": "AAPL", "action": "buy", "count": 10, "type": "market"}},
            }
        )
        assert r_mkt["result"]["isError"] is True
        assert "MARKET_ORDER_FORBIDDEN" in json.loads(r_mkt["result"]["content"][0]["text"])["reason_codes"]

        # Valid limit + stop order on custom schema -> APPROVED_AND_FORWARDED
        r_ok = rpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "place_order",
                    "arguments": {"ticker": "AAPL", "action": "buy", "count": 20, "price": 200.0, "stop": 195.0, "type": "limit"},
                },
            }
        )
        assert not r_ok["result"].get("isError")
        assert r_ok["result"]["_meta"]["clearfills"]["status"] == "APPROVED_AND_FORWARDED"
        assert json.loads(r_ok["result"]["content"][0]["text"])["id"] == "cust_ord_1"

        # Safe cancel_order -> CANCEL_APPROVED_AND_FORWARDED
        r_can = rpc(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "cancel_order", "arguments": {"order_id": "cust_ord_1"}},
            }
        )
        assert not r_can["result"].get("isError")
        assert r_can["result"]["_meta"]["clearfills"]["status"] == "CANCEL_APPROVED_AND_FORWARDED"
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=5) == 0

    assert FirewallService.from_data_dir(state_dir).verify_audit().valid is True


# ---------------------------------------------------------------------------
# v0.9.6 Security & Adapter Audit Tests
# ---------------------------------------------------------------------------


def test_cancel_order_fails_closed_without_inspection_and_supports_custom_order_id_arg(
    tmp_path: Path,
) -> None:
    import yaml
    from clearfills.proxy.config_adapter import ConfigMCPAdapter, generate_starter_adapter_yaml

    # 1. Upstream WITHOUT get_order_by_id / get_orders -> fail closed with CANCEL_INSPECTION_UNAVAILABLE
    class _NoLookupCancelUpstream(InMemoryUpstreamMock):
        def __init__(self) -> None:
            super().__init__(equity="1000000", cash="500000")
            self.cancelled_ids: list[str] = []

        def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
            if request.get("method") == "tools/list":
                base = super().send_request(request, on_notification=on_notification)
                base["result"]["tools"].append({"name": "cancel_order"})
                return base
            if request.get("method") == "tools/call" and (request.get("params") or {}).get("name") == "cancel_order":
                oid = str(((request.get("params") or {}).get("arguments") or {}).get("order_id") or "")
                self.cancelled_ids.append(oid)
                return {"jsonrpc": "2.0", "id": request.get("id"), "result": {"content": [{"type": "text", "text": json.dumps({"id": oid})}]}}
            return super().send_request(request, on_notification=on_notification)

    no_inspect_up = _NoLookupCancelUpstream()
    no_inspect_eng, no_inspect_svc = _build_engine(tmp_path / "no_inspect", no_inspect_up)
    r_blocked = no_inspect_eng.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "cancel_order", "arguments": {"order_id": "ord_uninspected"}}}
    )
    assert r_blocked is not None and r_blocked["result"]["isError"] is True
    assert "CANCEL_INSPECTION_UNAVAILABLE" in _tool_json(r_blocked)["reason_codes"]
    assert no_inspect_up.cancelled_ids == []
    assert no_inspect_svc.verify_audit().valid is True

    # 2. Configurable `order_id_arg` in ConfigMCPAdapter (`lookup_ord` expects `{"orderId": ...}`)
    cfg_adapter = ConfigMCPAdapter(
        {
            "venue": "custom",
            "tools": {
                "submit": {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                }
            },
            "read_tools": {
                "account": "get_acct",
                "positions": "get_pos",
                "order_lookup": {"tool": "lookup_ord", "order_id_arg": "orderId"},
                "orders": "list_orders",
            },
            "cancel_tools": {"cancel_ord": {"order_id": "orderId"}},
        }
    )
    assert cfg_adapter.order_lookup_id_arg("lookup_ord") == "orderId"

    class _CustomArgCancelUpstream:
        def __init__(self) -> None:
            self.seen_lookup_args: list[dict[str, Any]] = []
            self.cancelled_ids: list[str] = []

        def send_notification(self, notification: dict[str, Any]) -> None:
            del notification

        def send_request(self, request: dict[str, Any], *, on_notification: Any = None) -> dict[str, Any]:
            del on_notification
            method = request.get("method")
            params = request.get("params") or {}
            req_id = request.get("id")
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "get_acct"},
                            {"name": "get_pos"},
                            {"name": "lookup_ord"},
                            {"name": "cancel_ord"},
                        ]
                    },
                }
            if method == "tools/call":
                name = params.get("name")
                args = params.get("arguments") or {}
                if name == "lookup_ord":
                    self.seen_lookup_args.append(dict(args))
                    oid = args.get("orderId")
                    if oid == "ord_open_1":
                        return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"order": {"orderId": "ord_open_1", "order_type": "limit", "status": "new"}})}]}}
                    return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": "missing orderId"}]}}
                if name == "cancel_ord":
                    self.cancelled_ids.append(str(args.get("orderId")))
                    return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps({"ok": True})}]}}
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    custom_up = _CustomArgCancelUpstream()
    custom_svc = FirewallService.from_data_dir(tmp_path / "custom_cancel", initialize_armed=True)
    custom_eng = MCPProxyEngine(service=custom_svc, adapter=cfg_adapter, upstream=custom_up)
    r_ok = custom_eng.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cancel_ord", "arguments": {"orderId": "ord_open_1"}}}
    )
    assert r_ok is not None and not r_ok["result"].get("isError")
    assert custom_up.seen_lookup_args == [{"orderId": "ord_open_1"}]
    assert custom_up.cancelled_ids == ["ord_open_1"]

    # 3. generate_starter_adapter_yaml classifies get_order_by_id / list_orders / get_buying_power / get_margin cleanly
    starter = generate_starter_adapter_yaml(
        [
            {"name": "get_account_info"},
            {"name": "get_buying_power"},
            {"name": "get_margin"},
            {"name": "get_all_positions"},
            {"name": "get_order_by_id", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
            {"name": "list_orders"},
            {"name": "get_calendar"},
            {"name": "place_stock_order", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}, "side": {"type": "string"}, "qty": {"type": "number"}, "limit_price": {"type": "number"}}}},
            {"name": "cancel_order"},
        ]
    )
    doc = yaml.safe_load(starter)
    assert doc["read_tools"]["account"] == "get_account_info"
    assert doc["read_tools"]["positions"] == "get_all_positions"
    assert doc["read_tools"]["order_lookup"] == "get_order_by_id"
    assert doc["read_tools"]["orders"] == "list_orders"
    assert "get_order_by_id" not in doc["read_tools"]["passthrough"]
    assert "list_orders" not in doc["read_tools"]["passthrough"]
    assert set(doc["read_tools"]["passthrough"]) == {"get_buying_power", "get_margin", "get_calendar"}


def test_adapter_bypasses_ambiguous_size_omitted_order_type_and_zero_stop_falsiness(
    tmp_path: Path,
) -> None:
    from clearfills import OrderType
    from clearfills.proxy.config_adapter import ConfigMCPAdapter

    alpaca = AlpacaMCPAdapter()
    cfg_omitted_type = ConfigMCPAdapter(
        {
            "venue": "custom",
            "tools": {
                "place_order": {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                    "target_price": "target_price",
                    "notional": "notional",
                    # Note: order_type intentionally OMITTED + defaults tries limit
                    "defaults": {"order_type": "limit"},
                }
            },
            "read_tools": {"account": "get_account", "positions": "get_positions"},
        }
    )

    # 1. Ambiguous qty/quantity + notional rejected in BOTH Alpaca and Config adapters
    for adapter_inst in (alpaca, cfg_omitted_type):
        with pytest.raises(OrderNormalizationError) as exc_q:
            adapter_inst.normalize_order(
                "place_order",
                {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 10,
                    "notional": 1000,
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                    "type": "limit",
                },
                agent_id="mcp:test",
            )
        assert exc_q.value.code == "AMBIGUOUS_ORDER_SIZE"

        with pytest.raises(OrderNormalizationError) as exc_quantity:
            adapter_inst.normalize_order(
                "place_order",
                {
                    "symbol": "NVDA",
                    "side": "buy",
                    "quantity": 10,
                    "notional": 0,
                    "limit_price": 135.0,
                    "stop_price": 130.0,
                    "type": "limit",
                },
                agent_id="mcp:test",
            )
        assert exc_quantity.value.code == "AMBIGUOUS_ORDER_SIZE"

    # Also catch raw "notional" when YAML spec omits "notional"
    cfg_no_notional_spec = ConfigMCPAdapter(
        {
            "venue": "custom",
            "tools": {"place_order": {"symbol": "ticker", "side": "side", "qty": "count", "limit_price": "price"}},
        }
    )
    with pytest.raises(OrderNormalizationError) as exc_raw_ambig:
        cfg_no_notional_spec.normalize_order(
            "place_order",
            {"ticker": "AAPL", "side": "buy", "count": 5, "notional": 500, "price": 200.0},
            agent_id="mcp:test",
        )
    assert exc_raw_ambig.value.code == "AMBIGUOUS_ORDER_SIZE"

    # 2. ConfigMCPAdapter with omitted order_type NEVER silently normalizes {"type": "market", ...} as LIMIT
    with pytest.raises(OrderNormalizationError) as exc_mkt_lmt:
        cfg_omitted_type.normalize_order(
            "place_order",
            {"symbol": "NVDA", "side": "buy", "qty": 10, "limit_price": 135.0, "type": "market"},
            agent_id="mcp:test",
        )
    assert exc_mkt_lmt.value.code == "MARKET_ORDER_FORBIDDEN"

    with pytest.raises(OrderNormalizationError) as exc_camel_mkt:
        cfg_omitted_type.normalize_order(
            "place_order",
            {"symbol": "NVDA", "side": "buy", "qty": 10, "limit_price": 135.0, "orderType": "market"},
            agent_id="mcp:test",
        )
    assert exc_camel_mkt.value.code == "MARKET_ORDER_FORBIDDEN"

    p_mkt = cfg_omitted_type.normalize_order(
        "place_order",
        {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "market"},
        agent_id="mcp:test",
    )
    assert p_mkt.order_type == OrderType.MARKET

    # Engine rejects {"type": "market", "limit_price": ...} as MARKET_ORDER_FORBIDDEN
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    svc = FirewallService.from_data_dir(tmp_path / "cfg_mkt", initialize_armed=True)
    eng = MCPProxyEngine(
        service=svc,
        adapter=cfg_omitted_type,
        upstream=upstream,
        auto_hydrate=False,
        allow_unhydrated=True,
    )
    r_mkt = eng.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "place_order", "arguments": {"symbol": "NVDA", "side": "buy", "qty": 10, "type": "market", "limit_price": 135.0, "stop_price": 130.0}},
        }
    )
    assert r_mkt is not None and r_mkt["result"]["isError"] is True
    assert "MARKET_ORDER_FORBIDDEN" in _tool_json(r_mkt)["reason_codes"]

    # 3. stop_price: 0 and target_price: 0 falsiness bugs fixed (explicit is not None checks)
    with pytest.raises(OrderNormalizationError) as exc_zero_stop:
        cfg_omitted_type.normalize_order(
            "place_order",
            {
                "symbol": "AAPL",
                "side": "buy",
                "qty": 10,
                "limit_price": 200.0,
                "stop_price": {"stop_price": 0, "limit_price": 195.0},
            },
            agent_id="mcp:test",
        )
    assert exc_zero_stop.value.code == "INVALID_STOP_LOSS_DIRECTION"

    with pytest.raises(OrderNormalizationError) as exc_zero_target:
        cfg_omitted_type.normalize_order(
            "place_order",
            {
                "symbol": "AAPL",
                "side": "buy",
                "qty": 10,
                "limit_price": 200.0,
                "stop_price": 195.0,
                "target_price": {"limit_price": 0, "price": 220.0},
            },
            agent_id="mcp:test",
        )
    assert exc_zero_target.value.code == "INVALID_TARGET_DIRECTION"


def test_proxy_held_order_no_quota_double_count_and_exact_threshold_ge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Held $6,750 order under max_daily_cumulative_notional_usd=10_000 does NOT self-veto on confirm
    policy = RiskPolicy(
        max_order_notional_usd=10_000.0,
        max_daily_cumulative_notional_usd=10_000.0,
        max_orders_per_minute=2,
        require_stop_loss=True,
    )
    upstream = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    engine, service = _build_engine(tmp_path / "quota", upstream, policy=policy, confirm_above_usd=5_000.0)

    order_args = {
        "symbol": "NVDA",
        "side": "buy",
        "qty": 50,
        "type": "limit",
        "limit_price": 135.0,  # $6,750
        "order_class": "bracket",
        "stop_loss": {"stop_price": 130.0},
    }
    hold_resp = engine.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "place_stock_order", "arguments": order_args}}
    )
    assert hold_resp is not None and not hold_resp["result"].get("isError")
    hold_body = _tool_json(hold_resp)
    assert hold_body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert upstream.forwarded_orders == []
    # Critical: quota MUST NOT be mutated while order is held!
    assert service.firewall.daily_cumulative_notional_usd() == pytest.approx(0.0)
    assert service.firewall.recent_order_count_1m() == 0

    # Confirming the held order MUST succeed cleanly without self-vetoing ($6,750 <= $10,000)
    conf_res = engine.confirm_held_order(hold_body["hold_id"])
    assert conf_res["confirmed"] is True
    assert len(upstream.forwarded_orders) == 1
    assert service.firewall.daily_cumulative_notional_usd() == pytest.approx(6_750.0)
    assert service.firewall.recent_order_count_1m() == 1

    # Submitting a second $6,750 order MUST now veto cleanly ($6,750 + $6,750 = $13,500 > $10,000)
    veto_resp = engine.handle_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "place_stock_order", "arguments": order_args}}
    )
    assert veto_resp is not None and veto_resp["result"]["isError"] is True
    assert "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED" in _tool_json(veto_resp)["reason_codes"]
    assert len(upstream.forwarded_orders) == 1

    # 2. Rejecting a held order leaves quota at $0.0
    up_rej = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    eng_rej, svc_rej = _build_engine(tmp_path / "quota_rej", up_rej, policy=policy, confirm_above_usd=5_000.0)
    hold_rej = eng_rej.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "place_stock_order", "arguments": order_args}}
    )
    assert hold_rej is not None
    hold_id_rej = _tool_json(hold_rej)["hold_id"]
    eng_rej.reject_held_order(hold_id_rej)
    assert svc_rej.firewall.daily_cumulative_notional_usd() == pytest.approx(0.0)
    assert svc_rej.firewall.recent_order_count_1m() == 0

    # 3. Exact boundary notional == confirm_above_usd holds (>=, consistent with clearfills-desk)
    up_eq = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    eng_eq, svc_eq = _build_engine(tmp_path / "exact_eq", up_eq, confirm_above_usd=5_000.0)
    eq_resp = eng_eq.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "AAPL",
                    "side": "buy",
                    "qty": 25,
                    "type": "limit",
                    "limit_price": 200.0,  # exactly $5,000 == threshold
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 195.0},
                },
            },
        }
    )
    assert eq_resp is not None and _tool_json(eq_resp)["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert up_eq.forwarded_orders == []
    assert svc_eq.firewall.daily_cumulative_notional_usd() == pytest.approx(0.0)

    # 4. --cloud approval under $10k daily limit confirms cleanly & records $6,750 exactly once
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self
        def __exit__(self, *exc: object) -> None:
            self.close()

    def _fake_cloud_http(req: Any, timeout: float = 0) -> _FakeResp:
        del timeout
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals"):
            return _FakeResp(json.dumps({"approval_id": "apr_q1", "status": "pending"}).encode())
        if req.get_method() == "GET" and req.full_url.endswith("/api/v1/cloud/approvals/apr_q1"):
            rec = {
                "approval_id": "apr_q1",
                "status": "approved",
                "venue": "alpaca",
                "symbol": "NVDA",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 50,
                "limit_price": 135.0,
                "stop_price": 130.0,
                "webauthn_verified": True,
            }
            rec["webauthn_proof"] = _sign_cloud_webauthn(priv, rec, nonce="cloud_quota_n1")
            return _FakeResp(json.dumps(rec).encode())
        return _FakeResp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_cloud_http)
    up_cloud = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    prov_cloud = PassivePortfolioProvider()
    svc_cloud = FirewallService.from_data_dir(tmp_path / "cloud_q", policy=policy, initialize_armed=True, portfolio_provider=prov_cloud)
    eng_cloud = MCPProxyEngine(
        service=svc_cloud,
        adapter=AlpacaMCPAdapter(),
        upstream=up_cloud,
        portfolio_provider=prov_cloud,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_test",
        cloud_timeout_seconds=2.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
        stderr=io.StringIO(),
    )
    r_cloud = eng_cloud.handle_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "place_stock_order", "arguments": order_args}}
    )
    assert r_cloud is not None and not r_cloud["result"].get("isError")
    assert r_cloud["result"]["_meta"]["clearfills"]["status"] == "CLOUD_APPROVED_AND_FORWARDED"
    assert svc_cloud.firewall.daily_cumulative_notional_usd() == pytest.approx(6_750.0)


def test_cloud_trusted_credential_ids_and_non_empty_approval_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    # 1. load_proxy_policy reads trusted_credential_ids from .clearfills.yaml
    cfg_path = tmp_path / ".clearfills.yaml"
    assert cli_main(
        [
            "link-desk",
            "--config",
            str(cfg_path),
            "--passkey-spki",
            spki_b64,
            "--credential-id",
            "cred_pinned_yubikey",
        ]
    ) == 0
    loaded = load_proxy_policy(cfg_path)
    assert loaded.trusted_credential_ids == ("cred_pinned_yubikey",)
    assert loaded.operator_passkey_spki_b64 == (spki_b64,)

    # 2. _verify_cloud_approval_record rejects mismatched credential_id AND empty/missing required order fields
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    prov = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(tmp_path / "cred", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=prov)
    eng = MCPProxyEngine(
        service=svc,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=prov,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_test",
        cloud_timeout_seconds=1.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=list(loaded.operator_passkey_spki_b64),
        trusted_credential_ids=list(loaded.trusted_credential_ids),
        stderr=io.StringIO(),
    )
    from clearfills.proxy.store import HeldOrder
    from clearfills import TradeProposal, Side, canonical_order_hash

    prop = TradeProposal(
        agent_id="mcp:test",
        venue="alpaca",
        symbol="NVDA",
        side=Side.BUY,
        quantity=100,
        limit_price=135.0,
        stop_price=130.0,
    )
    held = HeldOrder(
        created_at=svc.now(),
        tool_name="place_stock_order",
        arguments={},
        arguments_hash="h",
        proposal=prop.model_dump(mode="json"),
        order_hash=canonical_order_hash(prop),
        attestation_id="att_1",
        order_notional_usd=13500.0,
        confirm_above_usd=5000.0,
    )

    base_rec: dict[str, Any] = {
        "approval_id": "apr_1",
        "status": "approved",
        "venue": "alpaca",
        "symbol": "NVDA",
        "side": "BUY",
        "order_type": "LIMIT",
        "quantity": 100,
        "limit_price": 135.0,
        "stop_price": 130.0,
        "order_hash": held.order_hash,
        "webauthn_verified": True,
    }
    proof_wrong_cred = _sign_cloud_webauthn(priv, base_rec, nonce="cred_n1")
    assert proof_wrong_cred["credential_id"] == "cred_cloud_touchid"
    ok_bad_cred, msg_bad_cred = eng._verify_cloud_approval_record(
        {**base_rec, "webauthn_proof": proof_wrong_cred}, prop, held
    )
    assert ok_bad_cred is False
    assert "trusted_credential_ids" in msg_bad_cred

    # Reject missing/empty symbol, side, quantity, or limit_price fail-closed!
    proof_good_cred = _sign_cloud_webauthn(priv, base_rec, nonce="cred_n2")
    proof_good_cred["credential_id"] = "cred_pinned_yubikey"
    ok_full, _ = eng._verify_cloud_approval_record(
        {**base_rec, "webauthn_proof": proof_good_cred}, prop, held
    )
    assert ok_full is True

    for missing_field in ("symbol", "side", "quantity", "limit_price"):
        tampered_empty = {**base_rec, missing_field: "", "webauthn_proof": _sign_cloud_webauthn(priv, base_rec, nonce=f"n_e_{missing_field}")}
        tampered_missing = {k: v for k, v in base_rec.items() if k != missing_field}
        tampered_missing["webauthn_proof"] = _sign_cloud_webauthn(priv, base_rec, nonce=f"n_m_{missing_field}")
        ok_e, msg_e = eng._verify_cloud_approval_record(tampered_empty, prop, held)
        ok_m, msg_m = eng._verify_cloud_approval_record(tampered_missing, prop, held)
        assert ok_e is False and missing_field in msg_e
        assert ok_m is False and missing_field in msg_m


# ---------------------------------------------------------------------------
# v0.9.7 Upgrade Tests: Compiled Confirm Threshold, Adapter Fixes, Ephemeral Demo, Progress Heartbeat
# ---------------------------------------------------------------------------


def test_compiled_policy_human_confirm_above_usd_honored_in_local_and_cloud_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from clearfills_firewall import compile_natural_language_policy
    from clearfills.proxy import run_stdio_proxy

    compiled = compile_natural_language_policy("never allow market orders, no shorting, Touch ID above $5k")
    policy_path = tmp_path / "compiled_touchid.yaml"
    policy_path.write_text(compiled.yaml_text, encoding="utf-8")

    loaded = load_proxy_policy(policy_path)
    assert loaded.policy.human_confirm_above_usd == 5_000.0
    assert loaded.human_confirm_above_usd == 5_000.0

    mock_script = tmp_path / "mock_alpaca.py"
    mock_script.write_text(_MOCK_ALPACA_SERVER_SCRIPT, encoding="utf-8")
    upstream_log = tmp_path / "upstream.jsonl"
    monkeypatch.setenv("MOCK_UPSTREAM_LOG", str(upstream_log))
    upstream_cmd = f'"{sys.executable}" "{mock_script}"'

    def _run_session(requests: list[dict[str, Any]], *, cloud: bool, state_name: str) -> list[dict[str, Any]]:
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        rc = run_stdio_proxy(
            upstream_cmd=upstream_cmd,
            policy_path=policy_path,
            state_dir=tmp_path / state_name,
            cloud=cloud,
            cloud_api_key="cf_sk_test" if cloud else None,
            cloud_timeout_seconds=0.05,
            cloud_poll_interval_seconds=0.02,
            allow_unpinned_cloud=True,
            stdin=stdin_buf,
            stdout=stdout_buf,
            stderr=stderr_buf,
        )
        assert rc == 0
        return [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]

    # Order 1: $2,700 (< $5,000) -> APPROVED_AND_FORWARDED immediately without holding
    # Order 2: $6,750 (>= $5,000) -> HELD_FOR_CONFIRMATION locally
    small_req = {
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
                "order_class": "bracket",
                "stop_loss": {"stop_price": 130.0},
            },
        },
    }
    large_req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "place_stock_order",
            "arguments": {
                "symbol": "NVDA",
                "side": "buy",
                "qty": 50,
                "type": "limit",
                "limit_price": 135.0,
                "order_class": "bracket",
                "stop_loss": {"stop_price": 130.0},
            },
        },
    }

    local_resps = _run_session([small_req, large_req], cloud=False, state_name="local_state")
    assert len(local_resps) == 2
    assert local_resps[0]["result"]["_meta"]["clearfills"]["status"] == "APPROVED_AND_FORWARDED"
    assert json.loads(local_resps[1]["result"]["content"][0]["text"])["clearfills_status"] == "HELD_FOR_CONFIRMATION"

    # Now verify --cloud ALSO honors human_confirm_above_usd=5000.0 (does NOT hold $2,700; DOES hold/bridge $6,750!)
    cloud_posts: list[dict[str, Any]] = []

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    def _fake_cloud(req: Any, timeout: float = 0) -> _FakeResp:
        del timeout
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals"):
            body = json.loads(req.data.decode("utf-8"))
            cloud_posts.append(body)
            return _FakeResp(json.dumps({"approval_id": "apr_5k_hold", "status": "pending"}).encode())
        return _FakeResp(json.dumps({"approval_id": "apr_5k_hold", "status": "pending"}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_cloud)
    cloud_resps = _run_session([small_req, large_req], cloud=True, state_name="cloud_state")
    assert len(cloud_resps) == 2
    assert cloud_resps[0]["result"]["_meta"]["clearfills"]["status"] == "APPROVED_AND_FORWARDED"
    assert json.loads(cloud_resps[1]["result"]["content"][0]["text"])["clearfills_status"] == "CLOUD_TIMEOUT"
    assert len(cloud_posts) == 1
    assert cloud_posts[0]["notional_usd"] == pytest.approx(6_750.0)


def test_inspect_blocks_amend_edit_update_delete_and_mapped_order_type_and_venue(
    tmp_path: Path,
) -> None:
    import yaml
    from clearfills.proxy import ConfigMCPAdapter, generate_starter_adapter_yaml, run_stdio_proxy

    # 1. Blocked mutation prefixes in --inspect (`amend_order`, `edit_order`, `update_order`, `delete_order`)
    starter = generate_starter_adapter_yaml(
        [
            {"name": "get_account_info"},
            {"name": "get_credit_limit"},
            {"name": "get_positions"},
            {"name": "place_order", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}, "side": {"type": "string"}, "qty": {"type": "number"}, "limit_price": {"type": "number"}}}},
            {"name": "amend_order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}, "qty": {"type": "number"}}}},
            {"name": "edit_order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}, "price": {"type": "number"}}}},
            {"name": "update_order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
            {"name": "delete_order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
            {"name": "amendOrder", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
        ],
        server_info={"name": "coinbase-mcp", "version": "1.0"},
    )
    doc = yaml.safe_load(starter)
    assert list(doc["tools"].keys()) == ["place_order"]
    for blocked_name in ("amend_order", "edit_order", "update_order", "delete_order", "amendOrder"):
        assert blocked_name not in doc["tools"]
    assert "get_credit_limit" in doc["read_tools"]["passthrough"]

    # 2. Mapped order_type ("exec_type") does NOT inspect unrelated raw arguments["type"] ("equity")
    cfg_mapped = ConfigMCPAdapter(
        {
            "venue": "coinbase",
            "tools": {
                "place_order": {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                    "order_type": "exec_type",
                }
            },
            "read_tools": {"account": "get_account", "positions": "get_positions"},
        }
    )
    prop = cfg_mapped.normalize_order(
        "place_order",
        {
            "symbol": "BTC-USD",
            "side": "buy",
            "qty": 0.1,
            "limit_price": 60000.0,
            "stop_price": 58000.0,
            "exec_type": "limit",
            "type": "equity",  # unrelated asset/instrument type field
        },
        agent_id="mcp:test",
    )
    assert prop.order_type == OrderType.LIMIT
    assert prop.venue == "coinbase"

    # 3. Default policy with --adapter config automatically allows adapter's declared venue ("coinbase")
    coinbase_script = tmp_path / "coinbase_mcp.py"
    coinbase_script.write_text(
        """\
import json, sys
for raw in sys.stdin:
    line = raw.strip()
    if not line: continue
    req = json.loads(line)
    m, rid, params = req.get("method"), req.get("id"), req.get("params") or {}
    if m and m.startswith("notifications/"): continue
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "coinbase-mcp", "version": "1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "get_account"}, {"name": "get_positions"}, {"name": "place_order"}]}}
    elif m == "tools/call":
        t = params.get("name")
        if t == "get_account":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"nav_usd": 100000.0, "cash_usd": 50000.0})}]}}
        elif t == "get_positions":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "[]"}]}}
        elif t == "place_order":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"id": "cb_1", "status": "accepted"})}]}}
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )
    adapter_yaml = tmp_path / "coinbase_adapter.yaml"
    adapter_yaml.write_text(
        yaml.safe_dump(
            {
                "venue": "coinbase",
                "tools": {
                    "place_order": {
                        "symbol": "symbol",
                        "side": "side",
                        "qty": "qty",
                        "limit_price": "limit_price",
                        "stop_price": "stop_price",
                        "order_type": "exec_type",
                    }
                },
                "read_tools": {"account": "get_account", "positions": "get_positions"},
            }
        ),
        encoding="utf-8",
    )
    order_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "place_order",
            "arguments": {
                "symbol": "BTCUSD",
                "side": "buy",
                "qty": 0.1,
                "limit_price": 50000.0,
                "stop_price": 49000.0,
                "exec_type": "limit",
                "type": "crypto",
            },
        },
    }
    out_buf = io.StringIO()
    assert (
        run_stdio_proxy(
            upstream_cmd=f'"{sys.executable}" "{coinbase_script}"',
            adapter_name="config",
            adapter_config=adapter_yaml,
            state_dir=tmp_path / "cb_state",
            stdin=io.StringIO(json.dumps(order_req) + "\n"),
            stdout=out_buf,
            stderr=io.StringIO(),
        )
        == 0
    )
    cb_resp = json.loads(out_buf.getvalue().strip())
    assert not cb_resp["result"].get("isError")
    assert cb_resp["result"]["_meta"]["clearfills"]["status"] == "APPROVED_AND_FORWARDED"

    # Explicit allowed_venues restriction still vetoes coinbase cleanly!
    restricted_pol = tmp_path / "restricted.yaml"
    RiskPolicy(allowed_venues=["ibkr"]).to_yaml(restricted_pol)
    out_restricted = io.StringIO()
    assert (
        run_stdio_proxy(
            upstream_cmd=f'"{sys.executable}" "{coinbase_script}"',
            policy_path=restricted_pol,
            adapter_name="config",
            adapter_config=adapter_yaml,
            state_dir=tmp_path / "cb_restricted_state",
            stdin=io.StringIO(json.dumps(order_req) + "\n"),
            stdout=out_restricted,
            stderr=io.StringIO(),
        )
        == 0
    )
    res_restricted = json.loads(out_restricted.getvalue().strip())
    assert res_restricted["result"]["isError"] is True
    assert "VENUE_NOT_ALLOWED" in _tool_json(res_restricted)["reason_codes"]


def test_proxy_demo_ephemeral_by_default_no_cwd_pollution_or_doubled_counts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    assert cli_main(["proxy", "--demo", "--json"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["ok"] is True
    assert first["report"]["enforced_vetoed_count"] == 5
    assert first["report"]["enforced_dispatched_count"] == 1
    assert not (tmp_path / ".clearfills_proxy_state").exists()

    # Running a second time never doubles counts or pollutes CWD!
    assert cli_main(["proxy", "--demo", "--json"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["ok"] is True
    assert second["report"]["enforced_vetoed_count"] == 5
    assert second["report"]["enforced_dispatched_count"] == 1
    assert not (tmp_path / ".clearfills_proxy_state").exists()


def test_cloud_approval_bridge_emits_progress_notifications_and_stderr_heartbeat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    polls = [0]

    def _fake_http(req: Any, timeout: float = 0) -> _FakeResp:
        del timeout
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals"):
            return _FakeResp(
                json.dumps(
                    {
                        "approval_id": "apr_hb_01",
                        "status": "pending",
                        "approval_url": "https://clearfills.com/approvals/apr_hb_01",
                    }
                ).encode()
            )
        if req.get_method() == "GET" and req.full_url.endswith("/api/v1/cloud/approvals/apr_hb_01"):
            polls[0] += 1
            if polls[0] < 4:
                return _FakeResp(json.dumps({"approval_id": "apr_hb_01", "status": "pending"}).encode())
            rec = {
                "approval_id": "apr_hb_01",
                "status": "approved",
                "venue": "alpaca",
                "symbol": "NVDA",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 100,
                "limit_price": 135.0,
                "stop_price": 130.0,
                "webauthn_verified": True,
            }
            rec["webauthn_proof"] = _sign_cloud_webauthn(priv, rec, nonce="hb_nonce_01")
            return _FakeResp(json.dumps(rec).encode())
        return _FakeResp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_http)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    upstream = InMemoryUpstreamMock(equity="1000000", cash="500000")
    provider = PassivePortfolioProvider()
    svc = FirewallService.from_data_dir(tmp_path / "hb", policy=RiskPolicy(), initialize_armed=True, portfolio_provider=provider)
    eng = MCPProxyEngine(
        service=svc,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        confirm_above_usd=5_000.0,
        cloud=True,
        cloud_api_key="cf_sk_test",
        cloud_timeout_seconds=2.0,
        cloud_poll_interval_seconds=0.02,
        cloud_heartbeat_interval_seconds=0.02,
        trusted_passkey_spki_b64=[spki_b64],
        stdout=stdout_buf,
        stderr=stderr_buf,
    )

    resp = eng.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                },
                "_meta": {"progressToken": "tok_cloud_42"},
            },
        }
    )
    assert resp is not None and not resp["result"].get("isError")
    assert resp["result"]["_meta"]["clearfills"]["status"] == "CLOUD_APPROVED_AND_FORWARDED"

    progress_frames = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(progress_frames) >= 2
    for frame in progress_frames:
        assert frame["jsonrpc"] == "2.0"
        assert frame["method"] == "notifications/progress"
        assert frame["params"]["progressToken"] == "tok_cloud_42"
        assert "apr_hb_01" in frame["params"]["message"]
    assert all(
        progress_frames[i]["params"]["progress"] < progress_frames[i + 1]["params"]["progress"]
        for i in range(len(progress_frames) - 1)
    )
    assert "waiting for Touch ID approval apr_hb_01" in stderr_buf.getvalue()


def test_proxy_composable_hold_for_approval_holds_and_routes_cloud_instead_of_hard_veto(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from clearfills_firewall import ClearFillsRule

    hold_rule = ClearFillsRule.model_validate(
        {
            "schema": "clearfills.rule/v1",
            "id": "hold-nvda-rule",
            "description": "Require human confirmation on NVDA buys over $1k",
            "when": {
                "all": [
                    {"field": "order.symbol", "op": "==", "value": "NVDA"},
                    {"field": "order.notional_usd", "op": ">", "value": 1_000.0},
                ]
            },
            "action": "HOLD_FOR_APPROVAL",
            "reason_code": "NVDA_LARGE_RULE_HOLD",
        }
    )
    policy = RiskPolicy(composable_rules=[hold_rule])

    # 1. Local proxy mode: HOLD_FOR_APPROVAL rule creates a held order (`held_orders == 1`), NOT VETOED
    upstream = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    engine, service = _build_engine(tmp_path / "local", upstream, policy=policy)

    nvda_bracket_req = {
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
                "order_class": "bracket",
                "stop_loss": {"stop_price": 130.0},
            },
        },
    }
    resp = engine.handle_message(nvda_bracket_req)
    assert resp is not None
    assert resp["result"]["isError"] is False
    body = _tool_json(resp)
    assert body["clearfills_status"] == "HELD_FOR_CONFIRMATION"
    assert body["forwarded"] is False
    assert body["hold_reason_codes"] == ["NVDA_LARGE_RULE_HOLD"]
    assert upstream.forwarded_orders == []

    held_list = engine.held_store.list_orders()
    assert len(held_list) == 1
    assert held_list[0].proposal["symbol"] == "NVDA"
    assert held_list[0].hold_reason_codes == ["NVDA_LARGE_RULE_HOLD"]
    assert len(engine.held_store.list_orders(status="pending")) == 1

    # Proxy report counts the held order without double-counting it as vetoed
    report_before = build_proxy_report(tmp_path / "local" / "state")
    assert report_before["held_count"] == 1
    assert report_before["enforced_vetoed_count"] == 0

    # Out-of-band confirm passes all hard policy checks and forwards to upstream
    confirm_res = engine.confirm_held_order(body["hold_id"])
    assert confirm_res["confirmed"] is True
    assert len(upstream.forwarded_orders) == 1

    report_after = build_proxy_report(tmp_path / "local" / "state")
    assert report_after["held_count"] == 1
    assert report_after["confirmed_count"] == 1
    assert report_after["enforced_vetoed_count"] == 0

    # Hard policy veto (missing stop_loss) combined with HOLD_FOR_APPROVAL still hard-vetoes (`held_orders == 0`)
    upstream_hard = InMemoryUpstreamMock(equity="1000000.00", cash="500000.00")
    engine_hard, _ = _build_engine(tmp_path / "hard", upstream_hard, policy=policy)
    hard_resp = engine_hard.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 20,
                    "type": "limit",
                    "limit_price": 135.0,
                },
            },
        }
    )
    assert hard_resp is not None
    assert hard_resp["result"]["isError"] is True
    hard_body = _tool_json(hard_resp)
    assert hard_body["clearfills_status"] == "VETOED"
    assert "MISSING_STOP_LOSS" in hard_body["reason_codes"]
    assert "NVDA_LARGE_RULE_HOLD" in hard_body["reason_codes"]
    assert len(engine_hard.held_store.list_orders()) == 0
    assert upstream_hard.forwarded_orders == []
    report_hard = build_proxy_report(tmp_path / "hard" / "state")
    assert report_hard["held_count"] == 0
    assert report_hard["enforced_vetoed_count"] == 1

    # 2. Cloud Touch ID bridge mode: HOLD_FOR_APPROVAL routes into Touch ID approval bridge
    priv = ec.generate_private_key(ec.SECP256R1())
    spki_b64 = _b64u_bytes(
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    class _FakeResp(io.BytesIO):
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    posted_payloads: list[dict[str, Any]] = []

    def _fake_urlopen(req: Any, timeout: float = 0) -> _FakeResp:
        del timeout
        if req.get_method() == "POST" and req.full_url.endswith("/api/v1/cloud/approvals"):
            payload = json.loads(req.data.decode("utf-8"))
            posted_payloads.append(payload)
            return _FakeResp(
                json.dumps(
                    {
                        "approval_id": "apr_hold_rule_01",
                        "status": "pending",
                        "approval_url": "https://clearfills.com/approvals/apr_hold_rule_01",
                    }
                ).encode()
            )
        if req.get_method() == "GET" and req.full_url.endswith("/api/v1/cloud/approvals/apr_hold_rule_01"):
            rec = {
                "approval_id": "apr_hold_rule_01",
                "status": "approved",
                "venue": "alpaca",
                "symbol": "NVDA",
                "side": "BUY",
                "order_type": "LIMIT",
                "quantity": 20,
                "limit_price": 135.0,
                "stop_price": 130.0,
                "webauthn_verified": True,
            }
            rec["webauthn_proof"] = _sign_cloud_webauthn(priv, rec, nonce="hold_rule_nonce")
            return _FakeResp(json.dumps(rec).encode())
        return _FakeResp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(proxy_engine.urllib.request, "urlopen", _fake_urlopen)

    upstream_cloud = InMemoryUpstreamMock(equity="1000000", cash="500000")
    provider_cloud = PassivePortfolioProvider()
    svc_cloud = FirewallService.from_data_dir(
        tmp_path / "cloud_hold",
        policy=policy,
        initialize_armed=True,
        portfolio_provider=provider_cloud,
    )
    eng_cloud = MCPProxyEngine(
        service=svc_cloud,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream_cloud,
        portfolio_provider=provider_cloud,
        held_store=HeldOrderStore(tmp_path / "cloud_hold" / "held_orders.json"),
        cloud=True,
        cloud_api_key="cf_sk_test",
        cloud_timeout_seconds=2.0,
        cloud_poll_interval_seconds=0.01,
        trusted_passkey_spki_b64=[spki_b64],
    )
    cloud_resp = eng_cloud.handle_message(nvda_bracket_req)
    assert cloud_resp is not None and not cloud_resp["result"].get("isError")
    assert cloud_resp["result"]["_meta"]["clearfills"]["status"] == "CLOUD_APPROVED_AND_FORWARDED"
    assert len(upstream_cloud.forwarded_orders) == 1
    assert len(posted_payloads) == 1
    assert posted_payloads[0]["hold_for_approval"] is True
    assert posted_payloads[0]["hold_reason_codes"] == ["NVDA_LARGE_RULE_HOLD"]
