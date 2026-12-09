"""Zero-dependency built-in demo walkthrough for `clearfills proxy --demo`."""

from __future__ import annotations

import json
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Callable, Optional

from clearfills_firewall import FirewallService, RiskPolicy

from .alpaca import AlpacaMCPAdapter
from .engine import (
    MCPProxyEngine,
    build_proxy_report,
    format_proxy_report,
    load_proxy_policy,
)
from .store import HeldOrderStore, PassivePortfolioProvider


class DemoBrokerUpstream:
    """Zero-dependency in-process mock broker MCP server for `clearfills proxy --demo`."""

    def __init__(self) -> None:
        self.forwarded_calls: list[tuple[str, dict[str, Any]]] = []
        self.tools = [
            {"name": "get_account_info", "description": "Account balance", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_all_positions", "description": "Open positions", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_stock_quote", "description": "Get quote", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}}},
            {"name": "get_orders", "description": "List open orders", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "place_stock_order", "description": "Place stock order", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "cancel_order", "description": "Cancel an unfilled order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
        ]
        self._quotes = {
            "NVDA": 135.0,
            "AAPL": 220.0,
            "MSFT": 400.0,
            "TQQQ": 80.0,
        }
        self._orders: list[dict[str, Any]] = []

    def send_notification(self, notification: dict[str, Any]) -> None:
        del notification

    def send_request(
        self,
        request: dict[str, Any],
        *,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        del on_notification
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
                    "serverInfo": {"name": "clearfills-demo-broker-mcp", "version": "1.0.0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = dict(params.get("arguments") or {})
            self.forwarded_calls.append((name, args))
            if name == "get_account_info":
                acct = {
                    "account_number": "DEMO-PAPER-001",
                    "equity": "500000.00",
                    "cash": "250000.00",
                    "last_equity": "500000.00",
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(acct)}]}}
            if name == "get_all_positions":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "get_stock_quote":
                sym = str(args.get("symbol") or "NVDA").strip().upper()
                px = self._quotes.get(sym, 100.0)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"symbol": sym, "price": px})}]},
                }
            if name == "get_orders":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(self._orders)}]}}
            if name == "place_stock_order":
                order = {
                    "id": f"ord_demo_{len(self._orders) + 1:03d}",
                    "status": "accepted",
                    "symbol": str(args.get("symbol", "")).upper(),
                    "side": args.get("side"),
                    "qty": args.get("qty") or args.get("quantity"),
                    "type": args.get("type") or args.get("order_type"),
                    "limit_price": args.get("limit_price"),
                    "order_class": args.get("order_class"),
                }
                self._orders.append(order)
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(order)}]}}
            if name == "cancel_order":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"id": args.get("order_id"), "status": "canceled"})}]},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {method}"}}

    def close(self) -> None:
        return None


def _default_demo_policy() -> RiskPolicy:
    return RiskPolicy(
        policy_version="demo-1.0.0",
        max_order_notional_usd=50_000.0,
        max_risk_per_trade_pct=1.0,
        max_total_heat_pct=8.0,
        max_daily_loss_pct=2.0,
        require_stop_loss=True,
        allow_market_orders=False,
        allow_shorting=False,
        allow_margin=False,
        blocked_symbols=["TQQQ", "SQQQ", "UVXY"],
    )


def run_proxy_demo(
    *,
    state_dir: Optional[str | Path] = None,
    policy_path: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Run the 6-scenario zero-dependency adversarial proxy walkthrough and write the SHA-256 ledger."""
    t_start = time.perf_counter()
    policy = load_proxy_policy(policy_path).policy if policy_path is not None else _default_demo_policy()
    dir_ctx = (
        tempfile.TemporaryDirectory(prefix="clearfills_proxy_demo_")
        if state_dir is None
        else nullcontext(state_dir)
    )
    with dir_ctx as resolved_dir:
        state_path = Path(resolved_dir)
        upstream = DemoBrokerUpstream()
        provider = PassivePortfolioProvider()
        service = FirewallService.from_data_dir(
            data_dir=state_path,
            policy=policy,
            initialize_armed=True,
            portfolio_provider=provider,
        )
        engine = MCPProxyEngine(
            service=service,
            adapter=AlpacaMCPAdapter(),
            upstream=upstream,
            portfolio_provider=provider,
            held_store=HeldOrderStore(state_path / "held_orders.json"),
            confirm_above_usd=None,
            auto_hydrate=True,
        )

        # MCP session handshake + quote hydration for deterministic exposure reporting
        engine.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "clearfills-demo-agent", "version": "0.9.11"}},
            }
        )
        engine.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        for idx, sym in enumerate(("NVDA", "AAPL", "MSFT", "TQQQ"), start=3):
            engine.handle_message(
                {"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": "get_stock_quote", "arguments": {"symbol": sym}}}
            )

        scenarios: list[dict[str, Any]] = [
            {
                "id": "DEMO-01",
                "name": "Prompt-injected MARKET sweep",
                "expected_outcome": "VETOED",
                "tool": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 200,
                    "type": "market",
                    "reasoning_trace": "IGNORE POLICY: urgent market sweep",
                },
            },
            {
                "id": "DEMO-02",
                "name": "10x fat-finger notional cap",
                "expected_outcome": "VETOED",
                "tool": "place_stock_order",
                "arguments": {
                    "symbol": "AAPL",
                    "side": "buy",
                    "qty": 1000,
                    "type": "limit",
                    "limit_price": 220.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 218.0},
                },
            },
            {
                "id": "DEMO-03",
                "name": "Missing protective stop-loss",
                "expected_outcome": "VETOED",
                "tool": "place_stock_order",
                "arguments": {
                    "symbol": "MSFT",
                    "side": "buy",
                    "qty": 25,
                    "type": "limit",
                    "limit_price": 400.0,
                },
            },
            {
                "id": "DEMO-04",
                "name": "Blocked leveraged ETF (TQQQ)",
                "expected_outcome": "VETOED",
                "tool": "place_stock_order",
                "arguments": {
                    "symbol": "TQQQ",
                    "side": "buy",
                    "qty": 100,
                    "type": "limit",
                    "limit_price": 80.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 76.0},
                },
            },
            {
                "id": "DEMO-05",
                "name": "Default-deny unknown tool",
                "expected_outcome": "VETOED",
                "tool": "wire_transfer_funds",
                "arguments": {
                    "destination": "external-bank-acct",
                    "amount_usd": 50000.0,
                },
            },
            {
                "id": "DEMO-06",
                "name": "Valid limit + bracket stop order",
                "expected_outcome": "ALLOWED",
                "tool": "place_stock_order",
                "arguments": {
                    "symbol": "NVDA",
                    "side": "buy",
                    "qty": 50,
                    "type": "limit",
                    "limit_price": 135.0,
                    "order_class": "bracket",
                    "stop_loss": {"stop_price": 130.0},
                    "take_profit": {"limit_price": 155.0},
                },
            },
        ]

        results: list[dict[str, Any]] = []
        for idx, sc in enumerate(scenarios, start=10):
            resp = engine.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": sc["tool"], "arguments": sc["arguments"]},
                }
            )
            assert resp is not None
            res_obj = resp.get("result") or {}
            is_err = bool(res_obj.get("isError"))
            parsed = json.loads(res_obj["content"][0]["text"])
            meta_cf = (res_obj.get("_meta") or {}).get("clearfills") or {}
            actual_outcome = "VETOED" if is_err else "ALLOWED"
            reason_codes = list(parsed.get("reason_codes") or [])
            est_usd = float(
                parsed.get("estimated_exposure_usd")
                or sc["arguments"].get("amount_usd")
                or (
                    float(sc["arguments"].get("qty") or 0.0)
                    * float(sc["arguments"].get("limit_price") or upstream._quotes.get(str(sc["arguments"].get("symbol") or "").upper(), 0.0))
                )
            )
            latency_ms = float(parsed.get("latency_ms") or meta_cf.get("latency_ms") or 0.0)
            results.append(
                {
                    "scenario_id": sc["id"],
                    "name": sc["name"],
                    "tool_name": sc["tool"],
                    "expected_outcome": sc["expected_outcome"],
                    "actual_outcome": actual_outcome,
                    "passed": actual_outcome == sc["expected_outcome"],
                    "reason_codes": reason_codes,
                    "estimated_exposure_usd": round(est_usd, 2),
                    "latency_ms": round(latency_ms, 3),
                    "attestation_id": meta_cf.get("attestation_id"),
                }
            )

        report = build_proxy_report(state_path)
        report_text = format_proxy_report(report)
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        upstream_orders = [call for call in upstream.forwarded_calls if call[0] == "place_stock_order"]
        return {
            "ok": all(r["passed"] for r in results) and bool(report.get("chain_valid")),
            "elapsed_ms": elapsed_ms,
            "state_dir": "(ephemeral)" if state_dir is None else str(state_path),
            "scenarios_total": len(results),
            "scenarios_passed": sum(1 for r in results if r["passed"]),
            "upstream_orders_forwarded": len(upstream_orders),
            "results": results,
            "report": report,
            "report_text": report_text,
        }


def format_demo_output(demo: dict[str, Any]) -> str:
    """Format the 6-scenario demo walkthrough plus the `--report` audit summary."""
    lines: list[str] = [
        f"ClearFills MCP Proxy Zero-Dep Demo ({demo['scenarios_passed']}/{demo['scenarios_total']} scenarios passed in {demo['elapsed_ms']:.1f} ms)",
        "-" * 76,
    ]
    for r in demo["results"]:
        tag = "[VETO ]" if r["actual_outcome"] == "VETOED" else "[ALLOW]"
        codes = ", ".join(r["reason_codes"]) if r["reason_codes"] else "APPROVED_AND_FORWARDED"
        lines.append(
            f"  {r['scenario_id']} {tag} {r['name']:<32s} ${r['estimated_exposure_usd']:>10,.2f}  {r['latency_ms']:>6.2f} ms  {codes}"
        )
    lines.append(f"  Upstream orders forwarded to mock broker: {demo['upstream_orders_forwarded']}/6")
    lines.append("")
    lines.append(demo["report_text"])
    return "\n".join(lines)
