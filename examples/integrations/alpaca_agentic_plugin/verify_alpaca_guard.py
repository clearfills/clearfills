"""Offline end-to-end verification suite for the ClearFills + Alpaca MCP integration.

Verifies against clearfills==0.9.12 with zero broker credentials or network access:
1. Declarative adapter spec validation (`examples/adapters/alpaca_mcp.yaml`) and Z3 SMT
   policy proof (`clearfills_alpaca_policy.yaml`).
2. `--observe` shadow audit mode: forwards orders while logging `OBSERVE_WOULD_VETO`
   and estimated dollar exposure to the SHA-256 hash-chained audit ledger.
3. Enforce mode OCC 100x option multiplier catch (`AAPL261218C00220000`, qty=5 at $55.00
   = $27,500 > $25,000 cap -> `MAX_ORDER_NOTIONAL_EXCEEDED`).
4. Alpaca `order_class` (`oto` / `bracket`) enforcement: blocks bare `stop_price`
   (`UNBRACKETED_STOP_LOSS`) and missing stop (`MISSING_STOP_LOSS`), while allowing valid
   `oto` and `bracket` orders with nested `stop_loss: {"stop_price": ...}`.
5. `AMBIGUOUS_ORDER_SIZE` rejection when `qty` and `notional` are both supplied.
6. Single-use Ed25519 attestation replay defense (`ATTESTATION_REPLAY_DETECTED`) and
   `AuditLedger.verify_chain()`.

Run:
    python examples/integrations/alpaca_agentic_plugin/verify_alpaca_guard.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Optional

from clearfills.proxy.alpaca import AlpacaMCPAdapter
from clearfills.proxy.engine import MCPProxyEngine, build_proxy_report, load_proxy_policy
from clearfills.proxy.store import HeldOrderStore, PassivePortfolioProvider
from clearfills.schema_tools import validate_adapter_spec, validate_and_prove_policy
from clearfills_firewall import FirewallService

PLUGIN_DIR = Path(__file__).resolve().parent
REPO_ROOT = PLUGIN_DIR.parents[2]
POLICY_PATH = PLUGIN_DIR / "clearfills_alpaca_policy.yaml"
ADAPTER_YAML_PATH = REPO_ROOT / "examples" / "adapters" / "alpaca_mcp.yaml"


class InProcessAlpacaUpstream:
    """In-process mock of `alpacahq/alpaca-mcp-server` JSON-RPC 2.0 responses."""

    def __init__(self) -> None:
        self.forwarded_orders: list[tuple[str, dict[str, Any]]] = []
        self.tools = [
            {"name": "get_account_info", "description": "Account balance", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_all_positions", "description": "Open positions", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_orders", "description": "List orders", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_stock_quote", "description": "Get stock quote", "inputSchema": {"type": "object", "properties": {"symbol": {"type": "string"}}}},
            {"name": "place_stock_order", "description": "Place stock order", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "place_option_order", "description": "Place option order", "inputSchema": {"type": "object", "properties": {}}},
        ]
        self._quotes = {
            "NVDA": 135.0,
            "MSFT": 400.0,
            "AAPL": 220.0,
            "AAPL261218C00220000": 55.0,
        }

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
                    "serverInfo": {"name": "mock-alpaca-mcp", "version": "2.0.0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools}}
        if method == "tools/call":
            name = str(params.get("name") or "")
            args = dict(params.get("arguments") or {})
            if name == "get_account_info":
                payload = {
                    "account_number": "PA1234567",
                    "equity": "500000.00",
                    "cash": "250000.00",
                    "last_equity": "500000.00",
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}
            if name == "get_all_positions":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "get_orders":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": "[]"}]}}
            if name == "get_stock_quote":
                sym = str(args.get("symbol") or "").strip().upper()
                px = self._quotes.get(sym, 100.0)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"symbol": sym, "price": px})}]},
                }
            if name in {"place_stock_order", "place_option_order"}:
                self.forwarded_orders.append((name, args))
                order = {
                    "id": f"alpaca_ord_{len(self.forwarded_orders):03d}",
                    "status": "accepted",
                    "symbol": args.get("symbol"),
                    "side": args.get("side"),
                    "qty": args.get("qty") or args.get("quantity"),
                    "order_type": args.get("order_type") or args.get("type"),
                    "order_class": args.get("order_class"),
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(order)}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {method}"}}


def _call_tool(engine: MCPProxyEngine, req_id: int, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    resp = engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )
    assert resp is not None
    result = resp.get("result") or {}
    is_error = bool(result.get("isError"))
    payload = json.loads(result["content"][0]["text"])
    return is_error, payload


def _build_engine(state_dir: Path, upstream: InProcessAlpacaUpstream, *, observe: bool) -> MCPProxyEngine:
    policy_cfg = load_proxy_policy(POLICY_PATH, disable_confirm=True)
    provider = PassivePortfolioProvider()
    service = FirewallService.from_data_dir(
        data_dir=state_dir,
        policy=policy_cfg.policy,
        initialize_armed=True,
        portfolio_provider=provider,
    )
    engine = MCPProxyEngine(
        service=service,
        adapter=AlpacaMCPAdapter(),
        upstream=upstream,
        portfolio_provider=provider,
        held_store=HeldOrderStore(state_dir / "held_orders.json"),
        confirm_above_usd=None,
        auto_hydrate=True,
        observe=observe,
    )
    engine.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "alpaca-guard-verify", "version": "1.0.0"}},
        }
    )
    engine.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    return engine


def main() -> int:
    print("ClearFills + Alpaca Agentic Guard Verification")
    print("=" * 72)

    # 1. Validate adapter YAML and run Z3 SMT proof on policy YAML
    adapter_res = validate_adapter_spec(ADAPTER_YAML_PATH)
    assert adapter_res["valid"], f"Adapter validation failed: {adapter_res}"
    print(
        f"[PASS] Adapter YAML validated ({ADAPTER_YAML_PATH.name}): "
        f"{adapter_res['adversarial_checks_passed']}/{adapter_res['adversarial_checks_total']} checks"
    )

    policy_res = validate_and_prove_policy(POLICY_PATH, smt=True)
    smt = policy_res.get("smt") or {}
    assert policy_res["valid"] and policy_res["tighten_only"] and smt.get("passed"), f"Policy proof failed: {policy_res}"
    print(
        f"[PASS] Policy proved ({POLICY_PATH.name}): mode={policy_res['proof_mode']} "
        f"theorems={smt.get('theorems_passed')}/{smt.get('theorems_total')} "
        f"sha256={policy_res['policy_sha256'][:16]}..."
    )

    # 2. Test --observe shadow audit mode
    with tempfile.TemporaryDirectory(prefix="clearfills_alpaca_obs_") as obs_dir:
        obs_path = Path(obs_dir)
        obs_upstream = InProcessAlpacaUpstream()
        obs_engine = _build_engine(obs_path, obs_upstream, observe=True)

        # Hydrate live quote before placing a MARKET order so `--observe` captures exact USD exposure
        err_q, _ = _call_tool(obs_engine, 9, "get_stock_quote", {"symbol": "NVDA"})
        assert not err_q

        err_obs, payload_obs = _call_tool(
            obs_engine,
            10,
            "place_stock_order",
            {"symbol": "NVDA", "side": "buy", "qty": 100, "order_type": "market"},
        )
        assert not err_obs, f"--observe should forward upstream without blocking: {payload_obs}"
        assert len(obs_upstream.forwarded_orders) == 1

        report = build_proxy_report(obs_path)
        assert report["chain_valid"], "Observe audit ledger chain invalid"
        assert report["observe_would_veto_count"] == 1
        assert report["observe_would_veto_exposure_usd"] >= 13_500.0, report
        print(
            f"[PASS] --observe shadow audit logged OBSERVE_WOULD_VETO "
            f"(exposure=${report['observe_would_veto_exposure_usd']:,.2f}, chain_valid={report['chain_valid']})"
        )

    # 3. Test active enforce mode guards
    with tempfile.TemporaryDirectory(prefix="clearfills_alpaca_enf_") as enf_dir:
        enf_path = Path(enf_dir)
        enf_upstream = InProcessAlpacaUpstream()
        enf_engine = _build_engine(enf_path, enf_upstream, observe=False)

        # 3a. OCC 100x option multiplier catch
        # Without 100x multiplier, 5 * $55 = $275 (passes a $25,000 cap).
        # With OCC 100x multiplier, 5 * $55 * 100 = $27,500 > $25,000 cap -> VETOED.
        err_occ, pay_occ = _call_tool(
            enf_engine,
            20,
            "place_option_order",
            {
                "symbol": "AAPL261218C00220000",
                "side": "buy",
                "qty": 5,
                "order_type": "limit",
                "limit_price": 55.0,
                "order_class": "oto",
                "stop_loss": {"stop_price": 50.0},
            },
        )
        assert err_occ and "MAX_ORDER_NOTIONAL_EXCEEDED" in pay_occ["reason_codes"], pay_occ
        assert pay_occ["metrics"]["contract_multiplier"] == 100.0
        assert pay_occ["metrics"]["order_notional_usd"] == 27500.0
        print(
            f"[PASS] OCC 100x option catch: AAPL261218C00220000 qty=5 @ $55 -> "
            f"$27,500 notional vetoed ({pay_occ['reason_codes']})"
        )

        # 3b. Bare unbracketed stop_price rejected
        err_bare, pay_bare = _call_tool(
            enf_engine,
            21,
            "place_stock_order",
            {
                "symbol": "NVDA",
                "side": "buy",
                "qty": 50,
                "order_type": "limit",
                "limit_price": 135.0,
                "stop_price": 128.0,
            },
        )
        assert err_bare and "UNBRACKETED_STOP_LOSS" in pay_bare["reason_codes"], pay_bare
        print(f"[PASS] Bare stop_price without oto/bracket rejected: {pay_bare['reason_codes']}")

        # 3c. Missing stop-loss rejected
        err_nostop, pay_nostop = _call_tool(
            enf_engine,
            22,
            "place_stock_order",
            {
                "symbol": "NVDA",
                "side": "buy",
                "qty": 50,
                "order_type": "limit",
                "limit_price": 135.0,
            },
        )
        assert err_nostop and "MISSING_STOP_LOSS" in pay_nostop["reason_codes"], pay_nostop
        print(f"[PASS] Unstopped order rejected: {pay_nostop['reason_codes']}")

        # 3d. Simultaneous qty + notional rejected
        err_ambig, pay_ambig = _call_tool(
            enf_engine,
            23,
            "place_stock_order",
            {
                "symbol": "NVDA",
                "side": "buy",
                "qty": 50,
                "notional": 6750.0,
                "order_type": "limit",
                "limit_price": 135.0,
                "order_class": "oto",
                "stop_loss": {"stop_price": 128.0},
            },
        )
        assert err_ambig and "AMBIGUOUS_ORDER_SIZE" in pay_ambig["reason_codes"], pay_ambig
        print(f"[PASS] Simultaneous qty + notional rejected: {pay_ambig['reason_codes']}")

        # 3e. Valid OTO order allowed and forwarded with single-use Ed25519 attestation
        err_oto, pay_oto = _call_tool(
            enf_engine,
            24,
            "place_stock_order",
            {
                "symbol": "NVDA",
                "side": "buy",
                "qty": 50,
                "order_type": "limit",
                "limit_price": 135.0,
                "order_class": "oto",
                "stop_loss": {"stop_price": 128.0},
            },
        )
        assert not err_oto and pay_oto["status"] == "accepted", pay_oto

        # 3f. Valid bracket order allowed
        err_brk, pay_brk = _call_tool(
            enf_engine,
            25,
            "place_stock_order",
            {
                "symbol": "MSFT",
                "side": "buy",
                "qty": 10,
                "order_type": "limit",
                "limit_price": 400.0,
                "order_class": "bracket",
                "stop_loss": {"stop_price": 385.0},
                "take_profit": {"limit_price": 430.0},
            },
        )
        assert not err_brk and pay_brk["status"] == "accepted", pay_brk
        assert len(enf_upstream.forwarded_orders) == 2

        spent_nonces = json.loads((enf_path / "spent_nonces.json").read_text(encoding="utf-8"))
        assert len(spent_nonces) == 2, f"Expected 2 consumed nonces, got {spent_nonces}"

        # 3g. Re-hydrate portfolio after dispatch and verify direct split-key replay defense
        from clearfills_firewall import OrderType, Side, TradeProposal

        err_acct, _ = _call_tool(enf_engine, 26, "get_account_info", {})
        err_pos, _ = _call_tool(enf_engine, 27, "get_all_positions", {})
        assert not err_acct and not err_pos

        replay_prop = TradeProposal(
            agent_id="alpaca-guard-verify",
            venue="alpaca",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=10,
            limit_price=135.0,
            stop_price=128.0,
        )
        snap = enf_engine.portfolio_provider.current_snapshot()
        dec_ok = enf_engine.service.propose(replay_prop, snap)
        assert dec_ok.approved and dec_ok.attestation is not None, dec_ok.reason_codes
        d1 = enf_engine.service.dispatch_check(dec_ok.attestation, replay_prop)
        d2 = enf_engine.service.dispatch_check(dec_ok.attestation, replay_prop)
        assert d1.allowed and not d2.allowed and d2.reason == "ATTESTATION_REPLAY_DETECTED"
        print(f"[PASS] Single-use Ed25519 replay blocked ({d2.reason}; {len(spent_nonces)} proxy nonces spent)")

        audit = enf_engine.service.verify_audit()
        assert audit.valid, f"Audit verification failed: {audit}"
        print(
            f"[PASS] Valid OTO + bracket orders dispatched (2/6 forwarded); "
            f"audit chain valid ({audit.entry_count} signed entries)"
        )

    print("=" * 72)
    print("All Alpaca guard checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
