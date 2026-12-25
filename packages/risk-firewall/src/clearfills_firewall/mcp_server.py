"""Clean JSON-RPC 2.0 / stdio MCP server for ClearFills (Local Firewall + Remote Cloud Trading OS).

Local mode (default, zero network calls):
- `propose_trade`
- `get_kill_switch_status`
- `verify_audit_chain`
- `get_clearfills_schemas`
- `validate_and_prove_policy`
- `validate_adapter_spec`

Cloud Trading OS mode (when `--cloud` is passed and `CLEARFILLS_API_KEY=cf_sk_...` is set):
- All 3 firewall tools routed to `https://clearfills-api.fly.dev/api/v1/cloud/*`
- `manage_watchlist` (list / upsert / delete per-tenant tickers)
- `save_research_note` & `list_research_notes`
- `log_trade_journal` & `list_trade_journal`
- `run_backtest` (deterministic cost-adjusted CAGR / Sharpe / Deflated Sharpe Ratio receipt)
- `get_net_worth`, `sync_account_snapshot`, `submit_for_approval`, `list_approvals`
- `list_mandates`, `create_mandate`, `evaluate_mandates`, `get_track_record`
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional, TextIO

from pydantic import ValidationError

from .models import PortfolioSnapshot, TradeProposal
from .providers import SimulatedPaperPortfolioProvider
from .server import FirewallService

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "propose_trade",
        "description": (
            "Submit a pre-trade proposal and current portfolio snapshot to the ClearFills "
            "deterministic risk firewall. Accepts either nested {'proposal': {...}, 'portfolio': {...}} "
            "or flat trade proposal fields (symbol, side, quantity, order_type, limit_price, stop_price, ...). "
            "Returns APPROVED with a single-use Ed25519 attestation or VETOED with exact policy reason codes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "proposal": {
                    "type": "object",
                    "description": "TradeProposal object (agent_id, venue, symbol, side, order_type, quantity, limit_price, stop_price, target_price, confidence, reasoning_trace, source_citations, strategy_id).",
                },
                "portfolio": {
                    "type": "object",
                    "description": "PortfolioSnapshot object (account_id, nav_usd, cash_usd, daily_pnl_usd, session_entries, open_positions). Ignored when server has a trusted PortfolioProvider configured.",
                },
                "agent_id": {"type": "string"},
                "venue": {"type": "string"},
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "order_type": {"type": "string", "enum": ["LIMIT", "MARKET", "STOP", "STOP_LIMIT"]},
                "quantity": {"type": "number"},
                "limit_price": {"type": "number"},
                "stop_price": {"type": "number"},
                "target_price": {"type": "number"},
                "confidence": {"type": "number"},
                "reasoning_trace": {"type": "string"},
            },
            "additionalProperties": True,
        },
    },
    {
        "name": "get_kill_switch_status",
        "description": (
            "Return the current fail-closed kill-switch state. Missing or corrupt state "
            "always reports tripped=true."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_audit_chain",
        "description": (
            "Verify the tamper-evident SHA-256 hash chain across all entries in the "
            "ClearFills append-only audit ledger."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "get_clearfills_schemas",
        "description": (
            "Return strict JSON Schemas (extra='forbid') for ClearFills RiskPolicy ('policy'), "
            "BrokerAdapterSpec ('adapter'), ClearFillsRule AST ('rule'), or 'all'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "enum": ["all", "policy", "adapter", "rule"],
                    "default": "all",
                },
                "schema_name": {
                    "type": "string",
                    "enum": ["all", "policy", "adapter", "rule"],
                    "description": "Alias for 'target'.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_and_prove_policy",
        "description": (
            "Strictly validate a RiskPolicy YAML or JSON object, compute a monotone tighten-only "
            "diff against an optional baseline policy (or RiskPolicy defaults), and run the "
            "deterministic policy prover (market orders, fat-finger notional, missing stops, "
            "blocked symbols, shorting, composable rules, and optional Z3 SMT formal proof)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy": {
                    "description": "RiskPolicy YAML string or JSON object.",
                },
                "baseline_policy": {
                    "description": "Optional baseline RiskPolicy YAML string or JSON object for tighten-only diff.",
                },
                "baseline": {
                    "description": "Optional alias for 'baseline_policy'.",
                },
                "smt": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true and z3-solver is installed, run Z3 SMT formal proofs over declarative policy bounds and clearfills.rule/v1 ASTs.",
                },
            },
            "required": ["policy"],
            "additionalProperties": True,
        },
    },
    {
        "name": "validate_adapter_spec",
        "description": (
            "Strictly validate a BrokerAdapterSpec YAML or JSON object and execute deterministic "
            "dry-run adversarial checks (market order smuggling, dual qty+notional smuggling, "
            "unknown tool default-deny, missing stop-loss / bounded prediction-market collateral)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "adapter": {
                    "description": "BrokerAdapterSpec YAML string or JSON object.",
                },
                "adapter_yaml": {
                    "description": "Alias for 'adapter'.",
                },
                "sample_tool_calls": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional sample upstream MCP tool calls to dry-run.",
                },
            },
            "additionalProperties": True,
        },
    },
]

CLOUD_TOOL_DEFINITIONS: list[dict[str, Any]] = TOOL_DEFINITIONS + [
    {
        "name": "manage_watchlist",
        "description": "List, upsert, or delete tickers in your private ClearFills tenant watchlist.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "upsert", "delete"]},
                "symbol": {"type": "string"},
                "thesis": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "status": {"type": "string", "enum": ["watching", "candidate", "active", "archived"]},
            },
            "required": ["action"],
        },
    },
    {
        "name": "save_research_note",
        "description": "Store a structured research note with SEC/URL citations in your private ClearFills workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "symbols": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "string"},
                "citations": {"type": "array", "items": {"type": "string"}},
                "verdict": {"type": "string", "enum": ["OPEN", "VERIFIED", "FALSIFIED", "PENDING"]},
                "agent_id": {"type": "string"},
            },
            "required": ["title", "body"],
        },
    },
    {
        "name": "list_research_notes",
        "description": "List recent research notes from your private ClearFills workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 200}},
        },
    },
    {
        "name": "log_trade_journal",
        "description": "Append a trade entry, exit, P&L, attestation ID, and lessons to your private ClearFills journal.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "quantity": {"type": "number"},
                "entry_price": {"type": "number"},
                "exit_price": {"type": "number"},
                "stop_price": {"type": "number"},
                "realized_pnl_usd": {"type": "number"},
                "attestation_id": {"type": "string"},
                "execution_mode": {"type": "string", "enum": ["paper", "live", "shadow"]},
                "rationale": {"type": "string"},
                "lessons": {"type": "string"},
                "agent_id": {"type": "string"},
            },
            "required": ["symbol", "side", "quantity", "entry_price"],
        },
    },
    {
        "name": "list_trade_journal",
        "description": "List recent entries from your private ClearFills trade journal.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 500}},
        },
    },
    {
        "name": "run_backtest",
        "description": "Run a deterministic cost-adjusted backtest and Bailey-Lopez de Prado Deflated Sharpe Ratio (DSR) receipt in ClearFills Cloud.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "strategy_name": {"type": "string"},
                "symbol": {"type": "string"},
                "daily_returns": {"type": "array", "items": {"type": "number"}},
                "benchmark_returns": {"type": "array", "items": {"type": "number"}},
                "cost_bps_per_day": {"type": "number"},
                "n_trials": {"type": "integer", "minimum": 1},
            },
            "required": ["strategy_name", "daily_returns"],
        },
    },
    {
        "name": "get_net_worth",
        "description": "Return unified multi-entity (personal, corporate, holdco) and multi-institution net worth across all synced accounts (IBKR, RBC, RBC Bank US, Questrade, Wealthsimple, MetaMask, TD, Scotia, CIBC, etc.) in USD and CAD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string", "enum": ["all", "personal", "corporate", "holdco", "joint", "trust"], "default": "all"},
                "usd_to_cad": {
                    "type": "number",
                    "description": "Optional USD/CAD FX override. Omit to use live Bank of Canada FXUSDCAD rate.",
                },
            },
        },
    },
    {
        "name": "sync_account_snapshot",
        "description": "Upsert a sanitized account balance & holdings snapshot from IBKR, SnapTrade, EVM RPC, or a local OpenAdapt sync agent into your ClearFills Cloud net-worth ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "account_key": {"type": "string"},
                "institution": {"type": "string"},
                "account_name": {"type": "string"},
                "entity": {"type": "string", "enum": ["personal", "corporate", "holdco", "joint", "trust"]},
                "entity_name": {"type": "string"},
                "account_type": {"type": "string"},
                "currency": {"type": "string", "default": "USD"},
                "cash_balance": {"type": "number"},
                "investments_value": {"type": "number"},
                "liabilities_value": {"type": "number"},
                "sync_source": {"type": "string"},
                "capability": {"type": "string", "enum": ["read_only", "trade_attested", "transfer_attested"]},
                "account_masked": {"type": "string"},
                "holdings": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["account_key", "institution", "account_name"],
        },
    },
    {
        "name": "submit_for_approval",
        "description": "Submit a trade proposal to the ClearFills Cloud human-in-the-loop approval queue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "side": {"type": "string", "enum": ["BUY", "SELL"]},
                "quantity": {"type": "number"},
                "order_type": {"type": "string", "default": "LIMIT"},
                "limit_price": {"type": "number"},
                "stop_price": {"type": "number"},
                "target_price": {"type": "number"},
                "notional_usd": {"type": "number"},
                "attestation_id": {"type": "string"},
                "proposal_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "venue": {"type": "string"},
                "sleeve": {"type": "string"},
                "reasoning_trace": {"type": "string"},
                "order_summary": {"type": "object"},
            },
            "required": ["symbol", "side", "quantity"],
        },
    },
    {
        "name": "list_approvals",
        "description": "List trade approval requests from your ClearFills Cloud approval queue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["pending", "approved", "rejected", "executed", "expired"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "list_mandates",
        "description": "List active portfolio allocation mandates and risk rules configured in ClearFills Cloud.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "create_mandate",
        "description": "Create a standing portfolio allocation or cash-sweep mandate in ClearFills Cloud.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Mandate name."},
                "entity": {"type": "string", "enum": ["all", "personal", "corporate", "holdco", "joint", "trust"]},
                "mandate_type": {"type": "string", "description": "Mandate type (e.g. cash_sweep, rebalance, allocation, risk_limit)."},
                "target_symbol": {"type": "string"},
                "min_cash_usd": {"type": "number"},
                "target_pct": {"type": "number"},
                "rules": {"type": "object"},
                "enabled": {"type": "boolean", "default": True},
            },
            "required": ["name"],
            "additionalProperties": True,
        },
    },
    {
        "name": "evaluate_mandates",
        "description": "Evaluate a portfolio snapshot or trade proposal against your ClearFills Cloud mandates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "portfolio": {"type": "object"},
                "proposal": {"type": "object"},
                "entity": {"type": "string", "enum": ["all", "personal", "corporate", "holdco", "joint", "trust"]},
                "queue_approvals": {"type": "boolean", "default": False, "description": "Queue recommended trade proposals for human approval."},
            },
        },
    },
    {
        "name": "get_track_record",
        "description": "Retrieve the cryptographically attested trading track record and performance metrics from ClearFills Cloud.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "strategy_id": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
        },
    },
]


class CloudMCPClient:
    """Thin stdlib HTTP client forwarding MCP tool calls to ClearFills Managed Cloud."""

    def __init__(
        self,
        api_key: str,
        api_base: str = "https://clearfills-api.fly.dev",
        transport: Optional[Callable[[str, str, Optional[dict[str, Any]]], Any]] = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.api_base = api_base.rstrip("/")
        self._transport = transport
        # Set from the MCP client's `initialize` (e.g. claude-code/2.1.305) and sent with every call,
        # so ClearFills' audit log can show which client submitted an order.
        self.client_info: Optional[dict[str, str]] = None

    def request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        *,
        params: Optional[dict[str, Any]] = None,
    ) -> Any:
        if params:
            sep = "&" if "?" in path else "?"
            path = f"{path}{sep}{urllib.parse.urlencode(params)}"
        if self._transport is not None:
            return self._transport(method, path, body)
        url = f"{self.api_base}{path}"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        client = client_header_value(self.client_info)
        if client:
            headers["X-ClearFills-Client"] = client
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def client_info_from_initialize(params: Any) -> Optional[dict[str, str]]:
    """`clientInfo` from an MCP initialize request, reduced to printable name/version."""
    info = params.get("clientInfo") if isinstance(params, dict) else None
    if not isinstance(info, dict):
        return None

    def clean(value: Any, limit: int) -> str:
        return "".join(ch for ch in str(value or "") if 32 <= ord(ch) < 127 and ch != "/").strip()[:limit]

    name = clean(info.get("name"), 64)
    if not name:
        return None
    out = {"name": name}
    version = clean(info.get("version"), 32)
    if version:
        out["version"] = version
    return out


def client_header_value(client_info: Optional[dict[str, str]]) -> str:
    """`name/version` for the X-ClearFills-Client header (empty when unknown)."""
    if not client_info or not client_info.get("name"):
        return ""
    version = client_info.get("version")
    return f"{client_info['name']}/{version}" if version else client_info["name"]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2, default=str),
            }
        ],
        "isError": is_error,
    }


def _extract_propose_trade_payload(arguments: dict[str, Any]) -> tuple[Any, Any]:
    """Extract `(raw_proposal, raw_portfolio)` supporting both nested `{'proposal': ...}` and flat arguments."""
    if not isinstance(arguments, dict):
        return None, None
    raw_portfolio = arguments.get("portfolio")
    if "proposal" in arguments and arguments["proposal"] is not None:
        return arguments["proposal"], raw_portfolio
    flat = {k: v for k, v in arguments.items() if k not in {"proposal", "portfolio"}}
    if not flat:
        return None, raw_portfolio
    if not str(flat.get("agent_id") or "").strip():
        flat["agent_id"] = "mcp-agent"
    if not str(flat.get("venue") or "").strip():
        flat["venue"] = "ibkr"
    return flat, raw_portfolio


def _handle_schema_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
) -> Optional[dict[str, Any]]:
    """Handle deterministic JSON Schema, policy prover, and adapter verification tools."""
    if tool_name not in {"get_clearfills_schemas", "validate_and_prove_policy", "validate_adapter_spec"}:
        return None
    try:
        from clearfills.schema_tools import (
            get_clearfills_schemas,
            validate_adapter_spec,
            validate_and_prove_policy,
        )
    except ImportError as exc:
        return _tool_result(
            {"error": "SCHEMA_TOOLS_UNAVAILABLE", "detail": f"clearfills.schema_tools not installed: {exc}"},
            is_error=True,
        )

    if tool_name == "get_clearfills_schemas":
        raw_target = arguments.get("target")
        if raw_target is None or (isinstance(raw_target, str) and not raw_target.strip()):
            raw_target = arguments.get("schema_name")
        target = str(raw_target or "all")
        try:
            return _tool_result(get_clearfills_schemas(target=target))
        except ValueError as exc:
            return _tool_result({"error": "INVALID_TARGET", "detail": str(exc)}, is_error=True)

    if tool_name == "validate_and_prove_policy":
        raw_policy = (
            arguments["policy"]
            if arguments.get("policy") is not None
            else (
                arguments.get("policy_yaml_or_dict")
                if arguments.get("policy_yaml_or_dict") is not None
                else arguments.get("policy_yaml")
            )
        )
        if raw_policy is None:
            return _tool_result({"error": "VALIDATION_ERROR", "detail": "Missing required argument 'policy'."}, is_error=True)
        baseline = (
            arguments["baseline_policy"]
            if arguments.get("baseline_policy") is not None
            else arguments.get("baseline")
        )
        use_smt = bool(arguments.get("smt", False))
        return _tool_result(validate_and_prove_policy(raw_policy, baseline_policy=baseline, smt=use_smt))

    raw_adapter = (
        arguments["adapter"]
        if arguments.get("adapter") is not None
        else (
            arguments.get("adapter_yaml")
            if arguments.get("adapter_yaml") is not None
            else arguments.get("adapter_yaml_or_dict")
        )
    )
    if raw_adapter is None:
        return _tool_result({"error": "VALIDATION_ERROR", "detail": "Missing required argument 'adapter'."}, is_error=True)
    sample_calls = arguments.get("sample_tool_calls")
    if sample_calls is not None and not isinstance(sample_calls, list):
        return _tool_result({"error": "VALIDATION_ERROR", "detail": "'sample_tool_calls' must be a list."}, is_error=True)
    return _tool_result(validate_adapter_spec(raw_adapter, sample_tool_calls=sample_calls))


def _handle_cloud_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    cloud: CloudMCPClient,
) -> dict[str, Any]:
    schema_resp = _handle_schema_tool_call(tool_name, arguments)
    if schema_resp is not None:
        return schema_resp
    try:
        if tool_name == "propose_trade":
            raw_proposal, raw_portfolio = _extract_propose_trade_payload(arguments)
            body: dict[str, Any] = {"proposal": raw_proposal}
            if raw_portfolio is not None:
                body["portfolio"] = raw_portfolio
            res = cloud.request(
                "POST",
                "/api/v1/cloud/propose",
                body,
            )
            return _tool_result(res)
        if tool_name == "get_kill_switch_status":
            return _tool_result(cloud.request("GET", "/api/v1/cloud/me"))
        if tool_name == "verify_audit_chain":
            return _tool_result(cloud.request("GET", "/api/v1/cloud/audit"))
        if tool_name == "manage_watchlist":
            action = arguments.get("action")
            if action == "list":
                return _tool_result(cloud.request("GET", "/api/v1/cloud/watchlists"))
            if action == "upsert":
                body = {k: v for k, v in arguments.items() if k != "action"}
                return _tool_result(cloud.request("POST", "/api/v1/cloud/watchlists", body))
            if action == "delete":
                sym = str(arguments.get("symbol", "")).strip().upper()
                return _tool_result(cloud.request("DELETE", f"/api/v1/cloud/watchlists/{sym}"))
            return _tool_result({"error": f"Unknown watchlist action: {action}"}, is_error=True)
        if tool_name == "save_research_note":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/notes", arguments))
        if tool_name == "list_research_notes":
            limit = int(arguments.get("limit", 50))
            return _tool_result(cloud.request("GET", f"/api/v1/cloud/notes?limit={limit}"))
        if tool_name == "log_trade_journal":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/journal", arguments))
        if tool_name == "list_trade_journal":
            limit = int(arguments.get("limit", 100))
            return _tool_result(cloud.request("GET", f"/api/v1/cloud/journal?limit={limit}"))
        if tool_name == "run_backtest":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/backtests", arguments))
        if tool_name == "get_net_worth":
            ent = str(arguments.get("entity", "all")).strip().lower()
            query = f"/api/v1/cloud/net-worth?entity={ent}"
            if arguments.get("usd_to_cad") is not None:
                fx = float(arguments["usd_to_cad"])
                query += f"&usd_to_cad={fx}"
            return _tool_result(cloud.request("GET", query))
        if tool_name == "sync_account_snapshot":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/accounts/sync", arguments))
        if tool_name == "submit_for_approval":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/approvals", arguments))
        if tool_name == "list_approvals":
            params_list: list[str] = []
            if arguments.get("status"):
                params_list.append(f"status={urllib.parse.quote(str(arguments['status']).strip().lower())}")
            if arguments.get("limit") is not None:
                params_list.append(f"limit={int(arguments['limit'])}")
            path = "/api/v1/cloud/approvals" + (f"?{'&'.join(params_list)}" if params_list else "")
            return _tool_result(cloud.request("GET", path))
        if tool_name == "list_mandates":
            return _tool_result(cloud.request("GET", "/api/v1/cloud/mandates"))
        if tool_name == "create_mandate":
            return _tool_result(cloud.request("POST", "/api/v1/cloud/mandates", arguments))
        if tool_name == "evaluate_mandates":
            query_params: dict[str, str] = {}
            if arguments.get("entity") is not None:
                ent = str(arguments["entity"]).strip().lower()
                if ent:
                    query_params["entity"] = ent
            if arguments.get("queue_approvals") is not None:
                query_params["queue_approvals"] = "true" if bool(arguments["queue_approvals"]) else "false"
            body = {k: v for k, v in arguments.items() if k not in {"entity", "queue_approvals"}}
            return _tool_result(
                cloud.request(
                    "POST",
                    "/api/v1/cloud/mandates/evaluate",
                    body,
                    params=query_params or None,
                )
            )
        if tool_name == "get_track_record":
            params_list = []
            if arguments.get("agent_id"):
                params_list.append(f"agent_id={urllib.parse.quote(str(arguments['agent_id']).strip())}")
            if arguments.get("strategy_id"):
                params_list.append(f"strategy_id={urllib.parse.quote(str(arguments['strategy_id']).strip())}")
            if arguments.get("limit") is not None:
                params_list.append(f"limit={int(arguments['limit'])}")
            path = "/api/v1/cloud/track-record" + (f"?{'&'.join(params_list)}" if params_list else "")
            return _tool_result(cloud.request("GET", path))
        return _tool_result({"error": f"Unknown tool: {tool_name}"}, is_error=True)
    except Exception as exc:
        return _tool_result({"error": "CLOUD_API_ERROR", "detail": str(exc)}, is_error=True)


def handle_jsonrpc_request(
    request: dict[str, Any],
    service: Optional[FirewallService],
    *,
    cloud_client: Optional[CloudMCPClient] = None,
) -> Optional[dict[str, Any]]:
    """Process a single JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        if cloud_client is not None:
            cloud_client.client_info = client_info_from_initialize(params)
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": "clearfills-trading-os" if cloud_client else "clearfills-risk-firewall",
                    "version": "0.9.15",
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        tools = CLOUD_TOOL_DEFINITIONS if cloud_client is not None else TOOL_DEFINITIONS
        return _jsonrpc_result(req_id, {"tools": tools})

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}

        if cloud_client is not None:
            if not isinstance(tool_name, str):
                return _jsonrpc_error(req_id, -32602, "Missing tool name")
            return _jsonrpc_result(req_id, _handle_cloud_tool_call(tool_name, arguments, cloud_client))

        assert service is not None
        if tool_name == "propose_trade":
            try:
                raw_proposal, raw_portfolio = _extract_propose_trade_payload(arguments)
                proposal = TradeProposal.model_validate(raw_proposal)
                if service.portfolio_provider is not None:
                    # Authoritative server-side provider configured: ignore caller-supplied portfolio
                    portfolio = None
                else:
                    portfolio = PortfolioSnapshot.model_validate(raw_portfolio)
            except (ValidationError, TypeError) as exc:
                return _jsonrpc_result(
                    req_id,
                    _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True),
                )
            # Never trust caller-supplied created_at over the MCP trust boundary
            proposal = proposal.model_copy(update={"created_at": service.now()})
            decision = service.propose(proposal=proposal, portfolio=portfolio, force_server_clock=True)
            return _jsonrpc_result(req_id, _tool_result(decision.model_dump(mode="json")))

        if tool_name == "get_kill_switch_status":
            state = service.kill_switch.status()
            return _jsonrpc_result(req_id, _tool_result(state.model_dump(mode="json")))

        if tool_name == "verify_audit_chain":
            res = service.verify_audit()
            return _jsonrpc_result(req_id, _tool_result(res.model_dump(mode="json")))

        if isinstance(tool_name, str):
            schema_resp = _handle_schema_tool_call(tool_name, arguments)
            if schema_resp is not None:
                return _jsonrpc_result(req_id, schema_resp)

        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def run_stdio_server(
    service: Optional[FirewallService],
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    *,
    cloud_client: Optional[CloudMCPClient] = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    if (
        cloud_client is None
        and service is not None
        and service.portfolio_provider is None
        and os.environ.get("CLEARFILLS_ALLOW_CALLER_PORTFOLIO", "0").strip() != "1"
    ):
        service.portfolio_provider = SimulatedPaperPortfolioProvider(clock=service.now)

    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue

        if not isinstance(req, dict):
            resp = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue

        resp = handle_jsonrpc_request(req, service, cloud_client=cloud_client)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


def main() -> None:
    if "--cloud" in sys.argv[1:]:
        api_key = os.environ.get("CLEARFILLS_API_KEY", "").strip()
        if not api_key:
            sys.stderr.write("CLEARFILLS_API_KEY is required for --cloud mode.\n")
            sys.exit(2)
        api_url = os.environ.get("CLEARFILLS_API_URL", "https://clearfills-api.fly.dev")
        run_stdio_server(None, cloud_client=CloudMCPClient(api_key=api_key, api_base=api_url))
        return

    data_dir = os.environ.get("CLEARFILLS_DATA_DIR", "./.clearfills_data")
    policy_path = os.environ.get("CLEARFILLS_POLICY_YAML")
    init_armed = os.environ.get("CLEARFILLS_INIT_ARMED", "0") == "1"
    allow_caller_portfolio = os.environ.get("CLEARFILLS_ALLOW_CALLER_PORTFOLIO", "0").strip() == "1"
    portfolio_provider = None if allow_caller_portfolio else SimulatedPaperPortfolioProvider()
    service = FirewallService.from_data_dir(
        data_dir=data_dir,
        policy_path=policy_path,
        initialize_armed=init_armed,
        portfolio_provider=portfolio_provider,
    )
    run_stdio_server(service)


if __name__ == "__main__":
    main()
