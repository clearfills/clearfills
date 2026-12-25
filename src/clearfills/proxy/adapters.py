"""Extensible upstream MCP server adapter interface and payload helpers."""

from __future__ import annotations

import ast
import json
import re
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Optional

from clearfills_firewall import PortfolioSnapshot, RiskPolicy, TradeProposal

ToolKind = Literal["order", "cancel", "account_read", "positions_read", "passthrough", "blocked", "unknown"]

_JSON_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


class OrderNormalizationError(ValueError):
    """Fail-closed normalization error carrying ClearFills-compatible reason codes."""

    def __init__(
        self,
        code: str,
        reason: str,
        *,
        symbol: str = "UNKNOWN",
        side: str = "BUY",
        quantity: float = 0.0,
    ) -> None:
        self.code = code
        self.reason = reason
        self.symbol = symbol
        self.side = side
        self.quantity = quantity
        super().__init__(f"{code}: {reason}")


def extract_mcp_payload(result: dict[str, Any]) -> Any:
    """Extract structured JSON or text payload from an MCP `tools/call` result."""
    if not isinstance(result, dict):
        return None
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]

    content = result.get("content")
    if not isinstance(content, list) or not content:
        return None

    texts: list[str] = []
    for block in content:
        if isinstance(block, dict):
            if block.get("type") == "json" and "json" in block:
                return block["json"]
            text = block.get("text")
            if isinstance(text, str) and text.strip():
                texts.append(text.strip())

    if not texts:
        return None

    joined = "\n".join(texts)
    fence_match = _JSON_FENCE_RE.match(joined)
    if fence_match:
        joined = fence_match.group(1).strip()

    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        pass

    # Some Python MCP servers return str(dict/list) with single quotes
    if joined.startswith(("{", "[")):
        try:
            parsed = ast.literal_eval(joined)
            if isinstance(parsed, (dict, list)):
                return parsed
        except (SyntaxError, ValueError):
            pass

    return joined


class UpstreamMCPAdapter(ABC):
    """Adapter contract translating an upstream broker MCP server to ClearFills models."""

    name: str
    venue: str
    upstream_schema_sha256: Optional[str] = None
    upstream_env_allowlist: tuple[str, ...] = ()

    @abstractmethod
    def classify_tool(self, tool_name: str) -> ToolKind:
        """Classify an upstream MCP tool (order, account_read, positions_read, passthrough, blocked, or unknown)."""

    @abstractmethod
    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        """Normalize an upstream order tool call into a `TradeProposal` or raise `OrderNormalizationError`."""

    @abstractmethod
    def parse_account_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        current: Optional[PortfolioSnapshot],
        *,
        now: datetime,
        policy: Optional[RiskPolicy] = None,
    ) -> Optional[PortfolioSnapshot]:
        """Parse an upstream account read response into a `PortfolioSnapshot`."""

    @abstractmethod
    def parse_positions_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        current: Optional[PortfolioSnapshot],
        *,
        now: datetime,
    ) -> Optional[list[Any]]:
        """Parse an upstream positions read response into `list[Position]` (or None if unparseable)."""

    @abstractmethod
    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        """Select the best available upstream account-read tool name."""

    @abstractmethod
    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        """Select the best available upstream positions-read tool name."""

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        """Optional upstream single-order lookup tool used to verify cancel safety."""
        del available_tools
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        """Optional upstream orders-list tool used to verify cancel safety and open-order exposure."""
        del available_tools
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        """Optional upstream quote/market-price read tool used for MARKET / marketable reference pricing."""
        del available_tools
        return None

    def quote_symbol_arg(self, quote_tool: str) -> str:
        """Parameter name expected by `quote_tool` when fetching a live quote for a symbol."""
        del quote_tool
        return "symbol"

    def parse_quote_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        symbol: str,
    ) -> Optional[float]:
        """Parse an upstream quote response into a positive finite float price (or None)."""
        del tool_name, result, symbol
        return None

    def parse_orders_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        *,
        now: Optional[datetime] = None,
    ) -> Optional[list[dict[str, Any]]]:
        """Parse an upstream open-orders read response into normalized order dicts (or None)."""
        del tool_name, result, now
        return None

    def order_lookup_id_arg(self, lookup_tool: str) -> str:
        """Parameter name expected by `lookup_tool` when fetching a single order by ID."""
        del lookup_tool
        return "order_id"

    def extract_cancel_order_id(self, tool_name: str, arguments: dict[str, Any]) -> Optional[str]:
        """Extract the target order identifier from a cancel tool call."""
        del tool_name
        if not isinstance(arguments, dict):
            return None
        for key in ("order_id", "id", "orderId", "client_order_id"):
            val = arguments.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()
        return None

    def inspect_order_for_cancel(
        self,
        order_id: str,
        lookup_result: dict[str, Any],
    ) -> tuple[bool, str, str]:
        """Verify an order lookup result is an unfilled non-protective-stop order safe to cancel.

        Returns `(allowed, reason_code, detail)`.
        """
        del order_id, lookup_result
        return True, "OK", "Cancel eligible."


_ADAPTER_REGISTRY: dict[str, type[UpstreamMCPAdapter]] = {}


def register_adapter(name: str, adapter_cls: type[UpstreamMCPAdapter]) -> None:
    """Register an upstream MCP adapter class under a lowercase key."""
    key = name.strip().lower()
    if not key:
        raise ValueError("Adapter name must be non-empty.")
    _ADAPTER_REGISTRY[key] = adapter_cls


def _ensure_builtin_adapters_loaded() -> None:
    if "alpaca" not in _ADAPTER_REGISTRY:
        from . import alpaca as _alpaca  # noqa: F401
    if "polymarket" not in _ADAPTER_REGISTRY:
        from . import builtin_adapters as _builtin_adapters  # noqa: F401


def list_builtin_adapters() -> list[str]:
    """Return sorted canonical built-in adapter names (excluding the 'auto' alias)."""
    _ensure_builtin_adapters_loaded()
    return sorted(k for k in _ADAPTER_REGISTRY if k != "auto")


def get_adapter(name: str, *, adapter_config: Optional[str | Path] = None) -> UpstreamMCPAdapter:
    """Instantiate a registered upstream MCP adapter by name (or `config` from YAML)."""
    key = name.strip().lower()
    if key == "config":
        if adapter_config is None:
            raise ValueError("--adapter config requires --adapter-config <yaml>.")
        from .config_adapter import ConfigMCPAdapter

        return ConfigMCPAdapter.from_yaml(adapter_config)
    _ensure_builtin_adapters_loaded()
    if key not in _ADAPTER_REGISTRY:
        available = ", ".join(sorted([*_ADAPTER_REGISTRY, "config"])) or "(none)"
        raise ValueError(f"Unknown proxy adapter {name!r}. Available adapters: {available}")
    return _ADAPTER_REGISTRY[key]()
