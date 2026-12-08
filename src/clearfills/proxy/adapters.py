"""Extensible upstream MCP server adapter interface and payload helpers."""

from __future__ import annotations

import ast
import json
import re
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Literal, Optional

from clearfills_firewall import PortfolioSnapshot, RiskPolicy, TradeProposal

ToolKind = Literal["order", "account_read", "positions_read", "passthrough", "blocked", "unknown"]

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


_ADAPTER_REGISTRY: dict[str, type[UpstreamMCPAdapter]] = {}


def register_adapter(name: str, adapter_cls: type[UpstreamMCPAdapter]) -> None:
    """Register an upstream MCP adapter class under a lowercase key."""
    key = name.strip().lower()
    if not key:
        raise ValueError("Adapter name must be non-empty.")
    _ADAPTER_REGISTRY[key] = adapter_cls


def get_adapter(name: str) -> UpstreamMCPAdapter:
    """Instantiate a registered upstream MCP adapter by name."""
    key = name.strip().lower()
    if key not in _ADAPTER_REGISTRY:
        available = ", ".join(sorted(_ADAPTER_REGISTRY)) or "(none)"
        raise ValueError(f"Unknown proxy adapter {name!r}. Available adapters: {available}")
    return _ADAPTER_REGISTRY[key]()
