"""Declarative YAML generic MCP adapter (`--adapter config`) and upstream schema inspector (`--inspect`)."""

from __future__ import annotations

import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from zoneinfo import ZoneInfo

import yaml
from clearfills_firewall import (
    OrderType,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    Side,
    TradeProposal,
    VenueType,
    canonical_json,
    canonical_sha256,
    is_occ_option_symbol,
)
from clearfills_firewall.market_calendar import MarketCalendarUnknownError
from pydantic import ValidationError

from .adapters import (
    OrderNormalizationError,
    ToolKind,
    UpstreamMCPAdapter,
    extract_mcp_payload,
)
from .alpaca import (
    _extract_quote_price,
    _optional_float,
    _parse_finite_float,
    _parse_open_orders_payload,
    _parse_text_account_kv,
)
from .engine import SubprocessMCPClient

_ET = ZoneInfo("America/New_York")

_STOP_ORDER_TYPES = frozenset({"stop", "stop_limit", "trailing_stop", "stp", "stp_lmt", "trail", "trail_limit"})
_TERMINAL_ORDER_STATUSES = frozenset({"filled", "canceled", "cancelled", "expired", "rejected", "done_for_day"})

_CANONICAL_ORDER_FIELD_SYNONYMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("symbol", ("symbol", "ticker", "market_ticker", "instrument", "product_id", "asset", "contract", "market")),
    ("side", ("side", "action", "direction")),
    ("qty", ("qty", "quantity", "count", "size", "contracts", "shares", "volume")),
    ("limit_price", ("limit_price", "price", "lmt_price", "limit_px", "yes_price", "no_price")),
    ("stop_price", ("stop_price", "stop", "stop_px", "stop_loss_price", "trigger_price")),
    ("target_price", ("target_price", "take_profit_price", "target")),
    ("order_type", ("order_type", "type", "ord_type")),
    ("notional", ("notional", "amount_usd", "dollar_amount", "funds")),
    ("time_in_force", ("time_in_force", "tif")),
)


def _lookup_field(arguments: dict[str, Any], field_spec: Any) -> Any:
    """Resolve a field name or dot-path from `arguments`."""
    if not isinstance(field_spec, str):
        return None
    key = field_spec.strip()
    if not key:
        return None
    if key in arguments:
        return arguments[key]
    if "." in key:
        cur: Any = arguments
        for part in key.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
        return cur
    return None


def _coerce_venue_type(raw: Any, default: VenueType = VenueType.EQUITY) -> VenueType:
    if raw is None or str(raw).strip() == "":
        return default
    cleaned = str(raw).strip().upper()
    if cleaned in {"OPTION", "OPTIONS"}:
        return VenueType.OPTIONS
    if cleaned in {"CRYPTO"}:
        return VenueType.CRYPTO
    if cleaned in {"PREDICTION", "PREDICTION_MARKET", "BINARY", "EVENT"}:
        return VenueType.PREDICTION_MARKET
    if cleaned in {"FUTURES", "FUTURE"}:
        return VenueType.FUTURES
    if cleaned in {"EQUITY", "STOCK", "STOCKS", "ETF"}:
        return VenueType.EQUITY
    raise ValueError(f"Unsupported venue_type {raw!r} in adapter config.")


def _as_tool_list(raw: Any) -> list[str]:
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []


def _parse_order_lookup_spec(raw: Any) -> tuple[list[str], dict[str, str]]:
    """Parse `read_tools.order_lookup` in string, list, or dict form into (tools, {tool: id_arg})."""
    tools: list[str] = []
    id_args: dict[str, str] = {}

    def _add_tool(tool_name: Any, arg_name: Any = None) -> None:
        if not isinstance(tool_name, str) or not tool_name.strip():
            return
        cleaned = tool_name.strip().lower()
        if cleaned not in tools:
            tools.append(cleaned)
        if isinstance(arg_name, str) and arg_name.strip():
            id_args[cleaned] = arg_name.strip()

    if isinstance(raw, str):
        _add_tool(raw)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                _add_tool(item)
            elif isinstance(item, dict):
                if isinstance(item.get("tool") or item.get("name"), str):
                    _add_tool(
                        item.get("tool") or item.get("name"),
                        item.get("order_id_arg") or item.get("id_arg") or item.get("arg"),
                    )
                else:
                    for k, v in item.items():
                        if isinstance(v, dict):
                            _add_tool(k, v.get("order_id_arg") or v.get("id_arg") or v.get("arg"))
                        elif isinstance(v, str):
                            _add_tool(k, v)
                        else:
                            _add_tool(k)
    elif isinstance(raw, dict):
        if isinstance(raw.get("tool") or raw.get("name"), str):
            _add_tool(
                raw.get("tool") or raw.get("name"),
                raw.get("order_id_arg") or raw.get("id_arg") or raw.get("arg"),
            )
        else:
            for k, v in raw.items():
                if isinstance(v, dict):
                    _add_tool(k, v.get("order_id_arg") or v.get("id_arg") or v.get("arg"))
                elif isinstance(v, str):
                    _add_tool(k, v)
                else:
                    _add_tool(k)
    return tools, id_args


_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_ALLOWED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "schema_id",
        "venue",
        "venue_type",
        "account_scale",
        "position_scale",
        "upstream_schema_sha256",
        "tools",
        "read_tools",
        "account_tool",
        "positions_tool",
        "order_lookup_tool",
        "order_lookup_id_arg",
        "order_id_arg",
        "orders_list_tool",
        "quote_tool",
        "quote_symbol_arg",
        "env_allowlist",
        "upstream_env_allowlist",
        "cancel_tools",
        "blocked_tools",
        "account_fields",
        "positions_fields",
    }
)
_ALLOWED_READ_TOOLS_KEYS: frozenset[str] = frozenset(
    {
        "account",
        "account_read",
        "positions",
        "positions_read",
        "orders",
        "order_lookup",
        "order_lookup_id_arg",
        "order_id_arg",
        "quote",
        "quote_read",
        "quote_symbol_arg",
        "passthrough",
    }
)
_ALLOWED_ORDER_TOOL_KEYS: frozenset[str] = frozenset(
    {
        "symbol",
        "side",
        "side_field",
        "qty",
        "quantity",
        "notional",
        "limit_price",
        "conditional_limit_price",
        "price",
        "stop_price",
        "stop",
        "target_price",
        "target",
        "order_type",
        "type",
        "time_in_force",
        "tif",
        "outside_rth",
        "extended_hours",
        "confidence",
        "strategy_id",
        "reasoning_trace",
        "venue",
        "venue_type",
        "price_scale",
        "require_order_class_for_stop",
        "side_map",
        "order_type_map",
        "defaults",
    }
)
_ALLOWED_CANCEL_TOOL_KEYS: frozenset[str] = frozenset({"order_id", "lookup_order_id_arg"})


def _reject_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], *, section: str) -> None:
    unknown = sorted(str(k) for k in mapping.keys() if k not in allowed)
    if not unknown:
        return
    hint = ""
    if "expected_schema_sha256" in unknown and "upstream_schema_sha256" in allowed:
        hint = " (did you mean 'upstream_schema_sha256'?)"
    raise ValueError(
        f"Unknown key(s) in adapter config {section}: {', '.join(unknown)}{hint}. "
        f"Allowed keys: {', '.join(sorted(allowed))}."
    )


def compute_upstream_schema_sha256(tools: list[dict[str, Any]]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 over sorted `(name, description, inputSchema)` tool tuples."""
    entries: list[tuple[str, str, str, list[Any]]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        name = raw_name.strip()
        raw_desc = tool.get("description")
        description = raw_desc.strip() if isinstance(raw_desc, str) else ""
        raw_schema = tool.get("inputSchema")
        input_schema: dict[str, Any] = dict(raw_schema) if isinstance(raw_schema, dict) else {}
        entries.append((name, description, canonical_json(input_schema), [name, description, input_schema]))
    entries.sort(key=lambda item: (item[0], item[1], item[2]))
    canonical_tuples = [item[3] for item in entries]
    return canonical_sha256(canonical_tuples)


def _normalize_optional_sha256(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if not isinstance(raw, str) or not _SHA256_HEX_RE.match(raw.strip()):
        raise ValueError("upstream_schema_sha256 must be a 64-character hexadecimal SHA-256 digest.")
    return raw.strip().lower()


class ConfigMCPAdapter(UpstreamMCPAdapter):
    """Declarative YAML adapter mapping arbitrary upstream broker MCP tools to ClearFills models."""

    name = "config"

    def __init__(self, config: dict[str, Any]) -> None:
        if not isinstance(config, dict):
            raise ValueError("Adapter config must be a YAML mapping at top level.")
        _reject_unknown_keys(config, _ALLOWED_TOP_LEVEL_KEYS, section="top-level")

        self.config = dict(config)
        self.venue = str(config.get("venue") or "custom").strip().lower() or "custom"
        self.default_venue_type = _coerce_venue_type(config.get("venue_type"), VenueType.EQUITY)
        self.upstream_schema_sha256: Optional[str] = _normalize_optional_sha256(
            config.get("upstream_schema_sha256")
        )
        raw_acct_scale = config.get("account_scale", 1.0)
        self.account_scale: float = float(1.0 if raw_acct_scale is None else raw_acct_scale)
        if not math.isfinite(self.account_scale) or self.account_scale <= 0:
            raise ValueError(f"Invalid account_scale {raw_acct_scale!r} in adapter config.")
        raw_pos_scale = config.get("position_scale", 1.0)
        self.position_scale: float = float(1.0 if raw_pos_scale is None else raw_pos_scale)
        if not math.isfinite(self.position_scale) or self.position_scale <= 0:
            raise ValueError(f"Invalid position_scale {raw_pos_scale!r} in adapter config.")
        self.upstream_env_allowlist: tuple[str, ...] = tuple(
            dict.fromkeys(
                _as_tool_list(config.get("env_allowlist") or config.get("upstream_env_allowlist"))
            )
        )

        raw_tools = config.get("tools") or {}
        if not isinstance(raw_tools, dict) or not raw_tools:
            raise ValueError("Adapter config must define a non-empty 'tools' mapping for order tools.")

        self._order_tools: dict[str, dict[str, Any]] = {}
        for tool_name, mapping in raw_tools.items():
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise ValueError("Adapter config 'tools' keys must be non-empty tool names.")
            if not isinstance(mapping, dict):
                raise ValueError(f"Adapter config tools.{tool_name} must be a mapping.")
            _reject_unknown_keys(mapping, _ALLOWED_ORDER_TOOL_KEYS, section=f"tools.{tool_name}")
            self._order_tools[tool_name.strip().lower()] = dict(mapping)

        self._account_tools: list[str] = []
        self._positions_tools: list[str] = []
        self._quote_tools: list[str] = []
        self._quote_symbol_arg: str = "symbol"
        self._passthrough_tools: set[str] = set()

        raw_reads = config.get("read_tools")
        if isinstance(raw_reads, list):
            for item in raw_reads:
                if isinstance(item, str) and item.strip():
                    self._passthrough_tools.add(item.strip().lower())
        elif isinstance(raw_reads, dict):
            _reject_unknown_keys(raw_reads, _ALLOWED_READ_TOOLS_KEYS, section="read_tools")
            self._account_tools.extend(
                [t.lower() for t in _as_tool_list(raw_reads.get("account") or raw_reads.get("account_read"))]
            )
            self._positions_tools.extend(
                [t.lower() for t in _as_tool_list(raw_reads.get("positions") or raw_reads.get("positions_read"))]
            )
            raw_quote_spec = raw_reads.get("quote") or raw_reads.get("quote_read")
            q_tools, q_id_args = _parse_order_lookup_spec(raw_quote_spec)
            self._quote_tools.extend(q_tools)
            if q_tools and q_tools[0] in q_id_args:
                self._quote_symbol_arg = q_id_args[q_tools[0]]
            for t in _as_tool_list(raw_reads.get("passthrough")):
                self._passthrough_tools.add(t.lower())
        elif raw_reads is not None:
            raise ValueError("Adapter config 'read_tools' must be a list or mapping.")

        # Also support optional top-level account_tool / positions_tool / quote_tool convenience keys
        self._account_tools.extend([t.lower() for t in _as_tool_list(config.get("account_tool"))])
        self._positions_tools.extend([t.lower() for t in _as_tool_list(config.get("positions_tool"))])
        self._quote_tools.extend([t.lower() for t in _as_tool_list(config.get("quote_tool"))])
        if isinstance(config.get("quote_symbol_arg"), str) and str(config.get("quote_symbol_arg")).strip():
            self._quote_symbol_arg = str(config["quote_symbol_arg"]).strip()
        elif isinstance(raw_reads, dict) and isinstance(raw_reads.get("quote_symbol_arg"), str) and raw_reads["quote_symbol_arg"].strip():
            self._quote_symbol_arg = raw_reads["quote_symbol_arg"].strip()
        for t in self._quote_tools:
            self._passthrough_tools.add(t)

        self._cancel_tools: dict[str, dict[str, Any]] = {}
        raw_cancels = config.get("cancel_tools")
        if isinstance(raw_cancels, list):
            for t in raw_cancels:
                if isinstance(t, str) and t.strip():
                    self._cancel_tools[t.strip().lower()] = {}
        elif isinstance(raw_cancels, dict):
            for t, cfg in raw_cancels.items():
                if isinstance(t, str) and t.strip():
                    if cfg is not None and not isinstance(cfg, dict):
                        raise ValueError(f"Adapter config cancel_tools.{t} must be a mapping or null.")
                    if isinstance(cfg, dict):
                        _reject_unknown_keys(cfg, _ALLOWED_CANCEL_TOOL_KEYS, section=f"cancel_tools.{t}")
                    self._cancel_tools[t.strip().lower()] = dict(cfg) if isinstance(cfg, dict) else {}
        elif raw_cancels is not None:
            raise ValueError("Adapter config 'cancel_tools' must be a list or mapping.")

        self._blocked_tools: set[str] = {
            t.lower() for t in _as_tool_list(config.get("blocked_tools"))
        }
        raw_lookup = (
            raw_reads.get("order_lookup") if isinstance(raw_reads, dict) else None
        )
        if raw_lookup is None:
            raw_lookup = config.get("order_lookup_tool")
        lookup_tools, lookup_id_args = _parse_order_lookup_spec(raw_lookup)
        self._order_lookup_tools: list[str] = lookup_tools
        self._order_lookup_id_args: dict[str, str] = lookup_id_args
        self._default_lookup_id_arg: Optional[str] = None

        for source_mapping in (config, raw_reads if isinstance(raw_reads, dict) else {}):
            for key in ("order_lookup_id_arg", "order_id_arg"):
                val = source_mapping.get(key)
                if isinstance(val, str) and val.strip():
                    self._default_lookup_id_arg = val.strip()
                elif isinstance(val, dict):
                    for t_k, arg_v in val.items():
                        if isinstance(t_k, str) and t_k.strip() and isinstance(arg_v, str) and arg_v.strip():
                            self._order_lookup_id_args[t_k.strip().lower()] = arg_v.strip()

        for cfg in self._cancel_tools.values():
            if isinstance(cfg, dict):
                l_arg = cfg.get("lookup_order_id_arg")
                if isinstance(l_arg, str) and l_arg.strip() and self._default_lookup_id_arg is None:
                    self._default_lookup_id_arg = l_arg.strip()

        self._orders_list_tools: list[str] = [
            t.lower()
            for t in _as_tool_list(
                (raw_reads.get("orders") if isinstance(raw_reads, dict) else None)
                or config.get("orders_list_tool")
            )
        ]
        for t in [*self._order_lookup_tools, *self._orders_list_tools]:
            self._passthrough_tools.add(t)

        self._account_fields = dict(config.get("account_fields") or {}) if isinstance(config.get("account_fields"), dict) else {}
        self._positions_fields = (
            dict(config.get("positions_fields") or {}) if isinstance(config.get("positions_fields"), dict) else {}
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ConfigMCPAdapter":
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"Adapter config YAML not found: {target}")
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Adapter config YAML must be a mapping at top level: {target}")
        return cls(raw)

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._blocked_tools:
            return "blocked"
        if cleaned in self._order_tools:
            return "order"
        if cleaned in self._cancel_tools:
            return "cancel"
        if cleaned in self._account_tools:
            return "account_read"
        if cleaned in self._positions_tools:
            return "positions_read"
        if cleaned in self._passthrough_tools:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in self._account_tools:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in self._positions_tools:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in self._order_lookup_tools:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in self._orders_list_tools:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in self._quote_tools:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def quote_symbol_arg(self, quote_tool: str) -> str:
        del quote_tool
        return self._quote_symbol_arg

    def parse_quote_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        symbol: str,
    ) -> Optional[float]:
        del tool_name, symbol
        payload = extract_mcp_payload(result)
        raw_px = _extract_quote_price(payload)
        if raw_px is None:
            return None
        return raw_px * self.position_scale

    def parse_orders_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        *,
        now: Optional[datetime] = None,
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        payload = extract_mcp_payload(result)
        first_spec = next(iter(self._order_tools.values()), {})
        p_scale = float(first_spec.get("price_scale", 1.0)) if isinstance(first_spec, dict) else 1.0
        s_field = str(first_spec.get("side_field") or "").strip() or None if isinstance(first_spec, dict) else None
        cond_lmt = first_spec.get("conditional_limit_price") if isinstance(first_spec, dict) and isinstance(first_spec.get("conditional_limit_price"), dict) else None
        return _parse_open_orders_payload(
            payload,
            default_vtype=self.default_venue_type,
            price_scale=p_scale,
            side_field=s_field,
            conditional_limit_price=cond_lmt,
        )

    def order_lookup_id_arg(self, lookup_tool: str) -> str:
        cleaned = (lookup_tool or "").strip().lower()
        if cleaned in self._order_lookup_id_args:
            return self._order_lookup_id_args[cleaned]
        if self._default_lookup_id_arg:
            return self._default_lookup_id_arg
        return "order_id"

    def extract_cancel_order_id(self, tool_name: str, arguments: dict[str, Any]) -> Optional[str]:
        cfg = self._cancel_tools.get((tool_name or "").strip().lower(), {})
        if isinstance(cfg, dict) and cfg.get("order_id"):
            val = _lookup_field(arguments, cfg["order_id"])
            if val is not None and str(val).strip():
                return str(val).strip()
        return super().extract_cancel_order_id(tool_name, arguments)

    def inspect_order_for_cancel(
        self,
        order_id: str,
        lookup_result: dict[str, Any],
    ) -> tuple[bool, str, str]:
        payload = extract_mcp_payload(lookup_result)
        target: Optional[dict[str, Any]] = None
        items_seen = False

        def _item_matches(item: dict[str, Any]) -> bool:
            for key in ("id", "order_id", "orderId", "client_order_id"):
                val = item.get(key)
                if val is not None and str(val).strip() == order_id:
                    return True
            return False

        if isinstance(payload, dict):
            if isinstance(payload.get("order"), dict):
                payload = payload["order"]
            if isinstance(payload.get("orders"), list):
                items_seen = True
                for item in payload["orders"]:
                    if isinstance(item, dict) and _item_matches(item):
                        target = item
                        break
            elif (
                "id" in payload
                or "order_id" in payload
                or "orderId" in payload
                or "status" in payload
                or "type" in payload
                or "order_type" in payload
                or "orderType" in payload
                or "ord_type" in payload
            ):
                target = payload
        elif isinstance(payload, list):
            items_seen = True
            for item in payload:
                if isinstance(item, dict) and _item_matches(item):
                    target = item
                    break

        if target is None:
            if items_seen:
                return False, "ORDER_NOT_CANCELLABLE", f"Order {order_id!r} was not found among open orders."
            return False, "ORDER_NOT_CANCELLABLE", f"Could not verify status of order {order_id!r} before cancel (fail closed)."

        otype = str(
            target.get("order_type")
            or target.get("orderType")
            or target.get("type")
            or target.get("ord_type")
            or ""
        ).strip().lower()
        oclass = str(target.get("order_class") or "").strip().lower()
        if otype in _STOP_ORDER_TYPES or oclass == "oco" or target.get("is_protective_stop") is True:
            return (
                False,
                "PROTECTIVE_STOP_CANCEL_BLOCKED",
                f"Cannot cancel protective stop-loss order {order_id!r} (type={otype or oclass}).",
            )
        status = str(target.get("status") or "").strip().lower()
        if status in _TERMINAL_ORDER_STATUSES:
            return (
                False,
                "ORDER_NOT_CANCELLABLE",
                f"Order {order_id!r} has status {status!r} and is not an unfilled open order.",
            )
        return True, "OK", "Unfilled non-stop order eligible for cancellation."

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order tool arguments must be a JSON object.")

        cleaned_tool = (tool_name or "").strip().lower()
        spec = self._order_tools.get(cleaned_tool)
        if spec is None:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Order tool {tool_name!r} is not mapped in adapter config.",
            )

        defaults = spec.get("defaults") if isinstance(spec.get("defaults"), dict) else {}

        def _arg_mapped(canonical: str, *aliases: str) -> Any:
            for name in (canonical, *aliases):
                if name in spec and spec[name] is not None:
                    val = _lookup_field(arguments, spec[name])
                    if val is not None and val != "":
                        return val
            return None

        def _arg_default(canonical: str, *aliases: str) -> Any:
            for name in (canonical, *aliases):
                if name in defaults and defaults[name] is not None and defaults[name] != "":
                    return defaults[name]
            return None

        def _arg(canonical: str, *aliases: str) -> Any:
            val = _arg_mapped(canonical, *aliases)
            if val is not None and val != "":
                return val
            return _arg_default(canonical, *aliases)

        raw_symbol = _arg("symbol")
        if not isinstance(raw_symbol, str) or not raw_symbol.strip():
            raise OrderNormalizationError("MISSING_SYMBOL", f"Order tool {tool_name!r} missing mapped 'symbol'.")
        symbol = raw_symbol.strip().upper()

        raw_side = _arg("side")
        if not isinstance(raw_side, str) or not raw_side.strip():
            raise OrderNormalizationError("INVALID_SIDE", f"Order tool {tool_name!r} missing mapped 'side'.", symbol=symbol)
        side_map_cfg = spec.get("side_map") if isinstance(spec.get("side_map"), dict) else {}
        side_lookup = {str(k).strip().lower(): str(v).strip().upper() for k, v in side_map_cfg.items()}
        side_raw_norm = raw_side.strip().lower()
        side_norm = side_lookup.get(side_raw_norm, raw_side.strip().upper())
        if side_norm in {"BID", "LONG"}:
            side_norm = "BUY"
        elif side_norm in {"ASK", "SHORT"}:
            side_norm = "SELL"
        if side_norm not in {"BUY", "SELL"}:
            raise OrderNormalizationError(
                "INVALID_SIDE",
                f"Unsupported order side {raw_side!r}; expected 'BUY' or 'SELL'.",
                symbol=symbol,
            )
        side = Side(side_norm)

        price_scale = float(spec.get("price_scale", 1.0))
        if not math.isfinite(price_scale) or price_scale <= 0:
            raise ValueError(f"Invalid price_scale {price_scale!r} in adapter config for {tool_name!r}.")

        cond_limit_cfg = spec.get("conditional_limit_price")
        cond_map: dict[str, str] = (
            {
                str(k).strip().lower(): str(v).strip()
                for k, v in cond_limit_cfg.items()
                if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
            }
            if isinstance(cond_limit_cfg, dict)
            else {}
        )
        side_field_name = str(spec.get("side_field") or "").strip()

        raw_limit: Any = None
        any_cond_price_supplied = False
        cond_missing_active_price = False
        cond_missing_side_field = False
        if cond_map:
            any_cond_price_supplied = any(
                _lookup_field(arguments, f_name) not in (None, "") for f_name in cond_map.values()
            )
            if side_field_name:
                raw_cond_side = _lookup_field(arguments, side_field_name)
                if raw_cond_side is None or str(raw_cond_side).strip() == "":
                    raw_cond_side = defaults.get(side_field_name) or defaults.get("side_field")
            else:
                raw_cond_side = side.value.lower()

            if raw_cond_side is not None and str(raw_cond_side).strip() != "":
                cond_key = str(raw_cond_side).strip().lower()
                if cond_key not in cond_map:
                    raise OrderNormalizationError(
                        "INVALID_SIDE",
                        f"Unsupported {side_field_name or 'side'!r} value {raw_cond_side!r}; expected one of {sorted(cond_map)}.",
                        symbol=symbol,
                        side=side.value,
                    )
                target_price_field = cond_map[cond_key]
                raw_limit = _lookup_field(arguments, target_price_field)
                if raw_limit is None or raw_limit == "":
                    raw_limit = defaults.get(target_price_field)
                if raw_limit is None or raw_limit == "":
                    raw_limit = None
                    cond_missing_active_price = True
            else:
                cond_missing_side_field = True
        else:
            raw_limit = _arg("limit_price", "price")

        limit_price: Optional[float] = None
        if raw_limit is not None:
            limit_price = _parse_finite_float(raw_limit, field_name="limit_price", symbol=symbol, side=side.value) * price_scale
            if limit_price <= 0:
                raise OrderNormalizationError(
                    "MISSING_REFERENCE_PRICE",
                    f"limit_price must be positive (got {limit_price}).",
                    symbol=symbol,
                    side=side.value,
                )

        type_map_cfg = spec.get("order_type_map") if isinstance(spec.get("order_type_map"), dict) else {}
        custom_types = {str(k).strip().lower(): str(v).strip().lower() for k, v in type_map_cfg.items()}
        type_map = {
            "market": OrderType.MARKET,
            "mkt": OrderType.MARKET,
            "limit": OrderType.LIMIT,
            "lmt": OrderType.LIMIT,
            "stop": OrderType.STOP,
            "stp": OrderType.STOP,
            "stop_limit": OrderType.STOP_LIMIT,
            "stp_lmt": OrderType.STOP_LIMIT,
        }

        def _parse_order_type_val(raw_val: Any) -> OrderType:
            type_norm = custom_types.get(str(raw_val).strip().lower(), str(raw_val).strip().lower())
            if type_norm not in type_map:
                raise OrderNormalizationError(
                    "UNSUPPORTED_ORDER_TYPE",
                    f"Unsupported or unbounded order type {raw_val!r}.",
                    symbol=symbol,
                    side=side.value,
                )
            return type_map[type_norm]

        has_mapped_order_type = any(
            k in spec and spec[k] is not None and str(spec[k]).strip() != ""
            for k in ("order_type", "type")
        )
        mapped_raw_type = _arg_mapped("order_type", "type")
        parsed_types: list[OrderType] = []
        if has_mapped_order_type:
            if mapped_raw_type is not None and str(mapped_raw_type).strip() != "":
                parsed_types.append(_parse_order_type_val(mapped_raw_type))
        else:
            for raw_key in ("order_type", "type", "orderType", "ord_type"):
                candidate_val = arguments.get(raw_key)
                if candidate_val is not None and str(candidate_val).strip() != "":
                    parsed_types.append(_parse_order_type_val(candidate_val))

        if parsed_types:
            if len(set(parsed_types)) > 1:
                if any(t in (OrderType.MARKET, OrderType.STOP) for t in parsed_types):
                    raise OrderNormalizationError(
                        "MARKET_ORDER_FORBIDDEN",
                        "Conflicting order_type fields attempt to smuggle a MARKET/STOP order.",
                        symbol=symbol,
                        side=side.value,
                    )
                raise OrderNormalizationError(
                    "UNSUPPORTED_ORDER_TYPE",
                    "Conflicting order_type fields in order payload.",
                    symbol=symbol,
                    side=side.value,
                )
            order_type = parsed_types[0]
        else:
            default_raw_type = _arg_default("order_type", "type")
            if default_raw_type is not None and str(default_raw_type).strip() != "":
                order_type = _parse_order_type_val(default_raw_type)
            else:
                if cond_missing_active_price or cond_missing_side_field:
                    if any_cond_price_supplied or cond_missing_active_price:
                        order_type = OrderType.LIMIT
                    else:
                        order_type = OrderType.MARKET
                else:
                    order_type = OrderType.LIMIT if limit_price is not None else OrderType.MARKET

        # Reject fake limit_price on MARKET / STOP orders
        if order_type in (OrderType.MARKET, OrderType.STOP) and (limit_price is not None or any_cond_price_supplied):
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a limit_price (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        # Fail closed when conditional_limit_price is configured for LIMIT/STOP_LIMIT but active side or its price is missing
        if cond_map and order_type in (OrderType.LIMIT, OrderType.STOP_LIMIT) and limit_price is None:
            if cond_missing_side_field:
                raise OrderNormalizationError(
                    "MISSING_REFERENCE_PRICE",
                    f"Order missing required {side_field_name or 'side'!r} to resolve conditional limit price.",
                    symbol=symbol,
                    side=side.value,
                )
            raise OrderNormalizationError(
                "MISSING_REFERENCE_PRICE",
                f"Order missing active conditional limit price for {side_field_name or 'side'} (refusing fallback to opposite side).",
                symbol=symbol,
                side=side.value,
            )

        raw_stop = _arg("stop_price", "stop")
        stop_price: Optional[float] = None
        if raw_stop is not None:
            if isinstance(raw_stop, dict):
                stop_val = raw_stop.get("stop_price")
                if stop_val is None or stop_val == "":
                    stop_val = raw_stop.get("limit_price")
                raw_stop = stop_val
            if raw_stop is not None and raw_stop != "":
                stop_price = _parse_finite_float(raw_stop, field_name="stop_price", symbol=symbol, side=side.value) * price_scale
                if stop_price <= 0:
                    raise OrderNormalizationError(
                        "INVALID_STOP_LOSS_DIRECTION",
                        f"stop_price must be positive (got {stop_price}).",
                        symbol=symbol,
                        side=side.value,
                    )

        raw_target = _arg("target_price", "target")
        target_price: Optional[float] = None
        if raw_target is not None:
            if isinstance(raw_target, dict):
                target_val = raw_target.get("limit_price")
                if target_val is None or target_val == "":
                    target_val = raw_target.get("price")
                raw_target = target_val
            if raw_target is not None and raw_target != "":
                target_price = _parse_finite_float(raw_target, field_name="target_price", symbol=symbol, side=side.value) * price_scale
                if target_price <= 0:
                    raise OrderNormalizationError(
                        "INVALID_TARGET_DIRECTION",
                        f"target_price must be positive (got {target_price}).",
                        symbol=symbol,
                        side=side.value,
                    )

        mapped_qty = _arg_mapped("qty", "quantity")
        mapped_notional = _arg_mapped("notional")
        raw_qty_alias = arguments.get("qty")
        if raw_qty_alias is None or raw_qty_alias == "":
            raw_qty_alias = arguments.get("quantity")
        raw_notional_alias = arguments.get("notional")
        has_explicit_qty = (mapped_qty is not None and mapped_qty != "") or (
            raw_qty_alias is not None and raw_qty_alias != ""
        )
        has_explicit_notional = (mapped_notional is not None and mapped_notional != "") or (
            raw_notional_alias is not None and raw_notional_alias != ""
        )
        if has_explicit_qty and has_explicit_notional:
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Order tool arguments specify both quantity ('qty'/'quantity') and 'notional'; specify only one.",
                symbol=symbol,
                side=side.value,
            )

        raw_qty = _arg("qty", "quantity")
        raw_notional = _arg("notional")
        if raw_qty is not None and raw_qty != "":
            quantity = _parse_finite_float(raw_qty, field_name="quantity", symbol=symbol, side=side.value)
            if quantity <= 0:
                raise OrderNormalizationError(
                    "INVALID_ORDER_QUANTITY",
                    f"Order quantity must be > 0 (got {quantity}).",
                    symbol=symbol,
                    side=side.value,
                    quantity=quantity,
                )
        elif raw_notional is not None:
            notional = _parse_finite_float(raw_notional, field_name="notional", symbol=symbol, side=side.value)
            if notional <= 0:
                raise OrderNormalizationError(
                    "INVALID_ORDER_QUANTITY",
                    f"Order notional must be > 0 (got {notional}).",
                    symbol=symbol,
                    side=side.value,
                )
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError(
                    "MARKET_ORDER_FORBIDDEN",
                    "Market notional order is forbidden.",
                    symbol=symbol,
                    side=side.value,
                )
            if limit_price is not None and limit_price > 0:
                quantity = notional / limit_price
            else:
                raise OrderNormalizationError(
                    "MISSING_REFERENCE_PRICE",
                    "Notional order requires a positive limit_price for deterministic sizing.",
                    symbol=symbol,
                    side=side.value,
                )
        else:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                "Order tool arguments missing positive mapped 'qty'/'quantity' or 'notional'.",
                symbol=symbol,
                side=side.value,
            )

        venue = str(spec.get("venue") or self.venue).strip().lower() or self.venue
        venue_type = _coerce_venue_type(spec.get("venue_type"), self.default_venue_type)
        raw_sec_type = str(
            arguments.get("asset_class")
            or arguments.get("secType")
            or arguments.get("sec_type")
            or ""
        ).strip().lower()
        if "option" in raw_sec_type or raw_sec_type == "opt" or is_occ_option_symbol(symbol):
            venue_type = VenueType.OPTIONS
        elif "fut" in raw_sec_type:
            venue_type = VenueType.FUTURES
        elif "crypto" in raw_sec_type:
            venue_type = VenueType.CRYPTO

        req_classes_raw = spec.get("require_order_class_for_stop")
        if policy is not None and stop_price is not None and isinstance(req_classes_raw, list) and req_classes_raw:
            _, sleeve = policy.resolve_sleeve(symbol)
            eff_require_stop = (
                sleeve.require_stop_loss
                if (sleeve is not None and sleeve.require_stop_loss is not None)
                else policy.require_stop_loss
            )
            if eff_require_stop:
                allowed_classes = {
                    str(c).strip().lower()
                    for c in req_classes_raw
                    if isinstance(c, str) and c.strip()
                }
                raw_oc = str(arguments.get("order_class") or arguments.get("orderClass") or "").strip().lower()
                if allowed_classes and raw_oc not in allowed_classes:
                    raise OrderNormalizationError(
                        "UNBRACKETED_STOP_LOSS",
                        (
                            f"Order tool {tool_name!r} requires order_class in {sorted(allowed_classes)} "
                            "with nested stop_loss when policy.require_stop_loss=True."
                        ),
                        symbol=symbol,
                        side=side.value,
                        quantity=quantity,
                    )

        tif_raw = _arg("time_in_force", "tif")
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None

        ext_raw = _arg("outside_rth", "extended_hours")
        outside_rth = bool(ext_raw) if isinstance(ext_raw, bool) else None

        conf_raw = _optional_float(_arg("confidence"))
        confidence = conf_raw if conf_raw is not None and 0.0 <= conf_raw <= 1.0 else 0.55

        strategy_id = str(_arg("strategy_id") or f"{venue}_mcp").strip() or f"{venue}_mcp"
        reasoning_trace = str(_arg("reasoning_trace") or f"MCP {tool_name}").strip()

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=venue,
                venue_type=venue_type,
                symbol=symbol,
                side=side,
                order_type=order_type,
                quantity=quantity,
                limit_price=limit_price,
                stop_price=stop_price,
                target_price=target_price,
                confidence=confidence,
                strategy_id=strategy_id,
                reasoning_trace=reasoning_trace,
                time_in_force=time_in_force,
                outside_rth=outside_rth,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized TradeProposal failed validation: {exc}",
                symbol=symbol,
                side=side.value,
                quantity=quantity,
            ) from exc

    def parse_account_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        current: Optional[PortfolioSnapshot],
        *,
        now: datetime,
        policy: Optional[RiskPolicy] = None,
    ) -> Optional[PortfolioSnapshot]:
        del tool_name
        payload = extract_mcp_payload(result)
        if isinstance(payload, str):
            payload = _parse_text_account_kv(payload)
        elif isinstance(payload, dict) and isinstance(payload.get("account"), dict):
            payload = payload["account"]
        if not isinstance(payload, dict) or not payload:
            return None

        nav_field = self._account_fields.get("nav") or self._account_fields.get("nav_usd")
        cash_field = self._account_fields.get("cash") or self._account_fields.get("cash_usd")
        acct_field = self._account_fields.get("account_id")

        nav = _optional_float(_lookup_field(payload, nav_field)) if nav_field else None
        if nav is None:
            for key in ("nav_usd", "equity", "portfolio_value", "net_liquidation", "total_equity", "balance"):
                nav = _optional_float(payload.get(key))
                if nav is not None and nav > 0:
                    break
        if nav is None or nav <= 0:
            return None
        nav *= self.account_scale

        raw_cash = _optional_float(_lookup_field(payload, cash_field)) if cash_field else None
        if raw_cash is None:
            for key in (
                "settled_cash_usd",
                "settled_cash",
                "cash_usd",
                "cash",
                "available_balance",
                "available_cash",
                "non_marginable_buying_power",
            ):
                raw_cash = _optional_float(payload.get(key))
                if raw_cash is not None:
                    break
        if raw_cash is None:
            return None
        cash_usd = max(0.0, raw_cash * self.account_scale)

        last_equity = _optional_float(payload.get("last_equity"))
        if last_equity is not None:
            last_equity *= self.account_scale
        raw_daily_pnl = payload.get("daily_pnl_usd")
        if raw_daily_pnl is None:
            raw_daily_pnl = payload.get("daily_pnl")
        daily_pnl_usd = _optional_float(raw_daily_pnl)
        if daily_pnl_usd is not None:
            daily_pnl_usd *= self.account_scale
        day_start_equity_usd: Optional[float] = None
        day_start_session = None
        if last_equity is not None and last_equity > 0:
            day_start_equity_usd = last_equity
            if daily_pnl_usd is None:
                daily_pnl_usd = nav - last_equity
            if policy is not None:
                try:
                    day_start_session = policy.exchange_calendar().previous_session(now.astimezone(_ET).date())
                except MarketCalendarUnknownError:
                    day_start_session = None

        raw_acct = _lookup_field(payload, acct_field) if acct_field else None
        account_id = str(
            raw_acct
            or payload.get("account_number")
            or payload.get("account_id")
            or payload.get("id")
            or (current.account_id if current else f"{self.venue.upper()}-ACCOUNT")
        ).strip() or f"{self.venue.upper()}-ACCOUNT"

        return PortfolioSnapshot(
            account_id=account_id,
            nav_usd=nav,
            cash_usd=cash_usd,
            daily_pnl_usd=daily_pnl_usd if daily_pnl_usd is not None else 0.0,
            session_entries=current.session_entries if current is not None else 0,
            open_positions=list(current.open_positions) if current is not None else [],
            recent_loss_sales=list(current.recent_loss_sales) if current is not None else [],
            day_start_equity_usd=day_start_equity_usd,
            day_start_session=day_start_session,
            timestamp=now,
        )

    def parse_positions_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        current: Optional[PortfolioSnapshot],
        *,
        now: datetime,
    ) -> Optional[list[Position]]:
        del tool_name, current, now
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict):
            if isinstance(payload.get("positions"), list):
                items: Any = payload["positions"]
            elif isinstance(payload.get("market_positions"), list):
                items = payload["market_positions"]
            elif "symbol" in payload or "ticker" in payload or "market_ticker" in payload:
                items = [payload]
            else:
                return None
        elif isinstance(payload, list):
            items = payload
        elif isinstance(payload, str) and ("no open positions" in payload.lower() or payload.strip() == "[]"):
            return []
        else:
            return None

        sym_k = self._positions_fields.get("symbol", "")
        qty_k = self._positions_fields.get("qty", "")
        px_k = self._positions_fields.get("current_price", "")
        avg_k = self._positions_fields.get("avg_entry_price", "")

        positions: list[Position] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_sym = (_lookup_field(item, sym_k) if sym_k else None) or item.get("symbol") or item.get("ticker") or item.get("market_ticker")
            sym = str(raw_sym or "").strip().upper()
            raw_qty_val = (_lookup_field(item, qty_k) if qty_k else None)
            if raw_qty_val is None:
                for k in ("qty", "quantity", "count", "size", "position"):
                    if item.get(k) is not None:
                        raw_qty_val = item.get(k)
                        break
            raw_qty = _optional_float(raw_qty_val)
            if not sym or raw_qty is None or raw_qty == 0:
                continue
            side_str = str(item.get("side") or "").strip().lower()
            signed_qty = -abs(raw_qty) if side_str == "short" else raw_qty

            cur_px: Optional[float] = None
            raw_px_mapped = _optional_float(_lookup_field(item, px_k)) if px_k else None
            if raw_px_mapped is not None and raw_px_mapped > 0:
                scaled_px = raw_px_mapped * self.position_scale
                cur_px = (scaled_px / abs(raw_qty)) if ("exposure" in px_k.lower()) else scaled_px
            else:
                raw_px_fallback = _optional_float(
                    item.get("current_price") or item.get("market_price") or item.get("price")
                )
                if raw_px_fallback is not None and raw_px_fallback > 0:
                    cur_px = raw_px_fallback * self.position_scale

            raw_avg_val = (_lookup_field(item, avg_k) if avg_k else None) or item.get("avg_entry_price") or item.get("avg_cost") or item.get("entry_price")
            raw_avg = _optional_float(raw_avg_val)
            avg_px = (raw_avg * self.position_scale) if (raw_avg is not None and raw_avg > 0) else None
            if cur_px is None or cur_px <= 0:
                cur_px = avg_px
            if avg_px is None or avg_px <= 0:
                avg_px = cur_px
            if cur_px is None or avg_px is None or cur_px <= 0 or avg_px <= 0:
                continue
            raw_unrealized = item.get("unrealized_pl")
            if raw_unrealized is None:
                raw_unrealized = item.get("unrealized_pnl")
            if raw_unrealized is None:
                raw_unrealized = item.get("unrealized_pnl_usd")
            unrealized_raw_val = _optional_float(raw_unrealized)
            unrealized = (unrealized_raw_val * self.position_scale) if unrealized_raw_val is not None else 0.0
            stop_raw_val = _optional_float(item.get("stop_price"))
            stop_px = (stop_raw_val * self.position_scale) if (stop_raw_val is not None and stop_raw_val > 0) else None

            raw_ac = str(item.get("asset_class") or item.get("secType") or item.get("sec_type") or "").strip().lower()
            if is_occ_option_symbol(sym) or "option" in raw_ac or raw_ac == "opt":
                vtype = VenueType.OPTIONS
            elif "fut" in raw_ac:
                vtype = VenueType.FUTURES
            elif raw_ac:
                vtype = _coerce_venue_type(raw_ac, self.default_venue_type)
            else:
                vtype = self.default_venue_type
            positions.append(
                Position(
                    symbol=sym,
                    venue=self.venue,
                    venue_type=vtype,
                    quantity=signed_qty,
                    avg_entry_price=avg_px,
                    current_price=cur_px,
                    stop_price=stop_px if (stop_px is not None and stop_px > 0) else None,
                    unrealized_pnl_usd=unrealized,
                )
            )
        return positions


def generate_starter_adapter_yaml(
    tools: list[dict[str, Any]],
    *,
    server_info: Optional[dict[str, Any]] = None,
) -> str:
    """Heuristically map an upstream MCP `tools/list` output to a valid ConfigMCPAdapter starter YAML."""
    order_mappings: dict[str, dict[str, str]] = {}
    account_reads: list[str] = []
    positions_reads: list[str] = []
    order_lookup_reads: list[str] = []
    orders_list_reads: list[str] = []
    passthrough_reads: list[str] = []
    cancel_tools: list[str] = []
    unmapped_tools: list[str] = []
    lookup_prop_maps: dict[str, dict[str, str]] = {}
    missing_price_or_stop_tools: list[str] = []

    _orders_list_names = frozenset(
        {
            "get_orders",
            "list_orders",
            "fetch_orders",
            "read_orders",
            "show_orders",
            "get_open_orders",
            "list_open_orders",
        }
    )
    _order_lookup_names = frozenset(
        {
            "get_order",
            "get_order_by_id",
            "fetch_order",
            "fetch_order_by_id",
            "lookup_order",
            "read_order",
            "show_order",
            "describe_order",
            "get_order_status",
        }
    )
    _non_snapshot_account_tokens = (
        "buying_power",
        "margin",
        "funds",
        "history",
        "activit",
        "config",
        "preference",
        "statement",
        "announcement",
        "fee",
        "dividend",
        "orderbook",
        "order_book",
    )
    _mutation_token_re = re.compile(
        r"(?:^|_|-)(?:place|submit|create|amend|edit|update|modify|replace|cancel|withdraw|transfer|deposit|delete|close|exercise|execute)(?:_|-|$)"
    )
    _blocked_mutation_prefix_re = re.compile(
        r"^(?:amend|edit|update|delete)(?:_|-|[A-Z]|$)|(?:_|-)(?:amend|edit|update|delete)(?:_|-|$)",
    )

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        low = name.lower()
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        prop_names = {str(k).lower(): str(k) for k in props.keys()}

        if (
            any(
                tok in low
                for tok in (
                    "cancel_all",
                    "replace_",
                    "modify_",
                    "close_position",
                    "close_all",
                    "exercise_",
                    "multi_leg",
                    "withdraw",
                    "transfer",
                )
            )
            or _blocked_mutation_prefix_re.search(name)
            or _blocked_mutation_prefix_re.search(low)
        ):
            unmapped_tools.append(name)
            continue

        if low.startswith("cancel") or low == "cancel_order":
            cancel_tools.append(name)
            continue

        is_read_prefix = low.startswith(
            ("get_", "list_", "fetch_", "read_", "show_", "search_", "lookup_", "describe_", "query_")
        ) and not _mutation_token_re.search(low)
        if is_read_prefix:
            if (
                low in _orders_list_names
                or (("_orders" in low or low.endswith("orders")) and not any(x in low for x in ("orderbook", "order_book", "history")))
            ):
                orders_list_reads.append(name)
            elif (
                low in _order_lookup_names
                or (
                    re.search(r"(?:^|_)order(?:$|_by_id$|_status$)", low) is not None
                    and "orderbook" not in low
                    and "order_book" not in low
                    and "history" not in low
                )
            ):
                order_lookup_reads.append(name)
                lookup_prop_maps[name] = prop_names
            elif any(tok in low for tok in ("position", "holding")) and "history" not in low:
                positions_reads.append(name)
            elif (
                not any(tok in low for tok in _non_snapshot_account_tokens)
                and any(tok in low for tok in ("account", "balance", "portfolio", "cash"))
            ):
                account_reads.append(name)
            else:
                passthrough_reads.append(name)
            continue

        looks_like_order = (
            any(tok in low for tok in ("place_", "submit_", "create_order", "send_order", "execute_order", "order"))
            or (
                any(k in prop_names for k in ("symbol", "ticker", "market_ticker", "instrument", "product_id"))
                and any(k in prop_names for k in ("qty", "quantity", "count", "size", "notional", "side", "action"))
            )
        )
        if looks_like_order:
            field_map: dict[str, str] = {}
            for canonical_key, candidates in _CANONICAL_ORDER_FIELD_SYNONYMS:
                for cand in candidates:
                    if cand in prop_names:
                        field_map[canonical_key] = prop_names[cand]
                        break
            missing_price_fields = [k for k in ("limit_price", "stop_price") if k not in field_map]
            if missing_price_fields:
                missing_price_or_stop_tools.append(f"{name} (missing: {', '.join(missing_price_fields)})")
            if not field_map:
                field_map = {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                    "order_type": "order_type",
                }
            order_mappings[name] = field_map
            continue

        unmapped_tools.append(name)

    if not tools or not any(isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].strip() for t in tools):
        raise ValueError(
            "Cannot generate starter adapter YAML: upstream MCP server reported no tools."
        )
    if not order_mappings:
        raise ValueError(
            "Cannot generate starter adapter YAML: no order-submission tools were discovered in upstream tools/list."
        )

    venue_guess = "custom"
    if isinstance(server_info, dict):
        srv_name = str(server_info.get("name") or "").strip().lower()
        for known in ("alpaca", "ibkr", "kalshi", "polymarket", "coinbase", "kraken", "schwab", "tradier"):
            if known in srv_name:
                venue_guess = known
                break

    account_reads.sort(
        key=lambda n: 0 if ("account" in n.lower() or "balance" in n.lower()) else 1
    )
    order_lookup_reads.sort(
        key=lambda n: 0 if n.lower() in {"get_order_by_id", "get_order"} else 1
    )
    orders_list_reads.sort(
        key=lambda n: 0 if n.lower() in {"get_orders", "list_orders"} else 1
    )

    detected_order_id_arg: Optional[str] = None
    if order_lookup_reads:
        first_lookup_props = lookup_prop_maps.get(order_lookup_reads[0], {})
        for cand in ("order_id", "id", "orderid", "client_order_id"):
            if cand in first_lookup_props:
                detected_order_id_arg = first_lookup_props[cand]
                break

    schema_sha256 = compute_upstream_schema_sha256(tools)
    doc: dict[str, Any] = {
        "venue": venue_guess,
        "upstream_schema_sha256": schema_sha256,
        "tools": order_mappings,
    }
    read_section: dict[str, Any] = {}
    if account_reads:
        read_section["account"] = account_reads[0] if len(account_reads) == 1 else account_reads
    if positions_reads:
        read_section["positions"] = positions_reads[0] if len(positions_reads) == 1 else positions_reads
    if order_lookup_reads:
        read_section["order_lookup"] = order_lookup_reads[0] if len(order_lookup_reads) == 1 else order_lookup_reads
        if detected_order_id_arg and detected_order_id_arg != "order_id":
            read_section["order_id_arg"] = detected_order_id_arg
    if orders_list_reads:
        read_section["orders"] = orders_list_reads[0] if len(orders_list_reads) == 1 else orders_list_reads

    reserved_classified = set(account_reads) | set(positions_reads) | set(order_lookup_reads) | set(orders_list_reads)
    clean_passthrough = [
        t for t in dict.fromkeys(passthrough_reads) if t not in reserved_classified
    ]
    if clean_passthrough:
        read_section["passthrough"] = clean_passthrough
    if read_section:
        doc["read_tools"] = read_section
    if cancel_tools:
        doc["cancel_tools"] = cancel_tools

    header = [
        "# Starter ClearFills adapter config generated by `clearfills proxy --inspect`",
        "# Usage: clearfills proxy --adapter config --adapter-config <this-file.yaml> --upstream \"<cmd>\"",
    ]
    if isinstance(server_info, dict) and server_info.get("name"):
        header.append(f"# Upstream server: {server_info.get('name')} ({server_info.get('version', 'unknown')})")
    if unmapped_tools:
        header.append(f"# Unmapped tools stay default-deny (BLOCKED_UNKNOWN_TOOL): {', '.join(unmapped_tools)}")
    if missing_price_or_stop_tools:
        header.append(
            "# TODO: map limit_price / stop_price (not auto-detected for: "
            + "; ".join(missing_price_or_stop_tools)
            + ")"
        )
    return "\n".join(header) + "\n" + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)


def inspect_upstream_mcp(
    upstream_cmd: str | list[str],
    *,
    headers: Optional[dict[str, str] | list[str] | tuple[str, ...]] = None,
    timeout_seconds: float = 30.0,
) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Connect to an upstream MCP server (stdio command or Streamable HTTP URL), call `tools/list` (following pagination), and generate starter YAML."""
    from .engine import create_upstream_transport

    client = create_upstream_transport(
        upstream_cmd,
        headers=headers,
        timeout_seconds=timeout_seconds,
    )
    try:
        init_resp = client.send_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "clearfills-proxy-inspect", "version": "1.0"},
                },
            }
        )
        if not isinstance(init_resp, dict):
            raise RuntimeError("Upstream MCP initialize returned a non-object JSON-RPC response.")
        if "error" in init_resp and init_resp["error"] is not None:
            err = init_resp["error"]
            msg = err.get("message") if isinstance(err, dict) else str(err)
            raise RuntimeError(f"Upstream MCP initialize failed: {msg}")
        client.send_notification({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

        tools: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()
        req_id = 2
        for _ in range(100):
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            tools_resp = client.send_request(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/list",
                    "params": params,
                }
            )
            req_id += 1
            if not isinstance(tools_resp, dict):
                raise RuntimeError("Upstream MCP tools/list returned a non-object JSON-RPC response.")
            if "error" in tools_resp and tools_resp["error"] is not None:
                err = tools_resp["error"]
                msg = err.get("message") if isinstance(err, dict) else str(err)
                raise RuntimeError(f"Upstream MCP tools/list returned JSON-RPC error: {msg}")
            result = tools_resp.get("result")
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                raise RuntimeError("Upstream MCP tools/list response missing 'result.tools' list.")
            tools.extend(t for t in result["tools"] if isinstance(t, dict))
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor.strip():
                break
            if next_cursor in seen_cursors:
                raise RuntimeError(f"Upstream MCP tools/list pagination loop detected on cursor {next_cursor!r}.")
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            raise RuntimeError("Upstream MCP tools/list exceeded 100 pagination pages.")
    finally:
        client.close()

    server_info = (init_resp.get("result") or {}).get("serverInfo") or {}
    if not tools:
        raise RuntimeError("Upstream MCP tools/list returned 0 tools; cannot generate a broker adapter config.")
    starter_yaml = generate_starter_adapter_yaml(tools, server_info=server_info)
    return tools, server_info, starter_yaml
