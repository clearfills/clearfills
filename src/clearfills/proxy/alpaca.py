"""Alpaca MCP Server (`alpacahq/alpaca-mcp-server`) adapter for ClearFills proxy."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Any, Optional
from zoneinfo import ZoneInfo

from clearfills_firewall import (
    OrderType,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    Side,
    TradeProposal,
    VenueType,
    is_occ_option_symbol,
)
from clearfills_firewall.market_calendar import MarketCalendarUnknownError
from pydantic import ValidationError

from .adapters import (
    OrderNormalizationError,
    ToolKind,
    UpstreamMCPAdapter,
    extract_mcp_payload,
    register_adapter,
)

_ET = ZoneInfo("America/New_York")

_ORDER_TOOLS: frozenset[str] = frozenset(
    {
        "place_stock_order",
        "place_order",
        "place_crypto_order",
        "place_option_order",
        "submit_order",
    }
)
_CANCEL_TOOLS: frozenset[str] = frozenset(
    {
        "cancel_order",
        "cancel_order_by_id",
    }
)
_BLOCKED_MUTATION_TOOLS: frozenset[str] = frozenset(
    {
        "replace_order",
        "replace_order_by_id",
        "modify_order",
        "cancel_all_orders",
        "close_position",
        "close_all_positions",
        "exercise_options_position",
        "place_multi_leg_option_order",
    }
)
_ORDER_LOOKUP_TOOL_PRIORITY: tuple[str, ...] = (
    "get_order_by_id",
    "get_order",
)
_ORDERS_LIST_TOOL_PRIORITY: tuple[str, ...] = (
    "get_orders",
    "list_orders",
)
_ACCOUNT_TOOL_PRIORITY: tuple[str, ...] = (
    "get_account_info",
    "get_account",
    "get_account_details",
)
_POSITIONS_TOOL_PRIORITY: tuple[str, ...] = (
    "get_all_positions",
    "get_positions",
    "list_positions",
)
_QUOTE_TOOL_PRIORITY: tuple[str, ...] = (
    "get_stock_quote",
    "get_latest_quote",
    "get_stock_latest_quote",
    "get_latest_trade",
    "get_stock_latest_trade",
)
_READ_ONLY_EXACT_TOOLS: frozenset[str] = frozenset(
    {
        "get_orders",
        "get_order",
        "get_order_by_id",
        "get_open_position",
        "get_asset",
        "get_all_assets",
        "get_assets",
        "get_clock",
        "get_calendar",
        "get_bars",
        "get_corporate_announcements",
        "get_portfolio_history",
        "get_watchlists",
        "get_watchlist_by_id",
        "get_crypto_bars",
        "get_crypto_quotes",
        "get_crypto_trades",
        "get_crypto_snapshot",
        "get_option_contracts",
        "get_option_chain",
        "get_option_snapshot",
    }
)
_READ_ONLY_PREFIXES: tuple[str, ...] = (
    "get_account",
    "get_latest_",
    "get_stock_",
)

_NUMBER_RE = re.compile(r"[-+]?\$?\s*([0-9][0-9,]*(?:\.[0-9]+)?)")
_TERMINAL_ORDER_STATUSES: frozenset[str] = frozenset(
    {"filled", "canceled", "cancelled", "expired", "rejected", "done_for_day", "replaced"}
)
_STOP_ORDER_TYPES_SET: frozenset[str] = frozenset(
    {"stop", "stop_limit", "trailing_stop", "stp", "stp_lmt", "trail", "trail_limit"}
)


def _extract_quote_price(payload: Any) -> Optional[float]:
    if isinstance(payload, list):
        payload = payload[0] if payload else None
    if isinstance(payload, dict) and isinstance(payload.get("quote"), dict):
        payload = payload["quote"]
    if not isinstance(payload, dict):
        return None
    for key in ("price", "ask", "ask_price", "ap", "last", "last_price", "close", "c", "p", "bid", "bid_price", "bp"):
        val = _optional_float(payload.get(key))
        if val is not None and val > 0:
            return val
    return None


def _parse_open_orders_payload(
    payload: Any,
    *,
    default_vtype: VenueType = VenueType.EQUITY,
    price_scale: float = 1.0,
    side_field: Optional[str] = None,
    conditional_limit_price: Optional[dict[str, str]] = None,
) -> Optional[list[dict[str, Any]]]:
    """Parse upstream open-orders JSON payload into normalized open order dicts."""
    if isinstance(payload, dict):
        if isinstance(payload.get("orders"), list):
            items: Any = payload["orders"]
        elif isinstance(payload.get("open_orders"), list):
            items = payload["open_orders"]
        elif any(k in payload for k in ("symbol", "ticker", "market_ticker")):
            items = [payload]
        else:
            return None
    elif isinstance(payload, list):
        items = payload
    elif isinstance(payload, str) and ("no open orders" in payload.lower() or payload.strip() == "[]"):
        return []
    else:
        return None

    cond_map = (
        {str(k).strip().lower(): str(v).strip() for k, v in conditional_limit_price.items()}
        if conditional_limit_price
        else {}
    )

    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").strip().lower()
        if status in _TERMINAL_ORDER_STATUSES:
            continue
        raw_sym = item.get("symbol") or item.get("ticker") or item.get("market_ticker")
        sym = str(raw_sym or "").strip().upper()
        if not sym:
            continue

        # Handle Kalshi where `action` is buy/sell and `side` is yes/no.
        raw_side_candidate = item.get("action") if side_field == "side" else (item.get("side") or item.get("action"))
        if not raw_side_candidate:
            raw_side_candidate = item.get("action") or item.get("side")
        raw_side = str(raw_side_candidate or "").strip().upper()
        if raw_side in {"BID", "LONG"}:
            raw_side = "BUY"
        elif raw_side in {"ASK", "SHORT"}:
            raw_side = "SELL"
        if raw_side not in {"BUY", "SELL"}:
            continue

        qty = _optional_float(
            item.get("qty")
            if item.get("qty") is not None
            else (
                item.get("quantity")
                if item.get("quantity") is not None
                else (
                    item.get("totalQuantity")
                    if item.get("totalQuantity") is not None
                    else (item.get("count") if item.get("count") is not None else item.get("remaining_count"))
                )
            )
        )
        filled_qty = _optional_float(item.get("filled_qty") or item.get("filled_quantity") or item.get("filledQuantity") or item.get("fill_count")) or 0.0
        rem_raw = _optional_float(item.get("remaining_qty") or item.get("remainingQuantity") or item.get("leavesQty") or item.get("remaining_count"))
        rem_qty = rem_raw if rem_raw is not None else (max(0.0, qty - filled_qty) if qty is not None else None)
        if rem_qty is None or rem_qty <= 0:
            continue

        otype = str(item.get("order_type") or item.get("orderType") or item.get("type") or item.get("ord_type") or "").strip().lower()
        oclass = str(item.get("order_class") or "").strip().lower()

        raw_lmt: Optional[float] = None
        if cond_map and side_field:
            cond_side = str(item.get(side_field) or "").strip().lower()
            if cond_side in cond_map:
                raw_lmt = _optional_float(item.get(cond_map[cond_side]))
        if raw_lmt is None:
            raw_lmt = _optional_float(
                item.get("limit_price")
                or item.get("lmtPrice")
                or item.get("price")
                or item.get("yes_price")
                or item.get("no_price")
            )
        raw_stp = _optional_float(item.get("stop_price") or item.get("auxPrice") or item.get("stop"))
        lmt_px = (raw_lmt * price_scale) if raw_lmt is not None and raw_lmt > 0 else None
        stp_px = (raw_stp * price_scale) if raw_stp is not None and raw_stp > 0 else None

        ac = str(item.get("asset_class") or item.get("secType") or "").strip().lower()
        if is_occ_option_symbol(sym) or "option" in ac or ac == "opt":
            vtype = VenueType.OPTIONS
        elif "crypto" in ac or "/" in sym:
            vtype = VenueType.CRYPTO
        elif "fut" in ac:
            vtype = VenueType.FUTURES
        else:
            vtype = default_vtype

        out.append(
            {
                "id": str(item.get("id") or item.get("order_id") or item.get("orderId") or ""),
                "symbol": sym,
                "side": raw_side,
                "qty": qty if qty is not None else rem_qty,
                "remaining_qty": rem_qty,
                "order_type": otype,
                "order_class": oclass,
                "limit_price": lmt_px,
                "stop_price": stp_px,
                "status": status,
                "venue_type": vtype,
                "is_protective_stop": bool(otype in _STOP_ORDER_TYPES_SET or oclass == "oco" or item.get("is_protective_stop") is True),
            }
        )
    return out


def _parse_finite_float(raw: Any, *, field_name: str, symbol: str = "UNKNOWN", side: str = "BUY") -> float:
    """Parse int/float/numeric string to finite float, raising OrderNormalizationError on NaN/Inf/bad input."""
    if isinstance(raw, bool):
        raise OrderNormalizationError(
            "INVALID_ORDER_PAYLOAD",
            f"Field {field_name!r} must be numeric, got boolean",
            symbol=symbol,
            side=side,
        )
    if isinstance(raw, str):
        cleaned = raw.strip().replace(",", "").lstrip("$")
        if not cleaned:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Field {field_name!r} is empty",
                symbol=symbol,
                side=side,
            )
        raw = cleaned
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise OrderNormalizationError(
            "INVALID_ORDER_PAYLOAD",
            f"Field {field_name!r} must be numeric (got {raw!r})",
            symbol=symbol,
            side=side,
        ) from exc
    if not math.isfinite(val):
        raise OrderNormalizationError(
            "RFC8785_NON_FINITE_REJECTED",
            f"Field {field_name!r} must be finite (got {raw!r})",
            symbol=symbol,
            side=side,
        )
    return val


def _optional_float(raw: Any) -> Optional[float]:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        cleaned = raw.strip().replace(",", "").lstrip("$")
        if not cleaned:
            return None
        try:
            val = float(cleaned)
        except ValueError:
            return None
    else:
        try:
            val = float(raw)
        except (TypeError, ValueError):
            return None
    return val if math.isfinite(val) else None


def _extract_stop_price(args: dict[str, Any], *, symbol: str, side: str) -> Optional[float]:
    bare_val: Optional[float] = None
    for key in ("stop_price", "stop_loss_price"):
        if args.get(key) is not None and args.get(key) != "":
            val = _parse_finite_float(args[key], field_name=key, symbol=symbol, side=side)
            if val <= 0:
                raise OrderNormalizationError(
                    "INVALID_STOP_LOSS_DIRECTION",
                    f"{key} must be positive (got {val})",
                    symbol=symbol,
                    side=side,
                )
            bare_val = val
            break

    nested_val: Optional[float] = None
    stop_loss = args.get("stop_loss")
    if stop_loss is not None and stop_loss != "":
        if isinstance(stop_loss, dict):
            raw = stop_loss.get("stop_price")
            if raw is None:
                raw = stop_loss.get("limit_price")
            if raw is not None and raw != "":
                nested_val = _parse_finite_float(raw, field_name="stop_loss.stop_price", symbol=symbol, side=side)
        else:
            nested_val = _parse_finite_float(stop_loss, field_name="stop_loss", symbol=symbol, side=side)
        if nested_val is not None and nested_val <= 0:
            raise OrderNormalizationError(
                "INVALID_STOP_LOSS_DIRECTION",
                f"stop_loss must be positive (got {nested_val})",
                symbol=symbol,
                side=side,
            )

    if bare_val is not None and nested_val is not None and abs(bare_val - nested_val) > 1e-9:
        raise OrderNormalizationError(
            "INVALID_STOP_LOSS_DIRECTION",
            f"Conflicting bare stop_price ({bare_val}) and nested stop_loss.stop_price ({nested_val}).",
            symbol=symbol,
            side=side,
        )
    return nested_val if nested_val is not None else bare_val


def _extract_target_price(args: dict[str, Any], *, symbol: str, side: str) -> Optional[float]:
    for key in ("target_price", "take_profit_price"):
        if args.get(key) is not None and args.get(key) != "":
            val = _parse_finite_float(args[key], field_name=key, symbol=symbol, side=side)
            if val <= 0:
                raise OrderNormalizationError(
                    "INVALID_TARGET_DIRECTION",
                    f"{key} must be positive (got {val})",
                    symbol=symbol,
                    side=side,
                )
            return val

    take_profit = args.get("take_profit")
    if take_profit is None or take_profit == "":
        return None
    if isinstance(take_profit, dict):
        raw = take_profit.get("limit_price")
        if raw is None:
            raw = take_profit.get("price")
        if raw is None:
            return None
        val = _parse_finite_float(raw, field_name="take_profit.limit_price", symbol=symbol, side=side)
    else:
        val = _parse_finite_float(take_profit, field_name="take_profit", symbol=symbol, side=side)
    if val <= 0:
        raise OrderNormalizationError(
            "INVALID_TARGET_DIRECTION",
            f"take_profit must be positive (got {val})",
            symbol=symbol,
            side=side,
        )
    return val


def _parse_text_account_kv(text: str) -> dict[str, Any]:
    """Best-effort parser for human-formatted Alpaca account text outputs."""
    out: dict[str, Any] = {}
    patterns = {
        "account_number": re.compile(r"Account\s*(?:ID|Number|#)?\s*[:=]\s*([A-Za-z0-9_-]+)", re.IGNORECASE),
        "equity": re.compile(r"(?<!Last\s)\bEquity\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE),
        "portfolio_value": re.compile(r"\bPortfolio\s*Value\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE),
        "settled_cash": re.compile(r"\bSettled\s*Cash\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE),
        "cash": re.compile(r"(?<!Settled\s)\bCash\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE),
        "non_marginable_buying_power": re.compile(
            r"\bNon[- ]?Marginable\s*Buying\s*Power\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)",
            re.IGNORECASE,
        ),
        "buying_power": re.compile(
            r"(?<!Non[- ]Marginable\s)(?<!Non\sMarginable\s)\bBuying\s*Power\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)",
            re.IGNORECASE,
        ),
        "last_equity": re.compile(r"\bLast\s*Equity\b\s*[:=]\s*([-+]?\$?\s*[0-9][0-9,]*(?:\.[0-9]+)?)", re.IGNORECASE),
    }
    for key, pat in patterns.items():
        m = pat.search(text)
        if m:
            out[key] = m.group(1).strip()
    return out


class AlpacaMCPAdapter(UpstreamMCPAdapter):
    """Adapter for `alpacahq/alpaca-mcp-server` (v1 and v2 tool schemas)."""

    name = "alpaca"
    venue = "alpaca"
    auto_quote_lookup: bool = True
    upstream_env_allowlist: tuple[str, ...] = (
        "APCA_API_KEY_ID",
        "APCA_API_SECRET_KEY",
        "APCA_API_BASE_URL",
        "ALPACA_API_KEY",
        "ALPACA_SECRET_KEY",
        "ALPACA_PAPER_TRADE",
        "PAPER",
    )

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in _ORDER_TOOLS:
            return "order"
        if cleaned in _CANCEL_TOOLS:
            return "cancel"
        if cleaned in _ACCOUNT_TOOL_PRIORITY:
            return "account_read"
        if cleaned in _POSITIONS_TOOL_PRIORITY:
            return "positions_read"
        if cleaned in _BLOCKED_MUTATION_TOOLS:
            return "blocked"
        if cleaned in _READ_ONLY_EXACT_TOOLS or cleaned.startswith(_READ_ONLY_PREFIXES):
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in _ACCOUNT_TOOL_PRIORITY:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in _POSITIONS_TOOL_PRIORITY:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in _ORDER_LOOKUP_TOOL_PRIORITY:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in _ORDERS_LIST_TOOL_PRIORITY:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        by_lower = {t.lower(): t for t in available_tools}
        for candidate in _QUOTE_TOOL_PRIORITY:
            if candidate in by_lower:
                return by_lower[candidate]
        return None

    def parse_quote_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        symbol: str,
    ) -> Optional[float]:
        del tool_name, symbol
        payload = extract_mcp_payload(result)
        return _extract_quote_price(payload)

    def parse_orders_response(
        self,
        tool_name: str,
        result: dict[str, Any],
        *,
        now: Optional[datetime] = None,
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        payload = extract_mcp_payload(result)
        return _parse_open_orders_payload(payload, default_vtype=VenueType.EQUITY, price_scale=1.0)

    def inspect_order_for_cancel(
        self,
        order_id: str,
        lookup_result: dict[str, Any],
    ) -> tuple[bool, str, str]:
        payload = extract_mcp_payload(lookup_result)
        target: Optional[dict[str, Any]] = None
        items_seen = False
        if isinstance(payload, dict):
            if isinstance(payload.get("orders"), list):
                items_seen = True
                for item in payload["orders"]:
                    if isinstance(item, dict) and str(item.get("id") or item.get("order_id") or "") == order_id:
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
                if isinstance(item, dict) and str(item.get("id") or item.get("order_id") or "") == order_id:
                    target = item
                    break

        if target is None:
            if items_seen:
                return False, "ORDER_NOT_CANCELLABLE", f"Order {order_id!r} was not found among open/cancellable orders."
            return False, "ORDER_NOT_CANCELLABLE", f"Could not verify status of order {order_id!r} before cancellation (fail closed)."

        otype = str(
            target.get("order_type")
            or target.get("orderType")
            or target.get("type")
            or target.get("ord_type")
            or ""
        ).strip().lower()
        oclass = str(target.get("order_class") or "").strip().lower()
        if (
            otype in {"stop", "stop_limit", "trailing_stop", "stp", "stp_lmt", "trail", "trail_limit"}
            or oclass == "oco"
            or target.get("is_protective_stop") is True
        ):
            return (
                False,
                "PROTECTIVE_STOP_CANCEL_BLOCKED",
                f"Cannot cancel protective stop-loss order {order_id!r} (type={otype or oclass}); stop-loss removal is blocked.",
            )

        status = str(target.get("status") or "").strip().lower()
        if status in {"filled", "canceled", "cancelled", "expired", "rejected", "done_for_day"}:
            return (
                False,
                "ORDER_NOT_CANCELLABLE",
                f"Order {order_id!r} is already {status!r} and is not an unfilled open order.",
            )
        return True, "OK", "Unfilled non-stop order eligible for risk-reducing cancellation."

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
        if cleaned_tool == "place_multi_leg_option_order":
            raise OrderNormalizationError(
                "MULTI_LEG_ORDER_FORBIDDEN",
                "Multi-leg option orders ('place_multi_leg_option_order') are rejected; only single-leg orders are inspected.",
            )
        if cleaned_tool not in _ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized Alpaca order tool.",
            )

        order_class = str(arguments.get("order_class") or "").strip().lower()
        if order_class == "mleg":
            raise OrderNormalizationError(
                "MULTI_LEG_ORDER_FORBIDDEN",
                "Multi-leg orders (order_class='mleg') are rejected; only single-leg orders are inspected.",
            )

        legs = arguments.get("legs")
        first_leg: dict[str, Any] = {}
        if legs is not None:
            if not isinstance(legs, list):
                raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order tool field 'legs' must be a list.")
            if len(legs) > 1:
                raise OrderNormalizationError(
                    "MULTI_LEG_ORDER_FORBIDDEN",
                    f"Multi-leg orders with {len(legs)} legs are rejected; ClearFills refuses to inspect only legs[0].",
                )
            if len(legs) == 1:
                if not isinstance(legs[0], dict):
                    raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order field 'legs[0]' must be a JSON object.")
                first_leg = legs[0]

        top_symbol = arguments.get("symbol") or arguments.get("ticker")
        leg_symbol = first_leg.get("symbol")
        if (
            isinstance(top_symbol, str)
            and top_symbol.strip()
            and isinstance(leg_symbol, str)
            and leg_symbol.strip()
            and top_symbol.strip().upper() != leg_symbol.strip().upper()
        ):
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Conflicting symbols between top-level {top_symbol!r} and legs[0] {leg_symbol!r}.",
                symbol=top_symbol.strip().upper(),
            )
        raw_symbol = top_symbol or leg_symbol
        if not isinstance(raw_symbol, str) or not raw_symbol.strip():
            raise OrderNormalizationError("MISSING_SYMBOL", "Order tool arguments missing non-empty 'symbol'.")
        symbol = raw_symbol.strip().upper()

        top_side = arguments.get("side")
        leg_side = first_leg.get("side")
        if (
            isinstance(top_side, str)
            and top_side.strip()
            and isinstance(leg_side, str)
            and leg_side.strip()
            and top_side.strip().upper() != leg_side.strip().upper()
        ):
            raise OrderNormalizationError(
                "INVALID_SIDE",
                f"Conflicting sides between top-level {top_side!r} and legs[0] {leg_side!r}.",
                symbol=symbol,
            )
        raw_side = top_side or leg_side
        if not isinstance(raw_side, str) or not raw_side.strip():
            raise OrderNormalizationError("INVALID_SIDE", "Order tool arguments missing 'side'.", symbol=symbol)
        side_norm = raw_side.strip().upper()
        if side_norm not in {"BUY", "SELL"}:
            raise OrderNormalizationError(
                "INVALID_SIDE",
                f"Unsupported order side {raw_side!r}; expected 'buy' or 'sell'.",
                symbol=symbol,
            )
        side = Side(side_norm)

        raw_limit = arguments.get("limit_price")
        if raw_limit is None:
            raw_limit = arguments.get("price")
        limit_price: Optional[float] = None
        if raw_limit is not None and raw_limit != "":
            limit_price = _parse_finite_float(raw_limit, field_name="limit_price", symbol=symbol, side=side.value)
            if limit_price <= 0:
                raise OrderNormalizationError(
                    "MISSING_REFERENCE_PRICE",
                    f"limit_price must be positive (got {limit_price}).",
                    symbol=symbol,
                    side=side.value,
                )

        raw_type = arguments.get("order_type")
        if raw_type is None or raw_type == "":
            raw_type = arguments.get("type")
        if raw_type is None or str(raw_type).strip() == "":
            # Fail closed when order_type is omitted without a limit_price
            order_type = OrderType.LIMIT if limit_price is not None else OrderType.MARKET
        else:
            type_norm = str(raw_type).strip().lower()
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
            if type_norm not in type_map:
                raise OrderNormalizationError(
                    "UNSUPPORTED_ORDER_TYPE",
                    f"Unsupported or unbounded order type {raw_type!r}.",
                    symbol=symbol,
                    side=side.value,
                )
            order_type = type_map[type_norm]

        # Reject fake limit_price on MARKET / STOP orders (prevents notional & confirm_above_usd spoofing)
        if order_type in (OrderType.MARKET, OrderType.STOP) and limit_price is not None:
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a limit_price (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        stop_price = _extract_stop_price(arguments, symbol=symbol, side=side.value)
        target_price = _extract_target_price(arguments, symbol=symbol, side=side.value)

        raw_qty = arguments.get("quantity")
        if raw_qty is None:
            raw_qty = arguments.get("qty")
        if raw_qty is None and first_leg:
            raw_qty = first_leg.get("quantity") if first_leg.get("quantity") is not None else first_leg.get("qty")
        raw_notional = arguments.get("notional")

        if (raw_qty is not None and raw_qty != "") and (raw_notional is not None and raw_notional != ""):
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Order tool arguments specify both quantity ('qty'/'quantity') and 'notional'; specify only one.",
                symbol=symbol,
                side=side.value,
            )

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
            if first_leg and first_leg.get("ratio_qty") is not None:
                ratio = _parse_finite_float(
                    first_leg.get("ratio_qty"), field_name="legs[0].ratio_qty", symbol=symbol, side=side.value
                )
                if ratio <= 0:
                    raise OrderNormalizationError(
                        "INVALID_ORDER_QUANTITY",
                        f"legs[0].ratio_qty must be > 0 (got {ratio}).",
                        symbol=symbol,
                        side=side.value,
                    )
                quantity *= ratio
        elif raw_notional is not None and raw_notional != "":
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
                "Order tool arguments missing positive 'quantity'/'qty' or 'notional'.",
                symbol=symbol,
                side=side.value,
            )

        cleaned_tool = tool_name.strip().lower()
        raw_sec_type = str(
            arguments.get("asset_class")
            or arguments.get("secType")
            or arguments.get("sec_type")
            or ""
        ).strip().lower()
        if cleaned_tool == "place_crypto_order" or "/" in symbol or "crypto" in raw_sec_type:
            venue_type = VenueType.CRYPTO
        elif cleaned_tool == "place_option_order" or "option" in raw_sec_type or is_occ_option_symbol(symbol):
            venue_type = VenueType.OPTIONS
        elif "fut" in raw_sec_type:
            venue_type = VenueType.FUTURES
        else:
            venue_type = VenueType.EQUITY

        if policy is not None:
            _, sleeve = policy.resolve_sleeve(symbol)
            eff_require_stop = (
                sleeve.require_stop_loss
                if (sleeve is not None and sleeve.require_stop_loss is not None)
                else policy.require_stop_loss
            )
            if eff_require_stop and stop_price is not None:
                stop_loss_obj = arguments.get("stop_loss")
                has_nested_bracket_stop = (
                    order_class in {"bracket", "oto"}
                    and isinstance(stop_loss_obj, dict)
                    and stop_loss_obj.get("stop_price") is not None
                    and stop_loss_obj.get("stop_price") != ""
                )
                if not has_nested_bracket_stop:
                    raise OrderNormalizationError(
                        "UNBRACKETED_STOP_LOSS",
                        (
                            "When policy.require_stop_loss is True, Alpaca requires order_class in {'bracket', 'oto'} "
                            "with nested stop_loss={'stop_price': ...}; bare or unbracketed stop_price args "
                            "are ignored by Alpaca and rejected by ClearFills."
                        ),
                        symbol=symbol,
                        side=side.value,
                        quantity=quantity,
                    )

        tif_raw = arguments.get("time_in_force")
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None

        ext_raw = arguments.get("extended_hours")
        outside_rth = bool(ext_raw) if isinstance(ext_raw, bool) else None

        conf_raw = _optional_float(arguments.get("confidence"))
        confidence = conf_raw if conf_raw is not None and 0.0 <= conf_raw <= 1.0 else 0.55

        strategy_id = str(arguments.get("strategy_id") or "alpaca_mcp").strip() or "alpaca_mcp"
        reasoning_trace = str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip()

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=self.venue,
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

        nav = (
            _optional_float(payload.get("equity"))
            or _optional_float(payload.get("portfolio_value"))
            or _optional_float(payload.get("nav_usd"))
        )
        if nav is None or nav <= 0:
            return None

        raw_cash = _optional_float(payload.get("settled_cash"))
        if raw_cash is None:
            raw_cash = _optional_float(payload.get("cash"))
        if raw_cash is None:
            raw_cash = _optional_float(payload.get("non_marginable_buying_power"))
        if raw_cash is None:
            raw_cash = _optional_float(payload.get("cash_usd"))
        # NEVER fall back to `buying_power` (2x-4x margin leverage masks insufficient cash).
        if raw_cash is None:
            return None
        cash_usd = max(0.0, raw_cash)

        last_equity = _optional_float(payload.get("last_equity"))
        daily_pnl_usd = _optional_float(payload.get("daily_pnl_usd"))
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

        account_id = str(
            payload.get("account_number")
            or payload.get("id")
            or payload.get("account_id")
            or (current.account_id if current else "ALPACA-ACCOUNT")
        ).strip() or "ALPACA-ACCOUNT"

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
            elif "symbol" in payload and "qty" in payload:
                items = [payload]
            else:
                return None
        elif isinstance(payload, list):
            items = payload
        elif isinstance(payload, str) and ("no open positions" in payload.lower() or payload.strip() == "[]"):
            return []
        else:
            return None

        positions: list[Position] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sym = str(item.get("symbol") or "").strip().upper()
            raw_qty = _optional_float(item.get("qty") if item.get("qty") is not None else item.get("quantity"))
            if not sym or raw_qty is None or raw_qty == 0:
                continue
            side_str = str(item.get("side") or "").strip().lower()
            signed_qty = -abs(raw_qty) if side_str == "short" else raw_qty
            cur_px = _optional_float(item.get("current_price"))
            avg_px = _optional_float(item.get("avg_entry_price"))
            if cur_px is None or cur_px <= 0:
                cur_px = avg_px
            if avg_px is None or avg_px <= 0:
                avg_px = cur_px
            if cur_px is None or avg_px is None or cur_px <= 0 or avg_px <= 0:
                continue
            unrealized = _optional_float(item.get("unrealized_pl") or item.get("unrealized_pnl_usd")) or 0.0
            asset_class = str(item.get("asset_class") or item.get("secType") or "").strip().lower()
            if "crypto" in asset_class or "/" in sym:
                vtype = VenueType.CRYPTO
            elif "option" in asset_class or is_occ_option_symbol(sym):
                vtype = VenueType.OPTIONS
            elif "fut" in asset_class:
                vtype = VenueType.FUTURES
            else:
                vtype = VenueType.EQUITY
            stop_px = _optional_float(item.get("stop_price"))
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


register_adapter("alpaca", AlpacaMCPAdapter)
register_adapter("auto", AlpacaMCPAdapter)
