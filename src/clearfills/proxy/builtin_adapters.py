"""First-class built-in ClearFills MCP adapters for Polymarket, Hyperliquid, Robinhood, Coinbase, and x402."""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any, Optional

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
from pydantic import ValidationError

from .adapters import (
    OrderNormalizationError,
    ToolKind,
    UpstreamMCPAdapter,
    extract_mcp_payload,
    register_adapter,
)
from .alpaca import (
    _extract_quote_price,
    _parse_open_orders_payload,
)

_STOP_ORDER_TYPES: frozenset[str] = frozenset(
    {"stop", "stop_limit", "trailing_stop", "stp", "stp_lmt", "trail", "trail_limit", "trigger"}
)
_TERMINAL_ORDER_STATUSES: frozenset[str] = frozenset(
    {"filled", "canceled", "cancelled", "expired", "rejected", "done_for_day", "replaced"}
)
_ATOMIC_INT_RE = re.compile(r"^\s*\d+\s*$")


def _optional_float(value: Any) -> Optional[float]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        val = float(value)
        return val if math.isfinite(val) else None
    if isinstance(value, str):
        cleaned = value.strip().replace(",", "").lstrip("$")
        if not cleaned:
            return None
        try:
            val = float(cleaned)
        except ValueError:
            return None
        return val if math.isfinite(val) else None
    return None


def _parse_finite_float(
    raw: Any,
    *,
    field_name: str,
    symbol: str,
    side: str = "BUY",
    code: str = "INVALID_ORDER_PAYLOAD",
) -> float:
    if isinstance(raw, bool):
        raise OrderNormalizationError(code, f"Field '{field_name}' must be numeric, not boolean.", symbol=symbol, side=side)
    val = _optional_float(raw)
    if val is None or not math.isfinite(val):
        raise OrderNormalizationError(code, f"Field '{field_name}' must be a finite number (got {raw!r}).", symbol=symbol, side=side)
    return val


def _extract_quote_timestamp(arguments: dict[str, Any]) -> Optional[datetime]:
    for key in ("quote_timestamp", "price_timestamp", "quote_as_of", "market_data_timestamp", "data_as_of"):
        raw = arguments.get(key)
        if raw is None or raw == "" or isinstance(raw, bool):
            continue
        if isinstance(raw, datetime):
            return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
        if isinstance(raw, (int, float)):
            val = float(raw)
            if math.isfinite(val) and val > 0:
                if val > 1e12:
                    val /= 1000.0
                return datetime.fromtimestamp(val, tz=timezone.utc)
        if isinstance(raw, str):
            text = raw.strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(text)
                return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                num = _optional_float(text)
                if num is not None and num > 0:
                    if num > 1e12:
                        num /= 1000.0
                    return datetime.fromtimestamp(num, tz=timezone.utc)
    return None


def _extract_stop_price_generic(
    arguments: dict[str, Any],
    *,
    symbol: str,
    side: str,
    extra_keys: tuple[str, ...] = (),
) -> Optional[float]:
    stop_obj = arguments.get("stop_loss")
    raw_stop: Any = None
    if isinstance(stop_obj, dict):
        raw_stop = stop_obj.get("stop_price") or stop_obj.get("trigger_px") or stop_obj.get("price")
    for key in (*extra_keys, "stop_price", "stop_loss_price", "stop_trigger_price", "trigger_px"):
        if raw_stop is None or raw_stop == "":
            raw_stop = arguments.get(key)
    if raw_stop is None or raw_stop == "":
        return None
    val = _parse_finite_float(raw_stop, field_name="stop_price", symbol=symbol, side=side)
    if val <= 0:
        raise OrderNormalizationError("INVALID_STOP_LOSS", f"stop_price must be positive (got {val}).", symbol=symbol, side=side)
    return val


def _extract_target_price_generic(arguments: dict[str, Any], *, symbol: str, side: str) -> Optional[float]:
    tp_obj = arguments.get("take_profit")
    raw_tp: Any = None
    if isinstance(tp_obj, dict):
        raw_tp = tp_obj.get("limit_price") or tp_obj.get("price")
    for key in ("target_price", "take_profit_price", "take_profit_limit_price"):
        if raw_tp is None or raw_tp == "":
            raw_tp = arguments.get(key)
    if raw_tp is None or raw_tp == "":
        return None
    val = _parse_finite_float(raw_tp, field_name="target_price", symbol=symbol, side=side)
    if val <= 0:
        raise OrderNormalizationError("INVALID_TARGET_DIRECTION", f"target_price must be positive (got {val}).", symbol=symbol, side=side)
    return val


def _inspect_cancel_generic(order_id: str, lookup_result: dict[str, Any]) -> tuple[bool, str, str]:
    payload = extract_mcp_payload(lookup_result)
    if isinstance(payload, dict) and isinstance(payload.get("order"), dict):
        payload = payload["order"]
    if not isinstance(payload, dict):
        return False, "CANCEL_ORDER_LOOKUP_UNPARSEABLE", f"Cannot verify order {order_id!r} prior to cancel (fail closed)."
    otype = str(
        payload.get("order_type")
        or payload.get("orderType")
        or payload.get("type")
        or payload.get("ord_type")
        or ""
    ).strip().lower()
    if otype in _STOP_ORDER_TYPES or payload.get("stop_price") is not None or payload.get("trigger_px") is not None:
        return False, "PROTECTIVE_STOP_CANCEL_BLOCKED", f"Order {order_id!r} is a protective stop ({otype or 'stop'}); cancel blocked."
    status = str(payload.get("status") or "").strip().lower()
    if status in _TERMINAL_ORDER_STATUSES:
        return False, "ORDER_NOT_CANCELLABLE", f"Order {order_id!r} is already in terminal state {status!r}."
    return True, "OK", "Cancel eligible."


def _normalize_side_str(raw: Any, *, symbol: str) -> Side:
    if not isinstance(raw, str) or not raw.strip():
        raise OrderNormalizationError("INVALID_SIDE", "Order missing valid 'side'.", symbol=symbol)
    low = raw.strip().lower()
    if low in {"buy", "b", "bid", "long", "buy_to_open", "buy_to_close"}:
        return Side.BUY
    if low in {"sell", "s", "a", "ask", "short", "sell_to_open", "sell_to_close"}:
        return Side.SELL
    raise OrderNormalizationError("INVALID_SIDE", f"Unsupported order side {raw!r}.", symbol=symbol)


def _normalize_order_type_str(raw: Any, *, has_limit: bool, symbol: str, side: str) -> tuple[OrderType, Optional[str]]:
    if raw is None or str(raw).strip() == "":
        return (OrderType.LIMIT if has_limit else OrderType.MARKET), None
    low = str(raw).strip().lower()
    if low in {"limit", "lmt", "post_only", "alo"}:
        return OrderType.LIMIT, None
    if low in {"gtc", "gtd", "ioc", "fok", "fak", "day"}:
        return (OrderType.LIMIT if has_limit else OrderType.MARKET), low.upper()
    if low in {"market", "mkt"}:
        return OrderType.MARKET, None
    if low in {"stop", "stp", "stop_market"}:
        return OrderType.STOP, None
    if low in {"stop_limit", "stp_lmt", "stop-limit"}:
        return OrderType.STOP_LIMIT, None
    raise OrderNormalizationError(
        "UNSUPPORTED_ORDER_TYPE",
        f"Unsupported or unbounded order type {raw!r}.",
        symbol=symbol,
        side=side,
    )


# ---------------------------------------------------------------------------
# 1. Polymarket CLOB Adapter
# ---------------------------------------------------------------------------

class PolymarketMCPAdapter(UpstreamMCPAdapter):
    """Built-in adapter for Polymarket CLOB MCP servers."""

    name = "polymarket"
    venue = "polymarket"
    upstream_env_allowlist = (
        "POLYMARKET_API_KEY",
        "POLYMARKET_API_SECRET",
        "POLYMARKET_API_PASSPHRASE",
        "POLYMARKET_PRIVATE_KEY",
        "POLYMARKET_FUNDER",
        "CLOB_API_KEY",
        "CLOB_SECRET",
        "CLOB_PASS_PHRASE",
    )

    _ORDER_TOOLS: frozenset[str] = frozenset(
        {"create_order", "place_order", "submit_order", "buy_shares", "sell_shares"}
    )
    _CANCEL_TOOLS: frozenset[str] = frozenset({"cancel_order", "cancel_market_order"})
    _BLOCKED_TOOLS: frozenset[str] = frozenset(
        {
            "cancel_all_orders",
            "cancel_all",
            "withdraw",
            "transfer",
            "merge_positions",
            "split_position",
            "redeem_positions",
        }
    )
    _ACCOUNT_TOOLS: tuple[str, ...] = ("get_balance", "get_collateral_balance", "get_account", "get_wallet_balance")
    _POSITIONS_TOOLS: tuple[str, ...] = ("get_positions", "list_positions", "get_portfolio")
    _ORDERS_LIST_TOOLS: tuple[str, ...] = ("get_open_orders", "get_orders", "list_orders")
    _ORDER_LOOKUP_TOOLS: tuple[str, ...] = ("get_order", "get_order_by_id")
    _QUOTE_TOOLS: tuple[str, ...] = ("get_price", "get_midpoint", "get_order_book", "get_market")
    _READ_TOOLS: frozenset[str] = frozenset(
        {
            "get_markets",
            "list_markets",
            "get_market",
            "get_event",
            "get_events",
            "search_markets",
            "get_order_book",
            "get_midpoint",
            "get_price",
            "get_spread",
            "get_trades",
            "get_open_orders",
            "get_orders",
            "list_orders",
            "get_order",
            "get_order_by_id",
        }
    )

    @staticmethod
    def calculate_collateral_notional_usd(side: Side, size: float, price: float, *, neg_risk: bool = False) -> float:
        """Compute exact binary-outcome USD collateral notional for Polymarket CLOB orders.

        For BUY: collateral = size * price.
        For SELL (binary outcome): collateral = size * (1 - price).
        """
        del neg_risk
        if side == Side.BUY:
            return float(size) * float(price)
        return float(size) * (1.0 - float(price))

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._ORDER_TOOLS:
            return "order"
        if cleaned in self._CANCEL_TOOLS:
            return "cancel"
        if cleaned in self._BLOCKED_TOOLS:
            return "blocked"
        if cleaned in self._ACCOUNT_TOOLS:
            return "account_read"
        if cleaned in self._POSITIONS_TOOLS:
            return "positions_read"
        if cleaned in self._READ_TOOLS:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ACCOUNT_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._POSITIONS_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDERS_LIST_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDER_LOOKUP_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._QUOTE_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def quote_symbol_arg(self, quote_tool: str) -> str:
        low = quote_tool.strip().lower()
        return "token_id" if low in {"get_price", "get_midpoint", "get_order_book"} else "market"

    def parse_quote_response(self, tool_name: str, result: dict[str, Any], symbol: str) -> Optional[float]:
        del tool_name, symbol
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict):
            for key in ("mid", "midpoint", "price", "ask", "best_ask", "last_trade_price", "bid"):
                val = _optional_float(payload.get(key))
                if val is not None and 0.0 < val <= 1.0:
                    return val
        return _extract_quote_price(payload)

    def parse_orders_response(
        self, tool_name: str, result: dict[str, Any], *, now: Optional[datetime] = None
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        return _parse_open_orders_payload(extract_mcp_payload(result), default_vtype=VenueType.PREDICTION_MARKET)

    def inspect_order_for_cancel(self, order_id: str, lookup_result: dict[str, Any]) -> tuple[bool, str, str]:
        return _inspect_cancel_generic(order_id, lookup_result)

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        del policy
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool not in self._ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized Polymarket order tool.",
            )
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order arguments must be a JSON object.")

        raw_sym = (
            arguments.get("token_id")
            or arguments.get("market")
            or arguments.get("market_id")
            or arguments.get("condition_id")
            or arguments.get("symbol")
            or arguments.get("asset_id")
            or arguments.get("slug")
        )
        if not isinstance(raw_sym, str) or not raw_sym.strip():
            raise OrderNormalizationError(
                "INVALID_SYMBOL",
                "Polymarket order missing required 'token_id', 'market', or 'symbol'.",
            )
        symbol = raw_sym.strip().upper()

        implied_side: Optional[Side] = None
        if cleaned_tool == "buy_shares":
            implied_side = Side.BUY
        elif cleaned_tool == "sell_shares":
            implied_side = Side.SELL

        raw_side = arguments.get("side") or arguments.get("action")
        if raw_side is not None and str(raw_side).strip() != "":
            parsed_side = _normalize_side_str(raw_side, symbol=symbol)
            if implied_side is not None and parsed_side != implied_side:
                raise OrderNormalizationError(
                    "INVALID_SIDE",
                    f"Tool {tool_name!r} implies {implied_side.value} but side={raw_side!r}.",
                    symbol=symbol,
                )
            side = parsed_side
        elif implied_side is not None:
            side = implied_side
        else:
            raise OrderNormalizationError("INVALID_SIDE", "Polymarket order missing 'side' (BUY/SELL).", symbol=symbol)

        raw_price = arguments.get("price")
        if raw_price is None or raw_price == "":
            raw_price = arguments.get("limit_price")

        has_price = raw_price is not None and raw_price != ""
        raw_ot = arguments.get("order_type") if arguments.get("order_type") not in (None, "") else arguments.get("type")
        order_type, implied_tif = _normalize_order_type_str(raw_ot, has_limit=has_price, symbol=symbol, side=side.value)

        if order_type in (OrderType.MARKET, OrderType.STOP) and has_price:
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a price/limit_price (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        neg_risk = bool(arguments.get("neg_risk", False))
        raw_prob_price: Optional[float] = None
        collateral_price: Optional[float] = None
        if has_price:
            raw_prob_price = _parse_finite_float(raw_price, field_name="price", symbol=symbol, side=side.value, code="INVALID_PRICE_BOUNDS")
            if raw_prob_price <= 0.0 or raw_prob_price > 1.0:
                raise OrderNormalizationError(
                    "INVALID_PRICE_BOUNDS",
                    f"Polymarket probability price must be in (0, 1] (got {raw_prob_price}).",
                    symbol=symbol,
                    side=side.value,
                )
            if side == Side.SELL:
                if raw_prob_price >= 1.0:
                    raise OrderNormalizationError(
                        "INVALID_PRICE_BOUNDS",
                        f"Polymarket binary SELL probability price must be strictly in (0, 1) (got {raw_prob_price}).",
                        symbol=symbol,
                        side=side.value,
                    )
                collateral_price = round(1.0 - raw_prob_price, 8)
            else:
                collateral_price = raw_prob_price

        raw_size = arguments.get("size")
        if raw_size is None or raw_size == "":
            raw_size = arguments.get("shares")
        if raw_size is None or raw_size == "":
            raw_size = arguments.get("amount")
        if raw_size is None or raw_size == "":
            raw_size = arguments.get("quantity")
        if raw_size is None or raw_size == "":
            raw_size = arguments.get("qty")
        raw_notional = arguments.get("notional") if arguments.get("notional") not in (None, "") else arguments.get("amount_usd")

        if (raw_size is not None and raw_size != "") and (raw_notional is not None and raw_notional != ""):
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Polymarket order specifies both share size ('size'/'shares'/'amount') and USD notional ('notional'/'amount_usd').",
                symbol=symbol,
                side=side.value,
            )

        if raw_size is not None and raw_size != "":
            quantity = _parse_finite_float(raw_size, field_name="size", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if quantity <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order size must be > 0 (got {quantity}).", symbol=symbol, side=side.value)
        elif raw_notional is not None and raw_notional != "":
            notional = _parse_finite_float(raw_notional, field_name="notional", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if notional <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order notional must be > 0 (got {notional}).", symbol=symbol, side=side.value)
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError("MARKET_ORDER_FORBIDDEN", "Market notional order is forbidden.", symbol=symbol, side=side.value)
            if collateral_price is None or collateral_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", "Notional order requires a valid probability price.", symbol=symbol, side=side.value)
            quantity = notional / collateral_price
        else:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                "Polymarket order missing positive 'size', 'shares', 'amount', or 'notional'.",
                symbol=symbol,
                side=side.value,
            )

        tif_raw = arguments.get("time_in_force") or arguments.get("tif") or implied_tif
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None
        quote_ts = _extract_quote_timestamp(arguments)

        collateral_usd = (
            self.calculate_collateral_notional_usd(side, quantity, raw_prob_price, neg_risk=neg_risk)
            if raw_prob_price is not None
            else None
        )
        base_trace = str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip()
        extra_meta = f"raw_price={raw_prob_price}, neg_risk={neg_risk}"
        if collateral_usd is not None:
            extra_meta += f", collateral_usd={collateral_usd:.4f}"
        reasoning_trace = f"{base_trace} [{extra_meta}]"

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=self.venue,
                venue_type=VenueType.PREDICTION_MARKET,
                symbol=symbol,
                side=side,
                order_type=order_type,
                quantity=quantity,
                limit_price=collateral_price,
                strategy_id=str(arguments.get("strategy_id") or "polymarket_mcp").strip() or "polymarket_mcp",
                reasoning_trace=reasoning_trace,
                time_in_force=time_in_force,
                quote_timestamp=quote_ts,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized Polymarket TradeProposal failed validation: {exc}",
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
        del tool_name, policy
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict) and isinstance(payload.get("account"), dict):
            payload = payload["account"]
        if not isinstance(payload, dict):
            return None
        cash = (
            _optional_float(payload.get("usdc_balance"))
            or _optional_float(payload.get("collateral"))
            or _optional_float(payload.get("balance"))
            or _optional_float(payload.get("cash_usd"))
            or _optional_float(payload.get("cash"))
        )
        nav = (
            _optional_float(payload.get("equity"))
            or _optional_float(payload.get("portfolio_value"))
            or _optional_float(payload.get("nav_usd"))
            or cash
        )
        if nav is None or nav <= 0 or cash is None:
            return None
        account_id = str(payload.get("address") or payload.get("account_id") or (current.account_id if current else "POLYMARKET-WALLET")).strip()
        return PortfolioSnapshot(
            account_id=account_id or "POLYMARKET-WALLET",
            nav_usd=nav,
            cash_usd=max(0.0, cash),
            open_positions=list(current.open_positions) if current else [],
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
        items = payload.get("positions") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return [] if isinstance(payload, str) and "no " in payload.lower() else None
        out: list[Position] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sym = str(item.get("token_id") or item.get("asset_id") or item.get("market") or item.get("symbol") or "").strip().upper()
            qty = _optional_float(item.get("size") if item.get("size") is not None else item.get("shares") or item.get("quantity"))
            if not sym or qty is None or qty == 0:
                continue
            cur_px = _optional_float(item.get("curPrice") or item.get("current_price") or item.get("price"))
            avg_px = _optional_float(item.get("avgPrice") or item.get("avg_entry_price")) or cur_px
            if cur_px is None or cur_px <= 0:
                cur_px = avg_px
            if cur_px is None or avg_px is None or cur_px <= 0 or avg_px <= 0:
                continue
            out.append(
                Position(
                    symbol=sym,
                    venue=self.venue,
                    venue_type=VenueType.PREDICTION_MARKET,
                    quantity=qty,
                    avg_entry_price=avg_px,
                    current_price=cur_px,
                    unrealized_pnl_usd=_optional_float(item.get("unrealized_pnl") or item.get("cashPnl")) or 0.0,
                )
            )
        return out


# ---------------------------------------------------------------------------
# 2. Hyperliquid Perps Adapter
# ---------------------------------------------------------------------------

class HyperliquidMCPAdapter(UpstreamMCPAdapter):
    """Built-in adapter for Hyperliquid Perpetuals MCP servers."""

    name = "hyperliquid"
    venue = "hyperliquid"
    upstream_env_allowlist = (
        "HYPERLIQUID_PRIVATE_KEY",
        "HYPERLIQUID_WALLET_ADDRESS",
        "HYPERLIQUID_API_KEY",
        "HYPERLIQUID_ACCOUNT_ADDRESS",
        "HYPERLIQUID_TESTNET",
    )

    _ORDER_TOOLS: frozenset[str] = frozenset({"place_order", "order", "open_position", "submit_order"})
    _CANCEL_TOOLS: frozenset[str] = frozenset({"cancel_order", "cancel_by_cloid"})
    _BLOCKED_TOOLS: frozenset[str] = frozenset(
        {
            "cancel_all_orders",
            "cancel_all",
            "withdraw",
            "usd_transfer",
            "spot_transfer",
            "update_leverage",
            "set_leverage",
            "close_all_positions",
            "market_close",
        }
    )
    _ACCOUNT_TOOLS: tuple[str, ...] = (
        "get_account_state",
        "get_clearinghouse_state",
        "get_user_state",
        "get_account",
        "get_balance",
    )
    _POSITIONS_TOOLS: tuple[str, ...] = (
        "get_positions",
        "list_positions",
        "get_open_positions",
        "get_clearinghouse_state",
        "get_user_state",
    )
    _ORDERS_LIST_TOOLS: tuple[str, ...] = ("get_open_orders", "open_orders", "list_orders")
    _ORDER_LOOKUP_TOOLS: tuple[str, ...] = ("get_order_status", "get_order")
    _QUOTE_TOOLS: tuple[str, ...] = ("get_mid_price", "get_mark_price", "get_all_mids", "get_l2_book", "get_ticker")
    _READ_TOOLS: frozenset[str] = frozenset(
        {
            "get_meta",
            "get_all_mids",
            "get_mid_price",
            "get_l2_book",
            "get_mark_price",
            "get_ticker",
            "get_funding_history",
            "get_user_fills",
            "get_open_orders",
            "open_orders",
            "list_orders",
            "get_order_status",
            "get_order",
        }
    )

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._ORDER_TOOLS:
            return "order"
        if cleaned in self._CANCEL_TOOLS:
            return "cancel"
        if cleaned in self._BLOCKED_TOOLS:
            return "blocked"
        if cleaned in self._ACCOUNT_TOOLS:
            return "account_read"
        if cleaned in self._POSITIONS_TOOLS:
            return "positions_read"
        if cleaned in self._READ_TOOLS:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ACCOUNT_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._POSITIONS_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDERS_LIST_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDER_LOOKUP_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._QUOTE_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def quote_symbol_arg(self, quote_tool: str) -> str:
        return "coin" if quote_tool.strip().lower() in {"get_l2_book", "get_mid_price", "get_mark_price"} else "symbol"

    def parse_quote_response(self, tool_name: str, result: dict[str, Any], symbol: str) -> Optional[float]:
        del tool_name
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict):
            sym_u = symbol.strip().upper()
            if sym_u in payload:
                val = _optional_float(payload.get(sym_u))
                if val is not None and val > 0:
                    return val
            for key in ("mid", "markPx", "mark_price", "price", "px"):
                val = _optional_float(payload.get(key))
                if val is not None and val > 0:
                    return val
        return _extract_quote_price(payload)

    def parse_orders_response(
        self, tool_name: str, result: dict[str, Any], *, now: Optional[datetime] = None
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        payload = extract_mcp_payload(result)
        items = payload.get("orders") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return _parse_open_orders_payload(payload, default_vtype=VenueType.CRYPTO)
        normalized: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            coin = str(item.get("coin") or item.get("symbol") or "").strip().upper()
            if not coin:
                continue
            raw_s = str(item.get("side") or "").strip().upper()
            side = "BUY" if raw_s in {"B", "BUY", "LONG"} else ("SELL" if raw_s in {"A", "S", "SELL", "SHORT"} else "")
            sz = _optional_float(item.get("sz") if item.get("sz") is not None else item.get("size") or item.get("qty"))
            px = _optional_float(item.get("limitPx") or item.get("limit_px") or item.get("price"))
            if not side or sz is None or sz <= 0:
                continue
            normalized.append(
                {
                    "id": str(item.get("oid") or item.get("id") or ""),
                    "symbol": coin,
                    "side": side,
                    "qty": sz,
                    "remaining_qty": sz,
                    "limit_price": px,
                    "stop_price": _optional_float(item.get("triggerPx") or item.get("trigger_px")),
                    "venue_type": VenueType.CRYPTO,
                    "is_protective_stop": bool(item.get("isTrigger") or item.get("triggerPx") or item.get("trigger_px")),
                }
            )
        return normalized

    def inspect_order_for_cancel(self, order_id: str, lookup_result: dict[str, Any]) -> tuple[bool, str, str]:
        return _inspect_cancel_generic(order_id, lookup_result)

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool not in self._ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized Hyperliquid order tool.",
            )
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order arguments must be a JSON object.")

        raw_sym = arguments.get("coin") or arguments.get("symbol") or arguments.get("asset")
        if not isinstance(raw_sym, str) or not raw_sym.strip():
            raise OrderNormalizationError(
                "INVALID_SYMBOL",
                "Hyperliquid order missing required 'coin', 'symbol', or 'asset'.",
            )
        symbol = raw_sym.strip().upper()

        has_is_buy = "is_buy" in arguments and arguments["is_buy"] is not None
        raw_side = arguments.get("side")
        has_side = raw_side is not None and str(raw_side).strip() != ""
        if has_is_buy:
            if not isinstance(arguments["is_buy"], bool):
                raise OrderNormalizationError("INVALID_SIDE", "'is_buy' must be a boolean.", symbol=symbol)
            side_from_bool = Side.BUY if arguments["is_buy"] else Side.SELL
            if has_side:
                side_from_str = _normalize_side_str(raw_side, symbol=symbol)
                if side_from_str != side_from_bool:
                    raise OrderNormalizationError(
                        "INVALID_SIDE",
                        f"Conflicting is_buy={arguments['is_buy']} and side={raw_side!r}.",
                        symbol=symbol,
                    )
            side = side_from_bool
        elif has_side:
            side = _normalize_side_str(raw_side, symbol=symbol)
        else:
            raise OrderNormalizationError("INVALID_SIDE", "Hyperliquid order missing 'is_buy' or 'side'.", symbol=symbol)

        reduce_only_raw = arguments.get("reduce_only")
        if reduce_only_raw is None:
            reduce_only_raw = arguments.get("reduceOnly")
        reduce_only = bool(reduce_only_raw) if reduce_only_raw is not None else False

        leverage: Optional[float] = None
        if arguments.get("leverage") is not None and arguments.get("leverage") != "":
            leverage = _parse_finite_float(
                arguments["leverage"],
                field_name="leverage",
                symbol=symbol,
                side=side.value,
                code="INVALID_LEVERAGE",
            )
            if leverage <= 0.0:
                raise OrderNormalizationError("INVALID_LEVERAGE", f"leverage must be > 0 (got {leverage}).", symbol=symbol, side=side.value)
            if policy is not None and not policy.allow_margin and leverage > 1.0 and not reduce_only:
                raise OrderNormalizationError(
                    "MARGIN_NOT_ALLOWED",
                    f"Hyperliquid leverage={leverage:g}x exceeds 1x while policy.allow_margin=False.",
                    symbol=symbol,
                    side=side.value,
                )

        raw_limit = arguments.get("limit_px")
        if raw_limit is None or raw_limit == "":
            raw_limit = arguments.get("limit_price")
        if raw_limit is None or raw_limit == "":
            raw_limit = arguments.get("price")
        limit_price: Optional[float] = None
        if raw_limit is not None and raw_limit != "":
            limit_price = _parse_finite_float(raw_limit, field_name="limit_px", symbol=symbol, side=side.value)
            if limit_price <= 0:
                raise OrderNormalizationError(
                    "MISSING_REFERENCE_PRICE",
                    f"limit_px must be positive (got {limit_price}).",
                    symbol=symbol,
                    side=side.value,
                )

        # Support both string order_type and Hyperliquid native dict order_type
        raw_ot = arguments.get("order_type") if arguments.get("order_type") not in (None, "") else arguments.get("type")
        implied_tif: Optional[str] = None
        nested_trigger_px: Optional[float] = None
        if isinstance(raw_ot, dict):
            if "limit" in raw_ot and isinstance(raw_ot["limit"], dict):
                order_type = OrderType.LIMIT
                tif_cand = raw_ot["limit"].get("tif")
                if isinstance(tif_cand, str) and tif_cand.strip():
                    implied_tif = tif_cand.strip().upper()
            elif "trigger" in raw_ot and isinstance(raw_ot["trigger"], dict):
                trig = raw_ot["trigger"]
                order_type = OrderType.STOP if trig.get("isMarket") else OrderType.STOP_LIMIT
                if trig.get("triggerPx") is not None:
                    nested_trigger_px = _parse_finite_float(
                        trig["triggerPx"], field_name="order_type.trigger.triggerPx", symbol=symbol, side=side.value
                    )
            else:
                raise OrderNormalizationError(
                    "UNSUPPORTED_ORDER_TYPE",
                    f"Unsupported Hyperliquid order_type object: {list(raw_ot.keys())}.",
                    symbol=symbol,
                    side=side.value,
                )
        else:
            order_type, implied_tif = _normalize_order_type_str(
                raw_ot, has_limit=limit_price is not None, symbol=symbol, side=side.value
            )

        if order_type in (OrderType.MARKET, OrderType.STOP) and limit_price is not None:
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a limit_px (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        stop_price = _extract_stop_price_generic(
            arguments,
            symbol=symbol,
            side=side.value,
            extra_keys=("trigger_px", "triggerPx"),
        )
        if stop_price is None and nested_trigger_px is not None:
            if nested_trigger_px <= 0:
                raise OrderNormalizationError("INVALID_STOP_LOSS", "triggerPx must be > 0.", symbol=symbol, side=side.value)
            stop_price = nested_trigger_px
        target_price = _extract_target_price_generic(arguments, symbol=symbol, side=side.value)

        raw_sz = arguments.get("sz")
        if raw_sz is None or raw_sz == "":
            raw_sz = arguments.get("size")
        if raw_sz is None or raw_sz == "":
            raw_sz = arguments.get("quantity")
        if raw_sz is None or raw_sz == "":
            raw_sz = arguments.get("qty")
        raw_notional = arguments.get("notional") if arguments.get("notional") not in (None, "") else arguments.get("notional_usd")
        raw_margin = arguments.get("margin_usd") if arguments.get("margin_usd") not in (None, "") else arguments.get("collateral_usd")

        size_specs = sum(1 for x in (raw_sz, raw_notional, raw_margin) if x is not None and x != "")
        if size_specs > 1:
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Hyperliquid order specifies multiple sizing fields ('sz'/'size', 'notional', 'margin_usd'); specify only one.",
                symbol=symbol,
                side=side.value,
            )

        if raw_sz is not None and raw_sz != "":
            quantity = _parse_finite_float(raw_sz, field_name="sz", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if quantity <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order sz must be > 0 (got {quantity}).", symbol=symbol, side=side.value)
        elif raw_notional is not None and raw_notional != "":
            notional = _parse_finite_float(raw_notional, field_name="notional", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if notional <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order notional must be > 0 (got {notional}).", symbol=symbol, side=side.value)
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError("MARKET_ORDER_FORBIDDEN", "Market notional order is forbidden.", symbol=symbol, side=side.value)
            if limit_price is None or limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", "Notional order requires positive limit_px.", symbol=symbol, side=side.value)
            quantity = notional / limit_price
        elif raw_margin is not None and raw_margin != "":
            margin_usd = _parse_finite_float(raw_margin, field_name="margin_usd", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if margin_usd <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"margin_usd must be > 0 (got {margin_usd}).", symbol=symbol, side=side.value)
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError("MARKET_ORDER_FORBIDDEN", "Market margin order is forbidden.", symbol=symbol, side=side.value)
            if limit_price is None or limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", "Margin order requires positive limit_px.", symbol=symbol, side=side.value)
            eff_lev = leverage if leverage is not None else 1.0
            quantity = (margin_usd * eff_lev) / limit_price
        else:
            raise OrderNormalizationError("INVALID_ORDER_QUANTITY", "Hyperliquid order missing positive 'sz' or 'size'.", symbol=symbol, side=side.value)

        tif_raw = arguments.get("time_in_force") or arguments.get("tif") or implied_tif
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None
        quote_ts = _extract_quote_timestamp(arguments)

        meta_parts = [f"reduce_only={reduce_only}"]
        if leverage is not None:
            meta_parts.append(f"leverage={leverage:g}x")
        if limit_price is not None:
            meta_parts.append(f"notional_usd={quantity * limit_price:.4f}")
        base_trace = str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip()
        reasoning_trace = f"{base_trace} [{', '.join(meta_parts)}]"

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=self.venue,
                venue_type=VenueType.CRYPTO,
                symbol=symbol,
                side=side,
                order_type=order_type,
                quantity=quantity,
                limit_price=limit_price,
                stop_price=stop_price,
                target_price=target_price,
                strategy_id=str(arguments.get("strategy_id") or "hyperliquid_mcp").strip() or "hyperliquid_mcp",
                reasoning_trace=reasoning_trace,
                time_in_force=time_in_force,
                quote_timestamp=quote_ts,
                reduce_only=reduce_only,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized Hyperliquid TradeProposal failed validation: {exc}",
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
        del tool_name, policy
        payload = extract_mcp_payload(result)
        if not isinstance(payload, dict):
            return None
        margin_summary = payload.get("marginSummary") if isinstance(payload.get("marginSummary"), dict) else {}
        nav = (
            _optional_float(margin_summary.get("accountValue"))
            or _optional_float(payload.get("account_value"))
            or _optional_float(payload.get("equity"))
            or _optional_float(payload.get("nav_usd"))
        )
        cash = (
            _optional_float(payload.get("withdrawable"))
            or _optional_float(payload.get("available_balance"))
            or _optional_float(payload.get("cash_usd"))
            or _optional_float(payload.get("cash"))
        )
        if nav is None or nav <= 0 or cash is None:
            return None
        positions = self.parse_positions_response("get_clearinghouse_state", result, current, now=now)
        account_id = str(payload.get("address") or payload.get("account_id") or (current.account_id if current else "HYPERLIQUID-ACCOUNT")).strip()
        return PortfolioSnapshot(
            account_id=account_id or "HYPERLIQUID-ACCOUNT",
            nav_usd=nav,
            cash_usd=max(0.0, cash),
            open_positions=positions if positions is not None else (list(current.open_positions) if current else []),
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
            items = payload.get("assetPositions") if isinstance(payload.get("assetPositions"), list) else payload.get("positions")
        elif isinstance(payload, list):
            items = payload
        else:
            items = None
        if not isinstance(items, list):
            return None
        out: list[Position] = []
        for raw_item in items:
            if not isinstance(raw_item, dict):
                continue
            item = raw_item.get("position") if isinstance(raw_item.get("position"), dict) else raw_item
            coin = str(item.get("coin") or item.get("symbol") or "").strip().upper()
            szi = _optional_float(item.get("szi") if item.get("szi") is not None else item.get("size") or item.get("quantity"))
            if not coin or szi is None or szi == 0:
                continue
            entry_px = _optional_float(item.get("entryPx") or item.get("avg_entry_price"))
            pos_val = _optional_float(item.get("positionValue"))
            mark_px = _optional_float(item.get("markPx") or item.get("current_price"))
            if (mark_px is None or mark_px <= 0) and pos_val is not None and abs(szi) > 0:
                mark_px = abs(pos_val) / abs(szi)
            if mark_px is None or mark_px <= 0:
                mark_px = entry_px
            if entry_px is None or entry_px <= 0:
                entry_px = mark_px
            if mark_px is None or entry_px is None or mark_px <= 0 or entry_px <= 0:
                continue
            out.append(
                Position(
                    symbol=coin,
                    venue=self.venue,
                    venue_type=VenueType.CRYPTO,
                    quantity=szi,
                    avg_entry_price=entry_px,
                    current_price=mark_px,
                    unrealized_pnl_usd=_optional_float(item.get("unrealizedPnl") or item.get("unrealized_pnl_usd")) or 0.0,
                )
            )
        return out


# ---------------------------------------------------------------------------
# 3. Robinhood Equities & Options Adapter
# ---------------------------------------------------------------------------

class RobinhoodMCPAdapter(UpstreamMCPAdapter):
    """Built-in adapter for Robinhood Agentic/MCP equities and options tools."""

    name = "robinhood"
    venue = "robinhood"
    upstream_env_allowlist = (
        "ROBINHOOD_USERNAME",
        "ROBINHOOD_PASSWORD",
        "ROBINHOOD_MFA_CODE",
        "ROBINHOOD_API_KEY",
        "ROBINHOOD_PRIVATE_KEY",
        "ROBINHOOD_ACCESS_TOKEN",
    )

    _ORDER_TOOLS: frozenset[str] = frozenset(
        {"place_order", "submit_order", "buy_stock", "sell_stock", "place_option_order"}
    )
    _CANCEL_TOOLS: frozenset[str] = frozenset({"cancel_order", "cancel_stock_order", "cancel_option_order"})
    _BLOCKED_TOOLS: frozenset[str] = frozenset(
        {
            "cancel_all_orders",
            "close_position",
            "close_all_positions",
            "withdraw",
            "transfer_funds",
            "exercise_option",
            "place_multi_leg_option_order",
        }
    )
    _ACCOUNT_TOOLS: tuple[str, ...] = ("get_account", "get_account_info", "get_portfolio", "get_buying_power")
    _POSITIONS_TOOLS: tuple[str, ...] = ("get_positions", "get_open_positions", "get_stock_positions", "get_option_positions")
    _ORDERS_LIST_TOOLS: tuple[str, ...] = ("get_open_orders", "get_orders", "list_orders")
    _ORDER_LOOKUP_TOOLS: tuple[str, ...] = ("get_order", "get_order_by_id")
    _QUOTE_TOOLS: tuple[str, ...] = ("get_quote", "get_stock_quote", "get_latest_price", "get_option_market_data")
    _READ_TOOLS: frozenset[str] = frozenset(
        {
            "get_quote",
            "get_stock_quote",
            "get_latest_price",
            "get_option_market_data",
            "get_option_chain",
            "get_fundamentals",
            "get_historicals",
            "get_open_orders",
            "get_orders",
            "list_orders",
            "get_order",
            "get_order_by_id",
        }
    )

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._ORDER_TOOLS:
            return "order"
        if cleaned in self._CANCEL_TOOLS:
            return "cancel"
        if cleaned in self._BLOCKED_TOOLS:
            return "blocked"
        if cleaned in self._ACCOUNT_TOOLS:
            return "account_read"
        if cleaned in self._POSITIONS_TOOLS:
            return "positions_read"
        if cleaned in self._READ_TOOLS:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ACCOUNT_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._POSITIONS_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDERS_LIST_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDER_LOOKUP_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._QUOTE_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def parse_quote_response(self, tool_name: str, result: dict[str, Any], symbol: str) -> Optional[float]:
        del tool_name, symbol
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict):
            for key in ("last_trade_price", "ask_price", "mark_price", "adjusted_mark_price", "price", "bid_price"):
                val = _optional_float(payload.get(key))
                if val is not None and val > 0:
                    return val
        return _extract_quote_price(payload)

    def parse_orders_response(
        self, tool_name: str, result: dict[str, Any], *, now: Optional[datetime] = None
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        return _parse_open_orders_payload(extract_mcp_payload(result), default_vtype=VenueType.EQUITY)

    def inspect_order_for_cancel(self, order_id: str, lookup_result: dict[str, Any]) -> tuple[bool, str, str]:
        return _inspect_cancel_generic(order_id, lookup_result)

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        del policy
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool not in self._ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized Robinhood order tool.",
            )
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order arguments must be a JSON object.")

        raw_opt_sym = arguments.get("option_symbol")
        raw_sym = raw_opt_sym or arguments.get("symbol") or arguments.get("ticker")
        if not isinstance(raw_sym, str) or not raw_sym.strip():
            raise OrderNormalizationError(
                "INVALID_SYMBOL",
                "Robinhood order missing required 'symbol', 'ticker', or 'option_symbol'.",
            )
        symbol = raw_sym.strip().upper()

        implied_side: Optional[Side] = None
        if cleaned_tool == "buy_stock":
            implied_side = Side.BUY
        elif cleaned_tool == "sell_stock":
            implied_side = Side.SELL

        raw_side = arguments.get("side") or arguments.get("action") or arguments.get("position_effect_side")
        if raw_side is not None and str(raw_side).strip() != "":
            parsed_side = _normalize_side_str(raw_side, symbol=symbol)
            if implied_side is not None and parsed_side != implied_side:
                raise OrderNormalizationError(
                    "INVALID_SIDE",
                    f"Tool {tool_name!r} implies {implied_side.value} but side={raw_side!r}.",
                    symbol=symbol,
                )
            side = parsed_side
        elif implied_side is not None:
            side = implied_side
        else:
            raise OrderNormalizationError("INVALID_SIDE", "Robinhood order missing 'side'.", symbol=symbol)

        raw_limit = arguments.get("limit_price")
        if raw_limit is None or raw_limit == "":
            raw_limit = arguments.get("price")
        limit_price: Optional[float] = None
        if raw_limit is not None and raw_limit != "":
            limit_price = _parse_finite_float(raw_limit, field_name="limit_price", symbol=symbol, side=side.value)
            if limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", f"limit_price must be > 0 (got {limit_price}).", symbol=symbol, side=side.value)

        raw_ot = arguments.get("order_type") if arguments.get("order_type") not in (None, "") else arguments.get("type")
        order_type, implied_tif = _normalize_order_type_str(raw_ot, has_limit=limit_price is not None, symbol=symbol, side=side.value)

        if order_type in (OrderType.MARKET, OrderType.STOP) and limit_price is not None:
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a limit_price (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        stop_price = _extract_stop_price_generic(arguments, symbol=symbol, side=side.value)
        target_price = _extract_target_price_generic(arguments, symbol=symbol, side=side.value)

        raw_contracts = arguments.get("contracts")
        raw_qty = arguments.get("quantity")
        if raw_qty is None or raw_qty == "":
            raw_qty = arguments.get("shares")
        if raw_qty is None or raw_qty == "":
            raw_qty = raw_contracts
        if raw_qty is None or raw_qty == "":
            raw_qty = arguments.get("qty")
        raw_notional = arguments.get("notional") if arguments.get("notional") not in (None, "") else arguments.get("amount_usd")

        if (raw_qty is not None and raw_qty != "") and (raw_notional is not None and raw_notional != ""):
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Robinhood order specifies both quantity ('quantity'/'shares'/'contracts') and notional.",
                symbol=symbol,
                side=side.value,
            )

        inst_type = str(arguments.get("instrument_type") or arguments.get("asset_class") or "").strip().lower()
        is_option = (
            cleaned_tool == "place_option_order"
            or inst_type in {"option", "options", "opt"}
            or (isinstance(raw_opt_sym, str) and bool(raw_opt_sym.strip()))
            or (raw_contracts is not None and raw_contracts != "")
            or is_occ_option_symbol(symbol)
            or bool(arguments.get("strike") is not None and arguments.get("expiration_date"))
        )
        venue_type = VenueType.OPTIONS if is_option else VenueType.EQUITY

        if raw_qty is not None and raw_qty != "":
            quantity = _parse_finite_float(raw_qty, field_name="quantity", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if quantity <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order quantity must be > 0 (got {quantity}).", symbol=symbol, side=side.value)
        elif raw_notional is not None and raw_notional != "":
            notional = _parse_finite_float(raw_notional, field_name="notional", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if notional <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"Order notional must be > 0 (got {notional}).", symbol=symbol, side=side.value)
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError("MARKET_ORDER_FORBIDDEN", "Market notional order is forbidden.", symbol=symbol, side=side.value)
            if limit_price is None or limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", "Notional order requires positive limit_price.", symbol=symbol, side=side.value)
            mult = 100.0 if is_option else 1.0
            quantity = notional / (limit_price * mult)
        else:
            raise OrderNormalizationError("INVALID_ORDER_QUANTITY", "Robinhood order missing positive quantity/shares/contracts.", symbol=symbol, side=side.value)

        tif_raw = arguments.get("time_in_force") or arguments.get("tif") or implied_tif
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None
        ext_raw = arguments.get("extended_hours")
        outside_rth = bool(ext_raw) if isinstance(ext_raw, bool) else None
        quote_ts = _extract_quote_timestamp(arguments)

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
                strategy_id=str(arguments.get("strategy_id") or "robinhood_mcp").strip() or "robinhood_mcp",
                reasoning_trace=str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip(),
                time_in_force=time_in_force,
                outside_rth=outside_rth,
                quote_timestamp=quote_ts,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized Robinhood TradeProposal failed validation: {exc}",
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
        del tool_name, policy
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict) and isinstance(payload.get("account"), dict):
            payload = payload["account"]
        if not isinstance(payload, dict):
            return None
        nav = (
            _optional_float(payload.get("equity"))
            or _optional_float(payload.get("portfolio_equity"))
            or _optional_float(payload.get("market_value"))
            or _optional_float(payload.get("nav_usd"))
        )
        cash = (
            _optional_float(payload.get("settled_cash"))
            or _optional_float(payload.get("uninvested_cash"))
            or _optional_float(payload.get("cash"))
            or _optional_float(payload.get("cash_available_for_withdrawal"))
            or _optional_float(payload.get("cash_usd"))
        )
        if nav is None or nav <= 0 or cash is None:
            return None
        account_id = str(payload.get("account_number") or payload.get("account_id") or (current.account_id if current else "ROBINHOOD-ACCOUNT")).strip()
        return PortfolioSnapshot(
            account_id=account_id or "ROBINHOOD-ACCOUNT",
            nav_usd=nav,
            cash_usd=max(0.0, cash),
            open_positions=list(current.open_positions) if current else [],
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
        items = payload.get("positions") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return None
        out: list[Position] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sym = str(item.get("option_symbol") or item.get("symbol") or item.get("ticker") or "").strip().upper()
            qty = _optional_float(item.get("quantity") if item.get("quantity") is not None else item.get("shares") or item.get("contracts"))
            if not sym or qty is None or qty == 0:
                continue
            cur_px = _optional_float(item.get("current_price") or item.get("price") or item.get("mark_price"))
            avg_px = _optional_float(item.get("average_buy_price") or item.get("avg_entry_price")) or cur_px
            if cur_px is None or cur_px <= 0:
                cur_px = avg_px
            if cur_px is None or avg_px is None or cur_px <= 0 or avg_px <= 0:
                continue
            inst_type = str(item.get("instrument_type") or item.get("asset_class") or "").strip().lower()
            vtype = VenueType.OPTIONS if ("option" in inst_type or is_occ_option_symbol(sym)) else VenueType.EQUITY
            out.append(
                Position(
                    symbol=sym,
                    venue=self.venue,
                    venue_type=vtype,
                    quantity=qty,
                    avg_entry_price=avg_px,
                    current_price=cur_px,
                    unrealized_pnl_usd=_optional_float(item.get("unrealized_pnl") or item.get("unrealized_pnl_usd")) or 0.0,
                )
            )
        return out


# ---------------------------------------------------------------------------
# 4. Coinbase Advanced Trade Adapter
# ---------------------------------------------------------------------------

class CoinbaseMCPAdapter(UpstreamMCPAdapter):
    """Built-in adapter for Coinbase Advanced Trade MCP servers."""

    name = "coinbase"
    venue = "coinbase"
    upstream_env_allowlist = (
        "COINBASE_API_KEY",
        "COINBASE_API_SECRET",
        "COINBASE_KEY_NAME",
        "COINBASE_PRIVATE_KEY",
        "CDP_API_KEY_NAME",
        "CDP_API_KEY_PRIVATE_KEY",
    )

    _ORDER_TOOLS: frozenset[str] = frozenset({"create_order", "place_order", "buy_crypto", "sell_crypto"})
    _CANCEL_TOOLS: frozenset[str] = frozenset({"cancel_order", "cancel_orders"})
    _BLOCKED_TOOLS: frozenset[str] = frozenset(
        {"cancel_all_orders", "withdraw", "send_crypto", "transfer", "convert_quote", "commit_convert_trade"}
    )
    _ACCOUNT_TOOLS: tuple[str, ...] = ("get_accounts", "list_accounts", "get_account", "get_portfolio_breakdown", "get_balance")
    _POSITIONS_TOOLS: tuple[str, ...] = ("get_positions", "list_positions", "get_accounts", "list_accounts", "get_portfolio_breakdown")
    _ORDERS_LIST_TOOLS: tuple[str, ...] = ("list_orders", "get_orders", "get_open_orders")
    _ORDER_LOOKUP_TOOLS: tuple[str, ...] = ("get_order",)
    _QUOTE_TOOLS: tuple[str, ...] = ("get_product", "get_best_bid_ask", "get_ticker", "get_price", "get_market_trades")
    _READ_TOOLS: frozenset[str] = frozenset(
        {
            "list_products",
            "get_product",
            "get_best_bid_ask",
            "get_market_trades",
            "get_candles",
            "get_ticker",
            "get_price",
            "list_orders",
            "get_orders",
            "get_open_orders",
            "get_order",
        }
    )

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._ORDER_TOOLS:
            return "order"
        if cleaned in self._CANCEL_TOOLS:
            return "cancel"
        if cleaned in self._BLOCKED_TOOLS:
            return "blocked"
        if cleaned in self._ACCOUNT_TOOLS:
            return "account_read"
        if cleaned in self._POSITIONS_TOOLS:
            return "positions_read"
        if cleaned in self._READ_TOOLS:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ACCOUNT_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._POSITIONS_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_orders_list_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDERS_LIST_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_order_lookup_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ORDER_LOOKUP_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_quote_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._QUOTE_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def quote_symbol_arg(self, quote_tool: str) -> str:
        return "product_id" if quote_tool.strip().lower() in {"get_product", "get_market_trades"} else "symbol"

    def parse_quote_response(self, tool_name: str, result: dict[str, Any], symbol: str) -> Optional[float]:
        del tool_name, symbol
        payload = extract_mcp_payload(result)
        if isinstance(payload, dict):
            for key in ("price", "mid_market_price", "best_ask", "ask", "bid"):
                val = _optional_float(payload.get(key))
                if val is not None and val > 0:
                    return val
        return _extract_quote_price(payload)

    def parse_orders_response(
        self, tool_name: str, result: dict[str, Any], *, now: Optional[datetime] = None
    ) -> Optional[list[dict[str, Any]]]:
        del tool_name, now
        return _parse_open_orders_payload(extract_mcp_payload(result), default_vtype=VenueType.CRYPTO)

    def inspect_order_for_cancel(self, order_id: str, lookup_result: dict[str, Any]) -> tuple[bool, str, str]:
        return _inspect_cancel_generic(order_id, lookup_result)

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        del policy
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool not in self._ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized Coinbase order tool.",
            )
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Order arguments must be a JSON object.")

        raw_sym = arguments.get("product_id") or arguments.get("symbol")
        if not isinstance(raw_sym, str) or not raw_sym.strip():
            raise OrderNormalizationError("INVALID_SYMBOL", "Coinbase order missing required 'product_id' or 'symbol'.")
        symbol = raw_sym.strip().upper()

        implied_side: Optional[Side] = None
        if cleaned_tool == "buy_crypto":
            implied_side = Side.BUY
        elif cleaned_tool == "sell_crypto":
            implied_side = Side.SELL

        raw_side = arguments.get("side")
        if raw_side is not None and str(raw_side).strip() != "":
            parsed_side = _normalize_side_str(raw_side, symbol=symbol)
            if implied_side is not None and parsed_side != implied_side:
                raise OrderNormalizationError(
                    "INVALID_SIDE",
                    f"Tool {tool_name!r} implies {implied_side.value} but side={raw_side!r}.",
                    symbol=symbol,
                )
            side = parsed_side
        elif implied_side is not None:
            side = implied_side
        else:
            raise OrderNormalizationError("INVALID_SIDE", "Coinbase order missing 'side'.", symbol=symbol)

        # Unpack nested Coinbase Advanced Trade `order_configuration` if present
        cfg_branch: dict[str, Any] = {}
        cfg_order_type: Optional[OrderType] = None
        cfg_tif: Optional[str] = None
        order_cfg = arguments.get("order_configuration")
        if order_cfg is not None:
            if not isinstance(order_cfg, dict) or not order_cfg:
                raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "order_configuration must be a non-empty object.", symbol=symbol, side=side.value)
            populated = [(k, v) for k, v in order_cfg.items() if isinstance(v, dict)]
            if len(populated) != 1:
                raise OrderNormalizationError(
                    "AMBIGUOUS_ORDER_CONFIGURATION",
                    f"order_configuration must specify exactly one order type branch (got {list(order_cfg.keys())}).",
                    symbol=symbol,
                    side=side.value,
                )
            branch_key, cfg_branch = populated[0]
            b_low = branch_key.strip().lower()
            if b_low in {"limit_limit_gtc", "limit_limit_gtd", "limit_limit_fok", "sor_limit_ioc"}:
                cfg_order_type = OrderType.LIMIT
                cfg_tif = b_low.rsplit("_", 1)[-1].upper()
            elif b_low in {"market_market_ioc", "market_market_fok"}:
                cfg_order_type = OrderType.MARKET
                cfg_tif = b_low.rsplit("_", 1)[-1].upper()
            elif b_low in {"stop_limit_stop_limit_gtc", "stop_limit_stop_limit_gtd"}:
                cfg_order_type = OrderType.STOP_LIMIT
                cfg_tif = b_low.rsplit("_", 1)[-1].upper()
            elif b_low in {"trigger_bracket_gtc", "trigger_bracket_gtd"}:
                cfg_order_type = OrderType.LIMIT
                cfg_tif = b_low.rsplit("_", 1)[-1].upper()
            else:
                raise OrderNormalizationError(
                    "UNSUPPORTED_ORDER_TYPE",
                    f"Unsupported Coinbase order_configuration branch {branch_key!r}.",
                    symbol=symbol,
                    side=side.value,
                )

        def _arg(key: str, *aliases: str) -> Any:
            for k in (key, *aliases):
                v = cfg_branch.get(k)
                if v is not None and v != "":
                    return v
                v = arguments.get(k)
                if v is not None and v != "":
                    return v
            return None

        raw_limit = _arg("limit_price", "price")
        limit_price: Optional[float] = None
        if raw_limit is not None:
            limit_price = _parse_finite_float(raw_limit, field_name="limit_price", symbol=symbol, side=side.value)
            if limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", f"limit_price must be > 0 (got {limit_price}).", symbol=symbol, side=side.value)

        if cfg_order_type is not None:
            order_type = cfg_order_type
            implied_tif = cfg_tif
        else:
            raw_ot = arguments.get("order_type") if arguments.get("order_type") not in (None, "") else arguments.get("type")
            order_type, implied_tif = _normalize_order_type_str(raw_ot, has_limit=limit_price is not None, symbol=symbol, side=side.value)

        if order_type in (OrderType.MARKET, OrderType.STOP) and limit_price is not None:
            raise OrderNormalizationError(
                "MARKET_ORDER_FORBIDDEN",
                f"{order_type.value} orders cannot carry a limit_price (fake reference price bypass rejected).",
                symbol=symbol,
                side=side.value,
            )

        raw_stop = _arg("stop_price", "stop_trigger_price", "stop_loss_price")
        stop_price: Optional[float] = None
        if raw_stop is not None:
            stop_price = _parse_finite_float(raw_stop, field_name="stop_price", symbol=symbol, side=side.value)
            if stop_price <= 0:
                raise OrderNormalizationError("INVALID_STOP_LOSS", f"stop_price must be > 0 (got {stop_price}).", symbol=symbol, side=side.value)
        if stop_price is None:
            stop_price = _extract_stop_price_generic(arguments, symbol=symbol, side=side.value)
        target_price = _extract_target_price_generic(arguments, symbol=symbol, side=side.value)

        raw_base = _arg("base_size", "size", "quantity", "qty")
        raw_quote = _arg("quote_size", "notional", "amount_usd")

        if raw_base is not None and raw_quote is not None:
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "Coinbase order specifies both 'base_size' and 'quote_size'; specify only one.",
                symbol=symbol,
                side=side.value,
            )

        if raw_base is not None:
            quantity = _parse_finite_float(raw_base, field_name="base_size", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if quantity <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"base_size must be > 0 (got {quantity}).", symbol=symbol, side=side.value)
        elif raw_quote is not None:
            quote_size = _parse_finite_float(raw_quote, field_name="quote_size", symbol=symbol, side=side.value, code="INVALID_ORDER_QUANTITY")
            if quote_size <= 0:
                raise OrderNormalizationError("INVALID_ORDER_QUANTITY", f"quote_size must be > 0 (got {quote_size}).", symbol=symbol, side=side.value)
            if order_type == OrderType.MARKET:
                raise OrderNormalizationError("MARKET_ORDER_FORBIDDEN", "Market quote_size order is forbidden.", symbol=symbol, side=side.value)
            if limit_price is None or limit_price <= 0:
                raise OrderNormalizationError("MISSING_REFERENCE_PRICE", "quote_size order requires positive limit_price.", symbol=symbol, side=side.value)
            quantity = quote_size / limit_price
        else:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                "Coinbase order missing positive 'base_size' or 'quote_size'.",
                symbol=symbol,
                side=side.value,
            )

        tif_raw = arguments.get("time_in_force") or implied_tif
        time_in_force = str(tif_raw).strip().upper() if isinstance(tif_raw, str) and tif_raw.strip() else None
        quote_ts = _extract_quote_timestamp(arguments)

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=self.venue,
                venue_type=VenueType.CRYPTO,
                symbol=symbol,
                side=side,
                order_type=order_type,
                quantity=quantity,
                limit_price=limit_price,
                stop_price=stop_price,
                target_price=target_price,
                strategy_id=str(arguments.get("strategy_id") or "coinbase_mcp").strip() or "coinbase_mcp",
                reasoning_trace=str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip(),
                time_in_force=time_in_force,
                quote_timestamp=quote_ts,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized Coinbase TradeProposal failed validation: {exc}",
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
        del tool_name, policy
        payload = extract_mcp_payload(result)
        if not isinstance(payload, dict):
            return None
        if isinstance(payload.get("accounts"), list):
            cash_usd = 0.0
            total_nav = 0.0
            for acct in payload["accounts"]:
                if not isinstance(acct, dict):
                    continue
                ccy = str(acct.get("currency") or "").strip().upper()
                avail_obj = acct.get("available_balance")
                avail = _optional_float(avail_obj.get("value") if isinstance(avail_obj, dict) else avail_obj) or 0.0
                if ccy in {"USD", "USDC", "USDT"}:
                    cash_usd += max(0.0, avail)
                    total_nav += max(0.0, avail)
                else:
                    usd_val = _optional_float(acct.get("usd_value")) or 0.0
                    total_nav += max(0.0, usd_val)
            if total_nav <= 0:
                return None
            return PortfolioSnapshot(
                account_id=current.account_id if current else "COINBASE-ACCOUNT",
                nav_usd=total_nav,
                cash_usd=cash_usd,
                open_positions=list(current.open_positions) if current else [],
                timestamp=now,
            )
        nav = _optional_float(payload.get("equity") or payload.get("portfolio_value") or payload.get("nav_usd"))
        cash = _optional_float(payload.get("cash") or payload.get("cash_usd") or payload.get("available_balance"))
        if nav is None or nav <= 0 or cash is None:
            return None
        account_id = str(payload.get("account_id") or payload.get("uuid") or (current.account_id if current else "COINBASE-ACCOUNT")).strip()
        return PortfolioSnapshot(
            account_id=account_id or "COINBASE-ACCOUNT",
            nav_usd=nav,
            cash_usd=max(0.0, cash),
            open_positions=list(current.open_positions) if current else [],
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
        items = payload.get("positions") if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            if isinstance(payload, dict) and isinstance(payload.get("accounts"), list):
                return []
            return None
        out: list[Position] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sym = str(item.get("product_id") or item.get("symbol") or "").strip().upper()
            qty = _optional_float(item.get("base_size") if item.get("base_size") is not None else item.get("quantity") or item.get("size"))
            if not sym or qty is None or qty == 0:
                continue
            cur_px = _optional_float(item.get("current_price") or item.get("mark_price") or item.get("price"))
            avg_px = _optional_float(item.get("avg_entry_price") or item.get("entry_price")) or cur_px
            if cur_px is None or cur_px <= 0:
                cur_px = avg_px
            if cur_px is None or avg_px is None or cur_px <= 0 or avg_px <= 0:
                continue
            out.append(
                Position(
                    symbol=sym,
                    venue=self.venue,
                    venue_type=VenueType.CRYPTO,
                    quantity=qty,
                    avg_entry_price=avg_px,
                    current_price=cur_px,
                    unrealized_pnl_usd=_optional_float(item.get("unrealized_pnl") or item.get("unrealized_pnl_usd")) or 0.0,
                )
            )
        return out


# ---------------------------------------------------------------------------
# 5. HTTP x402 Agent Payment / Spend-Guard Adapter
# ---------------------------------------------------------------------------

class X402MCPAdapter(UpstreamMCPAdapter):
    """Built-in adapter for HTTP `x402` agent payment / spend-guard MCP tools.

    Supports both decimal USD (`amount_usdc`, `max_amount_usdc`, `amount`, e.g. `2.50`)
    and atomic 6-decimal USDC micro-units (`max_amount_required`, e.g. `"2500000"` -> `$2.50`).
    Enforces per-payment notional cap (`max_order_notional_usd`), daily cumulative spend cap
    (`max_daily_cumulative_notional_usd`), rate limits, and optional recipient/resource allowlist
    via `RiskPolicy.allowed_symbols` / `blocked_symbols`.
    """

    name = "x402"
    venue = "x402"
    account_includes_positions = True
    upstream_env_allowlist = (
        "X402_PRIVATE_KEY",
        "X402_WALLET_ADDRESS",
        "X402_NETWORK",
        "X402_RPC_URL",
        "EVM_PRIVATE_KEY",
        "CDP_API_KEY_NAME",
        "CDP_API_KEY_PRIVATE_KEY",
    )

    USDC_DECIMALS: int = 6
    USDC_SCALE: float = 1_000_000.0

    _ORDER_TOOLS: frozenset[str] = frozenset(
        {"pay_x402", "x402_pay", "send_payment", "authorize_payment", "http_pay"}
    )
    _BLOCKED_TOOLS: frozenset[str] = frozenset(
        {
            "drain_wallet",
            "export_private_key",
            "sweep_funds",
            "approve_unlimited",
            "set_allowance_unlimited",
            "sign_raw_transaction",
            "raw_tx",
        }
    )
    _ACCOUNT_TOOLS: tuple[str, ...] = ("get_wallet_balance", "get_balance", "get_account", "get_spend_budget")
    _POSITIONS_TOOLS: tuple[str, ...] = ("get_positions", "get_payment_history", "list_payments")
    _READ_TOOLS: frozenset[str] = frozenset(
        {
            "get_payment_requirements",
            "inspect_x402",
            "probe_x402",
            "get_payment_history",
            "list_payments",
            "get_wallet_address",
        }
    )

    @classmethod
    def atomic_usdc_to_usd(cls, raw_atomic: Any, *, symbol: str = "UNKNOWN") -> float:
        """Convert atomic 6-decimal USDC micro-units (e.g. '2500000' -> 2.50 USD) fail-closed."""
        if isinstance(raw_atomic, bool):
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                "max_amount_required must be an integer micro-unit count, not boolean.",
                symbol=symbol,
            )
        if isinstance(raw_atomic, int):
            micro = raw_atomic
        elif isinstance(raw_atomic, str) and _ATOMIC_INT_RE.match(raw_atomic):
            micro = int(raw_atomic.strip())
        else:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                f"max_amount_required must be a positive integer or digit string of 6-decimal USDC micro-units (got {raw_atomic!r}).",
                symbol=symbol,
            )
        if micro <= 0:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                f"max_amount_required must be > 0 (got {micro}).",
                symbol=symbol,
            )
        return micro / cls.USDC_SCALE

    def classify_tool(self, tool_name: str) -> ToolKind:
        cleaned = (tool_name or "").strip().lower()
        if cleaned in self._ORDER_TOOLS:
            return "order"
        if cleaned in self._BLOCKED_TOOLS:
            return "blocked"
        if cleaned in self._ACCOUNT_TOOLS:
            return "account_read"
        if cleaned in self._POSITIONS_TOOLS:
            return "positions_read"
        if cleaned in self._READ_TOOLS:
            return "passthrough"
        return "unknown"

    def preferred_account_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._ACCOUNT_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def preferred_positions_tool(self, available_tools: set[str]) -> Optional[str]:
        low = {t.lower(): t for t in available_tools}
        for cand in self._POSITIONS_TOOLS:
            if cand in low:
                return low[cand]
        return None

    def normalize_order(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
        policy: Optional[RiskPolicy] = None,
    ) -> TradeProposal:
        del policy
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool not in self._ORDER_TOOLS:
            raise OrderNormalizationError(
                "BLOCKED_UNKNOWN_TOOL",
                f"Tool {tool_name!r} is not a recognized x402 payment tool.",
            )
        if not isinstance(arguments, dict):
            raise OrderNormalizationError("INVALID_ORDER_PAYLOAD", "Payment arguments must be a JSON object.")

        raw_target = (
            arguments.get("pay_to")
            or arguments.get("recipient")
            or arguments.get("resource")
            or arguments.get("url")
            or arguments.get("endpoint")
            or arguments.get("merchant")
            or arguments.get("symbol")
        )
        if not isinstance(raw_target, str) or not raw_target.strip():
            raise OrderNormalizationError(
                "INVALID_SYMBOL",
                "x402 payment missing required 'pay_to', 'recipient', 'resource', or 'url'.",
            )
        symbol = raw_target.strip().upper()

        # Reject explicit unbounded/market order_type smuggling on payment tools
        raw_ot = arguments.get("order_type") if arguments.get("order_type") not in (None, "") else arguments.get("type")
        if raw_ot is not None and str(raw_ot).strip() != "":
            ot_low = str(raw_ot).strip().lower()
            if ot_low in {"market", "mkt", "unlimited", "unbounded"}:
                raise OrderNormalizationError(
                    "MARKET_ORDER_FORBIDDEN",
                    f"Unbounded payment type {raw_ot!r} is forbidden on x402 spend-guard tools.",
                    symbol=symbol,
                )

        raw_dec = None
        for key in ("amount_usdc", "max_amount_usdc", "amount", "notional", "amount_usd"):
            cand = arguments.get(key)
            if cand is not None and cand != "":
                raw_dec = cand
                break
        raw_atomic = arguments.get("max_amount_required")
        has_dec = raw_dec is not None and raw_dec != ""
        has_atomic = raw_atomic is not None and raw_atomic != ""

        if has_dec and has_atomic:
            raise OrderNormalizationError(
                "AMBIGUOUS_ORDER_SIZE",
                "x402 payment specifies both decimal USD ('amount_usdc'/'max_amount_usdc'/'amount') and atomic 'max_amount_required'; specify only one.",
                symbol=symbol,
            )

        if has_atomic:
            amount_usd = self.atomic_usdc_to_usd(raw_atomic, symbol=symbol)
            unit_src = f"atomic_usdc={raw_atomic}"
        elif has_dec:
            amount_usd = _parse_finite_float(
                raw_dec,
                field_name="amount_usdc",
                symbol=symbol,
                side="BUY",
                code="INVALID_ORDER_QUANTITY",
            )
            if amount_usd <= 0.0:
                raise OrderNormalizationError(
                    "INVALID_ORDER_QUANTITY",
                    f"x402 payment amount must be > 0 (got {amount_usd}).",
                    symbol=symbol,
                )
            unit_src = f"decimal_usd={amount_usd:.6f}"
        else:
            raise OrderNormalizationError(
                "INVALID_ORDER_QUANTITY",
                "x402 payment missing positive 'amount_usdc', 'max_amount_usdc', 'amount', or 'max_amount_required'.",
                symbol=symbol,
            )

        raw_network = arguments.get("network")
        network = str(raw_network).strip().lower() if isinstance(raw_network, str) and raw_network.strip() else "base"
        quote_ts = _extract_quote_timestamp(arguments)

        base_trace = str(arguments.get("reasoning_trace") or f"MCP {tool_name}").strip()
        reasoning_trace = f"{base_trace} [network={network}, {unit_src}, usd={amount_usd:.6f}]"

        try:
            return TradeProposal(
                agent_id=agent_id,
                venue=self.venue,
                venue_type=VenueType.CRYPTO,
                symbol=symbol,
                side=Side.BUY,
                order_type=OrderType.LIMIT,
                quantity=amount_usd,
                limit_price=1.0,
                strategy_id=str(arguments.get("strategy_id") or f"x402:{network}").strip() or "x402",
                reasoning_trace=reasoning_trace,
                quote_timestamp=quote_ts,
            )
        except ValidationError as exc:
            raise OrderNormalizationError(
                "INVALID_ORDER_PAYLOAD",
                f"Normalized x402 payment proposal failed validation: {exc}",
                symbol=symbol,
                side="BUY",
                quantity=amount_usd,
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
        del tool_name, policy
        payload = extract_mcp_payload(result)
        if not isinstance(payload, dict):
            return None
        cash = (
            _optional_float(payload.get("usdc_balance"))
            or _optional_float(payload.get("balance_usdc"))
            or _optional_float(payload.get("balance"))
            or _optional_float(payload.get("cash_usd"))
            or _optional_float(payload.get("budget_usd"))
        )
        nav = _optional_float(payload.get("nav_usd") or payload.get("equity")) or cash
        if nav is None or nav <= 0 or cash is None:
            return None
        account_id = str(payload.get("wallet") or payload.get("address") or payload.get("account_id") or (current.account_id if current else "X402-WALLET")).strip()
        return PortfolioSnapshot(
            account_id=account_id or "X402-WALLET",
            nav_usd=nav,
            cash_usd=max(0.0, cash),
            open_positions=[],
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
        del tool_name, result, current, now
        return []


register_adapter("polymarket", PolymarketMCPAdapter)
register_adapter("hyperliquid", HyperliquidMCPAdapter)
register_adapter("robinhood", RobinhoodMCPAdapter)
register_adapter("coinbase", CoinbaseMCPAdapter)
register_adapter("x402", X402MCPAdapter)

__all__ = [
    "CoinbaseMCPAdapter",
    "HyperliquidMCPAdapter",
    "PolymarketMCPAdapter",
    "RobinhoodMCPAdapter",
    "X402MCPAdapter",
]
