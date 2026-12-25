"""Core Pydantic v2 data models for the ClearFills Pre-Trade Risk Firewall."""

from __future__ import annotations

import math
import re
from datetime import date, datetime, timezone
from enum import Enum
from typing import Annotated, Any, ClassVar, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, field_validator, model_serializer

OCC_OPTION_RE = re.compile(r"^[A-Z]{1,6}\d{6}[CP]\d{8}$")

FUTURES_MULTIPLIERS: dict[str, float] = {
    "ES": 50.0,
    "NQ": 20.0,
    "MES": 5.0,
    "MNQ": 2.0,
    "YM": 5.0,
    "RTY": 50.0,
    "CL": 1000.0,
    "GC": 100.0,
    "ZB": 1000.0,
    "ZN": 1000.0,
}

_FUTURES_ROOT_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = tuple(
    (
        root,
        mult,
        re.compile(rf"^{re.escape(root)}(?:[FGHJKMNQUVXZ]\d{{1,4}}|=F|[-_/].*|\d+)?$"),
    )
    for root, mult in sorted(FUTURES_MULTIPLIERS.items(), key=lambda kv: (-len(kv[0]), kv[0]))
)


def is_occ_option_symbol(symbol: str) -> bool:
    """Return True if `symbol` matches the standard OCC 21-char/compact option format."""
    if not isinstance(symbol, str):
        return False
    return OCC_OPTION_RE.match(symbol.strip().upper()) is not None


def futures_multiplier_for(symbol: str) -> float:
    """Resolve point multiplier for standard CME/ICE futures tickers by longest matching root prefix."""
    clean = symbol.strip().upper() if isinstance(symbol, str) else ""
    if not clean:
        return 1.0
    for _root, mult, pat in _FUTURES_ROOT_PATTERNS:
        if pat.match(clean):
            return mult
    return 1.0


def contract_multiplier_for(symbol: str, venue_type: VenueType) -> float:
    """Return deterministic contract multiplier (100x options/OCC, futures map, or 1x)."""
    if venue_type == VenueType.OPTIONS or is_occ_option_symbol(symbol):
        return 100.0
    if venue_type == VenueType.FUTURES:
        return futures_multiplier_for(symbol)
    return 1.0


def _ensure_finite_optional(v: Optional[float], field_name: str) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, bool) or not math.isfinite(float(v)):
        raise ValueError(f"{field_name} must be a finite number")
    return float(v)


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class _OmitUnsetOptionalFields(BaseModel):
    """Leave opt-in fields out of serialized output while they are None.

    Keeps the wire format of existing payloads byte-for-byte unchanged, so a newer client talking to an older
    server (models use extra="forbid") keeps working until a caller actually sets one of these fields.
    """

    _omit_when_none: ClassVar[frozenset[str]] = frozenset()

    @model_serializer(mode="wrap")
    def _omit_unset_optional(self, handler: SerializerFunctionWrapHandler) -> Any:
        data = handler(self)
        if isinstance(data, dict):
            for name in self._omit_when_none:
                if name in data and data[name] is None:
                    del data[name]
        return data


class Side(str, Enum):
    BUY = "BUY"
    SELL = "SELL"


class OrderType(str, Enum):
    MARKET = "MARKET"
    LIMIT = "LIMIT"
    STOP = "STOP"
    STOP_LIMIT = "STOP_LIMIT"


class VenueType(str, Enum):
    EQUITY = "EQUITY"
    OPTIONS = "OPTIONS"
    CRYPTO = "CRYPTO"
    PREDICTION_MARKET = "PREDICTION_MARKET"
    FUTURES = "FUTURES"


class DecisionStatus(str, Enum):
    APPROVED = "APPROVED"
    VETOED = "VETOED"


class TradeProposal(_OmitUnsetOptionalFields):
    """Normalized pre-trade proposal emitted by any AI agent or strategy."""

    model_config = ConfigDict(extra="forbid")
    _omit_when_none: ClassVar[frozenset[str]] = frozenset(
        {
            "reference_price_usd",
            "signal_score",
            "sector",
            "asset_class",
            "listing_country",
            "time_in_force",
            "outside_rth",
            "data_as_of",
            "data_interval",
            "quote_timestamp",
            "reduce_only",
        }
    )

    proposal_id: str = Field(default_factory=lambda: f"prop_{uuid4().hex[:16]}")
    agent_id: str = Field(..., min_length=1, description="Identifier of the proposing AI agent")
    venue: str = Field(..., min_length=1, description="Target execution venue (e.g. ibkr, alpaca, polymarket)")
    venue_type: VenueType = Field(default=VenueType.EQUITY)
    symbol: str = Field(..., min_length=1, description="Ticker, contract, or market identifier")
    side: Side
    order_type: OrderType = Field(default=OrderType.LIMIT)
    quantity: float = Field(..., gt=0.0, allow_inf_nan=False, description="Order quantity in shares/contracts/units")
    limit_price: Optional[float] = Field(
        default=None, gt=0.0, allow_inf_nan=False, description="Limit or reference entry price"
    )
    stop_price: Optional[float] = Field(
        default=None, gt=0.0, allow_inf_nan=False, description="Protective stop-loss price"
    )
    target_price: Optional[float] = Field(
        default=None, gt=0.0, allow_inf_nan=False, description="Take-profit target price"
    )
    reference_price_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description="Trusted live market reference price (populated by proxy/adapter, not agent)",
    )
    reasoning_trace: str = Field(default="", description="Agent reasoning / thesis trace")
    source_citations: list[str] = Field(default_factory=list, description="Evidence URLs or document references")
    confidence: float = Field(
        default=0.55, ge=0.0, le=1.0, allow_inf_nan=False, description="Agent win-probability confidence [0, 1]"
    )
    strategy_id: str = Field(default="default", min_length=1)
    created_at: datetime = Field(default_factory=utc_now)
    # Opt-in inputs for desk entry rules (all None by default; only read when the matching RiskPolicy rule is on).
    signal_score: Optional[float] = Field(
        default=None, allow_inf_nan=False, description="Setup/signal score from an upstream analyst (RiskPolicy.min_signal_score)"
    )
    sector: Optional[str] = Field(default=None, description="Sector bucket (RiskPolicy.max_sector_positions)")
    asset_class: Optional[str] = Field(
        default=None, description="Asset class, e.g. STK or ETF (RiskPolicy.allowed_asset_classes)"
    )
    listing_country: Optional[str] = Field(
        default=None, description="Listing country, e.g. US (RiskPolicy.allowed_listing_countries)"
    )
    time_in_force: Optional[str] = Field(
        default=None, description="Entry time in force, e.g. DAY or GTC (RiskPolicy.require_day_time_in_force)"
    )
    outside_rth: Optional[bool] = Field(
        default=None, description="Order may fill outside regular trading hours (RiskPolicy.require_regular_hours_entries)"
    )
    data_as_of: Optional[datetime] = Field(
        default=None, description="Timestamp of the newest market-data bar behind the proposal (RiskPolicy.max_stale_bars)"
    )
    data_interval: Optional[str] = Field(
        default=None, description="Bar interval of data_as_of: 1d, 1m, 5m, 15m, 30m, 1h/60m (default 1d)"
    )
    quote_timestamp: Optional[datetime] = Field(
        default=None,
        description="Timestamp of the quote/price backing the order (RiskPolicy.max_quote_age_seconds)",
    )
    reduce_only: Optional[bool] = Field(
        default=None,
        description="Adapter hint indicating a reduce-only order; inventory reduction is still verified against portfolio positions.",
    )

    @field_validator("quantity", "limit_price", "stop_price", "target_price", "reference_price_usd", "confidence")
    @classmethod
    def _validate_finite_numeric(cls, v: Optional[float], info: Any) -> Optional[float]:
        return _ensure_finite_optional(v, str(info.field_name))

    @field_validator("venue")
    @classmethod
    def _normalize_venue(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("symbol")
    @classmethod
    def _normalize_symbol(cls, v: str) -> str:
        return v.strip().upper()

    @property
    def contract_multiplier(self) -> float:
        return contract_multiplier_for(self.symbol, self.venue_type)


class Position(_OmitUnsetOptionalFields):
    """Open portfolio position used for exposure, heat, and short-sale checks."""

    model_config = ConfigDict(extra="forbid")
    _omit_when_none: ClassVar[frozenset[str]] = frozenset({"sector"})

    symbol: str = Field(..., min_length=1)
    venue: str = Field(..., min_length=1)
    venue_type: VenueType = Field(default=VenueType.EQUITY)
    quantity: float = Field(..., allow_inf_nan=False, description="Signed quantity (>0 long, <0 short)")
    avg_entry_price: float = Field(..., gt=0.0, allow_inf_nan=False)
    current_price: float = Field(..., gt=0.0, allow_inf_nan=False)
    stop_price: Optional[float] = Field(default=None, gt=0.0, allow_inf_nan=False)
    unrealized_pnl_usd: float = Field(default=0.0, allow_inf_nan=False)
    sector: Optional[str] = Field(default=None, description="Sector bucket (RiskPolicy.max_sector_positions)")

    @field_validator("quantity", "avg_entry_price", "current_price", "stop_price", "unrealized_pnl_usd")
    @classmethod
    def _validate_finite_numeric(cls, v: Optional[float], info: Any) -> Optional[float]:
        return _ensure_finite_optional(v, str(info.field_name))

    @field_validator("venue")
    @classmethod
    def _normalize_venue(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator("symbol")
    @classmethod
    def _normalize_symbol(cls, v: str) -> str:
        return v.strip().upper()

    @property
    def contract_multiplier(self) -> float:
        return contract_multiplier_for(self.symbol, self.venue_type)

    @property
    def market_value_usd(self) -> float:
        return abs(self.quantity) * self.current_price * self.contract_multiplier

    @property
    def risk_usd(self) -> float:
        """Open position risk to stop (or full notional for unstopped/binary positions)."""
        if self.stop_price is not None:
            return abs(self.current_price - self.stop_price) * abs(self.quantity) * self.contract_multiplier
        if self.venue_type == VenueType.PREDICTION_MARKET:
            return abs(self.quantity) * self.current_price
        # Conservative fallback: 10% of position value if no stop recorded
        return self.market_value_usd * 0.10


class LossSaleRecord(BaseModel):
    """Historical realized-loss sale record used for 61-day (±30d) wash-sale enforcement."""

    model_config = ConfigDict(extra="forbid")

    symbol: str = Field(..., min_length=1, description="Ticker or security identifier sold at a loss")
    sold_at: datetime = Field(..., description="Timestamp when the loss sale occurred")
    realized_loss_usd: float = Field(default=0.0, allow_inf_nan=False, description="Realized capital loss in USD")
    account_id: str = Field(default="", description="Account identifier where the loss sale occurred")

    @field_validator("realized_loss_usd")
    @classmethod
    def _validate_finite_numeric(cls, v: float, info: Any) -> float:
        out = _ensure_finite_optional(v, str(info.field_name))
        assert out is not None
        return out

    @field_validator("symbol")
    @classmethod
    def _normalize_symbol(cls, v: str) -> str:
        return v.strip().upper()


class PortfolioSnapshot(_OmitUnsetOptionalFields):
    """Point-in-time portfolio state passed into deterministic risk evaluation."""

    model_config = ConfigDict(extra="forbid")
    _omit_when_none: ClassVar[frozenset[str]] = frozenset(
        {
            "equity_peak_usd",
            "recent_trade_wins",
            "pair_correlations",
            "measured_win_rate",
            "measured_payoff_ratio",
            "reference_prices",
            "pending_buy_notional_usd",
            "pending_open_notional_by_symbol",
            "pending_gross_exposure_usd",
            "pending_closing_sell_qty_by_symbol",
            "pending_closing_buy_qty_by_symbol",
            "day_high_water_mark_usd",
            "synced_equity_usd",
            "synced_net_exposure_usd",
            "equity_snapshot_updated_at",
            "quote_timestamps",
        }
    )

    account_id: str = Field(default="DU0000000", min_length=1)
    nav_usd: float = Field(..., gt=0.0, allow_inf_nan=False, description="Net asset value in USD")
    cash_usd: float = Field(..., ge=0.0, allow_inf_nan=False, description="Available cash in USD")
    daily_pnl_usd: float = Field(
        default=0.0, allow_inf_nan=False, description="Realized + unrealized P&L for current trading day"
    )
    session_entries: int = Field(default=0, ge=0, description="New entry orders already executed in current session")
    open_positions: list[Position] = Field(default_factory=list)
    recent_loss_sales: list[LossSaleRecord] = Field(default_factory=list)
    day_start_equity_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description="Account equity at the close of the previous session (the daily-loss baseline)",
    )
    day_start_session: Optional[date] = Field(
        default=None,
        description="Exchange session date whose close produced day_start_equity_usd",
    )
    timestamp: datetime = Field(default_factory=utc_now)
    # Opt-in trusted inputs for desk rules & live market reference/pending order state.
    equity_peak_usd: Optional[float] = Field(
        default=None, gt=0.0, allow_inf_nan=False, description="Running peak account equity (RiskPolicy.max_drawdown_from_peak_pct)"
    )
    recent_trade_wins: Optional[list[bool]] = Field(
        default=None, description="Closed-trade outcomes, oldest first, True = win (RiskPolicy.max_consecutive_losses)"
    )
    pair_correlations: Optional[dict[str, Annotated[float, Field(allow_inf_nan=False)]]] = Field(
        default=None,
        description="Return correlations keyed 'AAA|BBB' (either order) (RiskPolicy.correlation_merge_threshold)",
    )
    measured_win_rate: Optional[float] = Field(
        default=None, ge=0.0, le=1.0, allow_inf_nan=False, description="Measured win rate (RiskPolicy.kelly_win_rate_source='measured')"
    )
    measured_payoff_ratio: Optional[float] = Field(
        default=None, gt=0.0, allow_inf_nan=False, description="Measured average win / average loss (kelly_win_rate_source='measured')"
    )
    reference_prices: Optional[dict[str, Annotated[float, Field(gt=0.0, allow_inf_nan=False)]]] = Field(
        default=None,
        description="Trusted live reference prices keyed by upper-case symbol",
    )
    pending_buy_notional_usd: Optional[float] = Field(
        default=None,
        ge=0.0,
        allow_inf_nan=False,
        description="Working/reserved BUY order notional already committed against cash_usd",
    )
    pending_open_notional_by_symbol: Optional[dict[str, Annotated[float, Field(ge=0.0, allow_inf_nan=False)]]] = Field(
        default=None,
        description="Working/reserved non-reducing order notional keyed by upper-case symbol",
    )
    pending_gross_exposure_usd: Optional[float] = Field(
        default=None,
        ge=0.0,
        allow_inf_nan=False,
        description="Total working/reserved non-reducing gross exposure across open orders",
    )
    pending_closing_sell_qty_by_symbol: Optional[dict[str, Annotated[float, Field(ge=0.0, allow_inf_nan=False)]]] = Field(
        default=None,
        description="Working/reserved SELL quantities already committed to closing long inventory, keyed by upper-case symbol",
    )
    pending_closing_buy_qty_by_symbol: Optional[dict[str, Annotated[float, Field(ge=0.0, allow_inf_nan=False)]]] = Field(
        default=None,
        description="Working/reserved BUY quantities already committed to covering short inventory, keyed by upper-case symbol",
    )
    day_high_water_mark_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description="Intraday high-water mark equity in USD from synced equity_snapshots",
    )
    synced_equity_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description="Latest broker-synced account equity in USD",
    )
    synced_net_exposure_usd: Optional[float] = Field(
        default=None,
        allow_inf_nan=False,
        description="Latest broker-synced signed net exposure in USD",
    )
    equity_snapshot_updated_at: Optional[datetime] = Field(
        default=None,
        description="UTC timestamp when the latest synced equity snapshot was recorded",
    )
    quote_timestamps: Optional[dict[str, datetime]] = Field(
        default=None,
        description="UTC timestamps of trusted live quotes keyed by upper-case symbol",
    )

    @field_validator(
        "nav_usd",
        "cash_usd",
        "daily_pnl_usd",
        "day_start_equity_usd",
        "equity_peak_usd",
        "measured_win_rate",
        "measured_payoff_ratio",
        "pending_buy_notional_usd",
        "pending_gross_exposure_usd",
        "day_high_water_mark_usd",
        "synced_equity_usd",
        "synced_net_exposure_usd",
    )
    @classmethod
    def _validate_finite_numeric(cls, v: Optional[float], info: Any) -> Optional[float]:
        return _ensure_finite_optional(v, str(info.field_name))

    @field_validator("reference_prices")
    @classmethod
    def _normalize_reference_prices(
        cls, v: Optional[dict[str, float]]
    ) -> Optional[dict[str, float]]:
        if v is None:
            return None
        out: dict[str, float] = {}
        for k, px in v.items():
            sym = str(k).strip().upper()
            val = _ensure_finite_optional(px, f"reference_prices[{sym!r}]")
            if val is None or val <= 0.0:
                raise ValueError(f"reference_prices[{sym!r}] must be > 0 and finite")
            if sym:
                out[sym] = val
        return out

    @field_validator(
        "pending_open_notional_by_symbol",
        "pending_closing_sell_qty_by_symbol",
        "pending_closing_buy_qty_by_symbol",
    )
    @classmethod
    def _normalize_pending_open_by_symbol(
        cls, v: Optional[dict[str, float]], info: Any
    ) -> Optional[dict[str, float]]:
        if v is None:
            return None
        field_name = str(info.field_name)
        out: dict[str, float] = {}
        for k, amt in v.items():
            sym = str(k).strip().upper()
            val = _ensure_finite_optional(amt, f"{field_name}[{sym!r}]")
            if val is None or val < 0.0:
                raise ValueError(f"{field_name}[{sym!r}] must be >= 0 and finite")
            if sym:
                out[sym] = val
        return out

    @field_validator("quote_timestamps")
    @classmethod
    def _normalize_quote_timestamps(
        cls, v: Optional[dict[str, datetime]]
    ) -> Optional[dict[str, datetime]]:
        if v is None:
            return None
        out: dict[str, datetime] = {}
        for k, dt in v.items():
            sym = str(k).strip().upper()
            if sym:
                out[sym] = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        return out

    def quote_timestamp_for(self, symbol: str) -> Optional[datetime]:
        """Return UTC timestamp of trusted live quote for `symbol`, if recorded."""
        if not self.quote_timestamps:
            return None
        dt = self.quote_timestamps.get(symbol.strip().upper())
        if dt is None:
            return None
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    def reference_price_for(self, symbol: str) -> Optional[float]:
        """Return trusted reference price for `symbol` from `reference_prices` or open positions."""
        sym = symbol.strip().upper()
        if self.reference_prices:
            px = self.reference_prices.get(sym)
            if px is not None and math.isfinite(px) and px > 0:
                return float(px)
        for pos in self.open_positions:
            if pos.symbol == sym and pos.quantity != 0 and pos.current_price > 0:
                return float(pos.current_price)
        return None

    def pending_buy_usd(self) -> float:
        return float(self.pending_buy_notional_usd or 0.0)

    def pending_notional_for(self, symbol: str) -> float:
        if not self.pending_open_notional_by_symbol:
            return 0.0
        return float(self.pending_open_notional_by_symbol.get(symbol.strip().upper(), 0.0))

    def pending_gross_usd(self) -> float:
        if self.pending_gross_exposure_usd is not None:
            return float(self.pending_gross_exposure_usd)
        return float(self.pending_buy_notional_usd or 0.0)

    def pending_closing_sell_qty(self, symbol: str) -> float:
        if not self.pending_closing_sell_qty_by_symbol:
            return 0.0
        return float(self.pending_closing_sell_qty_by_symbol.get(symbol.strip().upper(), 0.0))

    def pending_closing_buy_qty(self, symbol: str) -> float:
        if not self.pending_closing_buy_qty_by_symbol:
            return 0.0
        return float(self.pending_closing_buy_qty_by_symbol.get(symbol.strip().upper(), 0.0))

    def available_to_close_long_qty(self, symbol: str) -> float:
        """Remaining unreserved long quantity eligible for strictly reducing SELL exits."""
        held = self.held_quantity(symbol)
        if held <= 0.0:
            return 0.0
        return max(0.0, held - self.pending_closing_sell_qty(symbol))

    def available_to_cover_short_qty(self, symbol: str) -> float:
        """Remaining unreserved short quantity eligible for strictly reducing BUY covers."""
        held = self.held_quantity(symbol)
        if held >= 0.0:
            return 0.0
        return max(0.0, (-held) - self.pending_closing_buy_qty(symbol))

    def correlation(self, a: str, b: str) -> Optional[float]:
        """Correlation between two symbols from pair_correlations (either key order); None when unknown."""
        if not self.pair_correlations:
            return None
        x, y = a.strip().upper(), b.strip().upper()
        for key in (f"{x}|{y}", f"{y}|{x}"):
            for k, v in self.pair_correlations.items():
                if k.strip().upper() == key:
                    return float(v)
        return None

    @property
    def gross_exposure_usd(self) -> float:
        return sum(pos.market_value_usd for pos in self.open_positions if pos.quantity != 0)

    @property
    def gross_exposure_pct(self) -> float:
        return (self.gross_exposure_usd / self.nav_usd) * 100.0

    @property
    def open_position_count(self) -> int:
        return sum(1 for pos in self.open_positions if pos.quantity != 0)

    @property
    def daily_loss_pct(self) -> float:
        if self.daily_pnl_usd >= 0:
            return 0.0
        return (abs(self.daily_pnl_usd) / self.nav_usd) * 100.0

    @property
    def day_start_loss_pct(self) -> float:
        """Loss vs previous-session equity (0 when unknown or not down)."""
        if self.day_start_equity_usd is None or self.nav_usd >= self.day_start_equity_usd:
            return 0.0
        return ((self.day_start_equity_usd - self.nav_usd) / self.day_start_equity_usd) * 100.0

    @property
    def current_heat_usd(self) -> float:
        return sum(pos.risk_usd for pos in self.open_positions if pos.quantity != 0)

    @property
    def current_heat_pct(self) -> float:
        return (self.current_heat_usd / self.nav_usd) * 100.0

    @property
    def prediction_market_exposure_usd(self) -> float:
        return sum(
            pos.market_value_usd
            for pos in self.open_positions
            if pos.quantity != 0
            and (pos.venue_type == VenueType.PREDICTION_MARKET or pos.venue in {"polymarket", "kalshi"})
        )

    @property
    def prediction_market_exposure_pct(self) -> float:
        return (self.prediction_market_exposure_usd / self.nav_usd) * 100.0

    def held_quantity(self, symbol: str) -> float:
        sym = symbol.strip().upper()
        return sum(pos.quantity for pos in self.open_positions if pos.symbol == sym)

    def held_notional_usd(self, symbol: str) -> float:
        sym = symbol.strip().upper()
        return sum(pos.market_value_usd for pos in self.open_positions if pos.symbol == sym and pos.quantity != 0)


class SignedAttestation(BaseModel):
    """Single-use, exact-order-hash bound, TTL-enforced Ed25519 approval token."""

    model_config = ConfigDict(extra="forbid")

    attestation_id: str = Field(default_factory=lambda: f"att_{uuid4().hex[:16]}")
    nonce: str = Field(..., min_length=16)
    proposal_id: str
    agent_id: str
    order_hash: str = Field(..., min_length=64, max_length=64)
    issued_at: datetime
    expires_at: datetime
    key_id: str
    signature_b64: str


class RiskDecision(BaseModel):
    """Deterministic output of the ClearFills pre-trade risk firewall."""

    model_config = ConfigDict(extra="forbid")

    decision_id: str = Field(default_factory=lambda: f"dec_{uuid4().hex[:16]}")
    proposal_id: str
    status: DecisionStatus
    approved: bool
    reason_codes: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    attestation: Optional[SignedAttestation] = None
    evaluated_at: datetime = Field(default_factory=utc_now)


class ExecutionReceipt(BaseModel):
    """Venue execution confirmation linked back to a consumed attestation."""

    model_config = ConfigDict(extra="forbid")

    receipt_id: str = Field(default_factory=lambda: f"rcpt_{uuid4().hex[:16]}")
    attestation_id: str
    proposal_id: str
    venue: str
    venue_order_id: str
    status: str
    filled_quantity: float = Field(ge=0.0, allow_inf_nan=False)
    avg_fill_price: Optional[float] = Field(default=None, gt=0.0, allow_inf_nan=False)
    executed_at: datetime = Field(default_factory=utc_now)

    @field_validator("filled_quantity", "avg_fill_price")
    @classmethod
    def _validate_finite_numeric(cls, v: Optional[float], info: Any) -> Optional[float]:
        return _ensure_finite_optional(v, str(info.field_name))


class AuditEntry(BaseModel):
    """Single tamper-evident entry in the SHA-256 hash-chained & Ed25519-signed audit ledger."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(..., ge=1)
    timestamp: datetime
    event_type: str = Field(..., min_length=1)
    actor: str = Field(..., min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(..., min_length=64, max_length=64)
    entry_hash: str = Field(..., min_length=64, max_length=64)
    entry_signature: Optional[str] = Field(default=None)
    signer_key_id: Optional[str] = Field(default=None)

    @property
    def seq_no(self) -> int:
        """Monotonic sequence number alias (1, 2, 3...)."""
        return self.seq


def resolve_reference_price(
    proposal: TradeProposal,
    portfolio: Optional[PortfolioSnapshot] = None,
) -> Optional[float]:
    """Resolve trusted market reference price using snapshot quotes/positions before proposal hints.

    An untrusted caller's `proposal.reference_price_usd` may never undercut a trusted
    broker snapshot quote (`portfolio.reference_prices`) or held position `current_price`.
    """
    sym = proposal.symbol.strip().upper()
    trusted_ref: Optional[float] = None
    pos_ref: Optional[float] = None
    if portfolio is not None:
        if portfolio.reference_prices:
            cand = portfolio.reference_prices.get(sym)
            if cand is not None and math.isfinite(cand) and cand > 0:
                trusted_ref = float(cand)
        for pos in portfolio.open_positions:
            if pos.symbol == sym and pos.quantity != 0 and pos.current_price > 0 and math.isfinite(pos.current_price):
                pos_ref = float(pos.current_price)
                break
    prop_ref = (
        float(proposal.reference_price_usd)
        if (proposal.reference_price_usd is not None and math.isfinite(proposal.reference_price_usd) and proposal.reference_price_usd > 0)
        else None
    )
    if trusted_ref is not None:
        return trusted_ref
    if pos_ref is not None and prop_ref is not None:
        return max(pos_ref, prop_ref)
    if pos_ref is not None:
        return pos_ref
    return prop_ref

