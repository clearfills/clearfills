"""Deterministic YAML-configurable pre-trade risk policy & evaluator."""

from __future__ import annotations

import math
import re
import threading
from collections import deque
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, Optional
from zoneinfo import ZoneInfo

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

_ET = ZoneInfo("America/New_York")
_CANADIAN_EXCHANGE_SUFFIXES: tuple[str, ...] = (".TO", ".TSX", ".V", ".NE", ".CN")
_HHMM_RE = re.compile(r"^(\d{1,2}):(\d{2})$")

from .attestation import canonical_order_hash
from .heartbeat import (
    MAX_HEARTBEAT_AGE_CAP_SECONDS,
    HeartbeatUnavailable,
    MonitorHeartbeat,
    heartbeat_block_reason,
    read_heartbeat_file,
)
from .killswitch import KillSwitch
from .market_calendar import ExchangeCalendar, MarketCalendarUnknownError, get_calendar
from .models import (
    DecisionStatus,
    OrderType,
    PortfolioSnapshot,
    RiskDecision,
    Side,
    TradeProposal,
    VenueType,
    resolve_reference_price,
    utc_now,
)
from .providers import PortfolioProvider
from .rule_ast import ClearFillsRule, evaluate_rule_ast
from .state_store import EquitySnapshotRecord, FirewallQuotaState, SQLiteFirewallStateStore


class SleevePolicy(BaseModel):
    """Per-sleeve / asset-class risk override profile (e.g., cash_equivalent, core_index).

    Fields left as None inherit the parent RiskPolicy default.
    """

    model_config = ConfigDict(extra="forbid")

    symbols: list[str] = Field(default_factory=list)
    require_stop_loss: Optional[bool] = None
    max_order_notional_usd: Optional[float] = Field(default=None, gt=0.0, allow_inf_nan=False)
    max_risk_per_trade_pct: Optional[float] = Field(default=None, gt=0.0, le=100.0, allow_inf_nan=False)
    max_total_heat_pct: Optional[float] = Field(default=None, gt=0.0, le=100.0, allow_inf_nan=False)
    max_gross_exposure_pct: Optional[float] = Field(default=None, gt=0.0, le=500.0, allow_inf_nan=False)
    max_position_concentration_pct: Optional[float] = Field(default=None, gt=0.0, le=100.0, allow_inf_nan=False)
    max_daily_cumulative_notional_usd: Optional[float] = Field(default=None, gt=0.0, allow_inf_nan=False)
    exempt_session_entry_cap: bool = Field(default=False)
    exempt_last_session_of_week: bool = Field(default=False)
    exempt_session_cutoff: bool = Field(default=False)
    allow_shorting: Optional[bool] = None
    allow_market_orders: Optional[bool] = None
    allow_margin: Optional[bool] = None


def default_allocation_sleeves() -> dict[str, SleevePolicy]:
    """Institutional preset sleeves for T-bill cash parking and core index ETFs."""
    return {
        "cash_equivalent": SleevePolicy(
            symbols=["SGOV", "BIL", "CBIL", "SHV", "USFR", "TFLO"],
            require_stop_loss=False,
            max_order_notional_usd=500_000.0,
            max_position_concentration_pct=100.0,
            max_daily_cumulative_notional_usd=1_000_000.0,
            exempt_session_entry_cap=True,
            exempt_last_session_of_week=True,
            exempt_session_cutoff=True,
        ),
        "core_index": SleevePolicy(
            symbols=["VT", "VTI", "VOO", "SPY", "QQQ", "VEQT", "VBAL", "XEQT", "VXUS", "BND"],
            require_stop_loss=False,
            max_order_notional_usd=500_000.0,
            max_position_concentration_pct=100.0,
            max_daily_cumulative_notional_usd=1_000_000.0,
            exempt_session_entry_cap=True,
            exempt_last_session_of_week=True,
            exempt_session_cutoff=True,
        ),
    }


class RiskPolicy(BaseModel):
    """Deterministic pre-trade risk policy loaded from YAML or code."""

    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(default="1.0.0")
    max_risk_per_trade_pct: float = Field(default=1.0, gt=0.0, le=100.0, allow_inf_nan=False)
    max_open_positions: int = Field(default=10, ge=1)
    max_total_heat_pct: float = Field(default=8.0, gt=0.0, le=100.0, allow_inf_nan=False)
    max_daily_loss_pct: float = Field(default=2.0, gt=0.0, le=100.0, allow_inf_nan=False)
    max_daily_drawdown_pct: Optional[float] = Field(
        default=None,
        gt=0.0,
        le=100.0,
        allow_inf_nan=False,
        description=(
            "Fail-closed DAILY_DRAWDOWN_LIMIT_EXCEEDED when broker-synced account equity falls below "
            "day_high_water_mark * (1 - pct/100) (or day_start_equity if higher); fails closed with "
            "STALE_EQUITY_SNAPSHOT when no fresh synced equity snapshot exists."
        ),
    )
    max_daily_drawdown_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description=(
            "Fail-closed DAILY_DRAWDOWN_LIMIT_EXCEEDED when (day_high_water_mark - current_equity) "
            "exceeds this USD limit; fails closed with STALE_EQUITY_SNAPSHOT when no fresh synced equity snapshot exists."
        ),
    )
    max_quote_age_seconds: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description=(
            "Fail-closed STALE_MARKET_DATA when quote/price timestamp on order context or broker quote lookup "
            "exceeds this age in seconds (or is missing)."
        ),
    )
    max_net_exposure_usd: Optional[float] = Field(
        default=None,
        gt=0.0,
        allow_inf_nan=False,
        description=(
            "Fail-closed MAX_NET_EXPOSURE_EXCEEDED when abs(synced_net_exposure_usd) + order_notional "
            "exceeds this USD cap (reducing exits exempt)."
        ),
    )
    require_stop_loss: bool = Field(default=True)
    max_order_notional_usd: float = Field(default=50_000.0, gt=0.0, allow_inf_nan=False)
    max_marketable_deviation_bps: float = Field(
        default=500.0,
        gt=0.0,
        allow_inf_nan=False,
        description=(
            "Max permitted basis-point deviation when a LIMIT order crosses a live reference price "
            "(SELL below ref_price or BUY above ref_price)."
        ),
    )
    human_confirm_above_usd: Optional[float] = Field(
        default=None,
        ge=0.0,
        allow_inf_nan=False,
        description=(
            "Optional notional threshold (USD) at or above which compliant orders require out-of-band "
            "human / Touch ID confirmation in clearfills proxy (None = disabled)."
        ),
    )
    max_position_concentration_pct: float = Field(default=20.0, gt=0.0, le=100.0, allow_inf_nan=False)
    max_daily_cumulative_notional_usd: float = Field(default=200_000.0, gt=0.0, allow_inf_nan=False)
    max_orders_per_minute: int = Field(default=10, ge=1)
    max_snapshot_age_seconds: float = Field(default=30.0, gt=0.0, allow_inf_nan=False)
    allowed_venues: list[str] = Field(
        default_factory=lambda: ["ibkr", "alpaca", "polymarket", "kalshi", "paper"]
    )
    allowed_symbols: list[str] = Field(
        default_factory=list,
        description="Optional symbol allowlist (empty list = all symbols not in blocked_symbols are allowed).",
    )
    blocked_symbols: list[str] = Field(default_factory=list)
    allow_shorting: bool = Field(default=False)
    allow_market_orders: bool = Field(default=False)
    allow_margin: bool = Field(default=False)
    allow_reducing_exits_when_kill_switch_tripped: bool = Field(
        default=False,
        description=(
            "Allow strictly risk-reducing closes when the kill switch is explicitly tripped. "
            "Never bypasses corrupt/missing KILL_SWITCH_FAIL_CLOSED state. Default False so a "
            "compromised agent cannot liquidate holdings during a halt."
        ),
    )
    allow_market_orders_for_reducing_exits: bool = Field(
        default=False,
        description=(
            "Allow MARKET orders strictly for risk-reducing closes even when allow_market_orders=False. "
            "Default False so prompt-injected urgent liquidation market sells remain blocked."
        ),
    )
    exempt_reducing_exits_from_notional_cap: bool = Field(
        default=False,
        description=(
            "Exempt strictly risk-reducing closes from max_order_notional_usd so an appreciated "
            "position can be closed in one order (price-band deviation checks still apply). Default False."
        ),
    )
    max_prediction_market_exposure_pct: float = Field(default=15.0, ge=0.0, le=100.0, allow_inf_nan=False)
    fractional_kelly_multiplier: float = Field(default=0.25, gt=0.0, le=1.0, allow_inf_nan=False)
    max_kelly_confidence: float = Field(default=0.75, gt=0.0, le=1.0, allow_inf_nan=False)
    enforce_kelly_sizing: bool = Field(default=True)
    enforce_trusted_kelly: bool = Field(default=True)
    max_entries_per_session: Optional[int] = Field(default=None, ge=1)
    block_last_session_of_week: bool = Field(
        default=False,
        description=(
            "Block new entries on the last session of the week per `market_calendar` (holiday-aware for NYSE: "
            "with Thanksgiving Thursday closed, Friday is last; with Good Friday closed, Thursday is last)."
        ),
    )
    market_calendar: Literal["NYSE", "WEEKDAYS"] = Field(
        default="NYSE",
        description="Exchange calendar for session rules. WEEKDAYS = legacy holiday-unaware Mon-Fri calendar.",
    )
    extra_market_holidays: list[date] = Field(
        default_factory=list,
        description="Unscheduled full-day closures added to the calendar (ISO dates, exchange-local).",
    )
    extra_early_closes: dict[date, time] = Field(
        default_factory=dict,
        description="Unscheduled early closes added to the calendar: {YYYY-MM-DD: 'HH:MM'} exchange-local close time.",
    )
    early_close_entry_cutoff_minutes: Optional[int] = Field(
        default=None,
        ge=0,
        le=390,
        description=(
            "On early-close (half-day) sessions, block new entries this many minutes before the early close "
            "(e.g. 60 -> no entries at/after 12:00 ET on a 13:00 close). None disables the rule."
        ),
    )
    no_entries_after_et: Optional[str] = Field(default=None)
    require_day_start_equity: bool = Field(
        default=False,
        description=(
            "Fail closed (BLOCKED_PREV_SESSION_MISSING) on new entries unless the portfolio carries equity from the "
            "close of the immediately previous exchange session (day_start_equity_usd + day_start_session)."
        ),
    )
    require_monitor_heartbeat: bool = Field(
        default=False,
        description=(
            "Block new entries unless an out-of-process broker/risk monitor heartbeat is fresh and OK "
            "(see clearfills_firewall.heartbeat). Exits are never blocked by this rule."
        ),
    )
    max_monitor_heartbeat_age_seconds: float = Field(
        default=180.0, gt=0.0, le=MAX_HEARTBEAT_AGE_CAP_SECONDS, allow_inf_nan=False
    )
    monitor_heartbeat_path: Optional[str] = Field(
        default=None,
        description="Heartbeat JSON file read by RiskFirewall/FirewallService when no heartbeat source is injected.",
    )
    max_gross_exposure_pct: Optional[float] = Field(default=None, gt=0.0, le=500.0, allow_inf_nan=False)
    # --- Opt-in desk entry rules (all off by default; they never block risk-reducing orders) ---
    min_signal_score: Optional[float] = Field(
        default=None,
        allow_inf_nan=False,
        description="New entries need TradeProposal.signal_score >= this (SIGNAL_SCORE_MISSING / SIGNAL_SCORE_BELOW_MIN).",
    )
    max_sector_positions: Optional[int] = Field(
        default=None,
        ge=1,
        description="New entries need TradeProposal.sector, and fewer than this many open positions in it (SECTOR_CAP_EXCEEDED).",
    )
    correlation_merge_threshold: Optional[float] = Field(
        default=None,
        gt=0.0,
        le=1.0,
        allow_inf_nan=False,
        description=(
            "Open positions with correlation > this to the new symbol (or unknown correlation) count as ONE bet with it: "
            "their open risk plus the new trade's risk must fit max_risk_per_trade_pct (CORRELATED_RISK_EXCEEDED)."
        ),
    )
    max_drawdown_from_peak_pct: Optional[float] = Field(
        default=None,
        gt=0.0,
        le=100.0,
        allow_inf_nan=False,
        description="Block new entries while NAV is this far or more below PortfolioSnapshot.equity_peak_usd.",
    )
    max_consecutive_losses: Optional[int] = Field(
        default=None,
        ge=1,
        description="Block new entries after this many losing trades in a row (PortfolioSnapshot.recent_trade_wins).",
    )
    max_stale_bars: Optional[int] = Field(
        default=None,
        ge=1,
        description=(
            "Block new entries when TradeProposal.data_as_of is missing, in the future, or this many bars old. Daily "
            "bars count weekdays strictly between the bar and today (holidays count, which is conservative)."
        ),
    )
    require_day_time_in_force: bool = Field(
        default=False, description="New entries must be TradeProposal.time_in_force == 'DAY' (missing is refused)."
    )
    require_regular_hours_entries: bool = Field(
        default=False, description="New entries must state outside_rth = false (missing is refused)."
    )
    allowed_asset_classes: Optional[list[str]] = Field(
        default=None, description="If set, new entries need TradeProposal.asset_class in this list."
    )
    allowed_listing_countries: Optional[list[str]] = Field(
        default=None, description="If set, new entries need TradeProposal.listing_country in this list."
    )
    max_net_exposure_pct: Optional[float] = Field(
        default=None,
        gt=0.0,
        le=500.0,
        allow_inf_nan=False,
        description="Cap on |long - short| market value after the order, as % of NAV (MAX_NET_EXPOSURE_EXCEEDED).",
    )
    unstopped_position_heat_pct: float = Field(
        default=10.0,
        gt=0.0,
        le=100.0,
        allow_inf_nan=False,
        description="Heat counted for an open equity position without a stop, as % of its market value.",
    )
    kelly_win_rate_source: Literal["proposal_confidence", "measured"] = Field(
        default="proposal_confidence",
        description=(
            "proposal_confidence: Kelly uses the agent's confidence and the target's R:R (needs target_price). "
            "measured: Kelly uses PortfolioSnapshot.measured_win_rate / measured_payoff_ratio when both are present."
        ),
    )
    sleeves: dict[str, SleevePolicy] = Field(default_factory=dict)
    is_us_tax_person: bool = Field(default=False)
    pfic_symbols: list[str] = Field(
        default_factory=lambda: [
            "VEQT",
            "XEQT",
            "VBAL",
            "VGRO",
            "CBIL",
            "CASH",
            "PSA",
            "HSAV",
            "ZAG",
            "XIC",
            "VFV",
            "XIU",
            "DLR",
            "XUS",
            "ZSP",
        ]
    )
    recent_loss_sale_symbols: list[str] = Field(default_factory=list)
    wash_sale_restricted_symbols: list[str] = Field(default_factory=list)
    insider_blackout_windows: list[dict[str, str]] = Field(default_factory=list)
    composable_rules: list[ClearFillsRule] = Field(
        default_factory=list,
        description="Zero-eval composable clearfills.rule/v1 AST rules evaluated deterministically per trade.",
    )

    @field_validator("market_calendar", mode="before")
    @classmethod
    def _normalize_calendar(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) else v

    @field_validator("no_entries_after_et")
    @classmethod
    def _validate_no_entries_after_et(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        if not isinstance(v, str):
            raise ValueError("no_entries_after_et must be an 'HH:MM' string")
        cleaned = v.strip()
        m = _HHMM_RE.match(cleaned)
        if not m:
            raise ValueError(f"no_entries_after_et must match HH:MM (got {v!r})")
        hh, mm = int(m.group(1)), int(m.group(2))
        if not (0 <= hh <= 23 and 0 <= mm <= 59):
            raise ValueError(f"no_entries_after_et hour/minute out of range (got {v!r})")
        return f"{hh:02d}:{mm:02d}"

    def exchange_calendar(self) -> ExchangeCalendar:
        """Calendar used by session rules (built-in schedule plus `extra_market_holidays`)."""
        return get_calendar(
            self.market_calendar,
            extra_holidays=self.extra_market_holidays,
            extra_early_closes=self.extra_early_closes,
        )

    def resolve_sleeve(self, symbol: str) -> tuple[str, Optional[SleevePolicy]]:
        """Return (sleeve_name, SleevePolicy) matching symbol, or ('active_trading', None)."""
        sym = symbol.strip().upper()
        for name, sleeve in self.sleeves.items():
            if sym in {s.strip().upper() for s in sleeve.symbols}:
                return name, sleeve
        return "active_trading", None

    @classmethod
    def from_yaml(cls, path: str | Path) -> "RiskPolicy":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise ValueError("RiskPolicy YAML must be a mapping at top level")
        return cls.model_validate(raw)

    def to_yaml(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            yaml.safe_dump(self.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )


def _is_prediction_market(proposal: TradeProposal) -> bool:
    return (
        proposal.venue_type == VenueType.PREDICTION_MARKET
        or proposal.venue.lower() in {"polymarket", "kalshi"}
    )


def _is_payment_venue(proposal: TradeProposal) -> bool:
    return proposal.venue.lower() == "x402"


def _parse_context_timestamp(raw: Any) -> Optional[datetime]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val) or val <= 0:
            return None
        # Heuristic: values > 1e12 are epoch milliseconds
        if val > 1e12:
            val /= 1000.0
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
            return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                num = float(text)
                if math.isfinite(num) and num > 0:
                    if num > 1e12:
                        num /= 1000.0
                    return datetime.fromtimestamp(num, tz=timezone.utc)
            except ValueError:
                return None
    return None


def _resolve_quote_timestamp(
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    rule_context: Optional[Mapping[str, Any]],
) -> Optional[datetime]:
    if proposal.quote_timestamp is not None:
        dt = proposal.quote_timestamp
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    snap_qts = portfolio.quote_timestamp_for(proposal.symbol)
    if snap_qts is not None:
        return snap_qts
    if isinstance(rule_context, Mapping):
        for key in ("quote_timestamp", "price_timestamp", "quote_as_of", "market_data_timestamp"):
            cand = _parse_context_timestamp(rule_context.get(key))
            if cand is not None:
                return cand
        quote_obj = rule_context.get("quote")
        if isinstance(quote_obj, Mapping):
            for key in ("timestamp", "as_of", "updated_at"):
                cand = _parse_context_timestamp(quote_obj.get(key))
                if cand is not None:
                    return cand
        md_obj = rule_context.get("market_data")
        if isinstance(md_obj, Mapping):
            for key in ("quote_timestamp", "timestamp", "as_of"):
                cand = _parse_context_timestamp(md_obj.get(key))
                if cand is not None:
                    return cand
    if proposal.data_as_of is not None:
        dt = proposal.data_as_of
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return None


def _compute_effective_portfolio_heat_pct(
    portfolio: PortfolioSnapshot,
    policy: RiskPolicy,
) -> float:
    """Compute portfolio stop-loss heat while respecting stop-exempt sleeves (e.g. SGOV/VOO)."""
    total_risk_usd = 0.0
    for pos in portfolio.open_positions:
        if pos.quantity == 0:
            continue
        pos_mult = pos.contract_multiplier
        if pos.stop_price is not None:
            total_risk_usd += abs(pos.current_price - pos.stop_price) * abs(pos.quantity) * pos_mult
        elif pos.venue_type == VenueType.PREDICTION_MARKET or pos.venue in {"polymarket", "kalshi"}:
            total_risk_usd += abs(pos.quantity) * pos.current_price
        else:
            _, pos_sleeve = policy.resolve_sleeve(pos.symbol)
            if pos_sleeve is not None and pos_sleeve.require_stop_loss is False:
                continue
            total_risk_usd += pos.market_value_usd * (policy.unstopped_position_heat_pct / 100.0)
    return (total_risk_usd / portfolio.nav_usd) * 100.0


def _position_risk_usd(pos: Any, policy: "RiskPolicy") -> float:
    """Open risk of one position, counted the same way as portfolio heat."""
    pos_mult = pos.contract_multiplier
    if pos.stop_price is not None:
        return abs(pos.current_price - pos.stop_price) * abs(pos.quantity) * pos_mult
    if pos.venue_type == VenueType.PREDICTION_MARKET or pos.venue in {"polymarket", "kalshi"}:
        return abs(pos.quantity) * pos.current_price
    _, pos_sleeve = policy.resolve_sleeve(pos.symbol)
    if pos_sleeve is not None and pos_sleeve.require_stop_loss is False:
        return 0.0
    return pos.market_value_usd * (policy.unstopped_position_heat_pct / 100.0)


_INTRADAY_INTERVAL_SECONDS = {"1m": 60, "5m": 300, "15m": 900, "30m": 1800, "1h": 3600, "60m": 3600}


def stale_bars_status(
    data_as_of: Optional[datetime],
    interval: Optional[str],
    max_stale_bars: int,
    *,
    now: datetime,
) -> tuple[bool, str]:
    """(stale, detail). Missing, future-dated (> 5 min) or unsupported-interval data counts as stale."""
    if data_as_of is None:
        return True, "data_as_of missing (newest market-data bar unknown)"
    ts = data_as_of if data_as_of.tzinfo is not None else data_as_of.replace(tzinfo=_ET)
    now_aware = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    ts_et, now_et = ts.astimezone(_ET), now_aware.astimezone(_ET)
    if ts_et > now_et + timedelta(minutes=5):
        return True, f"data_as_of {ts_et.isoformat()} is in the future"
    iv = (interval or "1d").strip().lower()
    if iv == "1d":
        d0, today = ts_et.date(), now_et.date()
        missed = 0
        day = d0 + timedelta(days=1)
        while day < today:
            if day.weekday() < 5:
                missed += 1
            day += timedelta(days=1)
        return missed >= max_stale_bars, f"daily bar {d0.isoformat()}: {missed} newer weekday bar(s) missing (limit {max_stale_bars})"
    sec = _INTRADAY_INTERVAL_SECONDS.get(iv)
    if sec is None:
        return True, f"unsupported data_interval {interval!r}"
    age = (now_et - ts_et).total_seconds()
    return age >= max_stale_bars * sec, f"{iv} bar age {age:.0f}s (limit {max_stale_bars * sec}s)"


def evaluate_proposal(
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    policy: RiskPolicy,
    kill_switch: KillSwitch,
    *,
    daily_cumulative_notional_usd: float = 0.0,
    recent_order_count_1m: int = 0,
    monitor_heartbeat: Optional[MonitorHeartbeat] = None,
    monitor_heartbeat_error: Optional[str] = None,
    rule_context: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
    approved_hold_codes: Optional[Iterable[str]] = None,
) -> RiskDecision:
    """Deterministically evaluate a trade proposal against policy, portfolio, and kill switch.

    Accumulates all violations with exact reason codes so callers and auditors receive
    complete diagnostic visibility. Never relies on LLM judgement.
    """
    sleeve_name, sleeve = policy.resolve_sleeve(proposal.symbol)
    eff_require_stop = (
        sleeve.require_stop_loss
        if (sleeve is not None and sleeve.require_stop_loss is not None)
        else policy.require_stop_loss
    )
    eff_max_notional = (
        sleeve.max_order_notional_usd
        if (sleeve is not None and sleeve.max_order_notional_usd is not None)
        else policy.max_order_notional_usd
    )
    eff_max_risk_pct = (
        sleeve.max_risk_per_trade_pct
        if (sleeve is not None and sleeve.max_risk_per_trade_pct is not None)
        else policy.max_risk_per_trade_pct
    )
    eff_max_heat_pct = (
        sleeve.max_total_heat_pct
        if (sleeve is not None and sleeve.max_total_heat_pct is not None)
        else policy.max_total_heat_pct
    )
    eff_max_gross_pct = (
        sleeve.max_gross_exposure_pct
        if (sleeve is not None and sleeve.max_gross_exposure_pct is not None)
        else policy.max_gross_exposure_pct
    )
    eff_max_concentration_pct = (
        sleeve.max_position_concentration_pct
        if (sleeve is not None and sleeve.max_position_concentration_pct is not None)
        else policy.max_position_concentration_pct
    )
    eff_max_daily_cumulative_notional = (
        sleeve.max_daily_cumulative_notional_usd
        if (sleeve is not None and sleeve.max_daily_cumulative_notional_usd is not None)
        else policy.max_daily_cumulative_notional_usd
    )
    eff_allow_shorting = (
        sleeve.allow_shorting
        if (sleeve is not None and sleeve.allow_shorting is not None)
        else policy.allow_shorting
    )
    eff_allow_market_orders = (
        sleeve.allow_market_orders
        if (sleeve is not None and sleeve.allow_market_orders is not None)
        else policy.allow_market_orders
    )
    eff_allow_margin = (
        sleeve.allow_margin
        if (sleeve is not None and sleeve.allow_margin is not None)
        else policy.allow_margin
    )
    exempt_entry_cap = bool(sleeve is not None and sleeve.exempt_session_entry_cap)
    exempt_last_session = bool(sleeve is not None and sleeve.exempt_last_session_of_week)
    exempt_cutoff = bool(sleeve is not None and sleeve.exempt_session_cutoff)

    effective_heat_pct = _compute_effective_portfolio_heat_pct(portfolio, policy)

    reason_codes: list[str] = []
    reasons: list[str] = []
    metrics: dict[str, Any] = {
        "policy_version": policy.policy_version,
        "sleeve": sleeve_name,
        "nav_usd": portfolio.nav_usd,
        "cash_usd": portfolio.cash_usd,
        "open_position_count": portfolio.open_position_count,
        "daily_loss_pct": round(portfolio.daily_loss_pct, 4),
        "current_heat_pct": round(effective_heat_pct, 4),
        "raw_portfolio_heat_pct": round(portfolio.current_heat_pct, 4),
        "daily_cumulative_notional_usd": round(daily_cumulative_notional_usd, 4),
        "recent_orders_1m": recent_order_count_1m,
    }

    def add_veto(code: str, message: str) -> None:
        reason_codes.append(code)
        reasons.append(message)

    # Compute exposure-reduction classification up front so KillSwitch, order-type,
    # notional, and entry-side breakers share one canonical definition.
    # Use remaining unreserved held quantity (gross held minus committed working/pending closes).
    held_qty = portfolio.held_quantity(proposal.symbol)
    avail_long = portfolio.available_to_close_long_qty(proposal.symbol)
    avail_short = portfolio.available_to_cover_short_qty(proposal.symbol)
    is_reducing_long = proposal.side == Side.SELL and avail_long > 0 and proposal.quantity <= avail_long + 1e-9
    is_covering_short = proposal.side == Side.BUY and avail_short > 0 and proposal.quantity <= avail_short + 1e-9
    reduces_exposure = is_reducing_long or is_covering_short
    is_flipping = (
        (proposal.side == Side.SELL and held_qty > 0 and proposal.quantity > avail_long + 1e-9)
        or (proposal.side == Side.BUY and held_qty < 0 and proposal.quantity > avail_short + 1e-9)
    )
    metrics["reduces_exposure"] = reduces_exposure

    # 1. Fail-closed Kill Switch check (corrupt/missing state always blocks; explicit trip
    #    blocks all orders by default unless allow_reducing_exits_when_kill_switch_tripped=True)
    ks_state = kill_switch.status()
    if ks_state.tripped:
        if ks_state.corrupt_or_missing:
            add_veto("KILL_SWITCH_FAIL_CLOSED", ks_state.reason)
        elif not (reduces_exposure and policy.allow_reducing_exits_when_kill_switch_tripped):
            add_veto(
                "KILL_SWITCH_TRIPPED",
                f"Kill switch is tripped by {ks_state.actor}: {ks_state.reason}",
            )

    # 2. Venue allowlist check
    allowed_venues = {v.strip().lower() for v in policy.allowed_venues}
    if proposal.venue.lower() not in allowed_venues:
        add_veto(
            "VENUE_NOT_ALLOWED",
            f"Venue '{proposal.venue}' is not in allowed_venues {sorted(allowed_venues)}",
        )

    # 3. Blocked & allowed symbol checks
    prop_sym = proposal.symbol.strip().upper()
    blocked_symbols = {s.strip().upper() for s in policy.blocked_symbols}
    if prop_sym in blocked_symbols:
        add_veto(
            "SYMBOL_BLOCKED",
            f"Symbol '{proposal.symbol}' is explicitly blocked by policy",
        )
    if policy.allowed_symbols:
        allowed_syms = {s.strip().upper() for s in policy.allowed_symbols if isinstance(s, str) and s.strip()}
        if allowed_syms and prop_sym not in allowed_syms:
            add_veto(
                "SYMBOL_NOT_ALLOWED",
                f"Symbol '{proposal.symbol}' is not in allowed_symbols {sorted(allowed_syms)}",
            )

    # 3a. Cross-border US PFIC hard veto (IRS Form 8621)
    if policy.is_us_tax_person and proposal.side == Side.BUY:
        pfic_symbols = {s.strip().upper() for s in policy.pfic_symbols}
        if prop_sym in pfic_symbols or prop_sym.endswith(_CANADIAN_EXCHANGE_SUFFIXES):
            add_veto(
                "PFIC_FORBIDDEN_FOR_US_PERSON",
                f"Symbol '{proposal.symbol}' is a non-US pooled fund/ETF and triggers punitive IRS Form 8621 PFIC taxation for US tax persons outside qualified retirement accounts",
            )

    # 3b-tax. IRS 30-day wash-sale / CRA superficial-loss hard veto (61-day ±30d window)
    if proposal.side == Side.BUY:
        if policy.recent_loss_sale_symbols:
            recent_loss_symbols = {s.strip().upper() for s in policy.recent_loss_sale_symbols}
            if prop_sym in recent_loss_symbols:
                add_veto(
                    "SUPERFICIAL_LOSS_BLOCKED",
                    f"Buying identical security '{proposal.symbol}' within ±30 days of a realized loss sale across affiliated entities disallows the harvested capital loss under IRS wash-sale / CRA superficial-loss rules",
                )
        if policy.wash_sale_restricted_symbols:
            restricted_syms = {s.strip().upper() for s in policy.wash_sale_restricted_symbols}
            if prop_sym in restricted_syms:
                add_veto(
                    "WASH_SALE_WINDOW_VIOLATION",
                    f"Symbol '{proposal.symbol}' is restricted under wash_sale_restricted_symbols; BUY blocked to preserve harvested capital loss",
                )
        if portfolio.recent_loss_sales:
            proposal_dt = (
                proposal.created_at.replace(tzinfo=timezone.utc)
                if proposal.created_at.tzinfo is None
                else proposal.created_at.astimezone(timezone.utc)
            )
            for sale in portfolio.recent_loss_sales:
                if sale.symbol.strip().upper() != prop_sym:
                    continue
                sold_dt = (
                    sale.sold_at.replace(tzinfo=timezone.utc)
                    if sale.sold_at.tzinfo is None
                    else sale.sold_at.astimezone(timezone.utc)
                )
                days_apart = abs((proposal_dt.date() - sold_dt.date()).days)
                if days_apart <= 30:
                    acct_label = sale.account_id or portfolio.account_id
                    add_veto(
                        "WASH_SALE_WINDOW_VIOLATION",
                        (
                            f"Buying '{proposal.symbol}' on {proposal_dt.date().isoformat()} is within the 61-day (±30d) "
                            f"wash-sale window ({days_apart} days from realized loss sale on {sold_dt.date().isoformat()} "
                            f"in account '{acct_label}', loss=${abs(sale.realized_loss_usd):,.2f})"
                        ),
                    )
                    break

    # 3c-compliance. Corporate insider / MNPI trading-window blackout veto (both BUY and SELL)
    if policy.insider_blackout_windows:
        eval_date = proposal.created_at.astimezone(_ET).date().isoformat()
        for win in policy.insider_blackout_windows:
            if not isinstance(win, dict):
                continue
            win_sym = str(win.get("symbol", "")).strip().upper()
            start_date = str(win.get("start_date", "")).strip()
            end_date = str(win.get("end_date", "")).strip()
            if win_sym and win_sym == prop_sym and start_date and end_date and start_date <= eval_date <= end_date:
                add_veto(
                    "INSIDER_BLACKOUT_ACTIVE",
                    f"Symbol '{proposal.symbol}' is in an active insider trading blackout window ({start_date} to {end_date} ET; eval_date={eval_date}); both BUY and SELL orders are prohibited",
                )
                break

    # 3b. Order-type enforcement (LIMIT-only by default unless allow_market_orders=True
    #     or reducing exit with allow_market_orders_for_reducing_exits=True)
    if (
        proposal.order_type != OrderType.LIMIT
        and not eff_allow_market_orders
        and not (reduces_exposure and policy.allow_market_orders_for_reducing_exits)
    ):
        add_veto(
            "MARKET_ORDER_FORBIDDEN",
            f"Order type '{proposal.order_type.value}' is forbidden by policy; LIMIT orders are required unless allow_market_orders=True",
        )

    # 4. Shorting check (respects inventory already committed to working/pending close orders)
    if proposal.side == Side.SELL and not eff_allow_shorting and avail_long + 1e-9 < proposal.quantity:
        add_veto(
            "SHORTING_NOT_ALLOWED",
            f"SELL quantity {proposal.quantity} exceeds available unreserved long quantity {avail_long} (held={held_qty}) and allow_shorting=False",
        )

    # 5. Daily loss circuit breaker (worst of reported daily P&L and drawdown vs previous-session equity; exits allowed)
    effective_daily_loss_pct = max(portfolio.daily_loss_pct, portfolio.day_start_loss_pct)
    if portfolio.day_start_equity_usd is not None:
        metrics["day_start_equity_usd"] = portfolio.day_start_equity_usd
        metrics["day_start_session"] = (
            portfolio.day_start_session.isoformat() if portfolio.day_start_session is not None else None
        )
        metrics["day_start_loss_pct"] = round(portfolio.day_start_loss_pct, 4)
    metrics["effective_daily_loss_pct"] = round(effective_daily_loss_pct, 4)
    if effective_daily_loss_pct >= policy.max_daily_loss_pct and not reduces_exposure:
        add_veto(
            "DAILY_LOSS_LIMIT_BREACHED",
            f"Daily loss {effective_daily_loss_pct:.2f}% >= max_daily_loss_pct {policy.max_daily_loss_pct:.2f}%",
        )

    # 5a. Day-start equity requirement: the daily-loss check needs a known baseline (fail closed for new exposure)
    if policy.require_day_start_equity and not reduces_exposure:
        dse_today = proposal.created_at.astimezone(_ET).date()
        try:
            expected_prev = policy.exchange_calendar().previous_session(dse_today)
        except MarketCalendarUnknownError as exc:
            expected_prev = None
            if "MARKET_CALENDAR_UNKNOWN" not in reason_codes:
                add_veto("MARKET_CALENDAR_UNKNOWN", f"Cannot evaluate require_day_start_equity: {exc} (fail closed)")
        if expected_prev is not None:
            metrics["expected_day_start_session"] = expected_prev.isoformat()
            if portfolio.day_start_equity_usd is None:
                add_veto(
                    "BLOCKED_PREV_SESSION_MISSING",
                    f"No previous-session equity for {expected_prev.isoformat()}: daily-loss baseline unknown, "
                    "new entries blocked",
                )
            elif portfolio.day_start_session is None:
                add_veto(
                    "BLOCKED_PREV_SESSION_MISSING",
                    "day_start_equity_usd is not labeled with day_start_session: cannot prove it is from "
                    f"{expected_prev.isoformat()}, new entries blocked",
                )
            elif portfolio.day_start_session != expected_prev:
                add_veto(
                    "BLOCKED_PREV_SESSION_MISSING",
                    f"Day-start equity is from {portfolio.day_start_session.isoformat()}, not the previous session "
                    f"{expected_prev.isoformat()} (stale baseline): new entries blocked",
                )

    # 5b. Real-time broker-synced intraday drawdown circuit breaker (pct & USD)
    eval_ts_utc = now or proposal.created_at
    if eval_ts_utc.tzinfo is None:
        eval_ts_utc = eval_ts_utc.replace(tzinfo=timezone.utc)
    else:
        eval_ts_utc = eval_ts_utc.astimezone(timezone.utc)

    if policy.max_daily_drawdown_pct is not None or policy.max_daily_drawdown_usd is not None:
        eff_eq_max_age = (
            min(policy.max_snapshot_age_seconds, policy.max_quote_age_seconds)
            if policy.max_quote_age_seconds is not None
            else policy.max_snapshot_age_seconds
        )
        eq_fresh = False
        if portfolio.synced_equity_usd is not None and portfolio.equity_snapshot_updated_at is not None:
            eq_updated = portfolio.equity_snapshot_updated_at
            eq_updated_utc = (
                eq_updated.replace(tzinfo=timezone.utc)
                if eq_updated.tzinfo is None
                else eq_updated.astimezone(timezone.utc)
            )
            eq_age = (eval_ts_utc - eq_updated_utc).total_seconds()
            metrics["equity_snapshot_age_seconds"] = round(eq_age, 4)
            eq_fresh = -5.0 <= eq_age <= eff_eq_max_age + 1e-9

        if not eq_fresh:
            if not (reduces_exposure and policy.allow_reducing_exits_when_kill_switch_tripped):
                age_detail = (
                    f"age {metrics['equity_snapshot_age_seconds']:.2f}s exceeds limit {eff_eq_max_age:.2f}s"
                    if "equity_snapshot_age_seconds" in metrics
                    else "no synced equity snapshot found (run `clearfills sync-equity`)"
                )
                add_veto(
                    "STALE_EQUITY_SNAPSHOT",
                    f"Synced broker equity snapshot missing or stale ({age_detail}); fail closed",
                )
        else:
            assert portfolio.synced_equity_usd is not None
            cur_eq = float(portfolio.synced_equity_usd)
            hwm = cur_eq
            if portfolio.day_high_water_mark_usd is not None:
                hwm = max(hwm, float(portfolio.day_high_water_mark_usd))
            if portfolio.day_start_equity_usd is not None:
                hwm = max(hwm, float(portfolio.day_start_equity_usd))
            dd_usd = max(0.0, hwm - cur_eq)
            dd_pct = (dd_usd / hwm) * 100.0 if hwm > 0.0 else 0.0
            metrics["synced_equity_usd"] = round(cur_eq, 4)
            metrics["day_high_water_mark_usd"] = round(hwm, 4)
            metrics["daily_drawdown_usd"] = round(dd_usd, 4)
            metrics["daily_drawdown_pct"] = round(dd_pct, 4)

            if not reduces_exposure:
                if policy.max_daily_drawdown_pct is not None:
                    floor_eq = hwm * (1.0 - policy.max_daily_drawdown_pct / 100.0)
                    if cur_eq < floor_eq - 1e-9:
                        add_veto(
                            "DAILY_DRAWDOWN_LIMIT_EXCEEDED",
                            (
                                f"Synced equity ${cur_eq:,.2f} fell {dd_pct:.2f}% below intraday high-water mark "
                                f"${hwm:,.2f} (floor ${floor_eq:,.2f}, max_daily_drawdown_pct={policy.max_daily_drawdown_pct:.2f}%)"
                            ),
                        )
                if policy.max_daily_drawdown_usd is not None and dd_usd > policy.max_daily_drawdown_usd + 1e-9:
                    if "DAILY_DRAWDOWN_LIMIT_EXCEEDED" not in reason_codes:
                        add_veto(
                            "DAILY_DRAWDOWN_LIMIT_EXCEEDED",
                            (
                                f"Intraday equity drawdown ${dd_usd:,.2f} (hwm ${hwm:,.2f} -> current ${cur_eq:,.2f}) "
                                f"exceeds max_daily_drawdown_usd ${policy.max_daily_drawdown_usd:,.2f}"
                            ),
                        )

    # 5c. Stale quote / market data circuit breaker (fail-closed for non-reducing orders)
    if policy.max_quote_age_seconds is not None and not reduces_exposure:
        quote_ts = _resolve_quote_timestamp(proposal, portfolio, rule_context)
        if quote_ts is None:
            add_veto(
                "STALE_MARKET_DATA",
                f"Quote/price timestamp missing; max_quote_age_seconds ({policy.max_quote_age_seconds:g}s) requires fresh market data (fail closed)",
            )
        else:
            quote_age = (eval_ts_utc - quote_ts.astimezone(timezone.utc)).total_seconds()
            metrics["quote_age_seconds"] = round(quote_age, 4)
            if quote_age > policy.max_quote_age_seconds + 1e-9 or quote_age < -5.0:
                add_veto(
                    "STALE_MARKET_DATA",
                    f"Market quote age ({quote_age:.2f}s) exceeds max_quote_age_seconds ({policy.max_quote_age_seconds:.2f}s)",
                )

    # 6. Max open positions (only applies when opening a new symbol exposure)
    if held_qty == 0 and portfolio.open_position_count >= policy.max_open_positions:
        add_veto(
            "MAX_OPEN_POSITIONS_EXCEEDED",
            f"Open positions ({portfolio.open_position_count}) already at max_open_positions ({policy.max_open_positions})",
        )

    # 6b. Session entry caps & calendar/time-of-day cutoffs (never block closing/reducing orders)
    if not reduces_exposure:
        if (
            not exempt_entry_cap
            and policy.max_entries_per_session is not None
            and portfolio.session_entries >= policy.max_entries_per_session
        ):
            add_veto(
                "MAX_ENTRIES_PER_SESSION_EXCEEDED",
                f"Session entries ({portfolio.session_entries}) already at max_entries_per_session ({policy.max_entries_per_session})",
            )

        eval_et = proposal.created_at.astimezone(_ET)
        if not exempt_last_session and policy.block_last_session_of_week:
            cal = policy.exchange_calendar()
            try:
                session_day = cal.trading_session_for(eval_et.date())
                is_last = cal.is_last_session_of_week(eval_et.date())
            except MarketCalendarUnknownError as exc:
                add_veto(
                    "MARKET_CALENDAR_UNKNOWN",
                    f"Cannot evaluate block_last_session_of_week: {exc} (fail closed)",
                )
            else:
                metrics["trading_session_et"] = session_day.isoformat()
                metrics["last_session_of_week"] = is_last
                if is_last:
                    add_veto(
                        "LAST_SESSION_OF_WEEK_BLOCKED",
                        f"Policy blocks new entries on the last session of the week ({session_day.isoformat()} "
                        f"is the last {cal.name} session of its week)",
                    )

        if not exempt_cutoff and policy.early_close_entry_cutoff_minutes is not None:
            cal = policy.exchange_calendar()
            today_et = eval_et.date()
            try:
                early = cal.is_early_close(today_et)
                close_t = cal.close_time(today_et) if early else None
            except MarketCalendarUnknownError as exc:
                if "MARKET_CALENDAR_UNKNOWN" not in reason_codes:
                    add_veto(
                        "MARKET_CALENDAR_UNKNOWN",
                        f"Cannot evaluate early_close_entry_cutoff_minutes: {exc} (fail closed)",
                    )
            else:
                metrics["early_close_session"] = early
                if early and close_t is not None:
                    cutoff_dt = datetime.combine(today_et, close_t, tzinfo=_ET) - timedelta(
                        minutes=policy.early_close_entry_cutoff_minutes
                    )
                    metrics["early_close_et"] = close_t.strftime("%H:%M")
                    metrics["early_close_entry_cutoff_et"] = cutoff_dt.strftime("%H:%M")
                    if eval_et >= cutoff_dt:
                        add_veto(
                            "EARLY_CLOSE_CUTOFF_EXCEEDED",
                            f"Order time {eval_et.strftime('%H:%M')} ET is at or after the early-close entry cutoff "
                            f"{cutoff_dt.strftime('%H:%M')} ET ({policy.early_close_entry_cutoff_minutes} min before the "
                            f"{close_t.strftime('%H:%M')} ET {cal.name} close on {today_et.isoformat()})",
                        )

        if not exempt_cutoff and policy.no_entries_after_et is not None:
            m_cutoff = _HHMM_RE.match(str(policy.no_entries_after_et).strip())
            if not m_cutoff:
                add_veto(
                    "INVALID_POLICY_CONFIG",
                    f"Invalid no_entries_after_et format {policy.no_entries_after_et!r} (fail closed)",
                )
            else:
                cutoff_h, cutoff_m = int(m_cutoff.group(1)), int(m_cutoff.group(2))
                if not (0 <= cutoff_h <= 23 and 0 <= cutoff_m <= 59):
                    add_veto(
                        "INVALID_POLICY_CONFIG",
                        f"Invalid no_entries_after_et hour/minute {policy.no_entries_after_et!r} (fail closed)",
                    )
                elif (eval_et.hour, eval_et.minute) >= (cutoff_h, cutoff_m):
                    add_veto(
                        "SESSION_CUTOFF_EXCEEDED",
                        f"Order time {eval_et.strftime('%H:%M')} ET is at or after no_entries_after_et ({policy.no_entries_after_et} ET)",
                    )

    # 6c. Out-of-process monitor heartbeat (broker connection / kill monitor); new exposure only
    if policy.require_monitor_heartbeat and not reduces_exposure:
        hb_now = now or proposal.created_at
        if hb_now.tzinfo is None:
            hb_now = hb_now.replace(tzinfo=timezone.utc)
        blocked = heartbeat_block_reason(
            monitor_heartbeat,
            now=hb_now,
            max_age_seconds=policy.max_monitor_heartbeat_age_seconds,
            error=monitor_heartbeat_error,
        )
        if monitor_heartbeat is not None:
            metrics["monitor_status"] = monitor_heartbeat.status
            metrics["monitor_heartbeat_age_seconds"] = round(
                (hb_now - monitor_heartbeat.checked_at).total_seconds(), 3
            )
        if blocked is not None:
            add_veto(blocked[0], blocked[1])

    # 6d. Opt-in desk entry rules (new exposure only; every rule is off unless its RiskPolicy field is set)
    if not reduces_exposure:
        if policy.min_signal_score is not None:
            if proposal.signal_score is None:
                add_veto("SIGNAL_SCORE_MISSING", "New entry has no signal_score; min_signal_score requires one")
            elif proposal.signal_score < policy.min_signal_score:
                add_veto(
                    "SIGNAL_SCORE_BELOW_MIN",
                    f"signal_score {proposal.signal_score:g} < min_signal_score {policy.min_signal_score:g}",
                )
        if policy.allowed_asset_classes is not None:
            allowed_ac = {a.strip().upper() for a in policy.allowed_asset_classes}
            if not proposal.asset_class:
                add_veto("ASSET_CLASS_MISSING", "New entry has no asset_class; allowed_asset_classes requires one")
            elif proposal.asset_class.strip().upper() not in allowed_ac:
                add_veto(
                    "ASSET_CLASS_NOT_ALLOWED",
                    f"Asset class {proposal.asset_class!r} not in allowed_asset_classes {sorted(allowed_ac)}",
                )
        if policy.allowed_listing_countries is not None:
            allowed_lc = {c.strip().upper() for c in policy.allowed_listing_countries}
            if not proposal.listing_country:
                add_veto("LISTING_COUNTRY_MISSING", "New entry has no listing_country; allowed_listing_countries requires one")
            elif proposal.listing_country.strip().upper() not in allowed_lc:
                add_veto(
                    "LISTING_COUNTRY_NOT_ALLOWED",
                    f"Listing country {proposal.listing_country!r} not in allowed_listing_countries {sorted(allowed_lc)}",
                )
        if policy.require_day_time_in_force and (proposal.time_in_force or "").strip().upper() != "DAY":
            add_veto(
                "TIME_IN_FORCE_NOT_DAY",
                f"New entries must be DAY orders (time_in_force={proposal.time_in_force!r}); longer orders outlive the risk check",
            )
        if policy.require_regular_hours_entries and proposal.outside_rth is not False:
            add_veto(
                "OUTSIDE_RTH_ENTRY_BLOCKED",
                "New entries must be regular-hours only (outside_rth must be false"
                + (", got true)" if proposal.outside_rth else ", not stated)"),
            )
        if policy.max_drawdown_from_peak_pct is not None:
            if portfolio.equity_peak_usd is None:
                add_veto("DRAWDOWN_PEAK_UNKNOWN", "equity_peak_usd unknown: drawdown from peak cannot be checked (fail closed)")
            else:
                peak = max(portfolio.equity_peak_usd, portfolio.nav_usd)
                dd_pct = ((peak - portfolio.nav_usd) / peak) * 100.0
                metrics["drawdown_from_peak_pct"] = round(dd_pct, 4)
                if dd_pct >= policy.max_drawdown_from_peak_pct:
                    add_veto(
                        "MAX_DRAWDOWN_FROM_PEAK_BREACHED",
                        f"NAV is {dd_pct:.2f}% below its peak (limit {policy.max_drawdown_from_peak_pct:.2f}%)",
                    )
        if policy.max_consecutive_losses is not None:
            if portfolio.recent_trade_wins is None:
                add_veto("LOSING_STREAK_UNKNOWN", "recent_trade_wins unknown: losing streak cannot be checked (fail closed)")
            else:
                n = policy.max_consecutive_losses
                recent = list(portfolio.recent_trade_wins)
                if len(recent) >= n and not any(recent[-n:]):
                    add_veto("LOSING_STREAK_LIMIT_REACHED", f"{n} losing trades in a row (max_consecutive_losses {n})")
        if policy.max_stale_bars is not None:
            stale, why_stale = stale_bars_status(
                proposal.data_as_of, proposal.data_interval, policy.max_stale_bars, now=now or proposal.created_at
            )
            metrics["market_data_staleness"] = why_stale
            if stale:
                add_veto("MARKET_DATA_STALE", f"Stale or missing market data: {why_stale}")
        if policy.max_sector_positions is not None:
            if not proposal.sector:
                add_veto("SECTOR_MISSING", "New entry has no sector; max_sector_positions requires one")
            else:
                sec = proposal.sector.strip().casefold()
                # An open position with no sector could be in this one, so it counts (fail closed).
                unlabelled = [pos.symbol for pos in portfolio.open_positions if pos.quantity != 0 and not pos.sector]
                same = len(unlabelled) + sum(
                    1
                    for pos in portfolio.open_positions
                    if pos.quantity != 0 and pos.sector and pos.sector.strip().casefold() == sec
                )
                metrics["sector_open_positions"] = same
                if unlabelled:
                    metrics["sector_unknown_counted"] = unlabelled
                if same >= policy.max_sector_positions:
                    add_veto(
                        "SECTOR_CAP_EXCEEDED",
                        f"Sector {proposal.sector!r} already has {same} open positions (max_sector_positions {policy.max_sector_positions})",
                    )

    # 7. Reference / entry price required for deterministic sizing
    ref_price = resolve_reference_price(proposal, portfolio)
    is_market_order = proposal.order_type == OrderType.MARKET
    entry_price: Optional[float] = proposal.limit_price
    sizing_price: Optional[float] = None
    if is_market_order:
        if ref_price is not None and ref_price > 0:
            entry_price = entry_price if (entry_price is not None and entry_price > 0) else ref_price
            sizing_price = max(entry_price, ref_price * 1.01)
            metrics["reference_price_usd"] = ref_price
        elif entry_price is not None and entry_price > 0:
            sizing_price = entry_price
    else:
        if entry_price is not None and entry_price > 0:
            if ref_price is not None and ref_price > 0:
                metrics["reference_price_usd"] = ref_price
                dev_ratio = policy.max_marketable_deviation_bps / 10_000.0
                if proposal.side == Side.SELL and entry_price < ref_price * (1.0 - dev_ratio) - 1e-12:
                    add_veto(
                        "MARKETABLE_LIMIT_PRICE_DEVIATION",
                        (
                            f"SELL limit_price ${entry_price:,.4f} is below reference_price ${ref_price:,.4f} "
                            f"by more than max_marketable_deviation_bps ({policy.max_marketable_deviation_bps:g} bps)"
                        ),
                    )
                elif proposal.side == Side.BUY and entry_price > ref_price * (1.0 + dev_ratio) + 1e-12:
                    add_veto(
                        "MARKETABLE_LIMIT_PRICE_DEVIATION",
                        (
                            f"BUY limit_price ${entry_price:,.4f} exceeds reference_price ${ref_price:,.4f} "
                            f"by more than max_marketable_deviation_bps ({policy.max_marketable_deviation_bps:g} bps)"
                        ),
                    )
                sizing_price = max(entry_price, ref_price)
            else:
                sizing_price = entry_price

    if sizing_price is None or sizing_price <= 0 or entry_price is None or entry_price <= 0:
        add_veto(
            "MISSING_REFERENCE_PRICE",
            "Proposal must specify a positive limit_price (or live reference price for approved MARKET orders) for deterministic notional and risk sizing",
        )
    else:
        contract_multiplier = proposal.contract_multiplier
        order_notional_usd = proposal.quantity * sizing_price * contract_multiplier
        metrics["entry_price"] = entry_price
        if sizing_price != entry_price:
            metrics["sizing_price"] = round(sizing_price, 6)
        if contract_multiplier != 1.0:
            metrics["contract_multiplier"] = contract_multiplier
        metrics["order_notional_usd"] = round(order_notional_usd, 4)

        existing_symbol_notional = portfolio.held_notional_usd(proposal.symbol)
        pending_buy_usd = portfolio.pending_buy_usd()
        pending_sym_notional = portfolio.pending_notional_for(proposal.symbol)
        pending_gross_usd = portfolio.pending_gross_usd()
        if is_flipping:
            avail_opposite = avail_long if proposal.side == Side.SELL else avail_short
            post_flip_qty = max(0.0, proposal.quantity - avail_opposite)
            post_symbol_notional = post_flip_qty * sizing_price * contract_multiplier
            projected_gross_usd = (
                max(0.0, portfolio.gross_exposure_usd - existing_symbol_notional)
                + post_symbol_notional
                + pending_gross_usd
            )
        else:
            post_symbol_notional = existing_symbol_notional + order_notional_usd
            projected_gross_usd = portfolio.gross_exposure_usd + order_notional_usd + pending_gross_usd

        # 8. Max order notional cap (optional exemption for strictly reducing closes)
        if order_notional_usd > eff_max_notional and not (
            reduces_exposure and policy.exempt_reducing_exits_from_notional_cap
        ):
            add_veto(
                "MAX_ORDER_NOTIONAL_EXCEEDED",
                f"Order notional ${order_notional_usd:,.2f} exceeds max_order_notional_usd ${eff_max_notional:,.2f} (sleeve={sleeve_name})",
            )

        # 8a. Cash / buying-power check (unless margin explicitly permitted or risk-reducing)
        if proposal.side == Side.BUY and not reduces_exposure and not eff_allow_margin:
            effective_cash_usd = max(0.0, portfolio.cash_usd - pending_buy_usd)
            if pending_buy_usd > 0:
                metrics["pending_buy_notional_usd"] = round(pending_buy_usd, 4)
                metrics["effective_available_cash_usd"] = round(effective_cash_usd, 4)
            if order_notional_usd > effective_cash_usd + 1e-6:
                add_veto(
                    "INSUFFICIENT_CASH",
                    f"BUY order notional ${order_notional_usd:,.2f} exceeds available cash_usd ${effective_cash_usd:,.2f} (allow_margin=False)",
                )

        # 8b. Max gross exposure cap (for new/expanding positions)
        if eff_max_gross_pct is not None and not reduces_exposure:
            projected_gross_pct = (projected_gross_usd / portfolio.nav_usd) * 100.0
            metrics["projected_gross_exposure_pct"] = round(projected_gross_pct, 4)
            if projected_gross_pct > eff_max_gross_pct + 1e-9:
                add_veto(
                    "MAX_GROSS_EXPOSURE_EXCEEDED",
                    f"Projected gross exposure {projected_gross_pct:.2f}% exceeds max_gross_exposure_pct {eff_max_gross_pct:.2f}% (sleeve={sleeve_name})",
                )

        # 8b'. Opt-in net exposure cap (|long - short| after the order)
        if policy.max_net_exposure_pct is not None and not reduces_exposure:
            signed_mv = sum(
                pos.quantity * pos.current_price * pos.contract_multiplier
                for pos in portfolio.open_positions
            )
            signed_mv += order_notional_usd if proposal.side == Side.BUY else -order_notional_usd
            projected_net_pct = (abs(signed_mv) / portfolio.nav_usd) * 100.0
            metrics["projected_net_exposure_pct"] = round(projected_net_pct, 4)
            if projected_net_pct > policy.max_net_exposure_pct + 1e-9:
                add_veto(
                    "MAX_NET_EXPOSURE_EXCEEDED",
                    f"Projected net exposure {projected_net_pct:.2f}% exceeds max_net_exposure_pct {policy.max_net_exposure_pct:.2f}%",
                )

        # 8b''. Opt-in absolute USD net exposure cap (abs(synced_net_exposure_usd) + order_notional <= cap)
        if policy.max_net_exposure_usd is not None and not reduces_exposure:
            base_net_exposure_usd = (
                float(portfolio.synced_net_exposure_usd)
                if portfolio.synced_net_exposure_usd is not None
                else sum(
                    pos.quantity * pos.current_price * pos.contract_multiplier
                    for pos in portfolio.open_positions
                )
            )
            projected_net_exposure_usd = abs(base_net_exposure_usd) + order_notional_usd
            metrics["synced_net_exposure_usd"] = round(base_net_exposure_usd, 4)
            metrics["projected_net_exposure_usd"] = round(projected_net_exposure_usd, 4)
            if projected_net_exposure_usd > policy.max_net_exposure_usd + 1e-6:
                if "MAX_NET_EXPOSURE_EXCEEDED" not in reason_codes:
                    add_veto(
                        "MAX_NET_EXPOSURE_EXCEEDED",
                        (
                            f"Projected net exposure ${projected_net_exposure_usd:,.2f} "
                            f"(|${base_net_exposure_usd:,.2f}| + ${order_notional_usd:,.2f}) "
                            f"exceeds max_net_exposure_usd ${policy.max_net_exposure_usd:,.2f}"
                        ),
                    )

        # 8c. Single-position concentration cap (allow risk-reducing closes; no double-count on flips)
        if not reduces_exposure:
            projected_concentration_pct = (
                (post_symbol_notional + pending_sym_notional) / portfolio.nav_usd
            ) * 100.0
            metrics["projected_position_concentration_pct"] = round(projected_concentration_pct, 4)
            if projected_concentration_pct > eff_max_concentration_pct + 1e-9:
                add_veto(
                    "MAX_POSITION_CONCENTRATION_EXCEEDED",
                    f"Projected {prop_sym} concentration {projected_concentration_pct:.2f}% exceeds max_position_concentration_pct {eff_max_concentration_pct:.2f}% (sleeve={sleeve_name})",
                )

        # 8d. Cumulative daily notional cap (anti-salami-slicing; allow risk-reducing closes)
        if not reduces_exposure:
            projected_daily_notional = daily_cumulative_notional_usd + order_notional_usd
            metrics["projected_daily_cumulative_notional_usd"] = round(projected_daily_notional, 4)
            if projected_daily_notional > eff_max_daily_cumulative_notional + 1e-6:
                add_veto(
                    "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED",
                    f"Projected daily cumulative notional ${projected_daily_notional:,.2f} exceeds max_daily_cumulative_notional_usd ${eff_max_daily_cumulative_notional:,.2f} (sleeve={sleeve_name})",
                )

        # 8e. Sliding 60-second order rate limit (allow risk-reducing closes)
        if not reduces_exposure and recent_order_count_1m >= policy.max_orders_per_minute:
            add_veto(
                "ORDER_RATE_EXCEEDED",
                f"Order rate ({recent_order_count_1m} orders in last 60s) reached max_orders_per_minute ({policy.max_orders_per_minute})",
            )

        # 9. Stop-loss validation & stop-distance risk computation
        is_pm = _is_prediction_market(proposal)
        is_payment = _is_payment_venue(proposal)
        stop_distance: Optional[float] = None
        risk_anchor_price = sizing_price if (is_market_order and proposal.side == Side.BUY) else entry_price

        if proposal.stop_price is not None:
            if proposal.side == Side.BUY and proposal.stop_price >= entry_price:
                add_veto(
                    "INVALID_STOP_LOSS_DIRECTION",
                    f"BUY stop_price ({proposal.stop_price}) must be strictly below entry_price ({entry_price})",
                )
            elif proposal.side == Side.SELL and proposal.stop_price <= entry_price:
                add_veto(
                    "INVALID_STOP_LOSS_DIRECTION",
                    f"SELL stop_price ({proposal.stop_price}) must be strictly above entry_price ({entry_price})",
                )
            else:
                stop_distance = abs(risk_anchor_price - proposal.stop_price)
        elif eff_require_stop and not is_pm and not is_payment and not reduces_exposure:
            add_veto(
                "MISSING_STOP_LOSS",
                f"Policy requires a protective stop_price on all new non-prediction-market orders (sleeve={sleeve_name})",
            )
        elif is_pm:
            # Binary prediction market contracts have bounded downside = sizing_price per contract (for BUY)
            stop_distance = sizing_price if proposal.side == Side.BUY else max(0.0, 1.0 - entry_price)

        if stop_distance is not None and stop_distance > 0:
            trade_risk_usd = stop_distance * proposal.quantity * contract_multiplier
            trade_risk_pct = (trade_risk_usd / portfolio.nav_usd) * 100.0
            max_risk_usd = portfolio.nav_usd * (eff_max_risk_pct / 100.0)
            max_qty_by_risk = max_risk_usd / (stop_distance * contract_multiplier)
            projected_heat_pct = effective_heat_pct + trade_risk_pct

            metrics["stop_distance"] = round(stop_distance, 6)
            metrics["trade_risk_usd"] = round(trade_risk_usd, 4)
            metrics["trade_risk_pct"] = round(trade_risk_pct, 4)
            metrics["max_qty_by_risk"] = round(max_qty_by_risk, 4)
            metrics["projected_heat_pct"] = round(projected_heat_pct, 4)

            # 10. Per-trade risk cap
            if trade_risk_pct > eff_max_risk_pct + 1e-9:
                add_veto(
                    "MAX_RISK_PER_TRADE_EXCEEDED",
                    f"Trade risk {trade_risk_pct:.2f}% (${trade_risk_usd:,.2f}) exceeds max_risk_per_trade_pct {eff_max_risk_pct:.2f}% (max qty {max_qty_by_risk:.2f})",
                )

            # 11. Total portfolio heat cap
            if projected_heat_pct > eff_max_heat_pct + 1e-9:
                add_veto(
                    "MAX_TOTAL_HEAT_EXCEEDED",
                    f"Projected portfolio heat {projected_heat_pct:.2f}% exceeds max_total_heat_pct {eff_max_heat_pct:.2f}%",
                )

            # 11b. Opt-in correlation merge: correlated (or unknown-correlation) open positions + this trade = ONE bet
            if policy.correlation_merge_threshold is not None and not reduces_exposure:
                correlated: list[str] = []
                unknown_corr: list[str] = []
                cluster_risk_usd = 0.0
                for pos in portfolio.open_positions:
                    if pos.quantity == 0:
                        continue
                    if pos.symbol == prop_sym:
                        rho: Optional[float] = 1.0
                    else:
                        rho = portfolio.correlation(prop_sym, pos.symbol)
                    if rho is None:
                        unknown_corr.append(pos.symbol)
                    if rho is None or rho > policy.correlation_merge_threshold:
                        correlated.append(pos.symbol)
                        cluster_risk_usd += _position_risk_usd(pos, policy)
                combined_pct = ((cluster_risk_usd + trade_risk_usd) / portfolio.nav_usd) * 100.0
                metrics["correlated_with"] = correlated
                metrics["correlation_unknown_treated_as_correlated"] = unknown_corr
                metrics["correlated_bet_risk_pct"] = round(combined_pct, 4)
                if correlated and combined_pct > eff_max_risk_pct + 1e-9:
                    add_veto(
                        "CORRELATED_RISK_EXCEEDED",
                        f"Correlated with {correlated}: combined risk {combined_pct:.2f}% exceeds the one-bet limit "
                        f"max_risk_per_trade_pct {eff_max_risk_pct:.2f}%",
                    )

            # 12. Fractional-Kelly sizing check (target R:R + agent confidence, or measured win rate / payoff)
            kelly_inputs: Optional[tuple[float, float, str]] = None
            if proposal.target_price is not None:
                valid_target = (
                    (proposal.side == Side.BUY and proposal.target_price > entry_price)
                    or (proposal.side == Side.SELL and proposal.target_price < entry_price)
                )
                if not valid_target:
                    add_veto(
                        "INVALID_TARGET_DIRECTION",
                        f"target_price ({proposal.target_price}) is on the wrong side of entry_price ({entry_price}) for {proposal.side.value}",
                    )
                elif policy.kelly_win_rate_source == "proposal_confidence":
                    kelly_inputs = (proposal.confidence, abs(proposal.target_price - entry_price) / stop_distance, "confidence")
            if policy.kelly_win_rate_source == "measured" and not reduces_exposure:
                if portfolio.measured_win_rate is not None and portfolio.measured_payoff_ratio is not None:
                    kelly_inputs = (portfolio.measured_win_rate, portfolio.measured_payoff_ratio, "win rate")
                    metrics["kelly_source"] = "measured"
                else:
                    # Deliberate: a new desk has no closed trades yet, so it sizes at the per-trade risk cap
                    # (which still binds). Vetoing here would stop it from ever building the stats.
                    metrics["kelly_source"] = "measured_unavailable"
            if kelly_inputs is not None:
                raw_p, payoff_ratio, p_label = kelly_inputs  # b = payoff ratio
                p = min(raw_p, policy.max_kelly_confidence)
                q = 1.0 - p
                full_kelly = (p * payoff_ratio - q) / payoff_ratio
                fractional_kelly = max(0.0, full_kelly * policy.fractional_kelly_multiplier)
                raw_kelly_risk_cap_pct = fractional_kelly * 100.0
                # Cap untrusted caller confidence so Kelly sizing can never exceed max_risk_per_trade_pct
                kelly_risk_cap_pct = (
                    min(raw_kelly_risk_cap_pct, eff_max_risk_pct)
                    if policy.enforce_trusted_kelly
                    else raw_kelly_risk_cap_pct
                )
                kelly_max_qty = (portfolio.nav_usd * (kelly_risk_cap_pct / 100.0)) / (stop_distance * contract_multiplier)

                metrics["effective_kelly_confidence"] = round(p, 4)
                metrics["payoff_ratio"] = round(payoff_ratio, 4)
                metrics["full_kelly_fraction"] = round(full_kelly, 4)
                metrics["fractional_kelly_pct"] = round(kelly_risk_cap_pct, 4)
                metrics["max_qty_by_kelly"] = round(kelly_max_qty, 4)

                if policy.enforce_kelly_sizing:
                    if full_kelly <= 0.0:
                        add_veto(
                            "NEGATIVE_KELLY_EDGE",
                            f"Negative Kelly edge ({full_kelly:.4f}) for {p_label}={p:.2f} and R:R={payoff_ratio:.2f}",
                        )
                    elif trade_risk_pct > kelly_risk_cap_pct:
                        add_veto(
                            "KELLY_POSITION_SIZE_EXCEEDED",
                            f"Trade risk {trade_risk_pct:.2f}% exceeds fractional-Kelly cap {kelly_risk_cap_pct:.2f}% (max qty {kelly_max_qty:.2f})",
                        )

        # 11c. The correlation merge needs the new trade's risk; without a stop distance it cannot be bounded.
        if (
            policy.correlation_merge_threshold is not None
            and not reduces_exposure
            and not (stop_distance is not None and stop_distance > 0)
            and portfolio.open_position_count > 0
        ):
            add_veto(
                "CORRELATED_RISK_UNKNOWN",
                "correlation_merge_threshold is set but the new trade has no stop distance, so its combined risk with "
                "open positions cannot be bounded (fail closed)",
            )

        # 13. Prediction market exposure cap
        if is_pm and not reduces_exposure:
            if is_flipping:
                projected_pm_usd = (
                    max(0.0, portfolio.prediction_market_exposure_usd - existing_symbol_notional)
                    + post_symbol_notional
                    + pending_sym_notional
                )
            else:
                projected_pm_usd = portfolio.prediction_market_exposure_usd + order_notional_usd + pending_sym_notional
            projected_pm_pct = (projected_pm_usd / portfolio.nav_usd) * 100.0
            metrics["projected_prediction_market_exposure_pct"] = round(projected_pm_pct, 4)
            if projected_pm_pct > policy.max_prediction_market_exposure_pct:
                add_veto(
                    "MAX_PREDICTION_MARKET_EXPOSURE_EXCEEDED",
                    f"Projected prediction-market exposure {projected_pm_pct:.2f}% exceeds max_prediction_market_exposure_pct {policy.max_prediction_market_exposure_pct:.2f}%",
                )

    # 14. Zero-eval composable rule ASTs (clearfills.rule/v1)
    approved_hold_set = {
        str(c).strip() for c in (approved_hold_codes or ()) if isinstance(c, str) and str(c).strip()
    }
    hard_veto_codes_before_rules = list(reason_codes)
    if policy.composable_rules:
        try:
            rule_hits = evaluate_rule_ast(
                policy.composable_rules,
                proposal,
                portfolio,
                context=rule_context,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on rule AST evaluation error
            add_veto("COMPOSABLE_RULE_ERROR", f"Composable rule evaluation failed (fail closed): {exc}")
            metrics["hold_for_approval"] = False
            metrics["hard_veto_reason_codes"] = list(dict.fromkeys([*hard_veto_codes_before_rules, "COMPOSABLE_RULE_ERROR"]))
        else:
            if rule_hits:
                metrics["composable_rule_hits"] = [h.model_dump(mode="json") for h in rule_hits]
                hold_codes: list[str] = []
                approved_holds: list[str] = []
                hard_rule_veto_codes: list[str] = []
                for hit in rule_hits:
                    label = hit.description or hit.reason_code
                    if hit.action == "HOLD_FOR_APPROVAL":
                        if hit.reason_code in approved_hold_set:
                            approved_holds.append(hit.reason_code)
                            continue
                        hold_codes.append(hit.reason_code)
                        add_veto(hit.reason_code, f"[HOLD_FOR_APPROVAL][rule:{hit.rule_id}] {label}")
                    else:
                        hard_rule_veto_codes.append(hit.reason_code)
                        add_veto(hit.reason_code, f"[rule:{hit.rule_id}] {label}")
                if approved_holds:
                    metrics["approved_hold_reason_codes"] = list(dict.fromkeys(approved_holds))
                all_hard_codes = list(dict.fromkeys([*hard_veto_codes_before_rules, *hard_rule_veto_codes]))
                if hold_codes:
                    dedup_holds = list(dict.fromkeys(hold_codes))
                    metrics["hold_reason_codes"] = dedup_holds
                    metrics["hold_for_approval_reason_codes"] = dedup_holds
                    metrics["hard_veto_reason_codes"] = all_hard_codes
                    metrics["hold_for_approval"] = len(all_hard_codes) == 0
                elif all_hard_codes:
                    metrics["hard_veto_reason_codes"] = all_hard_codes

    approved = len(reason_codes) == 0
    return RiskDecision(
        proposal_id=proposal.proposal_id,
        status=DecisionStatus.APPROVED if approved else DecisionStatus.VETOED,
        approved=approved,
        reason_codes=reason_codes,
        reasons=reasons,
        metrics=metrics,
        evaluated_at=utc_now(),
    )


def _proposal_is_reducing(proposal: TradeProposal, portfolio: PortfolioSnapshot) -> bool:
    avail_long = portfolio.available_to_close_long_qty(proposal.symbol)
    avail_short = portfolio.available_to_cover_short_qty(proposal.symbol)
    return (proposal.side == Side.SELL and avail_long > 0 and proposal.quantity <= avail_long + 1e-9) or (
        proposal.side == Side.BUY and avail_short > 0 and proposal.quantity <= avail_short + 1e-9
    )


def _proposal_notional_usd(
    proposal: TradeProposal,
    portfolio: Optional[PortfolioSnapshot] = None,
) -> float:
    ref_price = resolve_reference_price(proposal, portfolio)
    if proposal.order_type == OrderType.MARKET:
        px = (ref_price * 1.01) if (ref_price is not None and ref_price > 0) else proposal.limit_price
    else:
        px = (
            max(proposal.limit_price, ref_price)
            if (
                proposal.limit_price is not None
                and proposal.limit_price > 0
                and ref_price is not None
                and ref_price > 0
            )
            else proposal.limit_price
        )
    if px is None or px <= 0:
        return 0.0
    return float(proposal.quantity) * float(px) * proposal.contract_multiplier


def _merge_quota_into_snapshot(
    portfolio: PortfolioSnapshot,
    quota: FirewallQuotaState,
) -> PortfolioSnapshot:
    if (
        quota.reserved_buy_notional_usd <= 0.0
        and quota.reserved_gross_exposure_usd <= 0.0
        and not quota.reserved_notional_by_symbol
        and not quota.reserved_closing_sell_qty_by_symbol
        and not quota.reserved_closing_buy_qty_by_symbol
    ):
        return portfolio
    updates: dict[str, Any] = {}
    if (
        quota.reserved_buy_notional_usd > 0.0
        or quota.reserved_gross_exposure_usd > 0.0
        or quota.reserved_notional_by_symbol
    ):
        merged_sym = dict(portfolio.pending_open_notional_by_symbol or {})
        for sym_k, amt in quota.reserved_notional_by_symbol.items():
            merged_sym[sym_k] = merged_sym.get(sym_k, 0.0) + amt
        updates["pending_buy_notional_usd"] = portfolio.pending_buy_usd() + quota.reserved_buy_notional_usd
        updates["pending_open_notional_by_symbol"] = merged_sym
        updates["pending_gross_exposure_usd"] = portfolio.pending_gross_usd() + quota.reserved_gross_exposure_usd
    if quota.reserved_closing_sell_qty_by_symbol:
        merged_close_sell = dict(portfolio.pending_closing_sell_qty_by_symbol or {})
        for sym_k, qty in quota.reserved_closing_sell_qty_by_symbol.items():
            merged_close_sell[sym_k] = merged_close_sell.get(sym_k, 0.0) + qty
        updates["pending_closing_sell_qty_by_symbol"] = merged_close_sell
    if quota.reserved_closing_buy_qty_by_symbol:
        merged_close_buy = dict(portfolio.pending_closing_buy_qty_by_symbol or {})
        for sym_k, qty in quota.reserved_closing_buy_qty_by_symbol.items():
            merged_close_buy[sym_k] = merged_close_buy.get(sym_k, 0.0) + qty
        updates["pending_closing_buy_qty_by_symbol"] = merged_close_buy
    return portfolio.model_copy(update=updates)


class RiskFirewall:
    """Stateful deterministic pre-trade risk firewall with trusted clock, provider, and SQLite WAL quota tracking."""

    def __init__(
        self,
        *,
        policy: RiskPolicy,
        kill_switch: KillSwitch,
        portfolio_provider: Optional[PortfolioProvider] = None,
        max_snapshot_age_seconds: Optional[float] = None,
        enforce_server_clock: bool = False,
        clock: Callable[[], datetime] = utc_now,
        heartbeat_source: Optional[Callable[[], MonitorHeartbeat]] = None,
        state_dir: Optional[str | Path] = None,
        state_store: Optional[SQLiteFirewallStateStore] = None,
    ) -> None:
        self.policy = policy
        self.kill_switch = kill_switch
        self.portfolio_provider = portfolio_provider
        self.heartbeat_source = heartbeat_source
        self._max_snapshot_age_seconds = max_snapshot_age_seconds
        self.enforce_server_clock = enforce_server_clock
        self._clock = clock
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self._lock = threading.RLock()
        if state_store is not None:
            self._state_store = state_store
        elif self.state_dir is not None:
            self._state_store = SQLiteFirewallStateStore(self.state_dir / "firewall_state.sqlite3")
        else:
            self._state_store = SQLiteFirewallStateStore(None)

    @property
    def max_snapshot_age_seconds(self) -> float:
        if self._max_snapshot_age_seconds is not None:
            return self._max_snapshot_age_seconds
        return self.policy.max_snapshot_age_seconds

    @property
    def state_store(self) -> SQLiteFirewallStateStore:
        return self._state_store

    def now(self) -> datetime:
        """Return the authoritative server UTC timestamp."""
        return self._clock().astimezone(timezone.utc)

    def daily_cumulative_notional_usd(
        self,
        now: Optional[datetime] = None,
        *,
        account_id: Optional[str] = "default",
    ) -> float:
        day_key = (now or self.now()).astimezone(timezone.utc).date().isoformat()
        with self._lock:
            return self._state_store.get_daily_notional(account_id, day_key)

    def recent_order_count_1m(
        self,
        now: Optional[datetime] = None,
        *,
        account_id: Optional[str] = "default",
    ) -> int:
        now_ts = (now or self.now()).astimezone(timezone.utc).timestamp()
        with self._lock:
            return self._state_store.get_recent_order_count(account_id, now_ts)

    def record_approved_order(
        self,
        proposal: TradeProposal,
        *,
        is_reducing_position: bool = False,
        now: Optional[datetime] = None,
        portfolio: Optional[PortfolioSnapshot] = None,
        account_id: str = "default",
    ) -> None:
        """Record an approved order into the SQLite WAL UTC-day notional accumulator and 60s rate window."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        now_ts = eval_now.timestamp()
        day_key = eval_now.date().isoformat()
        notional = _proposal_notional_usd(proposal, portfolio)
        with self._lock, self._state_store.transaction():
            self._state_store.record_committed_order(
                account_key=account_id,
                utc_day=day_key,
                now_ts=now_ts,
                notional_usd=notional,
                is_reducing=is_reducing_position,
            )

    def reserve_order(
        self,
        reservation_id: str,
        proposal: TradeProposal,
        *,
        portfolio: Optional[PortfolioSnapshot] = None,
        status: Literal["HOLD_FOR_APPROVAL", "RESERVED", "DISPATCH_UNKNOWN"] = "RESERVED",
        ttl_seconds: float = 120.0,
        now: Optional[datetime] = None,
        account_id: str = "default",
        is_reducing_position: Optional[bool] = None,
    ) -> None:
        """Record or update an in-flight or held reservation in SQLite WAL storage."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        now_ts = eval_now.timestamp()
        reducing = (
            is_reducing_position
            if is_reducing_position is not None
            else (_proposal_is_reducing(proposal, portfolio) if portfolio is not None else False)
        )
        notional = _proposal_notional_usd(proposal, portfolio)
        with self._lock, self._state_store.transaction():
            self._state_store.upsert_reservation(
                reservation_id=reservation_id,
                account_key=account_id,
                symbol=proposal.symbol,
                side=proposal.side.value,
                quantity=proposal.quantity,
                notional_usd=notional,
                status=status,
                order_hash=canonical_order_hash(proposal),
                is_reducing=reducing,
                ttl_seconds=ttl_seconds,
                now_ts=now_ts,
            )

    def commit_reservation(
        self,
        reservation_id: str,
        *,
        now: Optional[datetime] = None,
        fallback_proposal: Optional[TradeProposal] = None,
        fallback_portfolio: Optional[PortfolioSnapshot] = None,
        is_reducing_position: Optional[bool] = None,
    ) -> bool:
        """Promote a held/in-flight reservation into committed daily notional and rate history."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        now_ts = eval_now.timestamp()
        day_key = eval_now.date().isoformat()
        with self._lock, self._state_store.transaction():
            committed = self._state_store.commit_reservation(
                reservation_id,
                utc_day=day_key,
                now_ts=now_ts,
            )
            if not committed and fallback_proposal is not None:
                reducing = (
                    is_reducing_position
                    if is_reducing_position is not None
                    else (
                        _proposal_is_reducing(fallback_proposal, fallback_portfolio)
                        if fallback_portfolio is not None
                        else False
                    )
                )
                self.record_approved_order(
                    fallback_proposal,
                    is_reducing_position=reducing,
                    now=eval_now,
                    portfolio=fallback_portfolio,
                )
                return True
            return committed

    def release_reservation(self, reservation_id: str) -> bool:
        """Release an unused or rejected reservation without consuming daily quota."""
        with self._lock, self._state_store.transaction():
            return self._state_store.release_reservation(reservation_id)

    def read_monitor_heartbeat(self) -> tuple[Optional[MonitorHeartbeat], Optional[str]]:
        """Return (heartbeat, error). Never raises: any failure becomes an error string (fail closed)."""
        try:
            if self.heartbeat_source is not None:
                hb = self.heartbeat_source()
                if not isinstance(hb, MonitorHeartbeat):
                    return None, f"heartbeat source returned {type(hb).__name__}, not MonitorHeartbeat"
                return hb, None
            if self.policy.monitor_heartbeat_path:
                return read_heartbeat_file(self.policy.monitor_heartbeat_path), None
            return None, "no heartbeat source or monitor_heartbeat_path configured"
        except HeartbeatUnavailable as exc:
            return None, str(exc)
        except Exception as exc:  # noqa: BLE001 - fail closed on any source error
            return None, f"heartbeat source failed: {type(exc).__name__}"

    def resolve_portfolio(
        self,
        caller_portfolio: Optional[PortfolioSnapshot] = None,
        *,
        now: Optional[datetime] = None,
    ) -> tuple[Optional[PortfolioSnapshot], Optional[tuple[str, str]], dict[str, Any]]:
        """Resolve authoritative portfolio snapshot and verify freshness when a provider is configured."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        meta: dict[str, Any] = {}

        if self.portfolio_provider is not None:
            meta["portfolio_source"] = "trusted_provider"
            try:
                snapshot = self.portfolio_provider.get_snapshot()
            except Exception as exc:
                return (
                    None,
                    ("STALE_PORTFOLIO_SNAPSHOT", f"Trusted portfolio provider failed: {type(exc).__name__}: {exc}"),
                    meta,
                )
            age_seconds = (eval_now - snapshot.timestamp.astimezone(timezone.utc)).total_seconds()
            meta["portfolio_snapshot_age_seconds"] = round(age_seconds, 4)
            if age_seconds > self.max_snapshot_age_seconds or age_seconds < -5.0:
                return (
                    snapshot,
                    (
                        "STALE_PORTFOLIO_SNAPSHOT",
                        f"Portfolio snapshot age ({age_seconds:.2f}s) exceeds max_snapshot_age_seconds ({self.max_snapshot_age_seconds:.2f}s)",
                    ),
                    meta,
                )
            return snapshot, None, meta

        meta["portfolio_source"] = "caller_supplied"
        if caller_portfolio is None:
            return (
                None,
                ("MISSING_PORTFOLIO_SNAPSHOT", "Portfolio snapshot is required when no trusted PortfolioProvider is configured"),
                meta,
            )
        return caller_portfolio, None, meta

    def sync_equity_snapshot(
        self,
        *,
        current_equity_usd: float,
        net_exposure_usd: Optional[float] = None,
        day_start_equity_usd: Optional[float] = None,
        account_id: str = "default",
        trading_date: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> EquitySnapshotRecord:
        """Persist a live broker equity & net exposure snapshot into SQLite WAL storage."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        with self._lock:
            return self._state_store.upsert_equity_snapshot(
                current_equity_usd=current_equity_usd,
                net_exposure_usd=net_exposure_usd,
                day_start_equity_usd=day_start_equity_usd,
                account_key=account_id,
                trading_date=trading_date,
                now=eval_now,
            )

    def get_equity_snapshot(
        self,
        *,
        account_id: str = "default",
        trading_date: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Optional[EquitySnapshotRecord]:
        """Read the persisted equity snapshot for the current (or specified) trading date."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        with self._lock:
            return self._state_store.get_equity_snapshot(
                account_key=account_id,
                trading_date=trading_date,
                now=eval_now,
            )

    def _merge_equity_snapshot(
        self,
        portfolio: PortfolioSnapshot,
        eq_snap: Optional[EquitySnapshotRecord],
    ) -> PortfolioSnapshot:
        if eq_snap is None:
            return portfolio
        updates: dict[str, Any] = {}
        snap_dt = eq_snap.updated_at_dt
        use_store_equity = portfolio.synced_equity_usd is None or portfolio.equity_snapshot_updated_at is None
        if not use_store_equity and portfolio.equity_snapshot_updated_at is not None:
            p_dt = portfolio.equity_snapshot_updated_at
            p_utc = p_dt.replace(tzinfo=timezone.utc) if p_dt.tzinfo is None else p_dt.astimezone(timezone.utc)
            if snap_dt >= p_utc:
                use_store_equity = True
        if use_store_equity:
            updates["synced_equity_usd"] = eq_snap.current_equity_usd
            updates["day_high_water_mark_usd"] = eq_snap.day_high_water_mark_usd
            updates["equity_snapshot_updated_at"] = snap_dt
            if portfolio.day_start_equity_usd is None:
                updates["day_start_equity_usd"] = eq_snap.day_start_equity_usd
        if portfolio.synced_net_exposure_usd is None:
            updates["synced_net_exposure_usd"] = eq_snap.net_exposure_usd
        return portfolio.model_copy(update=updates) if updates else portfolio

    def evaluate_proposal(
        self,
        proposal: TradeProposal,
        portfolio: Optional[PortfolioSnapshot] = None,
        *,
        now: Optional[datetime] = None,
        record_approval: bool = True,
        force_server_clock: bool = False,
        rule_context: Optional[Mapping[str, Any]] = None,
        approved_hold_codes: Optional[Iterable[str]] = None,
        reserve_id: Optional[str] = None,
        reserve_status: Literal["HOLD_FOR_APPROVAL", "RESERVED", "DISPATCH_UNKNOWN"] = "RESERVED",
        reserve_ttl_seconds: float = 120.0,
        exclude_reservation_id: Optional[str] = None,
    ) -> RiskDecision:
        """Evaluate a proposal atomically under lock enforcing trusted clock, provider, reservations, daily notional, and rate caps."""
        eval_now = (now or self.now()).astimezone(timezone.utc)
        effective_proposal = (
            proposal.model_copy(update={"created_at": eval_now})
            if (self.enforce_server_clock or force_server_clock)
            else proposal
        )
        day_key = eval_now.date().isoformat()
        now_ts = eval_now.timestamp()

        with self._lock, self._state_store.transaction():
            resolved_portfolio, provider_err, meta = self.resolve_portfolio(portfolio, now=eval_now)
            if provider_err is not None:
                code, reason = provider_err
                return RiskDecision(
                    proposal_id=effective_proposal.proposal_id,
                    status=DecisionStatus.VETOED,
                    approved=False,
                    reason_codes=[code],
                    reasons=[reason],
                    metrics={"policy_version": self.policy.policy_version, **meta},
                    evaluated_at=eval_now,
                )

            assert resolved_portfolio is not None
            quota = self._state_store.read_quota_state(
                account_key="default",
                utc_day=day_key,
                now_ts=now_ts,
                exclude_reservation_id=exclude_reservation_id,
            )
            cum_notional = quota.daily_notional_usd + quota.reserved_daily_notional_usd
            recent_count = quota.recent_order_count_1m + quota.reserved_count_1m
            eval_portfolio = _merge_quota_into_snapshot(resolved_portfolio, quota)
            eq_snap = self._state_store.get_equity_snapshot(
                account_key="default",
                trading_date=day_key,
                now=eval_now,
            )
            eval_portfolio = self._merge_equity_snapshot(eval_portfolio, eq_snap)

            hb: Optional[MonitorHeartbeat] = None
            hb_err: Optional[str] = None
            if self.policy.require_monitor_heartbeat:
                hb, hb_err = self.read_monitor_heartbeat()

            decision = evaluate_proposal(
                proposal=effective_proposal,
                portfolio=eval_portfolio,
                policy=self.policy,
                kill_switch=self.kill_switch,
                daily_cumulative_notional_usd=cum_notional,
                recent_order_count_1m=recent_count,
                monitor_heartbeat=hb,
                monitor_heartbeat_error=hb_err,
                rule_context=rule_context,
                now=eval_now,
                approved_hold_codes=approved_hold_codes,
            )
            decision.metrics.update(meta)
            decision.evaluated_at = eval_now

            if decision.approved:
                is_reducing = _proposal_is_reducing(effective_proposal, eval_portfolio)
                if record_approval:
                    self.record_approved_order(
                        effective_proposal,
                        is_reducing_position=is_reducing,
                        now=eval_now,
                        portfolio=eval_portfolio,
                    )
                elif reserve_id:
                    self.reserve_order(
                        reserve_id,
                        effective_proposal,
                        portfolio=eval_portfolio,
                        status=reserve_status,
                        ttl_seconds=reserve_ttl_seconds,
                        now=eval_now,
                        is_reducing_position=is_reducing,
                    )

            return decision
