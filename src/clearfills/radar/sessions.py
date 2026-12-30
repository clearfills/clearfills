"""Completed NYSE sessions for the post-close daily Opportunity Radar."""
from __future__ import annotations

import logging
import math
from datetime import date, datetime, timedelta, timezone
from typing import Iterable
from zoneinfo import ZoneInfo

import pandas as pd

from clearfills_firewall.market_calendar import get_calendar

log = logging.getLogger(__name__)
ET = ZoneInfo("America/New_York")
CALENDAR = get_calendar("NYSE")
MAX_MISSING_FRACTION = 0.10


class RadarPriceError(RuntimeError):
    """The daily radar cannot publish because target-session prices are unavailable."""


def radar_now() -> datetime:
    return datetime.now(timezone.utc)


def _et(now: datetime | None = None) -> datetime:
    now = radar_now() if now is None else now
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("radar clock must be timezone-aware")
    return now.astimezone(ET)


def session_close(day: date) -> datetime:
    return datetime.combine(day, CALENDAR.close_time(day), tzinfo=ET)


def latest_completed_session(now: datetime | None = None) -> date:
    local = _et(now)
    day = local.date()
    if CALENDAR.is_session(day) and local >= session_close(day):
        return day
    return CALENDAR.previous_session(day)


def resolve_radar_session(requested: date | None = None, now: datetime | None = None) -> date:
    """Resolve a run date to the latest completed session on or before that date."""
    local = _et(now)
    latest = latest_completed_session(local)
    if requested is None:
        return latest
    if requested > local.date():
        raise RadarPriceError(f"Cannot run radar for future date {requested.isoformat()}. No radar was published.")
    day = requested
    CALENDAR.is_session(day)  # fail closed for years outside the calendar
    if day > latest:
        day = latest
    else:
        while not CALENDAR.is_session(day):
            day -= timedelta(days=1)
    if day != requested:
        log.warning("Radar date %s resolved to latest completed US session %s", requested, day)
    return day


def has_session_bar(df: pd.DataFrame | None, session: date) -> bool:
    if df is None or df.empty or "Close" not in df.columns:
        return False
    try:
        idx = pd.to_datetime(df.index)
        if getattr(idx, "tz", None) is not None:
            idx = idx.tz_localize(None)
        rows = df.loc[idx.normalize() == pd.Timestamp(session), "Close"]
        if rows.empty:
            return False
        close = float(rows.iloc[-1])
        return math.isfinite(close) and close > 0
    except (TypeError, ValueError, KeyError):
        return False


def validate_radar_prices(
    prices: dict[str, pd.DataFrame],
    member_symbols: Iterable[str],
    benchmark_symbols: Iterable[str],
    session: date,
) -> tuple[dict[str, pd.DataFrame], list[str]]:
    """Keep only symbols with a valid target-session bar, or refuse the whole run."""
    from clearfills.radar.universe import _normalize_ohlcv

    members = sorted(set(member_symbols))
    benchmarks = sorted(set(benchmark_symbols))
    clean: dict[str, pd.DataFrame] = {}
    for sym in sorted(set(members) | set(benchmarks)):
        raw = prices.get(sym)
        if raw is None or raw.empty:
            continue
        df = _normalize_ohlcv(raw)
        if df.empty:
            continue
        df = df.loc[: pd.Timestamp(session)]
        if has_session_bar(df, session):
            clean[sym] = df

    missing_benchmarks = [s for s in benchmarks if s not in clean]
    missing = [s for s in members if s not in clean]
    problems: list[str] = []
    if missing_benchmarks:
        problems.append("missing benchmark prices: " + ", ".join(missing_benchmarks))
    if members and len(missing) / len(members) > MAX_MISSING_FRACTION:
        problems.append(f"{len(missing)} of {len(members)} stocks lack prices (maximum {MAX_MISSING_FRACTION:.0%})")
    if not any(s in clean for s in members):
        problems.append("no stock prices available")
    if problems:
        raise RadarPriceError(
            f"Radar prices for US session {session.isoformat()} are incomplete: "
            + "; ".join(problems)
            + ". No radar was published."
        )
    if missing:
        log.warning(
            "Radar excluded %d stock(s) without a completed %s price bar: %s%s",
            len(missing),
            session.isoformat(),
            ", ".join(missing[:20]),
            ", ..." if len(missing) > 20 else "",
        )
    return clean, missing
