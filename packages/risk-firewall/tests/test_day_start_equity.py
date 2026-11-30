"""Day-start (previous-session) equity requirement: daily-loss checks fail closed without a known baseline."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from clearfills_firewall import (
    KillSwitch,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    Side,
    TradeProposal,
    evaluate_proposal,
)

_ET = ZoneInfo("America/New_York")


@pytest.fixture()
def ks(tmp_path: Path) -> KillSwitch:
    k = KillSwitch(tmp_path / "ks.json")
    k.initialize_armed(actor="test", reason="test")
    return k


def _buy(day=(2026, 11, 30), h=10) -> TradeProposal:  # Monday after Thanksgiving week
    return TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.BUY, quantity=10.0, limit_price=100.0,
                         stop_price=95.0, created_at=datetime(*day, h, 0, tzinfo=_ET).astimezone(timezone.utc))


def _pf(**kw) -> PortfolioSnapshot:
    return PortfolioSnapshot(nav_usd=100_000.0, cash_usd=100_000.0, **kw)


POL = RiskPolicy(enforce_kelly_sizing=False, require_day_start_equity=True)


def test_previous_session_equity_present_passes(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(), _pf(day_start_equity_usd=100_500.0, day_start_session=date(2026, 11, 27)), POL, ks)
    assert d.approved is True, d.reasons
    assert d.metrics["expected_day_start_session"] == "2026-11-27"


def test_missing_equity_blocks(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(), _pf(), POL, ks)
    assert d.approved is False and "BLOCKED_PREV_SESSION_MISSING" in d.reason_codes


def test_unlabeled_equity_blocks(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(), _pf(day_start_equity_usd=100_000.0), POL, ks)
    assert "BLOCKED_PREV_SESSION_MISSING" in d.reason_codes


def test_stale_older_close_blocks(ks: KillSwitch) -> None:
    # Wednesday's close is stale on Monday: Friday 2026-11-27 (half-day) was the previous session.
    d = evaluate_proposal(_buy(), _pf(day_start_equity_usd=100_000.0, day_start_session=date(2026, 11, 25)), POL, ks)
    assert "BLOCKED_PREV_SESSION_MISSING" in d.reason_codes and "stale" in " ".join(d.reasons)


def test_holiday_aware_previous_session(ks: KillSwitch) -> None:
    # Friday after Thanksgiving: previous session is Wednesday (Thursday closed)
    ok = evaluate_proposal(_buy(day=(2026, 11, 27)),
                           _pf(day_start_equity_usd=100_000.0, day_start_session=date(2026, 11, 25)), POL, ks)
    assert ok.approved is True, ok.reasons
    bad = evaluate_proposal(_buy(day=(2026, 11, 27)),
                            _pf(day_start_equity_usd=100_000.0, day_start_session=date(2026, 11, 26)), POL, ks)
    assert "BLOCKED_PREV_SESSION_MISSING" in bad.reason_codes


def test_exits_allowed_without_baseline(ks: KillSwitch) -> None:
    pf = PortfolioSnapshot(nav_usd=100_000.0, cash_usd=99_000.0, open_positions=[
        Position(symbol="AAPL", venue="ibkr", quantity=10, avg_entry_price=100, current_price=101, stop_price=95)])
    sell = TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.SELL, quantity=10, limit_price=101,
                         created_at=datetime(2026, 11, 30, 10, 0, tzinfo=_ET).astimezone(timezone.utc))
    assert evaluate_proposal(sell, pf, POL, ks).approved is True


def test_drawdown_vs_day_start_equity_trips_daily_loss(ks: KillSwitch) -> None:
    # Reported daily P&L says flat, but NAV is 2.5% below the previous close -> daily-loss breaker fires.
    pf = PortfolioSnapshot(nav_usd=97_500.0, cash_usd=97_500.0, daily_pnl_usd=0.0,
                           day_start_equity_usd=100_000.0, day_start_session=date(2026, 11, 27))
    d = evaluate_proposal(_buy(), pf, RiskPolicy(enforce_kelly_sizing=False), ks)
    assert "DAILY_LOSS_LIMIT_BREACHED" in d.reason_codes
    assert d.metrics["day_start_loss_pct"] == pytest.approx(2.5)


def test_off_by_default(ks: KillSwitch) -> None:
    assert evaluate_proposal(_buy(), _pf(), RiskPolicy(enforce_kelly_sizing=False), ks).approved is True


def test_unknown_calendar_year_fails_closed(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(day=(2031, 3, 4)), _pf(day_start_equity_usd=1e5, day_start_session=date(2031, 3, 3)),
                          POL, ks)
    assert "MARKET_CALENDAR_UNKNOWN" in d.reason_codes


def test_weekdays_calendar_previous_weekday(ks: KillSwitch) -> None:
    pol = RiskPolicy(enforce_kelly_sizing=False, require_day_start_equity=True, market_calendar="WEEKDAYS")
    # Without holidays, Friday 2026-11-27's previous session is Thursday 2026-11-26
    d = evaluate_proposal(_buy(day=(2026, 11, 27)),
                          _pf(day_start_equity_usd=1e5, day_start_session=date(2026, 11, 26)), pol, ks)
    assert d.approved is True, d.reasons


def test_snapshot_validation() -> None:
    with pytest.raises(ValueError):
        PortfolioSnapshot(nav_usd=1.0, cash_usd=1.0, day_start_equity_usd=0.0)
