"""Holiday-aware last-session-of-week entry block (NYSE exchange calendar)."""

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
from clearfills_firewall.market_calendar import (
    MarketCalendarUnknownError,
    NYSE_EARLY_CLOSES,
    NYSE_HOLIDAYS,
    get_calendar,
)

_ET = ZoneInfo("America/New_York")


def _ks(tmp_path: Path) -> KillSwitch:
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="test")
    return ks


def _buy(when_et: datetime, symbol: str = "AAPL") -> TradeProposal:
    return TradeProposal(
        agent_id="t",
        venue="ibkr",
        symbol=symbol,
        side=Side.BUY,
        quantity=10.0,
        limit_price=100.0,
        stop_price=95.0,
        created_at=when_et.astimezone(timezone.utc),
    )


def _policy(**kw) -> RiskPolicy:
    return RiskPolicy(enforce_kelly_sizing=False, block_last_session_of_week=True, **kw)


PF = PortfolioSnapshot(nav_usd=100_000.0, cash_usd=100_000.0)


# ----------------------------------------------------------------- calendar ---
def test_nyse_calendar_thanksgiving_week_2026() -> None:
    cal = get_calendar("NYSE")
    assert not cal.is_session(date(2026, 11, 26))  # Thanksgiving
    assert cal.is_session(date(2026, 11, 25)) and cal.is_session(date(2026, 11, 27))
    assert not cal.is_last_session_of_week(date(2026, 11, 25))  # Friday half-day follows
    assert cal.is_last_session_of_week(date(2026, 11, 27))
    assert cal.is_early_close(date(2026, 11, 27))
    assert cal.close_time(date(2026, 11, 27)).hour == 13
    assert cal.previous_session(date(2026, 11, 27)) == date(2026, 11, 25)
    assert cal.next_session(date(2026, 11, 25)) == date(2026, 11, 27)


def test_good_friday_makes_thursday_last_session() -> None:
    cal = get_calendar("NYSE")
    assert cal.is_last_session_of_week(date(2026, 4, 2))  # Good Friday 2026-04-03 closed
    assert not cal.is_last_session_of_week(date(2026, 4, 1))


def test_christmas_eve_2027_observed_holiday_makes_thursday_last() -> None:
    cal = get_calendar("NYSE")
    assert not cal.is_session(date(2027, 12, 24))
    assert cal.is_last_session_of_week(date(2027, 12, 23))


def test_non_session_day_uses_the_session_it_would_trade_in() -> None:
    cal = get_calendar("NYSE")
    # Saturday -> trades Monday, not the last session of that week
    assert cal.trading_session_for(date(2026, 11, 28)) == date(2026, 11, 30)
    assert not cal.is_last_session_of_week(date(2026, 11, 28))
    # Thanksgiving Thursday -> trades the Friday half-day, which is last
    assert cal.is_last_session_of_week(date(2026, 11, 26))


def test_calendar_unknown_year_raises() -> None:
    cal = get_calendar("NYSE")
    with pytest.raises(MarketCalendarUnknownError):
        cal.is_session(date(2031, 3, 3))


def test_published_schedule_sanity() -> None:
    assert all(d.weekday() < 5 for d in NYSE_HOLIDAYS)
    assert all(d.weekday() < 5 and d not in NYSE_HOLIDAYS for d in NYSE_EARLY_CLOSES)
    assert date(2028, 1, 1) not in NYSE_HOLIDAYS  # Saturday; NYSE observes no New Year's holiday in 2028


def test_weekdays_calendar_is_legacy_friday_rule() -> None:
    cal = get_calendar("WEEKDAYS")
    assert cal.is_last_session_of_week(date(2026, 11, 27))
    assert not cal.is_last_session_of_week(date(2026, 11, 25))
    assert cal.is_session(date(2031, 3, 3))  # covers every year


def test_unknown_calendar_name_rejected() -> None:
    with pytest.raises(ValueError):
        get_calendar("LSE")
    with pytest.raises(ValueError):
        RiskPolicy(market_calendar="LSE")


# ------------------------------------------------------------------- policy ---
def test_wednesday_before_thanksgiving_is_not_blocked_friday_is(tmp_path: Path) -> None:
    ks = _ks(tmp_path)
    wed = evaluate_proposal(_buy(datetime(2026, 11, 25, 11, 0, tzinfo=_ET)), PF, _policy(), ks)
    assert "LAST_SESSION_OF_WEEK_BLOCKED" not in wed.reason_codes, wed.reasons
    assert wed.approved is True
    fri = evaluate_proposal(_buy(datetime(2026, 11, 27, 10, 0, tzinfo=_ET)), PF, _policy(), ks)
    assert "LAST_SESSION_OF_WEEK_BLOCKED" in fri.reason_codes
    assert fri.metrics["trading_session_et"] == "2026-11-27"


def test_thursday_before_good_friday_blocked_only_with_calendar(tmp_path: Path) -> None:
    ks = _ks(tmp_path)
    thu = _buy(datetime(2026, 4, 2, 11, 0, tzinfo=_ET))
    assert "LAST_SESSION_OF_WEEK_BLOCKED" in evaluate_proposal(thu, PF, _policy(), ks).reason_codes
    legacy = evaluate_proposal(thu, PF, _policy(market_calendar="weekdays"), ks)
    assert "LAST_SESSION_OF_WEEK_BLOCKED" not in legacy.reason_codes


def test_extra_market_holiday_extends_calendar(tmp_path: Path) -> None:
    ks = _ks(tmp_path)
    # Hypothetical unscheduled closure on Friday 2026-12-04 makes Thursday the last session.
    thu = _buy(datetime(2026, 12, 3, 11, 0, tzinfo=_ET))
    assert evaluate_proposal(thu, PF, _policy(), ks).approved is True
    pol = _policy(extra_market_holidays=["2026-12-04"])
    assert "LAST_SESSION_OF_WEEK_BLOCKED" in evaluate_proposal(thu, PF, pol, ks).reason_codes


def test_unknown_year_fails_closed(tmp_path: Path) -> None:
    ks = _ks(tmp_path)
    d = evaluate_proposal(_buy(datetime(2031, 3, 4, 11, 0, tzinfo=_ET)), PF, _policy(), ks)
    assert d.approved is False and "MARKET_CALENDAR_UNKNOWN" in d.reason_codes
    # rule off -> calendar not consulted
    off = evaluate_proposal(
        _buy(datetime(2031, 3, 4, 11, 0, tzinfo=_ET)), PF, RiskPolicy(enforce_kelly_sizing=False), ks
    )
    assert off.approved is True


def test_risk_reducing_exit_on_last_session_still_allowed(tmp_path: Path) -> None:
    ks = _ks(tmp_path)
    pf = PortfolioSnapshot(
        nav_usd=100_000.0,
        cash_usd=99_000.0,
        open_positions=[
            Position(symbol="AAPL", venue="ibkr", quantity=10, avg_entry_price=100, current_price=101, stop_price=95)
        ],
    )
    sell = TradeProposal(
        agent_id="t", venue="ibkr", symbol="AAPL", side=Side.SELL, quantity=10, limit_price=101,
        created_at=datetime(2026, 11, 27, 12, 0, tzinfo=_ET).astimezone(timezone.utc),
    )
    assert evaluate_proposal(sell, pf, _policy(), ks).approved is True


def test_policy_yaml_round_trip_with_calendar_fields(tmp_path: Path) -> None:
    pol = _policy(extra_market_holidays=["2026-12-04"])
    path = tmp_path / "p.yaml"
    pol.to_yaml(path)
    again = RiskPolicy.from_yaml(path)
    assert again.market_calendar == "NYSE"
    assert again.extra_market_holidays == [date(2026, 12, 4)]
