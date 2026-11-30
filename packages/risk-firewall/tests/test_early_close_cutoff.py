"""Early-close (half-day) entry cutoff: N minutes before the exchange's early close."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from clearfills_firewall import (
    KillSwitch,
    PortfolioSnapshot,
    Position,
    RiskPolicy,
    Side,
    SleevePolicy,
    TradeProposal,
    evaluate_proposal,
)

_ET = ZoneInfo("America/New_York")
PF = PortfolioSnapshot(nav_usd=100_000.0, cash_usd=100_000.0)


@pytest.fixture()
def ks(tmp_path: Path) -> KillSwitch:
    k = KillSwitch(tmp_path / "ks.json")
    k.initialize_armed(actor="test", reason="test")
    return k


def _buy(h: int, m: int, day=(2026, 11, 27), symbol: str = "AAPL") -> TradeProposal:
    return TradeProposal(
        agent_id="t", venue="ibkr", symbol=symbol, side=Side.BUY, quantity=10.0, limit_price=100.0, stop_price=95.0,
        created_at=datetime(*day, h, m, tzinfo=_ET).astimezone(timezone.utc),
    )


def _pol(**kw) -> RiskPolicy:
    return RiskPolicy(enforce_kelly_sizing=False, early_close_entry_cutoff_minutes=60, **kw)


def test_half_day_cutoff_60_minutes_before_1pm_close(ks: KillSwitch) -> None:
    ok = evaluate_proposal(_buy(11, 59), PF, _pol(), ks)
    assert ok.approved is True, ok.reasons
    assert ok.metrics["early_close_entry_cutoff_et"] == "12:00"
    late = evaluate_proposal(_buy(12, 0), PF, _pol(), ks)
    assert late.approved is False and "EARLY_CLOSE_CUTOFF_EXCEEDED" in late.reason_codes


def test_regular_session_not_affected(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(15, 0, day=(2026, 11, 25)), PF, _pol(), ks)
    assert d.approved is True and d.metrics["early_close_session"] is False


def test_configurable_minutes(ks: KillSwitch) -> None:
    pol = RiskPolicy(enforce_kelly_sizing=False, early_close_entry_cutoff_minutes=15)
    assert evaluate_proposal(_buy(12, 44, day=(2026, 12, 24)), PF, pol, ks).approved is True
    assert "EARLY_CLOSE_CUTOFF_EXCEEDED" in evaluate_proposal(_buy(12, 45, day=(2026, 12, 24)), PF, pol, ks).reason_codes


def test_disabled_by_default(ks: KillSwitch) -> None:
    assert evaluate_proposal(_buy(12, 30), PF, RiskPolicy(enforce_kelly_sizing=False), ks).approved is True


def test_extra_early_close(ks: KillSwitch) -> None:
    pol = _pol(extra_early_closes={"2026-12-31": "13:00"})
    assert "EARLY_CLOSE_CUTOFF_EXCEEDED" in evaluate_proposal(_buy(12, 5, day=(2026, 12, 31)), PF, pol, ks).reason_codes
    assert evaluate_proposal(_buy(12, 5, day=(2026, 12, 30)), PF, pol, ks).approved is True


def test_unknown_year_fails_closed(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(10, 0, day=(2031, 3, 4)), PF, _pol(), ks)
    assert d.reason_codes.count("MARKET_CALENDAR_UNKNOWN") == 1


def test_unknown_year_reported_once_with_both_rules(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(10, 0, day=(2031, 3, 4)), PF, _pol(block_last_session_of_week=True), ks)
    assert d.reason_codes.count("MARKET_CALENDAR_UNKNOWN") == 1


def test_exit_after_cutoff_allowed(ks: KillSwitch) -> None:
    pf = PortfolioSnapshot(
        nav_usd=100_000.0, cash_usd=99_000.0,
        open_positions=[Position(symbol="AAPL", venue="ibkr", quantity=10, avg_entry_price=100, current_price=101,
                                 stop_price=95)],
    )
    sell = TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.SELL, quantity=10, limit_price=101,
                         created_at=datetime(2026, 11, 27, 12, 50, tzinfo=_ET).astimezone(timezone.utc))
    assert evaluate_proposal(sell, pf, _pol(), ks).approved is True


def test_sleeve_cutoff_exemption_applies(ks: KillSwitch) -> None:
    pol = _pol(sleeves={"cash": SleevePolicy(symbols=["SGOV"], exempt_session_cutoff=True, require_stop_loss=False)})
    assert evaluate_proposal(_buy(12, 30, symbol="SGOV"), PF, pol, ks).approved is True


def test_yaml_round_trip(tmp_path: Path) -> None:
    pol = _pol(extra_early_closes={"2026-12-31": "13:00"})
    p = tmp_path / "p.yaml"
    pol.to_yaml(p)
    again = RiskPolicy.from_yaml(p)
    assert again.early_close_entry_cutoff_minutes == 60
    assert again.extra_early_closes == pol.extra_early_closes


def test_bounds() -> None:
    with pytest.raises(ValueError):
        RiskPolicy(early_close_entry_cutoff_minutes=-1)
