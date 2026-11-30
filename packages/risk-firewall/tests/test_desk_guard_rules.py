"""Opt-in desk entry rules (signal score, sector cap, correlation merge, drawdown from peak, losing streak, stale data,
DAY/RTH entries, asset-class and listing allowlists, net exposure, unstopped heat, measured Kelly).

The parity cases mirror a reference paper desk's Risk Officer tests (named in each docstring), with generic numbers. All rules are OFF by default; risk-reducing orders are never blocked by them.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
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
from clearfills_firewall.policy import stale_bars_status

ET = ZoneInfo("America/New_York")
NOW = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)  # Tue 10:00 ET
NAV = 1_000_000.0

NEW_FIELDS = {
    "min_signal_score", "max_sector_positions", "correlation_merge_threshold", "max_drawdown_from_peak_pct",
    "max_consecutive_losses", "max_stale_bars", "require_day_time_in_force", "require_regular_hours_entries",
    "allowed_asset_classes", "allowed_listing_countries", "max_net_exposure_pct", "unstopped_position_heat_pct",
    "kelly_win_rate_source",
}


@pytest.fixture()
def ks(tmp_path: Path) -> KillSwitch:
    k = KillSwitch(tmp_path / "ks.json")
    k.initialize_armed(actor="test", reason="test")
    return k


def _desk_policy(**kw) -> RiskPolicy:
    """Every opt-in rule on, with paper-desk style values (1% per trade, 5% heat)."""
    base = dict(
        max_risk_per_trade_pct=1.0,
        max_total_heat_pct=5.0,
        max_order_notional_usd=250_000.0,
        max_daily_cumulative_notional_usd=1_000_000.0,
        enforce_kelly_sizing=False,
        min_signal_score=7.0,
        max_sector_positions=2,
        correlation_merge_threshold=0.70,
        max_drawdown_from_peak_pct=10.0,
        max_consecutive_losses=3,
        max_stale_bars=2,
        require_day_time_in_force=True,
        require_regular_hours_entries=True,
        allowed_asset_classes=["STK", "ETF"],
        allowed_listing_countries=["US"],
        max_net_exposure_pct=100.0,
    )
    base.update(kw)
    return RiskPolicy(**base)


def _buy(symbol: str = "SPY", qty: float = 400.0, entry: float = 500.0, stop: float = 475.0, **kw) -> TradeProposal:
    fields = dict(
        agent_id="t", venue="ibkr", symbol=symbol, side=Side.BUY, quantity=qty, limit_price=entry, stop_price=stop,
        created_at=NOW, signal_score=8.0, sector="Equity", asset_class="ETF", listing_country="US",
        time_in_force="DAY", outside_rth=False, data_as_of=NOW - timedelta(minutes=1), data_interval="1d",
    )
    fields.update(kw)
    return TradeProposal(**fields)


def _sell(symbol: str = "SPY", qty: float = 100.0, price: float = 500.0) -> TradeProposal:
    return TradeProposal(agent_id="t", venue="ibkr", symbol=symbol, side=Side.SELL, quantity=qty,
                         limit_price=price, created_at=NOW)


def _pos(symbol: str, qty: float, price: float, stop: float | None, sector: str | None = "Equity") -> Position:
    return Position(symbol=symbol, venue="ibkr", quantity=qty, avg_entry_price=price, current_price=price,
                    stop_price=stop, sector=sector)


def _pf(positions=(), **kw) -> PortfolioSnapshot:
    fields = dict(nav_usd=NAV, cash_usd=NAV, open_positions=list(positions), equity_peak_usd=NAV,
                  recent_trade_wins=[], pair_correlations={})
    fields.update(kw)
    return PortfolioSnapshot(**fields)


def _codes(ks, proposal, portfolio, policy=None):
    return evaluate_proposal(proposal, portfolio, policy or _desk_policy(), ks, now=NOW).reason_codes


# ---------------------------------------------------------------- defaults & compatibility

def test_all_new_rules_are_off_by_default() -> None:
    p = RiskPolicy()
    for name in NEW_FIELDS - {"unstopped_position_heat_pct", "kelly_win_rate_source"}:
        assert getattr(p, name) in (None, False), name
    assert p.unstopped_position_heat_pct == 10.0  # the previous hard-coded fallback
    assert p.kelly_win_rate_source == "proposal_confidence"


def test_default_policy_ignores_new_inputs(ks) -> None:
    """Setting the new proposal/portfolio inputs changes nothing while the rules are off."""
    plain = TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.BUY, quantity=10, limit_price=100,
                          stop_price=95, created_at=NOW)
    rich = plain.model_copy(update=dict(signal_score=1.0, sector="X", asset_class="OPT", listing_country="CA",
                                        time_in_force="GTC", outside_rth=True, data_as_of=NOW - timedelta(days=30)))
    pf_plain = PortfolioSnapshot(nav_usd=100_000, cash_usd=100_000)
    pf_rich = pf_plain.model_copy(update=dict(equity_peak_usd=500_000, recent_trade_wins=[False] * 10,
                                              pair_correlations={}))
    a = evaluate_proposal(plain, pf_plain, RiskPolicy(), ks, now=NOW)
    b = evaluate_proposal(rich, pf_rich, RiskPolicy(), ks, now=NOW)
    assert a.reason_codes == b.reason_codes
    assert a.approved == b.approved


def test_wire_format_unchanged_when_new_fields_unset() -> None:
    p = TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.BUY, quantity=1, limit_price=1)
    assert not (set(p.model_dump(mode="json")) & NEW_FIELDS)
    for f in ("signal_score", "sector", "data_as_of"):
        assert f not in p.model_dump()
    pf = PortfolioSnapshot(nav_usd=1, cash_usd=1, open_positions=[_pos("X", 1, 1, None, sector=None)])
    dumped = pf.model_dump(mode="json")
    assert "equity_peak_usd" not in dumped and "pair_correlations" not in dumped
    assert "sector" not in dumped["open_positions"][0]
    # set fields are serialized and round-trip
    q = p.model_copy(update={"sector": "Tech", "signal_score": 7.5})
    assert TradeProposal.model_validate(q.model_dump(mode="json")).sector == "Tech"


# ---------------------------------------------------------------- parity fixtures

def test_clean_buy_approved_with_every_rule_on(ks) -> None:
    """Parity: test_check_order_approves_clean_buy (1% risk: 400 sh x $25 stop distance on 1M NAV)."""
    d = evaluate_proposal(_buy(), _pf(), _desk_policy(), ks, now=NOW)
    assert d.approved, d.reason_codes


def test_signal_score_low_or_missing_rejected(ks) -> None:
    """Parity: test_check_order_rejects_low_score; missing score fails closed (desk audit 2026-11-06)."""
    assert "SIGNAL_SCORE_BELOW_MIN" in _codes(ks, _buy(signal_score=5.0), _pf())
    assert "SIGNAL_SCORE_MISSING" in _codes(ks, _buy(signal_score=None), _pf())
    assert "SIGNAL_SCORE_BELOW_MIN" not in _codes(ks, _buy(signal_score=7.0), _pf())


def test_listing_and_asset_class_allowlists(ks) -> None:
    """Parity: test_check_order_rejects_non_us (listing CA blocked) and the asset-class filter."""
    assert "LISTING_COUNTRY_NOT_ALLOWED" in _codes(ks, _buy(listing_country="CA"), _pf())
    assert "LISTING_COUNTRY_MISSING" in _codes(ks, _buy(listing_country=None), _pf())
    assert "ASSET_CLASS_NOT_ALLOWED" in _codes(ks, _buy(asset_class="OPT"), _pf())
    assert "ASSET_CLASS_MISSING" in _codes(ks, _buy(asset_class=None), _pf())
    assert "ASSET_CLASS_NOT_ALLOWED" not in _codes(ks, _buy(asset_class="stk"), _pf())  # case-insensitive


def test_heat_cap_with_uncorrelated_position(ks) -> None:
    """Parity: test_check_order_rejects_heat (existing heat 5%, uncorrelated, so heat decides)."""
    spy = _pos("SPY", 5000, 100.0, 90.0)  # $50k open risk = 5% of NAV
    pf = _pf([spy], pair_correlations={"QQQ|SPY": 0.5}, cash_usd=500_000)
    codes = _codes(ks, _buy("QQQ", qty=1000, entry=400.0, stop=390.0, sector="Tech"), pf)
    assert "MAX_TOTAL_HEAT_EXCEEDED" in codes
    assert "CORRELATED_RISK_EXCEEDED" not in codes


def test_correlation_merge_one_bet(ks) -> None:
    """Parity: test_correlation_merge_heat (SPY already risks 1%; corr 0.85 -> QQQ is the same bet -> rejected)."""
    spy = _pos("SPY", 1000, 100.0, 90.0)  # $10k = 1% of NAV
    qqq = _buy("QQQ", qty=1000, entry=400.0, stop=392.0, sector="Tech")  # +0.8%
    codes = _codes(ks, qqq, _pf([spy], pair_correlations={"SPY|QQQ": 0.85}, cash_usd=800_000))
    assert "CORRELATED_RISK_EXCEEDED" in codes
    # below the threshold: separate bets
    assert "CORRELATED_RISK_EXCEEDED" not in _codes(ks, qqq, _pf([spy], pair_correlations={"QQQ|SPY": 0.5}))
    # unknown correlation is treated as correlated (desk audit 2026-11-06: was fail-open)
    d = evaluate_proposal(qqq, _pf([spy], pair_correlations=None), _desk_policy(), ks, now=NOW)
    assert "CORRELATED_RISK_EXCEEDED" in d.reason_codes
    assert d.metrics["correlation_unknown_treated_as_correlated"] == ["SPY"]


def test_correlation_merge_without_stop_distance_fails_closed(ks) -> None:
    spy = _pos("SPY", 100, 100.0, 90.0)
    no_stop = _buy("QQQ", qty=10, entry=400.0, stop=None, sector="Tech")
    codes = _codes(ks, no_stop, _pf([spy]), _desk_policy(require_stop_loss=False))
    assert "CORRELATED_RISK_UNKNOWN" in codes


@pytest.mark.parametrize(
    "bar, now_et, interval, stale",
    [
        (datetime(2026, 11, 6, 0, 0), datetime(2026, 11, 9, 9, 0), "1d", False),   # weekend: 0 missed
        (datetime(2026, 11, 6, 0, 0), datetime(2026, 11, 10, 9, 0), "1d", False),  # Monday missed: 1
        (datetime(2026, 11, 6, 0, 0), datetime(2026, 11, 11, 9, 0), "1d", True),   # Mon+Tue missed: 2
        (datetime(2026, 11, 20, 0, 0), datetime(2026, 11, 9, 9, 0), "1d", True),   # future-dated
        (datetime(2026, 11, 6, 9, 40), datetime(2026, 11, 6, 10, 0), "15m", False),
        (datetime(2026, 11, 6, 9, 30), datetime(2026, 11, 6, 10, 0), "15m", True),
        (datetime(2026, 11, 6, 10, 0), datetime(2026, 11, 6, 10, 0), "7m", True),  # unsupported interval
    ],
)
def test_stale_bar_rules(bar, now_et, interval, stale) -> None:
    """Parity: test_stale_data_rules (same dates, same 2-bar limit)."""
    got, _ = stale_bars_status(bar.replace(tzinfo=ET), interval, 2, now=now_et.replace(tzinfo=ET))
    assert got is stale


def test_stale_or_missing_data_blocks_buys_not_sells(ks) -> None:
    """Parity: test_stale_or_missing_data_blocks_buys_not_sells."""
    assert "MARKET_DATA_STALE" in _codes(ks, _buy(data_as_of=None), _pf())
    assert "MARKET_DATA_STALE" in _codes(ks, _buy(data_as_of=datetime(2020, 1, 2, tzinfo=ET)), _pf())
    held = _pf([_pos("SPY", 100, 500.0, 480.0)])
    assert evaluate_proposal(_sell(), held, _desk_policy(), ks, now=NOW).approved


def test_drawdown_from_peak_blocks_buys_allows_reducing_sell(ks) -> None:
    """Parity: test_drawdown_at_10pct_blocks_buy_and_allows_reducing_sell."""
    held = [_pos("SPY", 100, 500.0, 480.0)]
    at_10 = _pf(held, nav_usd=900_000, cash_usd=850_000, equity_peak_usd=1_000_000)
    assert "MAX_DRAWDOWN_FROM_PEAK_BREACHED" in _codes(ks, _buy(qty=10), at_10)
    assert evaluate_proposal(_sell(), at_10, _desk_policy(), ks, now=NOW).approved
    just_under = _pf(held, nav_usd=900_001, cash_usd=850_000, equity_peak_usd=1_000_000)
    assert "MAX_DRAWDOWN_FROM_PEAK_BREACHED" not in _codes(ks, _buy(qty=10), just_under)
    assert "DRAWDOWN_PEAK_UNKNOWN" in _codes(ks, _buy(qty=10), _pf(held, equity_peak_usd=None))


def test_losing_streak(ks) -> None:
    """Parity: the desk's Table V losing-streak kill (3 losses in a row blocks new exposure)."""
    assert "LOSING_STREAK_LIMIT_REACHED" in _codes(ks, _buy(), _pf(recent_trade_wins=[True, False, False, False]))
    assert "LOSING_STREAK_LIMIT_REACHED" not in _codes(ks, _buy(), _pf(recent_trade_wins=[False, False, True]))
    assert "LOSING_STREAK_LIMIT_REACHED" not in _codes(ks, _buy(), _pf(recent_trade_wins=[False, False]))
    assert "LOSING_STREAK_UNKNOWN" in _codes(ks, _buy(), _pf(recent_trade_wins=None))


def test_sector_cap(ks) -> None:
    """Parity: the desk's sector cap (max 2 per sector; missing sector rejected, desk audit 2026-11-06)."""
    two = _pf([_pos("XLK", 10, 100.0, 95.0, "Tech"), _pos("QQQ", 10, 100.0, 95.0, "tech")])
    assert "SECTOR_CAP_EXCEEDED" in _codes(ks, _buy("AAPL", qty=100, entry=100.0, stop=95.0, sector="Tech"), two)
    assert "SECTOR_CAP_EXCEEDED" not in _codes(ks, _buy("XLE", qty=100, entry=100.0, stop=95.0, sector="Energy"), two)
    assert "SECTOR_MISSING" in _codes(ks, _buy(sector=None), _pf())


def test_day_and_regular_hours_entries(ks) -> None:
    """Parity: the desk's 'new exposure must be a DAY entry inside RTH' check."""
    assert "TIME_IN_FORCE_NOT_DAY" in _codes(ks, _buy(time_in_force="GTC"), _pf())
    assert "TIME_IN_FORCE_NOT_DAY" in _codes(ks, _buy(time_in_force=None), _pf())
    assert "OUTSIDE_RTH_ENTRY_BLOCKED" in _codes(ks, _buy(outside_rth=True), _pf())
    assert "OUTSIDE_RTH_ENTRY_BLOCKED" in _codes(ks, _buy(outside_rth=None), _pf())


def test_net_exposure_cap(ks) -> None:
    pf = _pf([_pos("SPY", 1000, 500.0, 480.0)], cash_usd=600_000)  # $500k long = 50%
    pol = _desk_policy(max_net_exposure_pct=60.0, max_total_heat_pct=50.0, max_position_concentration_pct=100.0)
    assert "MAX_NET_EXPOSURE_EXCEEDED" in _codes(ks, _buy("IWM", qty=1000, entry=200.0, stop=198.0), pf, pol)
    assert "MAX_NET_EXPOSURE_EXCEEDED" not in _codes(ks, _buy("IWM", qty=400, entry=200.0, stop=198.0), pf, pol)


def test_unstopped_position_heat_is_configurable(ks) -> None:
    pf = PortfolioSnapshot(nav_usd=100_000, cash_usd=50_000,
                           open_positions=[_pos("AAPL", 100, 200.0, None)])  # $20k, no stop
    buy = TradeProposal(agent_id="t", venue="ibkr", symbol="MSFT", side=Side.BUY, quantity=10, limit_price=100,
                        stop_price=95, created_at=NOW)
    default = evaluate_proposal(buy, pf, RiskPolicy(enforce_kelly_sizing=False), ks, now=NOW)
    assert default.metrics["current_heat_pct"] == pytest.approx(2.0)  # 10% of $20k
    full = evaluate_proposal(buy, pf, RiskPolicy(enforce_kelly_sizing=False, unstopped_position_heat_pct=100.0),
                             ks, now=NOW)
    assert full.metrics["current_heat_pct"] == pytest.approx(20.0)
    assert "MAX_TOTAL_HEAT_EXCEEDED" in full.reason_codes


def test_measured_kelly(ks) -> None:
    """Parity: test_kelly_paper_example (p=0.55, b=1.5 -> f*=0.25, quarter-Kelly 6.25%, the 1% cap binds)."""
    pol = _desk_policy(enforce_kelly_sizing=True, kelly_win_rate_source="measured")
    d = evaluate_proposal(_buy(), _pf(measured_win_rate=0.55, measured_payoff_ratio=1.5), pol, ks, now=NOW)
    assert d.approved, d.reason_codes
    assert d.metrics["full_kelly_fraction"] == pytest.approx(0.25)
    assert d.metrics["fractional_kelly_pct"] == pytest.approx(1.0)
    # negative edge
    neg = evaluate_proposal(_buy(), _pf(measured_win_rate=0.3, measured_payoff_ratio=1.0), pol, ks, now=NOW)
    assert "NEGATIVE_KELLY_EDGE" in neg.reason_codes
    # small edge caps size below 1%: p=0.5, b=1.2 -> f*=0.0833; with multiplier 0.1 the cap is 0.83% < 1% trade risk
    small = _desk_policy(enforce_kelly_sizing=True, kelly_win_rate_source="measured", fractional_kelly_multiplier=0.1)
    capped = evaluate_proposal(_buy(), _pf(measured_win_rate=0.5, measured_payoff_ratio=1.2), small, ks, now=NOW)
    assert "KELLY_POSITION_SIZE_EXCEEDED" in capped.reason_codes
    # no stats yet: only the per-trade risk cap applies (desk: f = f_max)
    none = evaluate_proposal(_buy(), _pf(), pol, ks, now=NOW)
    assert none.approved and none.metrics["kelly_source"] == "measured_unavailable"


def test_reducing_exit_never_trapped_by_new_rules(ks) -> None:
    """Every new rule on and every input missing: a sell that reduces a long still passes."""
    pf = PortfolioSnapshot(nav_usd=NAV, cash_usd=NAV, open_positions=[_pos("SPY", 100, 500.0, 480.0, sector=None)])
    d = evaluate_proposal(_sell(), pf, _desk_policy(), ks, now=NOW)
    assert d.approved, d.reason_codes


def test_documented_divergences_from_the_desk_gate(ks) -> None:
    """Where ClearFills is deliberately different (kept as a second check, the desk gate stays stricter here):
    - a reducing SELL with a low score is allowed (exits are never trapped); the desk rejected it;
    - net exposure uses |long - short|, the desk used signed net (identical for long-only books).
    """
    pf = _pf([_pos("SPY", 100, 500.0, 480.0)])
    low_score_exit = _sell().model_copy(update={"signal_score": 1.0})
    assert evaluate_proposal(low_score_exit, pf, _desk_policy(), ks, now=NOW).approved


# ---------------------------------------------------------------- review fixes (0.9.3)

_NEW_RULE_CODES = {
    "SIGNAL_SCORE_MISSING", "SIGNAL_SCORE_BELOW_MIN", "SECTOR_MISSING", "SECTOR_CAP_EXCEEDED",
    "CORRELATED_RISK_EXCEEDED", "CORRELATED_RISK_UNKNOWN", "DRAWDOWN_PEAK_UNKNOWN", "MAX_DRAWDOWN_FROM_PEAK_BREACHED",
    "LOSING_STREAK_UNKNOWN", "LOSING_STREAK_LIMIT_REACHED", "MARKET_DATA_STALE", "TIME_IN_FORCE_NOT_DAY",
    "OUTSIDE_RTH_ENTRY_BLOCKED", "ASSET_CLASS_MISSING", "ASSET_CLASS_NOT_ALLOWED", "LISTING_COUNTRY_MISSING",
    "LISTING_COUNTRY_NOT_ALLOWED", "MAX_NET_EXPOSURE_EXCEEDED",
}


def test_open_position_without_a_sector_counts_toward_the_cap(ks) -> None:
    pol = _desk_policy(max_sector_positions=1)
    unlabelled = _pf([_pos("QQQ", 10, 400.0, 380.0, sector=None)], pair_correlations={"SPY|QQQ": 0.1})
    labelled = _pf([_pos("QQQ", 10, 400.0, 380.0, sector="Equity")], pair_correlations={"SPY|QQQ": 0.1})
    assert "SECTOR_CAP_EXCEEDED" in _codes(ks, _buy(qty=10), labelled, pol)
    d = evaluate_proposal(_buy(qty=10), unlabelled, pol, ks, now=NOW)
    assert "SECTOR_CAP_EXCEEDED" in d.reason_codes
    assert d.metrics["sector_unknown_counted"] == ["QQQ"]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_desk_inputs_are_rejected(bad: float) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        _buy(signal_score=bad)
    with pytest.raises(ValidationError):
        _pf(pair_correlations={"SPY|QQQ": bad})
    with pytest.raises(ValidationError):
        _pf(equity_peak_usd=bad)
    with pytest.raises(ValidationError):
        _pf(measured_payoff_ratio=bad)
    with pytest.raises(ValidationError):
        _pf(pair_correlations={"SPY|QQQ": 1.5})  # outside [-1, 1]


def test_buy_that_covers_a_short_is_not_blocked_by_the_new_rules(ks) -> None:
    """Every new rule on and every input missing: covering an existing short is risk-reducing."""
    short = PortfolioSnapshot(nav_usd=NAV, cash_usd=NAV, open_positions=[_pos("SPY", -100, 500.0, 520.0, sector=None)])
    cover = TradeProposal(agent_id="t", venue="ibkr", symbol="SPY", side=Side.BUY, quantity=100.0,
                          limit_price=500.0, stop_price=480.0, created_at=NOW)
    assert not set(_codes(ks, cover, short)) & _NEW_RULE_CODES
    # Buying more than the short is new long exposure, so the rules apply again.
    flip = TradeProposal(agent_id="t", venue="ibkr", symbol="SPY", side=Side.BUY, quantity=150.0,
                         limit_price=500.0, stop_price=480.0, created_at=NOW)
    assert set(_codes(ks, flip, short)) & _NEW_RULE_CODES
