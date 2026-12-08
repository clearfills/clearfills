"""Tighten-only comparison of RiskPolicy values (clearfills_firewall.policy_bounds)."""

from __future__ import annotations

from clearfills_firewall import RiskPolicy, SleevePolicy
from clearfills_firewall.policy_bounds import (
    RISK_POLICY_DIRECTIONS,
    SLEEVE_DIRECTIONS,
    Direction,
    bound_violations,
    is_looser,
    loosened_fields,
)


def _dump(**kw):
    return RiskPolicy(**kw).model_dump(mode="json")


def test_every_risk_policy_field_has_a_direction() -> None:
    # A new RiskPolicy field must be classified, or an overlay could loosen it unnoticed.
    assert set(RiskPolicy.model_fields) == set(RISK_POLICY_DIRECTIONS)
    assert set(SleevePolicy.model_fields) == set(SLEEVE_DIRECTIONS)


def test_identical_policies_have_no_loosening() -> None:
    assert loosened_fields(_dump(), _dump()) == []


def test_lower_is_stricter_numeric_caps() -> None:
    base = _dump(max_risk_per_trade_pct=1.0, max_open_positions=5)
    assert loosened_fields(base, _dump(max_risk_per_trade_pct=0.5, max_open_positions=4)) == []
    probs = loosened_fields(base, _dump(max_risk_per_trade_pct=1.5, max_open_positions=5))
    assert probs == ["risk.max_risk_per_trade_pct: raised 1.0 -> 1.5 (lower is stricter)"]


def test_optional_caps_cannot_be_turned_off() -> None:
    base = _dump(max_entries_per_session=4, max_gross_exposure_pct=50.0)
    assert loosened_fields(base, _dump(max_entries_per_session=3, max_gross_exposure_pct=40.0)) == []
    probs = loosened_fields(base, _dump(max_entries_per_session=None, max_gross_exposure_pct=50.0))
    assert probs and "turned off" in probs[0]
    # turning a rule ON is stricter
    assert loosened_fields(_dump(), _dump(max_entries_per_session=2)) == []


def test_human_confirm_above_usd_is_optional_lower_stricter() -> None:
    assert loosened_fields(_dump(), _dump(human_confirm_above_usd=5000.0)) == []
    assert loosened_fields(_dump(human_confirm_above_usd=5000.0), _dump(human_confirm_above_usd=2500.0)) == []
    assert loosened_fields(_dump(human_confirm_above_usd=5000.0), _dump(human_confirm_above_usd=10000.0))
    assert loosened_fields(_dump(human_confirm_above_usd=5000.0), _dump(human_confirm_above_usd=None))


def test_booleans_lists_and_cutoffs() -> None:
    base = _dump(allow_shorting=False, require_stop_loss=True, allowed_venues=["ibkr", "paper"],
                 blocked_symbols=["GME"], no_entries_after_et="15:30", early_close_entry_cutoff_minutes=60)
    tighter = _dump(allow_shorting=False, require_stop_loss=True, allowed_venues=["ibkr"],
                    blocked_symbols=["GME", "AMC"], no_entries_after_et="15:00", early_close_entry_cutoff_minutes=90)
    assert loosened_fields(base, tighter) == []
    looser = _dump(allow_shorting=True, require_stop_loss=False, allowed_venues=["ibkr", "paper", "alpaca"],
                   blocked_symbols=[], no_entries_after_et="15:45", early_close_entry_cutoff_minutes=30)
    probs = "\n".join(loosened_fields(base, looser))
    for field in ("allow_shorting", "require_stop_loss", "allowed_venues", "blocked_symbols",
                  "no_entries_after_et", "early_close_entry_cutoff_minutes"):
        assert f"risk.{field}:" in probs


def test_allowed_symbols_subset_tighten_only() -> None:
    assert loosened_fields(_dump(allowed_symbols=[]), _dump(allowed_symbols=["AAPL", "MSFT"])) == []
    assert loosened_fields(_dump(allowed_symbols=["AAPL", "MSFT"]), _dump(allowed_symbols=["AAPL"])) == []
    assert loosened_fields(_dump(allowed_symbols=["AAPL"]), _dump(allowed_symbols=["AAPL", "MSFT"]))
    assert loosened_fields(_dump(allowed_symbols=["AAPL"]), _dump(allowed_symbols=[]))


def test_fixed_and_neutral_fields() -> None:
    assert loosened_fields(_dump(market_calendar="NYSE"), _dump(market_calendar="WEEKDAYS"))
    assert loosened_fields(_dump(policy_version="a"), _dump(policy_version="b")) == []
    assert is_looser(Direction.FIXED, 1, 1) is None


def test_sleeves_can_be_removed_or_tightened_not_added_or_loosened() -> None:
    lane = SleevePolicy(symbols=["SPY", "QQQ"], max_total_heat_pct=12.0, exempt_session_cutoff=False)
    base = _dump(max_total_heat_pct=5.0, sleeves={"lane": lane})
    assert loosened_fields(base, _dump(max_total_heat_pct=5.0)) == []  # removed -> parent applies
    tighter = SleevePolicy(symbols=["SPY"], max_total_heat_pct=10.0)
    assert loosened_fields(base, _dump(max_total_heat_pct=5.0, sleeves={"lane": tighter})) == []
    looser = SleevePolicy(symbols=["SPY", "QQQ", "IWM"], max_total_heat_pct=15.0, exempt_session_cutoff=True)
    probs = "\n".join(loosened_fields(base, _dump(max_total_heat_pct=5.0, sleeves={"lane": looser})))
    assert "risk.sleeves.lane.symbols" in probs
    assert "risk.sleeves.lane.max_total_heat_pct" in probs
    assert "risk.sleeves.lane.exempt_session_cutoff" in probs
    added = _dump(sleeves={"lane": lane, "new": SleevePolicy(symbols=["TSLA"])})
    assert any("new sleeve" in p for p in loosened_fields(base, added))


def test_sleeve_inherit_none_is_compared_against_parent() -> None:
    base = _dump(max_risk_per_trade_pct=1.0, sleeves={"s": SleevePolicy(symbols=["SPY"], max_risk_per_trade_pct=0.5)})
    # None in the new sleeve inherits the parent's 1.0, looser than 0.5
    new = _dump(max_risk_per_trade_pct=1.0, sleeves={"s": SleevePolicy(symbols=["SPY"])})
    assert any("sleeves.s.max_risk_per_trade_pct" in p for p in loosened_fields(base, new))


def test_bound_violations() -> None:
    vals = _dump(max_risk_per_trade_pct=1.0, max_gross_exposure_pct=None, early_close_entry_cutoff_minutes=30)
    probs = bound_violations(
        vals,
        {"max_risk_per_trade_pct": 0.5, "max_gross_exposure_pct": 50.0, "require_stop_loss": 1},
        {"early_close_entry_cutoff_minutes": 60},
    )
    joined = "\n".join(probs)
    assert "risk.max_risk_per_trade_pct: 1.0 exceeds ceiling 0.5" in joined
    assert "risk.max_gross_exposure_pct: unset" in joined
    assert "ceilings.require_stop_loss: not a lower-is-stricter numeric field" in joined
    assert "risk.early_close_entry_cutoff_minutes: 30 is below floor 60" in joined
    assert bound_violations(_dump(max_risk_per_trade_pct=0.5), {"max_risk_per_trade_pct": 0.5}, {}) == []


def test_opt_in_desk_rule_directions() -> None:
    base = _dump(min_signal_score=7.0, correlation_merge_threshold=0.7, allowed_asset_classes=["STK", "ETF"],
                 unstopped_position_heat_pct=10.0, max_consecutive_losses=3)
    tighter = _dump(min_signal_score=8.0, correlation_merge_threshold=0.5, allowed_asset_classes=["ETF"],
                    unstopped_position_heat_pct=25.0, max_consecutive_losses=2)
    assert loosened_fields(base, tighter) == []
    looser = _dump(min_signal_score=6.0, correlation_merge_threshold=0.9, allowed_asset_classes=None,
                   unstopped_position_heat_pct=5.0, max_consecutive_losses=None, kelly_win_rate_source="measured")
    joined = "\n".join(loosened_fields(base, looser))
    for f in ("min_signal_score", "correlation_merge_threshold", "allowed_asset_classes",
              "unstopped_position_heat_pct", "max_consecutive_losses", "kelly_win_rate_source"):
        assert f"risk.{f}:" in joined
