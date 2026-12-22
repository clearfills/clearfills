"""Tests for the migrated ClearFills Paper Momentum Sleeve engine + UserWorkspace."""

from __future__ import annotations

from pathlib import Path

from clearfills.sleeves.momentum import SleeveConfig, mark_sleeve, rebalance_sleeve, select_targets
from clearfills.workspace import UserContentStore


def _make_radar_payload() -> dict:
    cands = []
    for i in range(1, 16):
        cands.append(
            {
                "ticker": f"STK{i:02d}",
                "name": f"Stock {i:02d}",
                "price": 50.0 + i,
                "adv20_usd": 20_000_000.0,
                "is_takeover": i == 14,
                "binary_event_risk": i == 15,
                "signals": {
                    "trend_rs": {"score": round(0.95 - i * 0.03, 4)},
                    "rev_accel": {"score": round(0.90 - i * 0.02, 4)},
                    "combo_accel_vcp": {"score": round(0.85 - i * 0.02, 4)},
                },
            }
        )
    return {"as_of": "2026-12-18", "candidates": cands}


def test_select_targets_excludes_takeover_and_binary() -> None:
    payload = _make_radar_payload()
    cfg = SleeveConfig(top_k=12)
    targets, excluded = select_targets(payload, cfg)
    tickers = [t["ticker"] for t in targets]
    assert len(tickers) == 12
    assert "STK14" not in tickers
    assert "STK15" not in tickers


def test_rebalance_and_mark_in_user_workspace(tmp_path: Path) -> None:
    ws = UserContentStore(tmp_path).for_user("paper-trader", ensure=True)
    radar = _make_radar_payload()
    ws.put_radar_latest(radar, "# Radar\n")

    prices = {f"STK{i:02d}": 50.0 + i for i in range(1, 16)}
    prices["SPY"] = 600.0

    res = rebalance_sleeve(
        "2026-12-18",
        workspace=ws,
        price_overrides=prices,
        offline=True,
    )
    ledger = res["ledger"]
    assert ledger["mode"] == "paper_only_simulated"
    assert ledger["live_eligible"] is False
    assert ledger["broker_orders_placed"] == 0
    assert len(ledger["positions"]) == 12
    assert ws.get_sleeve_ledger("momentum") is not None

    # Idempotent rebalance on same date
    res_again = rebalance_sleeve(
        "2026-12-18",
        workspace=ws,
        price_overrides=prices,
        offline=True,
    )
    assert res_again["status"] == "already_rebalanced"
    assert res_again["ledger"]["total_costs_paid"] == ledger["total_costs_paid"]

    # Mark to market next trading day (+5% across holdings, +1% SPY)
    next_prices = {k: (v * 1.01 if k == "SPY" else v * 1.05) for k, v in prices.items()}
    marked_res = mark_sleeve(
        "2026-12-21",
        workspace=ws,
        price_overrides=next_prices,
        offline=True,
    )
    marked = marked_res["ledger"]
    assert marked["history"][-1]["date"] == "2026-12-21"
    assert marked["history"][-1]["nav"] > ledger["history"][-1]["nav"]
    assert ws.check_hygiene() == {}
