"""Stale-price flagging for the paper momentum sleeve mark."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from clearfills.cli import main as cli_main
from clearfills.sleeves.momentum import (
    StalePriceError,
    expected_close_date,
    mark_sleeve,
    price_staleness,
    rebalance_sleeve,
)
from clearfills.workspace import UserContentStore


def _radar_payload() -> dict:
    return {
        "as_of": "2026-12-18",
        "candidates": [
            {
                "ticker": f"STK{i:02d}",
                "name": f"Stock {i:02d}",
                "price": 50.0 + i,
                "adv20_usd": 20_000_000.0,
                "signals": {
                    "trend_rs": {"score": round(0.95 - i * 0.03, 4)},
                    "rev_accel": {"score": round(0.90 - i * 0.02, 4)},
                    "combo_accel_vcp": {"score": round(0.85 - i * 0.02, 4)},
                },
            }
            for i in range(1, 16)
        ],
    }


def _cache(cache_dir: Path, last_day: str) -> Path:
    pd = pytest.importorskip("pandas")
    pytest.importorskip("pyarrow")
    cache_dir.mkdir(parents=True, exist_ok=True)
    days = [d for d in ["2026-12-16", "2026-12-17", "2026-12-18", "2026-12-21"] if d <= last_day]
    idx = pd.to_datetime(days)
    pd.DataFrame({"Close": [600.0 + j for j in range(len(days))]}, index=idx).to_parquet(cache_dir / "SPY.parquet")
    for i in range(1, 16):
        pd.DataFrame({"Close": [50.0 + i + j for j in range(len(days))]}, index=idx).to_parquet(
            cache_dir / f"STK{i:02d}.parquet"
        )
    return cache_dir


def _init(tmp_path: Path, cache: Path):
    ws = UserContentStore(tmp_path / "store").for_user("stale-user", ensure=True)
    ws.put_radar_latest(_radar_payload())
    rebalance_sleeve("2026-12-18", workspace=ws, price_cache_dir=cache, offline=True)
    return ws


def test_expected_close_date_weekend_rolls_back_to_friday() -> None:
    assert expected_close_date(date(2026, 12, 21)) == date(2026, 12, 21)  # Monday
    assert expected_close_date(date(2026, 12, 19)) == date(2026, 12, 18)  # Saturday
    assert expected_close_date(date(2026, 12, 20)) == date(2026, 12, 18)  # Sunday


def test_price_staleness_report() -> None:
    fresh = price_staleness(date(2026, 12, 21), {"SPY": ("2026-12-21", "radar_cache")})
    assert fresh["stale_prices"] is False and fresh["max_lag_days"] == 0
    stale = price_staleness(date(2026, 12, 21), {"SPY": ("2026-12-17", "radar_cache"), "AAA": ("2026-12-21", "override")})
    assert stale["stale_prices"] is True
    assert stale["stale_tickers"] == ["SPY"]
    assert stale["max_lag_days"] == 4
    weekend = price_staleness(date(2026, 12, 20), {"SPY": ("2026-12-18", "radar_cache")})
    assert weekend["stale_prices"] is False


def test_mark_with_fresh_prices_not_stale(tmp_path: Path) -> None:
    cache = _cache(tmp_path / "prices", "2026-12-21")
    ws = _init(tmp_path, cache)
    res = mark_sleeve("2026-12-21", workspace=ws, price_cache_dir=cache, offline=True)
    assert res["stale_prices"] is False
    assert res["price_report"]["stale_tickers"] == []
    assert ws.get_sleeve_ledger("momentum")["last_mark_prices"]["stale_prices"] is False


def test_mark_with_stale_cache_is_flagged(tmp_path: Path) -> None:
    cache = _cache(tmp_path / "prices", "2026-12-17")
    ws = _init(tmp_path, cache)
    res = mark_sleeve("2026-12-21", workspace=ws, price_cache_dir=cache, offline=True)
    assert res["status"] == "marked"
    assert res["stale_prices"] is True
    assert "SPY" in res["price_report"]["stale_tickers"]
    assert len(res["price_report"]["stale_tickers"]) == 13  # SPY + 12 holdings
    ledger = ws.get_sleeve_ledger("momentum")
    assert ledger["history"][-1]["stale_prices"] is True
    assert ledger["broker_orders_placed"] == 0 and ledger["live_eligible"] is False


def test_strict_prices_refuses_to_write_stale_mark(tmp_path: Path) -> None:
    cache = _cache(tmp_path / "prices", "2026-12-17")
    ws = _init(tmp_path, cache)
    before = ws.get_sleeve_ledger("momentum")
    with pytest.raises(StalePriceError):
        mark_sleeve("2026-12-21", workspace=ws, price_cache_dir=cache, offline=True, strict_prices=True)
    assert ws.get_sleeve_ledger("momentum") == before


def test_cli_warns_on_stale_and_strict_exits_3(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = _cache(tmp_path / "prices", "2026-12-17")
    ws = _init(tmp_path, cache)
    base = ["sleeve", "momentum", "mark", "--date", "2026-12-21", "--workspace-root", str(tmp_path / "store"),
            "--user", "stale-user", "--price-cache-dir", str(cache), "--offline"]
    assert cli_main(base) == 0
    assert "WARNING: stale prices" in capsys.readouterr().err
    before = ws.get_sleeve_ledger("momentum")
    assert cli_main([*base, "--strict-prices"]) == 3
    assert "mark NOT written" in capsys.readouterr().err
    assert ws.get_sleeve_ledger("momentum") == before


def test_cli_fresh_prices_no_warning(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = _cache(tmp_path / "prices", "2026-12-21")
    _init(tmp_path, cache)
    rc = cli_main(["sleeve", "momentum", "mark", "--date", "2026-12-21", "--workspace-root", str(tmp_path / "store"),
                   "--user", "stale-user", "--price-cache-dir", str(cache), "--offline", "--strict-prices"])
    assert rc == 0
    assert "stale" not in capsys.readouterr().err.lower()
