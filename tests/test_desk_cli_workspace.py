"""Regression tests for the clearfills radar / sleeve CLI wiring and workspace flags."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from clearfills.cli import main as cli_main
from clearfills.workspace import UserContentStore


def test_radar_help_is_forwarded(capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("click")
    assert cli_main(["radar", "--help"]) == 0
    out = capsys.readouterr().out
    assert "run" in out and "watchlist" in out


def test_sleeve_help_is_forwarded(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli_main(["sleeve", "momentum", "--help"])
    assert exc.value.code == 0
    assert "rebalance" in capsys.readouterr().out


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


def _write_price_cache(cache_dir: Path) -> None:
    pd = pytest.importorskip("pandas")
    pytest.importorskip("pyarrow")
    cache_dir.mkdir(parents=True, exist_ok=True)
    idx = pd.to_datetime(["2026-12-16", "2026-12-17", "2026-12-18"])
    pd.DataFrame({"Close": [598.0, 600.0, 601.0]}, index=idx).to_parquet(cache_dir / "SPY.parquet")
    for i in range(1, 16):
        pd.DataFrame({"Close": [49.0 + i, 50.0 + i, 50.5 + i]}, index=idx).to_parquet(cache_dir / f"STK{i:02d}.parquet")


def test_sleeve_cli_uses_user_workspace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = tmp_path / "prices"
    _write_price_cache(cache)
    ws = UserContentStore(tmp_path / "store").for_user("cli-user", ensure=True)
    ws.put_radar_latest(_radar_payload())
    base = ["--workspace-root", str(tmp_path / "store"), "--user", "cli-user", "--price-cache-dir", str(cache), "--offline"]
    rc = cli_main(["sleeve", "momentum", "rebalance", "--date", "2026-12-18", *base])
    assert rc == 0
    ledger = ws.get_sleeve_ledger("momentum")
    assert ledger is not None
    assert ledger["broker_orders_placed"] == 0 and ledger["live_eligible"] is False
    assert len(ledger["positions"]) == 12
    rc = cli_main(["sleeve", "momentum", "mark", "--date", "2026-12-18", *base])
    assert rc == 0
    rc = cli_main(["sleeve", "momentum", "rebalance", "--date", "2026-12-18", *base])
    assert rc == 0
    assert "already_rebalanced" in capsys.readouterr().out


def test_sleeve_cli_missing_ledger_exits_cleanly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["sleeve", "momentum", "mark", "--date", "2026-12-21", "--workspace-root", str(tmp_path),
                   "--user", "empty-user", "--offline"])
    assert rc == 2
    assert "not initialized" in capsys.readouterr().err


def test_radar_watchlist_reads_user_workspace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pytest.importorskip("click")
    ws = UserContentStore(tmp_path).for_user("cli-user", ensure=True)
    ws.put_radar_latest({"as_of": "2026-12-18", "candidates": [{"rank": 1, "ticker": "NVDA", "category": "trend leaders", "composite_score": 0.9}]})
    assert cli_main(["radar", "watchlist", "--workspace-root", str(tmp_path), "--user", "cli-user"]) == 0
    assert "NVDA" in capsys.readouterr().out


def test_radar_universe_cache_lookup_imports_os() -> None:
    import clearfills.radar.universe as u

    assert hasattr(u, "os")
