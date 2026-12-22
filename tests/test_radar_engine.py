"""Tests for the migrated ClearFills Opportunity Radar engine (pure-Python core + UserWorkspace)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from clearfills.radar.config import load_radar_config
from clearfills.radar.output import load_latest_radar_watchlist, render_markdown, write_radar_outputs
from clearfills.radar.ranker import rank_candidates
from clearfills.radar.types import RadarReport, SignalResult, UniverseMember
from clearfills.workspace import UserContentStore


def _member(ticker: str, price: float = 50.0, adv: float = 20_000_000.0) -> UniverseMember:
    return UniverseMember(
        ticker=ticker,
        name=f"{ticker} Corp",
        exchange="NASDAQ",
        sector="Technology",
        price=price,
        adv20_usd=adv,
    )


def test_radar_config_workspace_precedence(tmp_path: Path) -> None:
    store = UserContentStore(tmp_path)
    ws = store.for_user("researcher", ensure=True)
    ws.put_radar_weights(
        {
            "weights": {"S4_rev_accel": 0.40, "S3a_rs_rank": 0.60},
            "category_slots": {"trend leaders": 5, "post-earnings follow-through": 3},
        }
    )

    cfg = load_radar_config(workspace=ws)
    assert cfg.weights["rev_accel"] == 0.4
    assert cfg.weights["trend_rs"] == 0.6
    assert cfg.category_slots["trend leaders"] == 5
    assert cfg.category_slots["post-earnings follow-through"] == 3


def test_rank_candidates_category_slots_and_takeover_exclusion(tmp_path: Path) -> None:
    as_of = date(2026, 12, 18)
    cfg = load_radar_config()
    members = [_member("TREND1"), _member("EARN1"), _member("CAT1"), _member("INS1"), _member("BUYOUT")]

    signals_by_ticker = {
        "TREND1": {
            "trend_rs": SignalResult("trend_rs", 0.90, "RS 99th pct", ("https://example.com/t1",), as_of=as_of),
            "rev_accel": SignalResult("rev_accel", 0.80, "Rev +45% YoY", ("https://example.com/t1r",), as_of=as_of),
        },
        "EARN1": {
            "earnings": SignalResult("earnings", 0.85, "EPS beat +22%", ("https://example.com/e1",), as_of=as_of),
            "trend_rs": SignalResult("trend_rs", 0.55, "RS 75th pct", as_of=as_of),
        },
        "CAT1": {
            "catalyst_calendar": SignalResult(
                "catalyst_calendar",
                0.75,
                "PDUFA in 14d",
                ("https://clinicaltrials.gov/study/NCT1",),
                flags={"binary_event_risk": True},
                as_of=as_of,
            ),
            "trend_rs": SignalResult("trend_rs", 0.40, "RS 60th pct", as_of=as_of),
        },
        "INS1": {
            "insider_cluster": SignalResult("insider_cluster", 0.80, "3 Form 4 buys", ("https://sec.gov/f4",), as_of=as_of),
            "trend_rs": SignalResult("trend_rs", 0.45, "RS 65th pct", as_of=as_of),
        },
        "BUYOUT": {
            "trend_rs": SignalResult("trend_rs", 0.95, "Pinned near offer", as_of=as_of),
            "takeover_ma": SignalResult(
                "takeover_ma",
                1.0,
                "Definitive merger agreement 8-K",
                ("https://sec.gov/8k",),
                flags={"is_takeover": True},
                as_of=as_of,
            ),
        },
    }

    report = rank_candidates(as_of, members, signals_by_ticker, cfg, universe_size=500)
    candidates = report.candidates
    excluded = report.takeover_excluded
    tickers = [c.ticker for c in candidates]
    assert "BUYOUT" not in tickers
    assert len(excluded) == 1 and excluded[0]["ticker"] == "BUYOUT"
    assert "TREND1" in tickers
    assert "EARN1" in tickers
    assert "CAT1" in tickers
    assert "INS1" in tickers

    cat_cand = next(c for c in candidates if c.ticker == "CAT1")
    assert cat_cand.binary_event_risk is True

    # Write into UserWorkspace and reload
    ws = UserContentStore(tmp_path).for_user("researcher", ensure=True)
    json_path, md_path = write_radar_outputs(report, workspace=ws)
    assert json_path.exists() and md_path.exists()
    loaded = load_latest_radar_watchlist(workspace=ws)
    assert loaded["as_of"] == "2026-12-18"
    assert len(loaded["candidates"]) == len(candidates)
    assert "Daily Opportunity Radar" in render_markdown(report)
