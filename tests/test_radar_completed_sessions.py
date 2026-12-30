from __future__ import annotations

import json
import os
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pytest
from click.testing import CliRunner

from clearfills.radar import __main__ as radar_cli
from clearfills.radar import pipeline, sessions, universe
from clearfills.radar.sessions import ET, RadarPriceError, latest_completed_session, resolve_radar_session
from clearfills.radar.types import UniverseMember


def et(value: str) -> datetime:
    return datetime.fromisoformat(value).replace(tzinfo=ET)


def bars(end: str, *, close: float = 100.0, days: int = 400) -> pd.DataFrame:
    last = date.fromisoformat(end)
    idx = pd.date_range(last - timedelta(days=days), last, freq="B")
    return pd.DataFrame(
        {"Open": close, "High": close, "Low": close, "Close": close, "Volume": 1_000_000},
        index=idx,
    )


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    state = {"now": et("2026-12-29T16:30:00"), "calls": [], "responses": {}}

    def now():
        return state["now"]

    monkeypatch.setattr(sessions, "radar_now", now)
    monkeypatch.setattr(universe, "radar_now", now)
    monkeypatch.setenv("RADAR_CACHE", str(tmp_path / "cache"))
    monkeypatch.delenv("CLEARFILLS_DATA_DIR", raising=False)

    def download(chunk, start, end):
        state["calls"].append((list(chunk), start, end))
        return {s: state["responses"][s].copy() for s in chunk if s in state["responses"]}

    monkeypatch.setattr(universe, "_download_chunk", download)
    state["tmp"] = tmp_path
    return state


def cache(symbol: str, df: pd.DataFrame, written: str, directory: Path | None = None) -> Path:
    directory = directory or universe._price_cache_dir()
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / f"{symbol}.parquet"
    df.to_parquet(p)
    ts = et(written).timestamp()
    os.utime(p, (ts, ts))
    return p


def fetch(symbols, end: str):
    day = date.fromisoformat(end)
    return universe.fetch_prices_bulk(
        symbols, start=day - timedelta(days=400), end=day, completed_session=True
    )


@pytest.mark.parametrize(
    "now,expected",
    [
        ("2026-12-29T15:59:59", "2026-12-28"),
        ("2026-12-29T16:00:00", "2026-12-29"),
        ("2026-12-29T18:00:00", "2026-12-29"),
        ("2026-12-26T12:00:00", "2026-12-24"),
        ("2026-12-27T20:00:00", "2026-12-24"),
        ("2026-12-28T09:00:00", "2026-12-24"),
        ("2026-12-24T12:59:00", "2026-12-23"),
        ("2026-12-24T13:00:00", "2026-12-24"),
        ("2026-12-25T17:00:00", "2026-12-24"),
        ("2027-01-01T17:00:00", "2026-12-31"),
        ("2027-01-02T17:00:00", "2026-12-31"),
        ("2027-01-03T17:00:00", "2026-12-31"),
        ("2027-01-04T09:00:00", "2026-12-31"),
        ("2027-01-04T16:01:00", "2027-01-04"),
        ("2027-07-06T15:59:00", "2027-07-02"),
        ("2027-07-06T16:00:00", "2027-07-06"),
    ],
)
def test_latest_completed_session(now, expected):
    assert latest_completed_session(et(now)) == date.fromisoformat(expected)


def test_session_uses_new_york_time_and_fails_outside_calendar():
    # 02:00 UTC on Dec 30 is still Dec 29 in New York.
    assert latest_completed_session(datetime(2026, 12, 30, 2, tzinfo=timezone.utc)) == date(2026, 12, 29)
    # New Year in UTC can occur before New Year in New York.
    assert latest_completed_session(datetime(2027, 1, 1, 2, tzinfo=timezone.utc)) == date(2026, 12, 31)
    with pytest.raises(ValueError):
        latest_completed_session(et("2029-01-02T17:00:00"))
    with pytest.raises(ValueError):
        latest_completed_session(datetime(2026, 12, 29, 17))
    with pytest.raises(RadarPriceError, match="future"):
        resolve_radar_session(date(2026, 12, 30), et("2026-12-29T17:00:00"))


def test_previous_day_cache_is_refreshed_after_next_close(env):
    cache("AAA", bars("2026-12-28", close=100), "2026-12-28T16:26:00")
    env["responses"]["AAA"] = bars("2026-12-29", close=105)

    got = fetch(["AAA"], "2026-12-29")
    assert got["AAA"].index[-1].date() == date(2026, 12, 29)
    assert got["AAA"]["Close"].iloc[-1] == 105
    assert env["calls"] == [(["AAA"], "2025-11-24", "2026-12-30")]

    again = fetch(["AAA"], "2026-12-29")
    assert len(env["calls"]) == 1
    pd.testing.assert_frame_equal(again["AAA"], got["AAA"], check_freq=False)


@pytest.mark.parametrize(
    "run_day,session",
    [
        ("2026-12-26", "2026-12-24"),
        ("2026-12-27", "2026-12-24"),
        ("2026-12-25", "2026-12-24"),
        ("2027-01-01", "2026-12-31"),
    ],
)
def test_weekend_and_holiday_reuse_last_completed_session(env, run_day, session):
    env["now"] = et(run_day + "T17:00:00")
    cache("AAA", bars(session), session + "T16:30:00")
    got = fetch(["AAA"], run_day)
    assert got["AAA"].index[-1].date() == date.fromisoformat(session)
    assert env["calls"] == []


def test_intraday_partial_bar_is_not_reused_after_close(env):
    # Legacy cache captured during the session.
    cache("AAA", bars("2026-12-29", close=100), "2026-12-29T12:00:00")
    env["responses"]["AAA"] = bars("2026-12-29", close=110)

    got = fetch(["AAA"], "2026-12-29")
    assert len(env["calls"]) == 1
    assert got["AAA"]["Close"].iloc[-1] == 110


def test_intraday_run_excludes_partial_current_bar(env):
    env["now"] = et("2026-12-29T12:00:00")
    cache("AAA", bars("2026-12-29", close=100), "2026-12-29T11:00:00")
    current = bars("2026-12-29", close=120)
    env["responses"]["BBB"] = current

    got = fetch(["AAA", "BBB"], "2026-12-29")
    assert set(got) == {"AAA", "BBB"}
    for df in got.values():
        assert df.index[-1].date() == date(2026, 12, 28)
    assert env["calls"][0][0] == ["BBB"]
    assert env["calls"][0][2] == "2026-12-29"

    # Once the session closes, both symbols need the final Dec 29 bar.
    env["now"] = et("2026-12-29T16:30:00")
    env["responses"] = {"AAA": current, "BBB": current}
    after = fetch(["AAA", "BBB"], "2026-12-29")
    assert env["calls"][-1][0] == ["AAA", "BBB"]
    assert all(df.index[-1].date() == date(2026, 12, 29) for df in after.values())


def test_cache_after_early_close_is_reusable(env):
    env["now"] = et("2026-12-24T13:30:00")
    cache("AAA", bars("2026-12-24"), "2026-12-24T13:10:00")
    cache("BBB", bars("2026-12-24"), "2026-12-24T12:50:00")
    env["responses"]["BBB"] = bars("2026-12-24", close=101)
    got = fetch(["AAA", "BBB"], "2026-12-24")
    assert env["calls"][0][0] == ["BBB"]
    assert got["BBB"]["Close"].iloc[-1] == 101


def test_fallback_cache_requires_exact_session_and_is_read_only(env, monkeypatch):
    root = env["tmp"] / "frozen"
    monkeypatch.setenv("CLEARFILLS_DATA_DIR", str(root))
    cache("AAA", bars("2026-12-28"), "2026-12-28T17:00:00")
    fallback = cache("AAA", bars("2026-12-29", close=102), "2026-12-29T16:20:00", root / "1d")
    before = fallback.read_bytes()

    got = fetch(["AAA"], "2026-12-29")
    assert got["AAA"]["Close"].iloc[-1] == 102
    assert env["calls"] == []
    assert fallback.read_bytes() == before


@pytest.mark.parametrize("bad_close", [float("nan"), float("inf"), 0.0, -1.0])
def test_invalid_target_close_is_not_returned(env, bad_close):
    df = bars("2026-12-29")
    df.loc[pd.Timestamp("2026-12-29"), "Close"] = bad_close
    env["responses"]["AAA"] = df
    assert fetch(["AAA"], "2026-12-29") == {}
    assert not (universe._price_cache_dir() / "AAA.parquet").exists()


def test_stale_download_does_not_return_or_overwrite_cache(env):
    p = cache("AAA", bars("2026-12-28"), "2026-12-28T16:30:00")
    before = p.read_bytes()
    env["responses"]["AAA"] = bars("2026-12-28", close=99)
    assert fetch(["AAA"], "2026-12-29") == {}
    assert p.read_bytes() == before


def test_historical_run_preserves_newer_completed_cache(env):
    p = cache("AAA", bars("2026-12-29"), "2026-12-29T16:20:00")
    before = p.read_bytes()
    # Force a refresh by requesting more history than the cached file contains.
    historical = bars("2026-12-28", days=450)
    env["responses"]["AAA"] = historical
    got = universe.fetch_prices_bulk(
        ["AAA"], start=date(2025, 9, 1), end=date(2026, 12, 28), completed_session=True
    )
    assert got["AAA"].index[-1].date() == date(2026, 12, 28)
    assert p.read_bytes() == before


STOCKS = [f"S{i}" for i in range(10)]


@pytest.fixture
def scan(env, monkeypatch):
    members = [UniverseMember(ticker=s, name=s, exchange="US") for s in STOCKS]
    monkeypatch.setattr(pipeline, "fetch_us_equity_universe", lambda: list(members))
    for name in ("fetch_takeover_8k_ciks", "fetch_8k_202_ciks", "fetch_insider_clusters_bulk"):
        monkeypatch.setattr(pipeline, name, lambda *a, **k: {})
    monkeypatch.setattr(pipeline, "load_dera_insider_table", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "load_dera_rev_accel_table", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "get_pit_insider_purchases", lambda *a, **k: {})
    monkeypatch.setattr(pipeline, "get_pit_rev_accel", lambda *a, **k: {})

    for name in ("fetch_efts_form4_open_market",):
        monkeypatch.setattr(pipeline, name, lambda *a, **k: {})
    for name in ("fetch_earnings_events", "fetch_analyst_actions", "fetch_catalysts"):
        monkeypatch.setattr(pipeline, name, lambda *a, **k: [])
    monkeypatch.setattr(pipeline, "fetch_insider_clusters_bulk", lambda *a, **k: {})

    unexpected = []

    def blocked_http(*a, **k):
        unexpected.append(a)
        raise RuntimeError("network disabled in radar tests")

    from clearfills.radar import cache as radar_cache
    monkeypatch.setattr(radar_cache.urllib.request, "urlopen", blocked_http)

    def forbidden(*a, **k):
        raise AssertionError("unexpected network or social call")

    monkeypatch.setattr(pipeline, "XaiSocialProvider", forbidden)
    out = env["tmp"] / "out"
    out.mkdir()
    env["out"] = out

    def run(**kwargs):
        return pipeline.run_daily_radar(
            kwargs.pop("as_of", env["now"].date()),
            output_dir=out,
            update_watchlist_hook=False,
            enrich_limit=0,
            **kwargs,
        )

    env["run"] = run
    yield env
    assert not unexpected, "radar test attempted an HTTP request"


def provide(env, day: str):
    for sym in [*STOCKS, *universe.BENCHMARK_ETFS]:
        env["responses"][sym] = bars(day)


def seed_previous_output(out: Path):
    previous = {"20261228.json": "previous json", "20261228.md": "previous markdown"}
    for name, text in previous.items():
        (out / name).write_text(text)
    return previous


def test_pipeline_refreshes_and_publishes_completed_session(scan, caplog):
    for sym in [*STOCKS, *universe.BENCHMARK_ETFS]:
        cache(sym, bars("2026-12-28"), "2026-12-28T16:26:00")
    provide(scan, "2026-12-29")
    scan["responses"]["S9"] = bars("2026-12-28")

    with caplog.at_level("WARNING"):
        report = scan["run"]()

    assert report.as_of == date(2026, 12, 29)
    assert report.liquid_count == 9
    payload = json.loads((scan["out"] / "20261229.json").read_text())
    assert payload["metadata"]["price_session"] == "2026-12-29"
    assert payload["metadata"]["missing_price_symbols"] == ["S9"]
    assert "excluded 1 stock" in caplog.text


def test_pipeline_on_new_years_day_uses_previous_session(scan):
    scan["now"] = et("2027-01-01T16:30:00")
    provide(scan, "2026-12-31")
    report = scan["run"]()
    assert report.as_of == date(2026, 12, 31)
    assert report.metadata["requested_date"] == "2027-01-01"
    assert (scan["out"] / "20261231.json").exists()
    assert not (scan["out"] / "20270101.json").exists()


@pytest.mark.parametrize("failure", ["all", "benchmark", "many_stocks", "preloaded"])
def test_pipeline_failure_preserves_existing_output(scan, failure):
    previous = seed_previous_output(scan["out"])
    provide(scan, "2026-12-29")
    kwargs = {}
    if failure == "all":
        for sym in scan["responses"]:
            scan["responses"][sym] = bars("2026-12-28")
    elif failure == "benchmark":
        del scan["responses"]["SPY"]
    elif failure == "many_stocks":
        del scan["responses"]["S0"]
        del scan["responses"]["S1"]
    else:
        kwargs["preloaded_prices"] = {
            sym: bars("2026-12-28") for sym in [*STOCKS, *universe.BENCHMARK_ETFS]
        }

    with pytest.raises(RadarPriceError, match="2026-12-29.*No radar was published"):
        scan["run"](**kwargs)
    assert {p.name: p.read_text() for p in scan["out"].iterdir()} == previous


def test_preloaded_intraday_data_is_truncated(scan):
    scan["now"] = et("2026-12-29T11:00:00")
    data = {sym: bars("2026-12-29") for sym in [*STOCKS, *universe.BENCHMARK_ETFS]}
    seen = []
    original = pipeline.filter_liquid_universe

    def capture(members, prices, as_of, **kwargs):
        seen.extend(df.index[-1].date() for df in prices.values())
        return original(members, prices, as_of, **kwargs)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(pipeline, "filter_liquid_universe", capture)
        report = scan["run"](preloaded_prices=data)

    assert report.as_of == date(2026, 12, 28)
    assert seen and set(seen) == {date(2026, 12, 28)}
    assert scan["calls"] == []


def test_cli_defaults_to_completed_session_and_exits_nonzero_on_missing_prices(scan):
    scan["now"] = et("2027-01-01T17:00:00")
    provide(scan, "2026-12-31")
    args = ["run", "--output-dir", str(scan["out"]), "--no-watchlist-hook", "--enrich-limit", "0"]
    result = CliRunner().invoke(radar_cli.cli, args)
    assert result.exit_code == 0, result.output
    assert "Radar v2 2026-12-31" in result.output

    scan["now"] = et("2027-01-04T17:00:00")
    before = {p.name: p.read_bytes() for p in scan["out"].iterdir()}
    result = CliRunner().invoke(radar_cli.cli, args + ["--date", "2027-01-04"])
    assert result.exit_code != 0
    assert "No radar was published" in result.output
    assert {p.name: p.read_bytes() for p in scan["out"].iterdir()} == before


def test_cli_preserves_requested_holiday_date(scan):
    scan["now"] = et("2027-01-01T17:00:00")
    provide(scan, "2026-12-31")
    result = CliRunner().invoke(
        radar_cli.cli,
        ["run", "--date", "2027-01-01", "--output-dir", str(scan["out"]), "--no-watchlist-hook", "--enrich-limit", "0"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads((scan["out"] / "20261231.json").read_text())
    assert payload["metadata"]["requested_date"] == "2027-01-01"
