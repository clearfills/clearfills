"""Paper Momentum Sleeve (v1) — strictly simulated paper ledger scored monthly against SPY.

Predeclared specification:
  predeclared paper momentum sleeve spec

Hard guardrails:
  - Strictly paper-only simulated accounting ($100,000 starting capital).
  - Never connects to any broker, never places live or paper broker orders.
  - Excludes M&A/takeover targets and binary biotech event-risk names.
  - Equal-weighted top K=12 with hard 10% single-name cap; 5 bp/side costs; lag=1 accounting.
  - Idempotent on repeated rebalance/mark calls for the same date.
"""
from __future__ import annotations

import argparse
import sys
import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any


SLEEVE_ID = "paper_momentum_sleeve_v1"
SPEC_COMMIT = "b079f98"
DEFAULT_INITIAL_CAPITAL = 100_000.0
DEFAULT_TOP_K = 12
DEFAULT_MAX_SINGLE_WEIGHT = 0.10
DEFAULT_COST_BPS_SIDE = 5.0
DEFAULT_MIN_PRICE = 3.0
DEFAULT_MIN_ADV20_USD = 5_000_000.0
BENCHMARK_TICKER = "SPY"

DEFAULT_RADAR_JSON = Path.cwd() / "watchlists" / "radar_latest.json"
DEFAULT_STATE_DIR = Path.cwd() / "sleeves" / "momentum"
DEFAULT_PRICE_CACHE_DIR = Path("/tmp/radar-cache/prices_1d")

# Weights over research TRACK signals as frozen in predeclared momentum sleeve spec
SIGNAL_WEIGHTS: dict[str, float] = {
    "trend_rs": 0.40,
    "rev_accel": 0.35,
    "combo_accel_vcp": 0.25,
}


@dataclass(frozen=True)
class SleeveConfig:
    sleeve_id: str = SLEEVE_ID
    initial_capital: float = DEFAULT_INITIAL_CAPITAL
    top_k: int = DEFAULT_TOP_K
    max_single_weight: float = DEFAULT_MAX_SINGLE_WEIGHT
    cost_bps_side: float = DEFAULT_COST_BPS_SIDE
    min_price: float = DEFAULT_MIN_PRICE
    min_adv20_usd: float = DEFAULT_MIN_ADV20_USD
    benchmark: str = BENCHMARK_TICKER


def _parse_date(d: str | date) -> date:
    if isinstance(d, date):
        return d
    return date.fromisoformat(str(d).strip())


def _is_takeover_candidate(c: dict[str, Any]) -> bool:
    if bool(c.get("is_takeover")):
        return True
    sigs = c.get("signals") or {}
    ma = sigs.get("takeover_ma") or {}
    if float(ma.get("score") or 0.0) > 0.0:
        return True
    flags = ma.get("flags") or {}
    return bool(flags.get("is_takeover"))


def _is_binary_event_risk(c: dict[str, Any]) -> bool:
    if bool(c.get("binary_event_risk")):
        return True
    sigs = c.get("signals") or {}
    cat = sigs.get("catalyst_calendar") or {}
    flags = cat.get("flags") or {}
    return bool(flags.get("binary_event_risk"))


def compute_sleeve_score(candidate: dict[str, Any]) -> float:
    """Compute predeclared sleeve score from research TRACK signals."""
    sigs = candidate.get("signals") or {}
    present = [k for k in SIGNAL_WEIGHTS if k in sigs and sigs[k] is not None]
    if not present:
        return float(candidate.get("composite_score") or 0.0)
    total_w = sum(SIGNAL_WEIGHTS[k] for k in present)
    if total_w <= 0:
        return float(candidate.get("composite_score") or 0.0)
    score = sum(
        SIGNAL_WEIGHTS[k] * float((sigs[k] or {}).get("score") or 0.0)
        for k in present
    ) / total_w
    return round(float(score), 6)


def select_targets(
    radar_payload: dict[str, Any],
    cfg: SleeveConfig = SleeveConfig(),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Filter radar candidates and select equal-weighted top-K targets capped at max_single_weight.

    Returns (selected_targets, excluded_records).
    """
    candidates = list(radar_payload.get("candidates") or [])
    eligible: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []

    for c in candidates:
        ticker = str(c.get("ticker") or "").strip().upper()
        if not ticker:
            continue
        price = float(c.get("price") or 0.0)
        adv20 = float(c.get("adv20_usd") or 0.0)

        reason: str | None = None
        if _is_takeover_candidate(c):
            reason = "takeover_ma_excluded"
        elif _is_binary_event_risk(c):
            reason = "binary_event_risk_excluded"
        elif price < cfg.min_price:
            reason = f"price_below_floor (<${cfg.min_price:.2f})"
        elif adv20 < cfg.min_adv20_usd:
            reason = f"adv20_below_floor (<${cfg.min_adv20_usd / 1e6:.1f}M)"

        if reason is not None:
            excluded.append({
                "ticker": ticker,
                "name": str(c.get("name") or ""),
                "price": round(price, 4),
                "reason": reason,
            })
            continue

        sigs = c.get("signals") or {}
        sleeve_score = compute_sleeve_score(c)
        eligible.append({
            "ticker": ticker,
            "name": str(c.get("name") or ""),
            "exchange": str(c.get("exchange") or ""),
            "sector": c.get("sector"),
            "category": str(c.get("category") or ""),
            "radar_rank": int(c.get("rank") or 0),
            "radar_composite_score": round(float(c.get("composite_score") or 0.0), 4),
            "sleeve_score": round(sleeve_score, 4),
            "trend_rs_score": round(float((sigs.get("trend_rs") or {}).get("score") or 0.0), 4),
            "rev_accel_score": round(float((sigs.get("rev_accel") or {}).get("score") or 0.0), 4),
            "combo_accel_vcp_score": round(float((sigs.get("combo_accel_vcp") or {}).get("score") or 0.0), 4),
            "price": round(price, 4),
            "adv20_usd": round(adv20, 2),
            "evidence_summary": str(c.get("evidence_summary") or ""),
            "sources": list(c.get("sources") or []),
        })

    # Deterministic sort: sleeve_score desc, radar_composite_score desc, adv20 desc, ticker asc
    eligible.sort(
        key=lambda x: (-x["sleeve_score"], -x["radar_composite_score"], -x["adv20_usd"], x["ticker"])
    )
    selected = eligible[: cfg.top_k]

    n_sel = len(selected)
    weight = min(1.0 / n_sel, cfg.max_single_weight) if n_sel > 0 else 0.0
    for idx, item in enumerate(selected, start=1):
        item["sleeve_rank"] = idx
        item["target_weight"] = round(weight, 6)

    return selected, excluded


def _read_parquet_close_on_or_before(
    parquet_path: Path,
    as_of: date,
) -> tuple[float, str] | None:
    if not parquet_path.exists():
        return None
    try:
        import pandas as pd

        df = pd.read_parquet(parquet_path)
    except Exception:
        # Missing pandas/pyarrow or unreadable cache file: fall through to other price sources.
        return None
    if df.empty:
        return None
    idx = pd.to_datetime(df.index)
    if getattr(idx, "tz", None) is not None:
        idx = idx.tz_localize(None)
    df = df.copy()
    df.index = idx
    col = "Close" if "Close" in df.columns else ("AdjClose" if "AdjClose" in df.columns else "Adj Close")
    if col not in df.columns:
        return None
    sub = df.loc[df.index <= pd.Timestamp(as_of), col].dropna()
    if sub.empty:
        return None
    return float(sub.iloc[-1]), pd.Timestamp(sub.index[-1]).strftime("%Y-%m-%d")


def _fetch_yfinance_close_on_or_before(ticker: str, as_of: date) -> tuple[float, str] | None:
    try:
        import pandas as pd
        import yfinance as yf
    except Exception:
        return None
    end_dt = pd.Timestamp(as_of) + pd.Timedelta(days=1)
    start_dt = pd.Timestamp(as_of) - pd.Timedelta(days=14)
    try:
        hist = yf.download(
            ticker,
            start=start_dt.strftime("%Y-%m-%d"),
            end=end_dt.strftime("%Y-%m-%d"),
            progress=False,
            auto_adjust=False,
        )
    except Exception:
        return None
    if hist is None or hist.empty:
        return None
    close_col = hist["Close"]
    if isinstance(close_col, pd.DataFrame):
        close_col = close_col.iloc[:, 0]
    close_col = close_col.dropna()
    if close_col.empty:
        return None
    return float(close_col.iloc[-1]), pd.Timestamp(close_col.index[-1]).strftime("%Y-%m-%d")


class StalePriceError(ValueError):
    """Raised by mark_sleeve(strict_prices=True) when resolved prices predate the requested close."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        super().__init__(
            "Stale prices for "
            + ", ".join(f"{s['ticker']} ({s['price_date']})" for s in report["stale_details"])
            + f"; expected close of {report['expected_price_date']}"
        )


def expected_close_date(as_of: date) -> date:
    """Latest weekday on or before as_of (weekend requests expect the prior Friday close).

    Exchange holidays are not modelled; a mark on a market holiday is reported as stale,
    which is the conservative direction (it flags rather than hides old prices).
    """
    d = as_of
    while d.weekday() >= 5:
        d -= timedelta(days=1)
    return d


def price_staleness(
    as_of: date,
    prices: dict[str, tuple[str, str]],
) -> dict[str, Any]:
    """Summarise whether resolved prices are older than the close expected for as_of.

    prices maps ticker -> (price_date, price_source). Returns a JSON-safe report with
    stale_prices (bool), stale_tickers, per-ticker price_as_of and max_lag_days.
    """
    expected = expected_close_date(as_of)
    stale: list[dict[str, Any]] = []
    price_as_of: dict[str, str] = {}
    max_lag = 0
    for sym in sorted(prices):
        px_date, src = prices[sym]
        price_as_of[sym] = px_date
        try:
            pd_ = date.fromisoformat(str(px_date))
        except ValueError:
            continue
        lag = (expected - pd_).days
        if lag > 0:
            max_lag = max(max_lag, lag)
            stale.append({"ticker": sym, "price_date": px_date, "price_source": src, "lag_days": lag})
    return {
        "requested_date": as_of.isoformat(),
        "expected_price_date": expected.isoformat(),
        "stale_prices": bool(stale),
        "stale_tickers": [s["ticker"] for s in stale],
        "stale_details": stale,
        "price_as_of": price_as_of,
        "max_lag_days": max_lag,
    }


def resolve_price(
    ticker: str,
    as_of: date,
    *,
    price_overrides: dict[str, float] | None = None,
    radar_prices: dict[str, float] | None = None,
    price_cache_dir: Path = DEFAULT_PRICE_CACHE_DIR,
    offline: bool = False,
) -> tuple[float, str, str]:
    """Resolve closing price on or before as_of. Returns (price, price_date, source)."""
    sym = ticker.upper()
    if price_overrides and sym in price_overrides:
        return float(price_overrides[sym]), as_of.isoformat(), "override"

    cached = _read_parquet_close_on_or_before(price_cache_dir / f"{sym}.parquet", as_of)
    if cached is not None:
        return cached[0], cached[1], "radar_cache"

    if radar_prices and sym in radar_prices and float(radar_prices[sym]) > 0:
        return float(radar_prices[sym]), as_of.isoformat(), "radar_snapshot"

    if not offline:
        yf_res = _fetch_yfinance_close_on_or_before(sym, as_of)
        if yf_res is not None:
            return yf_res[0], yf_res[1], "yfinance"

    raise ValueError(f"Could not resolve closing price for {sym} on or before {as_of.isoformat()}")


def _load_ledger(ledger_path: Path) -> dict[str, Any] | None:
    if not ledger_path.exists():
        return None
    return json.loads(ledger_path.read_text(encoding="utf-8"))


def _compute_monthly_scorecard_rows(history: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate daily/mark snapshots into calendar-month performance rows vs SPY."""
    if not history:
        return []
    ordered = sorted(history, key=lambda x: x["date"])
    by_month: dict[str, list[dict[str, Any]]] = {}
    for row in ordered:
        ym = row["date"][:7]
        by_month.setdefault(ym, []).append(row)

    months = sorted(by_month)
    out: list[dict[str, Any]] = []
    prev_nav: float | None = None
    prev_spy: float | None = None
    start_nav = float(ordered[0]["nav"])
    start_spy = float(ordered[0]["spy_price"])

    for ym in months:
        rows = by_month[ym]
        end_row = rows[-1]
        nav = float(end_row["nav"])
        spy = float(end_row["spy_price"])
        if prev_nav is None:
            m_ret = (nav / float(rows[0]["nav"]) - 1.0) if float(rows[0]["nav"]) > 0 else 0.0
            m_spy = (spy / float(rows[0]["spy_price"]) - 1.0) if float(rows[0]["spy_price"]) > 0 else 0.0
        else:
            m_ret = (nav / prev_nav - 1.0) if prev_nav > 0 else 0.0
            m_spy = (spy / prev_spy - 1.0) if prev_spy and prev_spy > 0 else 0.0

        cum_ret = (nav / start_nav - 1.0) if start_nav > 0 else 0.0
        cum_spy = (spy / start_spy - 1.0) if start_spy > 0 else 0.0
        out.append({
            "month": ym,
            "as_of": end_row["date"],
            "nav": round(nav, 2),
            "spy_price": round(spy, 4),
            "monthly_return": round(m_ret, 6),
            "spy_monthly_return": round(m_spy, 6),
            "monthly_spread_vs_spy": round(m_ret - m_spy, 6),
            "cum_return": round(cum_ret, 6),
            "spy_cum_return": round(cum_spy, 6),
            "cum_spread_vs_spy": round(cum_ret - cum_spy, 6),
        })
        prev_nav = nav
        prev_spy = spy
    return out


def _compute_max_drawdown(values: list[float]) -> float:
    if not values:
        return 0.0
    peak = values[0]
    mdd = 0.0
    for v in values:
        if v > peak:
            peak = v
        if peak > 0:
            dd = v / peak - 1.0
            if dd < mdd:
                mdd = dd
    return round(float(mdd), 6)


def _compute_summary(ledger: dict[str, Any]) -> dict[str, Any]:
    history = sorted(ledger.get("history") or [], key=lambda x: x["date"])
    initial_cap = float(ledger["initial_capital"])
    if not history:
        return {
            "as_of": None,
            "nav": initial_cap,
            "cash": initial_cap,
            "invested_value": 0.0,
            "cum_return_from_initial": 0.0,
            "spy_cum_return": 0.0,
            "cum_spread_vs_spy": 0.0,
            "max_drawdown": 0.0,
            "spy_max_drawdown": 0.0,
            "total_costs_paid": 0.0,
            "rebalance_count": 0,
            "avg_monthly_turnover": 0.0,
            "completed_months": 0,
            "gate_target_months": 6,
        }

    latest = history[-1]
    navs = [float(h["nav"]) for h in history]
    spys = [float(h["spy_price"]) for h in history]
    start_spy = spys[0]
    cum_ret = navs[-1] / initial_cap - 1.0 if initial_cap > 0 else 0.0
    spy_cum = spys[-1] / start_spy - 1.0 if start_spy > 0 else 0.0

    rebals = list(ledger.get("rebalances") or [])
    ongoing_to = [float(r["one_way_turnover"]) for r in rebals[1:]] if len(rebals) > 1 else [float(r["one_way_turnover"]) for r in rebals]
    avg_to = sum(ongoing_to) / len(ongoing_to) if ongoing_to else 0.0

    monthly_rows = _compute_monthly_scorecard_rows(history)
    inception_ym = history[0]["date"][:7]
    completed_months = sum(1 for r in monthly_rows if r["month"] > inception_ym)

    return {
        "as_of": latest["date"],
        "nav": round(float(latest["nav"]), 2),
        "cash": round(float(latest["cash"]), 2),
        "invested_value": round(float(latest["invested_value"]), 2),
        "cum_return_from_initial": round(cum_ret, 6),
        "spy_cum_return": round(spy_cum, 6),
        "cum_spread_vs_spy": round(cum_ret - spy_cum, 6),
        "max_drawdown": _compute_max_drawdown(navs),
        "spy_max_drawdown": _compute_max_drawdown(spys),
        "total_costs_paid": round(float(ledger.get("total_costs_paid") or 0.0), 2),
        "rebalance_count": len(rebals),
        "avg_monthly_turnover": round(avg_to, 4),
        "completed_months": completed_months,
        "gate_target_months": 6,
    }


def render_portfolio_markdown(portfolio: dict[str, Any]) -> str:
    lines = [
        f"# Paper Momentum Sleeve — Target Portfolio ({portfolio['as_of']})",
        "",
        f"- **Sleeve ID:** `{portfolio['sleeve_id']}` | **Spec commit:** `{portfolio['spec_commit']}`",
        "- **Mode:** Strictly simulated paper-only (`live_eligible: false`, `broker_orders_placed: 0`)",
        f"- **Signal date:** {portfolio['signal_date']} | **Execution accounting:** {portfolio['exec_date']} (`lag=1` model; Day-0 initialized at latest close)",
        f"- **Radar source as_of:** {portfolio.get('radar_as_of')}",
        f"- **Portfolio NAV (post-cost):** ${portfolio['nav']:,.2f} | **Invested:** ${portfolio['invested_value']:,.2f} | **Cash:** ${portfolio['cash']:,.2f}",
        f"- **Benchmark ({portfolio['benchmark']}):** ${portfolio['spy_price']:.2f} (as of {portfolio['spy_price_date']})",
        f"- **Rebalance turnover (one-way):** {portfolio['one_way_turnover']:.1%} | **Transaction cost (5 bp/side):** ${portfolio['rebalance_cost_usd']:.2f}",
        "",
        f"## Holdings ({len(portfolio['holdings'])} Names, Equal-Weighted, 10% Cap)",
        "",
        "| Rank | Ticker | Name | Score | Weight | Price | Shares | Market Value | ADV20 ($M) |",
        "|---:|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for h in portfolio["holdings"]:
        adv_m = float(h.get("adv20_usd") or 0.0) / 1e6
        name = str(h.get("name") or "").replace("|", "/")[:38]
        lines.append(
            f"| {h['sleeve_rank']} | **{h['ticker']}** | {name} | {h['sleeve_score']:.3f} | "
            f"{h['weight']:.2%} | ${h['price']:.2f} | {h['shares']:.4f} | ${h['market_value']:,.2f} | {adv_m:.1f} |"
        )

    excluded = portfolio.get("excluded") or []
    if excluded:
        lines.extend(["", "## Excluded Radar Candidates", ""])
        for ex in excluded:
            lines.append(f"- **{ex['ticker']}** (${ex['price']:.2f}): `{ex['reason']}`")

    lines.append("")
    return "\n".join(lines)


def render_scorecard_markdown(ledger: dict[str, Any]) -> str:
    s = _compute_summary(ledger)
    monthly = _compute_monthly_scorecard_rows(ledger.get("history") or [])
    lines = [
        f"# Paper Momentum Sleeve — Monthly Scorecard vs {ledger['benchmark']}",
        "",
        f"- **Sleeve ID:** `{ledger['sleeve_id']}` | **Spec:** `desk/research/sleeves/predeclared momentum sleeve spec` (`{ledger['spec_commit']}`)",
        "- **Mode:** Strictly simulated paper-only (`live_eligible: false`, `broker_orders_placed: 0`)",
        f"- **Inception:** {ledger['inception_date']} | **Latest mark:** {s['as_of']}",
        f"- **Initial capital:** ${ledger['initial_capital']:,.2f} | **Current NAV:** ${s['nav']:,.2f} (Cash: ${s['cash']:,.2f})",
        f"- **Cumulative return (net of 5 bp/side):** {s['cum_return_from_initial']:+.2%} | **{ledger['benchmark']} cumulative:** {s['spy_cum_return']:+.2%} | **Spread:** {s['cum_spread_vs_spy']:+.2%}",
        f"- **Max drawdown:** {s['max_drawdown']:.2%} ({ledger['benchmark']}: {s['spy_max_drawdown']:.2%}) | **Total costs paid:** ${s['total_costs_paid']:,.2f}",
        f"- **Rebalances:** {s['rebalance_count']} | **Avg monthly one-way turnover:** {s['avg_monthly_turnover']:.1%}",
        f"- **6-Month Paper Gate Progress:** {s['completed_months']} / {s['gate_target_months']} completed calendar months (must beat SPY net of costs + explicit owner approval before any live money).",
        "",
        "## Monthly Performance vs SPY",
        "",
        "| Month | As Of | Sleeve NAV | Sleeve Mo% | SPY Mo% | Mo Spread | Sleeve Cum% | SPY Cum% | Cum Spread |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in monthly:
        lines.append(
            f"| {m['month']} | {m['as_of']} | ${m['nav']:,.2f} | {m['monthly_return']:+.2%} | "
            f"{m['spy_monthly_return']:+.2%} | {m['monthly_spread_vs_spy']:+.2%} | "
            f"{m['cum_return']:+.2%} | {m['spy_cum_return']:+.2%} | {m['cum_spread_vs_spy']:+.2%} |"
        )

    lines.extend([
        "",
        "## Current Paper Positions",
        "",
        "| Ticker | Shares | Entry Price | Last Price | Market Value | Weight | Unrealized P&L |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    nav = float(s["nav"]) if s["nav"] > 0 else 1.0
    for pos in sorted(ledger.get("positions") or [], key=lambda x: (-float(x["market_value"]), x["ticker"])):
        mv = float(pos["market_value"])
        pnl = (float(pos["last_price"]) - float(pos["avg_entry_price"])) * float(pos["shares"])
        lines.append(
            f"| **{pos['ticker']}** | {pos['shares']:.4f} | ${pos['avg_entry_price']:.2f} | "
            f"${pos['last_price']:.2f} | ${mv:,.2f} | {mv / nav:.2%} | ${pnl:+,.2f} |"
        )
    lines.append("")
    return "\n".join(lines)


def _write_state_files(
    state_dir: Path,
    ledger: dict[str, Any],
    portfolio: dict[str, Any] | None = None,
) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "ledger.json").write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    (state_dir / "scorecard.md").write_text(render_scorecard_markdown(ledger), encoding="utf-8")
    if portfolio is not None:
        (state_dir / "portfolio_latest.json").write_text(json.dumps(portfolio, indent=2) + "\n", encoding="utf-8")
        (state_dir / "portfolio_latest.md").write_text(render_portfolio_markdown(portfolio), encoding="utf-8")


def rebalance_sleeve(
    as_of: str | date,
    *,
    radar_json_path: Path | None = None,
    state_dir: Path | None = None,
    workspace: Any | None = None,
    sleeve_name: str = "momentum",
    price_cache_dir: Path = DEFAULT_PRICE_CACHE_DIR,
    cfg: SleeveConfig = SleeveConfig(),
    price_overrides: dict[str, float] | None = None,
    offline: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Run an idempotent simulated monthly rebalance of the Paper Momentum Sleeve."""
    dt = _parse_date(as_of)
    dt_str = dt.isoformat()
    if workspace is not None:
        if state_dir is None:
            state_dir = workspace.sleeve_dir(sleeve_name)
        if radar_json_path is None:
            radar_json_path = workspace.radar_latest_json_path
    state_dir = state_dir or DEFAULT_STATE_DIR
    radar_json_path = radar_json_path or DEFAULT_RADAR_JSON
    ledger_path = state_dir / "ledger.json"
    ledger = _load_ledger(ledger_path)

    if ledger is not None and not force:
        existing_dates = {r["exec_date"] for r in ledger.get("rebalances") or []}
        if dt_str in existing_dates:
            port_path = state_dir / "portfolio_latest.json"
            portfolio = json.loads(port_path.read_text(encoding="utf-8")) if port_path.exists() else {}
            return {
                "status": "already_rebalanced",
                "as_of": dt_str,
                "ledger": ledger,
                "portfolio": portfolio,
            }

    if not radar_json_path.exists():
        raise FileNotFoundError(f"Radar watchlist JSON not found: {radar_json_path}")
    radar_payload = json.loads(radar_json_path.read_text(encoding="utf-8"))

    targets, excluded = select_targets(radar_payload, cfg=cfg)
    radar_prices = {
        str(c["ticker"]).upper(): float(c["price"])
        for c in (radar_payload.get("candidates") or [])
        if c.get("ticker") and c.get("price")
    }

    spy_px, spy_px_date, spy_src = resolve_price(
        cfg.benchmark,
        dt,
        price_overrides=price_overrides,
        radar_prices=radar_prices,
        price_cache_dir=price_cache_dir,
        offline=offline,
    )

    cost_rate = cfg.cost_bps_side / 10_000.0
    is_inception = ledger is None

    if is_inception:
        pre_nav = float(cfg.initial_capital)
        old_values: dict[str, float] = {}
        ledger = {
            "schema_version": "1.0",
            "sleeve_id": cfg.sleeve_id,
            "spec_commit": SPEC_COMMIT,
            "mode": "paper_only_simulated",
            "live_eligible": False,
            "broker_orders_placed": 0,
            "inception_date": dt_str,
            "initial_capital": round(float(cfg.initial_capital), 2),
            "benchmark": cfg.benchmark,
            "cost_bps_side": cfg.cost_bps_side,
            "top_k": cfg.top_k,
            "max_single_weight": cfg.max_single_weight,
            "cash": round(float(cfg.initial_capital), 2),
            "total_costs_paid": 0.0,
            "positions": [],
            "rebalances": [],
            "history": [],
        }
    else:
        old_values = {}
        invested_pre = 0.0
        for pos in ledger.get("positions") or []:
            sym = pos["ticker"]
            px, _, _ = resolve_price(
                sym,
                dt,
                price_overrides=price_overrides,
                radar_prices=radar_prices,
                price_cache_dir=price_cache_dir,
                offline=offline,
            )
            mv = float(pos["shares"]) * px
            old_values[sym] = mv
            invested_pre += mv
        pre_nav = float(ledger["cash"]) + invested_pre

    target_prices: dict[str, tuple[float, str, str]] = {}
    for t in targets:
        sym = t["ticker"]
        target_prices[sym] = resolve_price(
            sym,
            dt,
            price_overrides=price_overrides,
            radar_prices=radar_prices,
            price_cache_dir=price_cache_dir,
            offline=offline,
        )

    target_values_pre = {t["ticker"]: pre_nav * float(t["target_weight"]) for t in targets}
    all_syms = set(old_values) | set(target_values_pre)
    traded_notional = sum(abs(target_values_pre.get(s, 0.0) - old_values.get(s, 0.0)) for s in all_syms)
    one_way_turnover = (0.5 * traded_notional / pre_nav) if pre_nav > 0 else 0.0
    cost_usd = traded_notional * cost_rate
    post_nav = max(0.0, pre_nav - cost_usd)

    new_positions: list[dict[str, Any]] = []
    portfolio_holdings: list[dict[str, Any]] = []
    total_invested = 0.0
    for t in targets:
        sym = t["ticker"]
        px, px_date, px_src = target_prices[sym]
        w = float(t["target_weight"])
        alloc = post_nav * w
        shares = round(alloc / px, 4) if px > 0 else 0.0
        mv = round(shares * px, 2)
        total_invested += mv
        new_positions.append({
            "ticker": sym,
            "name": t["name"],
            "shares": shares,
            "avg_entry_price": round(px, 4),
            "last_price": round(px, 4),
            "price_date": px_date,
            "price_source": px_src,
            "market_value": mv,
            "target_weight": round(w, 6),
        })
        portfolio_holdings.append({
            **t,
            "price": round(px, 4),
            "price_date": px_date,
            "price_source": px_src,
            "shares": shares,
            "market_value": mv,
            "weight": round(mv / post_nav, 6) if post_nav > 0 else 0.0,
        })

    cash = round(post_nav - total_invested, 2)
    nav_exact = round(total_invested + cash, 2)

    ledger["cash"] = cash
    ledger["total_costs_paid"] = round(float(ledger.get("total_costs_paid") or 0.0) + cost_usd, 2)
    ledger["positions"] = new_positions
    ledger["updated_at"] = datetime.now(timezone.utc).isoformat()

    rebal_record = {
        "signal_date": str(radar_payload.get("as_of") or dt_str),
        "exec_date": dt_str,
        "pre_nav": round(pre_nav, 2),
        "post_nav": nav_exact,
        "traded_notional": round(traded_notional, 2),
        "one_way_turnover": round(one_way_turnover, 6),
        "cost_usd": round(cost_usd, 2),
        "spy_price": round(spy_px, 4),
        "spy_price_date": spy_px_date,
        "holdings": [p["ticker"] for p in new_positions],
    }
    ledger["rebalances"] = [r for r in ledger["rebalances"] if r["exec_date"] != dt_str] + [rebal_record]

    hist_entry = {
        "date": dt_str,
        "event": "inception_rebalance" if is_inception else "monthly_rebalance",
        "nav": nav_exact,
        "cash": cash,
        "invested_value": round(total_invested, 2),
        "spy_price": round(spy_px, 4),
        "spy_price_date": spy_px_date,
        "n_positions": len(new_positions),
    }
    ledger["history"] = sorted(
        [h for h in ledger["history"] if h["date"] != dt_str] + [hist_entry],
        key=lambda x: x["date"],
    )
    ledger["summary"] = _compute_summary(ledger)

    portfolio = {
        "schema_version": "1.0",
        "sleeve_id": cfg.sleeve_id,
        "spec_commit": SPEC_COMMIT,
        "mode": "paper_only_simulated",
        "live_eligible": False,
        "broker_orders_placed": 0,
        "as_of": dt_str,
        "signal_date": str(radar_payload.get("as_of") or dt_str),
        "exec_date": dt_str,
        "radar_as_of": radar_payload.get("as_of"),
        "benchmark": cfg.benchmark,
        "spy_price": round(spy_px, 4),
        "spy_price_date": spy_px_date,
        "spy_price_source": spy_src,
        "nav": nav_exact,
        "invested_value": round(total_invested, 2),
        "cash": cash,
        "one_way_turnover": round(one_way_turnover, 6),
        "rebalance_cost_usd": round(cost_usd, 2),
        "holdings": portfolio_holdings,
        "excluded": excluded,
    }

    _write_state_files(state_dir, ledger, portfolio)
    return {
        "status": "initialized" if is_inception else "rebalanced",
        "as_of": dt_str,
        "ledger": ledger,
        "portfolio": portfolio,
    }


def mark_sleeve(
    as_of: str | date,
    *,
    state_dir: Path | None = None,
    workspace: Any | None = None,
    sleeve_name: str = "momentum",
    price_cache_dir: Path = DEFAULT_PRICE_CACHE_DIR,
    cfg: SleeveConfig = SleeveConfig(),
    price_overrides: dict[str, float] | None = None,
    offline: bool = False,
    strict_prices: bool = False,
) -> dict[str, Any]:
    """Mark-to-market existing simulated paper holdings and update the monthly SPY scorecard (idempotent).

    If any holding or the benchmark resolves to a close older than the close expected for
    as_of, the result carries stale_prices: true with the affected tickers, and the
    staleness report is stored on the ledger (last_mark_prices) and history entry.
    With strict_prices=True a stale mark raises StalePriceError before anything is written.
    """
    dt = _parse_date(as_of)
    dt_str = dt.isoformat()
    if workspace is not None and state_dir is None:
        state_dir = workspace.sleeve_dir(sleeve_name)
    state_dir = state_dir or DEFAULT_STATE_DIR
    ledger_path = state_dir / "ledger.json"
    ledger = _load_ledger(ledger_path)
    if ledger is None:
        raise FileNotFoundError(
            f"Paper sleeve ledger not initialized at {ledger_path}. Run 'rebalance --date {dt_str}' first."
        )

    spy_px, spy_px_date, spy_px_src = resolve_price(
        cfg.benchmark,
        dt,
        price_overrides=price_overrides,
        price_cache_dir=price_cache_dir,
        offline=offline,
    )
    resolved_prices: dict[str, tuple[str, str]] = {cfg.benchmark.upper(): (spy_px_date, spy_px_src)}

    updated_positions: list[dict[str, Any]] = []
    invested = 0.0
    for pos in ledger.get("positions") or []:
        sym = pos["ticker"]
        px, px_date, px_src = resolve_price(
            sym,
            dt,
            price_overrides=price_overrides,
            price_cache_dir=price_cache_dir,
            offline=offline,
        )
        resolved_prices[str(sym).upper()] = (px_date, px_src)
        mv = round(float(pos["shares"]) * px, 2)
        invested += mv
        updated_positions.append({
            **pos,
            "last_price": round(px, 4),
            "price_date": px_date,
            "price_source": px_src,
            "market_value": mv,
        })

    staleness = price_staleness(dt, resolved_prices)
    if strict_prices and staleness["stale_prices"]:
        raise StalePriceError(staleness)

    cash = round(float(ledger["cash"]), 2)
    nav = round(invested + cash, 2)
    ledger["positions"] = updated_positions
    ledger["updated_at"] = datetime.now(timezone.utc).isoformat()
    ledger["last_mark_prices"] = staleness

    existing_same_day = [h for h in ledger["history"] if h["date"] == dt_str]
    event_name = existing_same_day[0]["event"] if existing_same_day else "mark"
    hist_entry = {
        "date": dt_str,
        "event": event_name,
        "nav": nav,
        "cash": cash,
        "invested_value": round(invested, 2),
        "spy_price": round(spy_px, 4),
        "spy_price_date": spy_px_date,
        "n_positions": len(updated_positions),
        "stale_prices": staleness["stale_prices"],
        "stale_tickers": staleness["stale_tickers"],
        "expected_price_date": staleness["expected_price_date"],
    }
    ledger["history"] = sorted(
        [h for h in ledger["history"] if h["date"] != dt_str] + [hist_entry],
        key=lambda x: x["date"],
    )
    ledger["summary"] = _compute_summary(ledger)

    _write_state_files(state_dir, ledger, portfolio=None)
    return {
        "status": "marked",
        "as_of": dt_str,
        "stale_prices": staleness["stale_prices"],
        "price_report": staleness,
        "ledger": ledger,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="clearfills sleeve momentum",
        description="Paper Momentum Sleeve v1 — strictly simulated paper ledger scored monthly against SPY.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    for cmd in ("rebalance", "mark"):
        sp = sub.add_parser(cmd, help=f"Run simulated paper sleeve {cmd}.")
        sp.add_argument("--date", required=True, help="As-of date YYYY-MM-DD.")
        sp.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR, help="Output directory for ledger & scorecard.")
        sp.add_argument("--price-cache-dir", type=Path, default=DEFAULT_PRICE_CACHE_DIR, help="Local parquet price cache dir.")
        sp.add_argument("--offline", action="store_true", help="Do not call yfinance; use local cache / radar snapshot only.")
        if cmd == "mark":
            sp.add_argument(
                "--strict-prices",
                action="store_true",
                help="Refuse to write the mark (exit 3) if any price is older than the expected close.",
            )
        sp.add_argument("--workspace-root", type=Path, default=None, help="UserContentStore base directory.")
        sp.add_argument("--user", default=None, help="User ID whose workspace holds the sleeve ledger.")
        if cmd == "rebalance":
            sp.add_argument("--radar-json", type=Path, default=DEFAULT_RADAR_JSON, help="Path to radar_latest.json.")
            sp.add_argument("--capital", type=float, default=DEFAULT_INITIAL_CAPITAL, help="Initial simulated capital (Day-0 only).")
            sp.add_argument("--top-k", type=int, default=DEFAULT_TOP_K, help="Number of holdings.")
            sp.add_argument("--max-weight", type=float, default=DEFAULT_MAX_SINGLE_WEIGHT, help="Single-name weight cap.")
            sp.add_argument("--cost-bps", type=float, default=DEFAULT_COST_BPS_SIDE, help="Transaction cost in bps per side.")
            sp.add_argument("--force", action="store_true", help="Re-run rebalance even if date already recorded.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    ws = None
    if args.workspace_root is not None or args.user is not None:
        if args.workspace_root is None or args.user is None:
            print("--workspace-root and --user must be given together", file=sys.stderr)
            return 2
        from clearfills.workspace import UserContentStore

        ws = UserContentStore(args.workspace_root).for_user(args.user, ensure=True)
    if args.command == "rebalance":
        cfg = SleeveConfig(
            initial_capital=args.capital,
            top_k=args.top_k,
            max_single_weight=args.max_weight,
            cost_bps_side=args.cost_bps,
        )
        res = rebalance_sleeve(
            args.date,
            workspace=ws,
            radar_json_path=None if ws is not None and args.radar_json == DEFAULT_RADAR_JSON else args.radar_json,
            state_dir=None if ws is not None and args.state_dir == DEFAULT_STATE_DIR else args.state_dir,
            price_cache_dir=args.price_cache_dir,
            cfg=cfg,
            offline=args.offline,
            force=args.force,
        )
        s = res["ledger"]["summary"]
        print(
            f"[{res['status']}] {res['as_of']} | NAV ${s['nav']:,.2f} | Cash ${s['cash']:,.2f} | "
            f"Holdings: {len(res['ledger']['positions'])} | SPY ${res['portfolio'].get('spy_price', 0):.2f} | "
            f"Costs paid: ${s['total_costs_paid']:,.2f}"
        )
        return 0

    if args.command == "mark":
        try:
            res = mark_sleeve(
                args.date,
                workspace=ws,
                strict_prices=args.strict_prices,
            state_dir=None if ws is not None and args.state_dir == DEFAULT_STATE_DIR else args.state_dir,
                price_cache_dir=args.price_cache_dir,
                offline=args.offline,
            )
        except StalePriceError as exc:
            print(f"WARNING: stale prices; mark NOT written. {exc}", file=sys.stderr)
            return 3
        s = res["ledger"]["summary"]
        pr = res.get("price_report") or {}
        if pr.get("stale_prices"):
            print(
                "WARNING: stale prices for mark "
                + res["as_of"]
                + f" (expected close {pr['expected_price_date']}): "
                + ", ".join(f"{d['ticker']}@{d['price_date']}" for d in pr["stale_details"])
                + f"; max lag {pr['max_lag_days']} day(s). NAV uses older closes.",
                file=sys.stderr,
            )
        print(
            f"[{res['status']}] {res['as_of']} | NAV ${s['nav']:,.2f} | Cum {s['cum_return_from_initial']:+.2%} "
            f"vs SPY {s['spy_cum_return']:+.2%} (Spread {s['cum_spread_vs_spy']:+.2%})"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
