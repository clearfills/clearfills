"""End-to-end daily Opportunity Radar runner (v2).

Two-stage high-throughput design with Stage-1 fundamental, earnings & insider triggers:
  Stage 1 (Full US Universe Sweep):
    - Vectorized OHLCV trend/RS/breakout/buyout-pin scoring across all liquid US stocks
    - Bulk SEC 8-K Item 1.01 takeover exclusion scan
    - Stage-1 Earnings Trigger: SEC EFTS 8-K Item 2.02 (last 5 trading days) -> ALWAYS enters Stage 2
    - Stage-1 Fundamental Trigger: SEC DERA XBRL S4_rev_accel & S8_combo_accel_vcp -> ALWAYS enters Stage 2
    - Stage-1 Insider Trigger: SEC DERA Form 3/4/5 + EFTS Form 4 open-market clusters -> ALWAYS enters Stage 2
  Stage 2 (Deep Enrichment):
    - Earnings surprises/follow-through, analyst upgrades/PT raises, catalysts, optional xAI X velocity.
  Stage 3 (Rank & Output):
    - Composite ranker (research weights) -> YYYYMMDD.{json,md} + downstream agent watchlist hook.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

from clearfills.radar.config import RadarConfig, load_radar_config
from clearfills.radar.output import write_radar_outputs
from clearfills.radar.ranker import rank_candidates
from clearfills.radar.sessions import resolve_radar_session, validate_radar_prices
from clearfills.radar.sec_bulk import (
    fetch_8k_202_ciks,
    fetch_efts_form4_open_market,
    get_pit_insider_purchases,
    get_pit_rev_accel,
    load_dera_insider_table,
    load_dera_rev_accel_table,
)
from clearfills.radar.signals.analysts import AnalystAction, fetch_analyst_actions, score_analyst_upgrades
from clearfills.radar.signals.catalysts import CatalystEvent, fetch_catalysts, score_catalysts
from clearfills.radar.signals.earnings import EarningsEvent, fetch_earnings_events, score_earnings
from clearfills.radar.signals.fundamentals import score_combo_accel_vcp, score_rev_accel
from clearfills.radar.signals.insider import InsiderPurchase, fetch_insider_clusters_bulk, score_insider_cluster
from clearfills.radar.signals.social import NullSocialProvider, SocialProvider, XaiSocialProvider, score_social_velocity
from clearfills.radar.signals.takeover import fetch_takeover_8k_ciks, score_takeover_ma
from clearfills.radar.signals.trend import compute_universe_rs_ranks, score_trend_rs
from clearfills.radar.types import RadarReport, SignalResult, UniverseMember
from clearfills.radar.universe import (
    BENCHMARK_ETFS,
    SECTOR_ETFS,
    fetch_prices_bulk,
    fetch_us_equity_universe,
    filter_liquid_universe,
)

log = logging.getLogger(__name__)

_BIOTECH_NAME_HINTS = (
    "therapeutics", "pharma", "biotech", "biopharma", "biosciences",
    "moderna", "regeneron", "oncology", "genomics", "medicines", "vaccines",
)


def _looks_biotech(member: UniverseMember) -> bool:
    if member.sector and "health" in member.sector.lower():
        return True
    nm = member.name.lower()
    return any(h in nm for h in _BIOTECH_NAME_HINTS)


def run_daily_radar(
    as_of: date,
    *,
    weights_path: str | Path | None = None,
    output_dir: Path | None = None,
    workspace: Any | None = None,
    write_outputs: bool = True,
    update_watchlist_hook: bool = True,
    enable_social: bool = False,
    social_provider: SocialProvider | None = None,
    enrich_limit: int = 90,
    max_universe: int | None = None,
    require_multi_signal: bool = False,
    extra_tickers: Iterable[str] = (),
    preloaded_members: list[UniverseMember] | None = None,
    preloaded_prices: dict[str, pd.DataFrame] | None = None,
) -> RadarReport:
    """Run the full v2 Opportunity Radar strictly point-in-time as of as_of."""
    requested_date = as_of
    as_of = resolve_radar_session(as_of)
    cfg: RadarConfig = load_radar_config(weights_path, workspace=workspace)
    min_price = float(cfg.thresholds.get("min_price_usd", 3.0))
    min_adv = float(cfg.thresholds.get("min_adv20_usd", 5_000_000.0))

    members = preloaded_members if preloaded_members is not None else fetch_us_equity_universe()
    universe_size = len(members)
    if max_universe is not None and len(members) > max_universe:
        members = members[:max_universe]

    member_map = {m.ticker: m for m in members}
    for sym in extra_tickers:
        s = sym.upper().strip()
        if s and s not in member_map:
            m = UniverseMember(ticker=s, name=s, exchange="US")
            members.append(m)
            member_map[s] = m

    start_dt = as_of - timedelta(days=400)
    all_syms = sorted(set(member_map.keys()) | set(BENCHMARK_ETFS))
    prices = (
        preloaded_prices
        if preloaded_prices is not None
        else fetch_prices_bulk(all_syms, start=start_dt, end=as_of, completed_session=True)
    )
    prices, missing_price_symbols = validate_radar_prices(prices, member_map.keys(), BENCHMARK_ETFS, as_of)

    liquid = filter_liquid_universe(
        members,
        prices,
        as_of,
        min_price_usd=min_price,
        min_adv20_usd=min_adv,
    )
    spy_df = prices.get("SPY")
    liquid_ciks = {m.cik for m in liquid if m.cik}

    # Stage 1: Full-universe RS rank, trend, M&A, 8-K 2.02 earnings, DERA XBRL S4/S8, Form 4 S5
    liquid_prices = {m.ticker: prices[m.ticker] for m in liquid if m.ticker in prices}
    rs_ranks = compute_universe_rs_ranks(liquid_prices, spy_df, as_of)
    takeover_by_cik = fetch_takeover_8k_ciks(as_of)
    earnings_8k_ciks = fetch_8k_202_ciks(as_of, calendar_days=7)

    rev_df = load_dera_rev_accel_table(as_of=as_of)
    rev_by_cik = get_pit_rev_accel(rev_df, as_of)

    insider_df = load_dera_insider_table(as_of=as_of)
    insider_by_cik = get_pit_insider_purchases(
        insider_df,
        as_of,
        window_days=int(cfg.thresholds.get("insider_window_days", 30)),
    )
    # Supplement with live SEC EFTS Form 4 open-market buys for recent days not yet in quarterly zip
    efts_ins = fetch_efts_form4_open_market(as_of, window_days=30, max_filings=120, valid_ciks=liquid_ciks)
    for cik, buys in efts_ins.items():
        insider_by_cik.setdefault(cik, []).extend(buys)

    signals_by_ticker: dict[str, dict[str, SignalResult]] = {}
    stage1_scores: list[tuple[float, UniverseMember]] = []
    stage1_triggered: list[UniverseMember] = []
    triggered_counts = {"8k_202": 0, "s4_rev_accel": 0, "s8_combo": 0, "s5_insider": 0}

    for m in liquid:
        df = prices.get(m.ticker)
        sec_etf = SECTOR_ETFS.get(m.sector or "", "SPY")
        trend_sig = score_trend_rs(
            m.ticker,
            df,
            as_of,
            spy_df=spy_df,
            sector_df=prices.get(sec_etf),
            sector_etf=sec_etf if sec_etf != "SPY" else None,
            rs_rank=rs_ranks.get(m.ticker),
        )
        sec_to = takeover_by_cik.get(m.cik) if m.cik else None
        to_sig = score_takeover_ma(m.ticker, df, as_of, sec_evidence=sec_to)

        rev_fact = rev_by_cik.get(m.cik) if m.cik else None
        rev_sig = score_rev_accel(m.ticker, as_of, rev_fact)
        s8_sig = score_combo_accel_vcp(m.ticker, as_of, rev_sig, trend_sig)

        ins_buys = insider_by_cik.get(m.cik, []) if m.cik else []
        ins_sig = score_insider_cluster(
            m.ticker,
            as_of,
            ins_buys,
            window_days=int(cfg.thresholds.get("insider_window_days", 30)),
        )

        signals_by_ticker[m.ticker] = {
            "trend_rs": trend_sig,
            "takeover_ma": to_sig,
            "rev_accel": rev_sig,
            "combo_accel_vcp": s8_sig,
            "insider_cluster": ins_sig,
        }

        has_8k_202 = bool(m.cik and m.cik in earnings_8k_ciks)
        has_s4 = bool(rev_sig.flags.get("s4_triggered"))
        has_s8 = bool(s8_sig.flags.get("s8_triggered"))
        has_s5 = bool(ins_sig.flags.get("is_cluster"))

        if has_8k_202:
            triggered_counts["8k_202"] += 1
        if has_s4:
            triggered_counts["s4_rev_accel"] += 1
        if has_s8:
            triggered_counts["s8_combo"] += 1
        if has_s5:
            triggered_counts["s5_insider"] += 1

        if has_8k_202 or has_s8 or has_s5:
            stage1_triggered.append(m)

        vol_bonus = 0.15 if trend_sig.flags.get("vol_mult_today", 1.0) >= 2.0 else 0.0
        s4_bonus = 0.25 * rev_sig.score + 0.30 * s8_sig.score + 0.25 * ins_sig.score
        stage1_scores.append((trend_sig.score + vol_bonus + s4_bonus, m))

    stage1_scores.sort(key=lambda x: (-x[0], -x[1].adv20_usd))
    enrich_pool: list[UniverseMember] = []
    pool_syms: set[str] = set()

    # Priority 1: Stage-1 8-K Item 2.02 earnings reporters, S8 combos, and S5 insider clusters
    for m in sorted(stage1_triggered, key=lambda x: -x.adv20_usd):
        if m.ticker not in pool_syms:
            enrich_pool.append(m)
            pool_syms.add(m.ticker)

    # Priority 2: Top Stage-1 composite trend/RS/S4 pool
    for _, m in stage1_scores:
        if len(enrich_pool) >= max(enrich_limit, len(stage1_triggered) + 40):
            break
        if m.ticker not in pool_syms:
            enrich_pool.append(m)
            pool_syms.add(m.ticker)

    # Priority 3: Any explicitly requested extra tickers
    for sym in extra_tickers:
        s = sym.upper().strip()
        if s not in pool_syms:
            for m in liquid:
                if m.ticker == s:
                    enrich_pool.append(m)
                    pool_syms.add(s)
                    break

    # Stage 2: Deep enrichment (earnings, analysts, catalysts, targeted Form 4 supplement)
    earn_map: dict[str, list[EarningsEvent]] = {}
    analyst_map: dict[str, list[AnalystAction]] = {}
    cat_map: dict[str, list[CatalystEvent]] = {}

    def _enrich_one(m: UniverseMember) -> tuple[str, list[EarningsEvent], list[AnalystAction], list[CatalystEvent]]:
        evs = fetch_earnings_events(m.ticker)
        # If SEC 8-K 2.02 fired and yfinance hasn't indexed the date yet, synthesize a minimal EarningsEvent
        if m.cik and m.cik in earnings_8k_ciks:
            fdt = earnings_8k_ciks[m.cik]
            if not any(abs((e.report_date - fdt).days) <= 3 for e in evs):
                evs = [
                    EarningsEvent(
                        ticker=m.ticker,
                        report_date=fdt,
                        source_url=f"https://www.sec.gov/edgar/browse/?CIK={m.cik}",
                    ),
                    *evs,
                ]
        acts = fetch_analyst_actions(m.ticker)
        cats = fetch_catalysts(
            m.ticker,
            as_of,
            company_name=m.name,
            cik=m.cik,
            earnings_events=evs,
            include_biotech=_looks_biotech(m),
            window_days=int(cfg.thresholds.get("catalyst_window_days", 45)),
        )
        return m.ticker, evs, acts, cats

    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_enrich_one, m) for m in enrich_pool]
        for fut in as_completed(futs):
            sym, evs, acts, cats = fut.result()
            earn_map[sym] = evs
            analyst_map[sym] = acts
            cat_map[sym] = cats

    # Targeted Form 4 XML supplement for top-30 enriched candidates lacking bulk insider hits
    need_f4_ciks = {m.cik: m.ticker for m in enrich_pool[:30] if m.cik and m.cik not in insider_by_cik}
    supp_ins = fetch_insider_clusters_bulk(
        need_f4_ciks,
        as_of,
        window_days=int(cfg.thresholds.get("insider_window_days", 30)),
        max_filings=30,
    )

    provider: SocialProvider = social_provider or (XaiSocialProvider() if enable_social else NullSocialProvider())
    # Run optional xAI social velocity on top-10 by Stage-1 score when enabled
    social_syms = {m.ticker for _, m in stage1_scores[:10]} if (enable_social or social_provider is not None) else set()

    for m in enrich_pool:
        sigs = signals_by_ticker[m.ticker]
        acts = analyst_map.get(m.ticker, [])
        an_sig = score_analyst_upgrades(
            m.ticker,
            as_of,
            acts,
            window_days=int(cfg.thresholds.get("analyst_window_days", 30)),
        )
        sigs["analyst_upgrades"] = an_sig
        sigs["earnings"] = score_earnings(
            m.ticker,
            prices.get(m.ticker),
            as_of,
            earn_map.get(m.ticker, []),
            lookback_days=int(cfg.thresholds.get("earnings_lookback_days", 20)),
            estimate_revision_count=int(an_sig.flags.get("pt_raises", 0)),
        )
        if m.ticker in supp_ins:
            all_buys = list(insider_by_cik.get(m.cik or "", [])) + supp_ins[m.ticker]
            sigs["insider_cluster"] = score_insider_cluster(
                m.ticker,
                as_of,
                all_buys,
                window_days=int(cfg.thresholds.get("insider_window_days", 30)),
            )
        sigs["catalyst_calendar"] = score_catalysts(
            m.ticker,
            as_of,
            cat_map.get(m.ticker, []),
            window_days=int(cfg.thresholds.get("catalyst_window_days", 45)),
        )
        if m.ticker in social_syms:
            snap = provider.fetch(m.ticker, as_of)
            sigs["social_velocity"] = score_social_velocity(m.ticker, as_of, snap)
        else:
            sigs["social_velocity"] = score_social_velocity(m.ticker, as_of, None)

    report = rank_candidates(
        as_of=as_of,
        members=liquid,
        signals_by_ticker=signals_by_ticker,
        config=cfg,
        universe_size=universe_size,
        require_multi_signal=require_multi_signal,
        metadata={
            "radar_version": "v2",
            "price_session": as_of.isoformat(),
            "requested_date": requested_date.isoformat(),
            "missing_price_count": len(missing_price_symbols),
            "missing_price_symbols": missing_price_symbols,
            "enriched_count": len(enrich_pool),
            "stage1_triggers": triggered_counts,
            "social_enabled": bool(social_syms),
            "data_sources": [
                "Nasdaq Trader SymDir (free)",
                "SEC EDGAR EFTS 8-K Item 2.02 & Item 1.01 (free)",
                "SEC DERA Financial Statement Data Sets XBRL S4/S8 (free)",
                "SEC DERA Form 3/4/5 + EFTS Form 4 S5 insider clusters (free)",
                "yfinance OHLCV/earnings/upgrades (free)",
                "ClinicalTrials.gov v2 API (free)",
                "xAI x_search (optional, <$1/mo)" if social_syms else "xAI x_search (disabled)",
            ],
        },
    )

    if write_outputs:
        write_radar_outputs(
            report, output_dir=output_dir, workspace=workspace, update_watchlist_hook=update_watchlist_hook
        )

    return report
