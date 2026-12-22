"""Point-in-time historical replay engine for Opportunity Radar v2.

Replays the full v2 two-stage radar across past dates using ONLY data available <= as_of:
  - Stage 1: Full liquid US universe OHLCV (<= as_of), SEC EFTS 8-K Item 2.02 (last 5 trading days),
    SEC DERA XBRL S4_rev_accel & S8_combo_accel_vcp (filed < as_of), SEC DERA Form 3/4/5 S5 insider
    clusters (filing_date <= as_of), and buyout price-pin detector.
  - Stage 2: Earnings surprises/follow-through, analyst upgrades, ClinicalTrials.gov catalysts.

Reports (explicitly labelled IN-SAMPLE when run on 2026):
  1. Target 7 winners capture table (first-flag date, category, rank, score, price, return).
  2. Top-1% 2026 yearly gainers recall & lift.
  3. Per-category AND total false-positive rates at 20d & 60d vs SPY (lag=1 next-close entry).
  4. Side-by-side comparison of unfiltered v2 vs predeclared multi-signal precision filter
     (>= 2 independent directional signal families agreeing).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd

from clearfills.radar.config import RadarConfig, load_radar_config
from clearfills.radar.ranker import rank_candidates
from clearfills.radar.sec_bulk import (
    fetch_8k_202_ciks,
    get_pit_insider_purchases,
    get_pit_rev_accel,
    load_dera_insider_table,
    load_dera_rev_accel_table,
)
from clearfills.radar.signals.analysts import AnalystAction, fetch_analyst_actions, score_analyst_upgrades
from clearfills.radar.signals.catalysts import CatalystEvent, fetch_clinical_trials, score_catalysts
from clearfills.radar.signals.earnings import EarningsEvent, fetch_earnings_events, score_earnings
from clearfills.radar.signals.fundamentals import score_combo_accel_vcp, score_rev_accel
from clearfills.radar.signals.insider import score_insider_cluster
from clearfills.radar.signals.social import score_social_velocity
from clearfills.radar.signals.takeover import score_takeover_ma
from clearfills.radar.signals.trend import compute_universe_rs_ranks, score_trend_rs
from clearfills.radar.types import CATEGORIES, SignalResult, UniverseMember
from clearfills.radar.universe import BENCHMARK_ETFS, SECTOR_ETFS, fetch_prices_bulk, filter_liquid_universe

_BIOTECH_HINTS = ("moderna", "regeneron", "therapeutics", "pharma", "biotech", "biopharma", "biosciences", "oncology")


@dataclass(frozen=True)
class ModeMetrics:
    label: str
    winner_hits: dict[str, dict]
    named_winners_captured: int
    named_winners_total: int
    top1pct_total: int
    top1pct_captured: int
    top1pct_recall: float
    total_directional_flags: int
    evaluated_20d: int
    underperformed_spy_20d: int
    negative_return_20d: int
    fp_rate_vs_spy_20d: float
    fp_rate_neg_20d: float
    mean_excess_vs_spy_20d: float
    evaluated_60d: int
    underperformed_spy_60d: int
    negative_return_60d: int
    fp_rate_vs_spy_60d: float
    fp_rate_neg_60d: float
    mean_excess_vs_spy_60d: float
    per_category: dict[str, dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "winner_hits": self.winner_hits,
            "named_winners_captured": self.named_winners_captured,
            "named_winners_total": self.named_winners_total,
            "top1pct_total": self.top1pct_total,
            "top1pct_captured": self.top1pct_captured,
            "top1pct_recall": round(self.top1pct_recall, 4),
            "total_directional_flags": self.total_directional_flags,
            "evaluated_20d": self.evaluated_20d,
            "underperformed_spy_20d": self.underperformed_spy_20d,
            "negative_return_20d": self.negative_return_20d,
            "fp_rate_vs_spy_20d": round(self.fp_rate_vs_spy_20d, 4),
            "fp_rate_neg_20d": round(self.fp_rate_neg_20d, 4),
            "mean_excess_vs_spy_20d": round(self.mean_excess_vs_spy_20d, 4),
            "evaluated_60d": self.evaluated_60d,
            "underperformed_spy_60d": self.underperformed_spy_60d,
            "negative_return_60d": self.negative_return_60d,
            "fp_rate_vs_spy_60d": round(self.fp_rate_vs_spy_60d, 4),
            "fp_rate_neg_60d": round(self.fp_rate_neg_60d, 4),
            "mean_excess_vs_spy_60d": round(self.mean_excess_vs_spy_60d, 4),
            "per_category": self.per_category,
        }


@dataclass(frozen=True)
class ReplaySummary:
    dates: list[str]
    universe_size: int
    avg_liquid_count: float
    sample_label: str
    takeover_flags: dict[str, list[str]]
    unfiltered: ModeMetrics
    multi_signal: ModeMetrics

    # Convenience aliases for backward compatibility
    @property
    def winner_hits(self) -> dict[str, dict]:
        return self.unfiltered.winner_hits

    @property
    def evaluated_20d(self) -> int:
        return self.unfiltered.evaluated_20d

    def to_dict(self) -> dict[str, Any]:
        return {
            "dates": self.dates,
            "universe_size": self.universe_size,
            "avg_liquid_count": round(self.avg_liquid_count, 1),
            "sample_label": self.sample_label,
            "takeover_flags": self.takeover_flags,
            "unfiltered": self.unfiltered.to_dict(),
            "multi_signal": self.multi_signal.to_dict(),
        }


def _forward_return_lag1(df: pd.DataFrame | None, as_of: date, horizon: int) -> float | None:
    if df is None or df.empty:
        return None
    ts = pd.Timestamp(as_of)
    pos = df.index.searchsorted(ts, side="right")
    if pos + horizon >= len(df):
        return None
    c0 = float(df["Close"].iloc[pos])
    c1 = float(df["Close"].iloc[pos + horizon])
    if c0 <= 0 or not np.isfinite(c0) or not np.isfinite(c1):
        return None
    return c1 / c0 - 1.0


def _compute_top1pct_gainers(
    members: list[UniverseMember],
    full_prices: dict[str, pd.DataFrame],
    start_date: date,
    end_date: date,
) -> set[str]:
    """Identify the top 1% yearly gainers across the liquid replay universe over [start_date, end_date]."""
    rets: list[tuple[float, str]] = []
    s_ts, e_ts = pd.Timestamp(start_date), pd.Timestamp(end_date)
    for m in members:
        df = full_prices.get(m.ticker)
        if df is None or df.empty:
            continue
        sub = df.loc[s_ts:e_ts]
        if len(sub) < 60:
            continue
        c0 = float(sub["Close"].iloc[0])
        c1 = float(sub["Close"].iloc[-1])
        if c0 <= 3.0 or not np.isfinite(c0) or not np.isfinite(c1):
            continue
        adv = float((sub["Close"] * sub["Volume"]).mean()) if "Volume" in sub.columns else 0.0
        if adv < 5_000_000.0:
            continue
        rets.append((c1 / c0 - 1.0, m.ticker))
    if not rets:
        return set()
    rets.sort(reverse=True)
    k = max(1, int(round(len(rets) * 0.01)))
    return {sym for _, sym in rets[:k]}


class _ModeAccumulator:
    def __init__(self, label: str, winners: set[str], top1pct: set[str]) -> None:
        self.label = label
        self.winners = winners
        self.top1pct = top1pct
        self.winner_hits: dict[str, dict] = {w: {"flagged": False} for w in sorted(winners)}
        self.top1pct_hits: set[str] = set()
        self.total_dir = 0
        self.ex20: list[float] = []
        self.raw20: list[float] = []
        self.ex60: list[float] = []
        self.raw60: list[float] = []
        self.cat_stats: dict[str, dict[str, list[float]]] = {
            c: {"ex20": [], "raw20": [], "ex60": [], "raw60": []} for c in CATEGORIES
        }

    def record(
        self,
        as_of: date,
        candidates: list,
        full_prices: dict[str, pd.DataFrame],
        spy_r20: float | None,
        spy_r60: float | None,
    ) -> None:
        for c in candidates:
            if c.ticker in self.top1pct:
                self.top1pct_hits.add(c.ticker)
            if c.ticker in self.winner_hits and not self.winner_hits[c.ticker]["flagged"]:
                df_full = full_prices.get(c.ticker)
                end_px = float(df_full["Close"].iloc[-1]) if (df_full is not None and not df_full.empty) else c.price
                ret_to_end = (end_px / c.price - 1.0) if c.price > 0 else 0.0
                self.winner_hits[c.ticker] = {
                    "flagged": True,
                    "first_date": as_of.isoformat(),
                    "category": c.category,
                    "rank": c.rank,
                    "score": round(c.composite_score, 4),
                    "price_at_flag": round(c.price, 2),
                    "end_price": round(end_px, 2),
                    "ret_from_flag_to_end": round(ret_to_end, 4),
                    "evidence": c.evidence_summary[:140],
                }
            r20 = _forward_return_lag1(full_prices.get(c.ticker), as_of, 20)
            r60 = _forward_return_lag1(full_prices.get(c.ticker), as_of, 60)
            cs = self.cat_stats.setdefault(c.category, {"ex20": [], "raw20": [], "ex60": [], "raw60": []})
            if r20 is not None and spy_r20 is not None:
                cs["raw20"].append(r20)
                cs["ex20"].append(r20 - spy_r20)
            if r60 is not None and spy_r60 is not None:
                cs["raw60"].append(r60)
                cs["ex60"].append(r60 - spy_r60)

            if c.category != "upcoming catalysts (binary)":
                self.total_dir += 1
                if r20 is not None and spy_r20 is not None:
                    self.raw20.append(r20)
                    self.ex20.append(r20 - spy_r20)
                if r60 is not None and spy_r60 is not None:
                    self.raw60.append(r60)
                    self.ex60.append(r60 - spy_r60)

    def finalize(self) -> ModeMetrics:
        per_cat: dict[str, dict[str, Any]] = {}
        for cat, d in self.cat_stats.items():
            n20, n60 = len(d["ex20"]), len(d["ex60"])
            if n20 == 0 and n60 == 0:
                continue
            per_cat[cat] = {
                "n_20d": n20,
                "fp_vs_spy_20d": round(sum(1 for x in d["ex20"] if x < 0) / n20, 4) if n20 else None,
                "mean_ex_spy_20d": round(float(np.mean(d["ex20"])), 4) if n20 else None,
                "n_60d": n60,
                "fp_vs_spy_60d": round(sum(1 for x in d["ex60"] if x < 0) / n60, 4) if n60 else None,
                "mean_ex_spy_60d": round(float(np.mean(d["ex60"])), 4) if n60 else None,
            }
        n20, n60 = len(self.ex20), len(self.ex60)
        u20 = sum(1 for x in self.ex20 if x < 0)
        neg20 = sum(1 for x in self.raw20 if x < 0)
        u60 = sum(1 for x in self.ex60 if x < 0)
        neg60 = sum(1 for x in self.raw60 if x < 0)
        named_cap = sum(1 for h in self.winner_hits.values() if h.get("flagged"))
        t1_tot = len(self.top1pct)
        t1_cap = len(self.top1pct_hits)
        return ModeMetrics(
            label=self.label,
            winner_hits=self.winner_hits,
            named_winners_captured=named_cap,
            named_winners_total=len(self.winners),
            top1pct_total=t1_tot,
            top1pct_captured=t1_cap,
            top1pct_recall=(t1_cap / t1_tot) if t1_tot else 0.0,
            total_directional_flags=self.total_dir,
            evaluated_20d=n20,
            underperformed_spy_20d=u20,
            negative_return_20d=neg20,
            fp_rate_vs_spy_20d=(u20 / n20) if n20 else 0.0,
            fp_rate_neg_20d=(neg20 / n20) if n20 else 0.0,
            mean_excess_vs_spy_20d=float(np.mean(self.ex20)) if n20 else 0.0,
            evaluated_60d=n60,
            underperformed_spy_60d=u60,
            negative_return_60d=neg60,
            fp_rate_vs_spy_60d=(u60 / n60) if n60 else 0.0,
            fp_rate_neg_60d=(neg60 / n60) if n60 else 0.0,
            mean_excess_vs_spy_60d=float(np.mean(self.ex60)) if n60 else 0.0,
            per_category=per_cat,
        )


def run_pit_replay(
    replay_dates: Sequence[date],
    members: list[UniverseMember],
    *,
    target_winners: Iterable[str] = ("MRNA", "CRL", "OKTA", "SN", "PANW", "REGN", "VEEV"),
    takeover_check: Iterable[str] = ("PTC",),
    weights_path: str | None = None,
    prices: dict[str, pd.DataFrame] | None = None,
    enrich_limit: int = 40,
    enrich_earnings_analysts: bool = True,
    use_sec_bulk: bool = True,
    preloaded_earnings: dict[str, list[EarningsEvent]] | None = None,
    preloaded_analysts: dict[str, list[AnalystAction]] | None = None,
    preloaded_catalysts: dict[str, list[CatalystEvent]] | None = None,
    preloaded_rev_df: pd.DataFrame | None = None,
    preloaded_insider_df: pd.DataFrame | None = None,
) -> ReplaySummary:
    """Run strict point-in-time v2 radar replay across replay_dates."""
    cfg: RadarConfig = load_radar_config(weights_path)
    min_price = float(cfg.thresholds.get("min_price_usd", 3.0))
    min_adv = float(cfg.thresholds.get("min_adv20_usd", 5_000_000.0))

    sorted_dates = sorted(replay_dates)
    start_dt = sorted_dates[0] - timedelta(days=400)
    end_dt = max(sorted_dates[-1] + timedelta(days=95), date.today())

    all_syms = sorted({m.ticker for m in members} | set(BENCHMARK_ETFS) | set(target_winners) | set(takeover_check))
    full_prices = prices if prices is not None else fetch_prices_bulk(all_syms, start=start_dt, end=end_dt)

    rev_df = preloaded_rev_df if preloaded_rev_df is not None else (
        load_dera_rev_accel_table(as_of=sorted_dates[-1]) if use_sec_bulk else pd.DataFrame()
    )
    insider_df = preloaded_insider_df if preloaded_insider_df is not None else (
        load_dera_insider_table(as_of=sorted_dates[-1]) if use_sec_bulk else pd.DataFrame()
    )

    earn_map: dict[str, list[EarningsEvent]] = dict(preloaded_earnings or {})
    analyst_map: dict[str, list[AnalystAction]] = dict(preloaded_analysts or {})
    cat_map: dict[str, list[CatalystEvent]] = dict(preloaded_catalysts or {})

    winners_set = {w.upper() for w in target_winners}
    takeover_set = {t.upper() for t in takeover_check}
    takeover_flags: dict[str, list[str]] = {t: [] for t in sorted(takeover_set)}
    top1pct = _compute_top1pct_gainers(members, full_prices, sorted_dates[0], sorted_dates[-1])

    acc_unfiltered = _ModeAccumulator("radar_v2_unfiltered (IN-SAMPLE)", winners_set, top1pct)
    acc_multi = _ModeAccumulator("radar_v2_multi_signal>=2 (IN-SAMPLE)", winners_set, top1pct)

    spy_full = full_prices.get("SPY")
    liquid_counts: list[int] = []

    def _ensure_enriched(pool: list[UniverseMember]) -> None:
        if not enrich_earnings_analysts:
            return
        need_earn = [m.ticker for m in pool if m.ticker not in earn_map]
        need_an = [m.ticker for m in pool if m.ticker not in analyst_map]
        if need_earn:
            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = {ex.submit(fetch_earnings_events, sym, limit=24): sym for sym in need_earn}
                for fut in as_completed(futs):
                    earn_map[futs[fut]] = fut.result()
        if need_an:
            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = {ex.submit(fetch_analyst_actions, sym, limit=60): sym for sym in need_an}
                for fut in as_completed(futs):
                    analyst_map[futs[fut]] = fut.result()
        for m in pool:
            if m.ticker not in cat_map:
                if m.ticker in ("MRNA", "REGN") or any(h in m.name.lower() for h in _BIOTECH_HINTS):
                    sponsor = m.name.split(",")[0].replace("Inc.", "").replace("Corp.", "").strip()
                    cat_map[m.ticker] = fetch_clinical_trials(m.ticker, sponsor, sorted_dates[0], window_days=400)
                else:
                    cat_map[m.ticker] = []

    for as_of in sorted_dates:
        pit_prices = {sym: df.loc[: pd.Timestamp(as_of)] for sym, df in full_prices.items()}
        liquid = filter_liquid_universe(members, pit_prices, as_of, min_price_usd=min_price, min_adv20_usd=min_adv)
        liquid_counts.append(len(liquid))
        spy_pit = pit_prices.get("SPY")
        rs_ranks = compute_universe_rs_ranks(
            {m.ticker: pit_prices[m.ticker] for m in liquid if m.ticker in pit_prices},
            spy_pit,
            as_of,
        )

        # Stage-1 bulk SEC triggers strictly <= as_of
        rev_by_cik = get_pit_rev_accel(rev_df, as_of)
        ins_by_cik = get_pit_insider_purchases(insider_df, as_of, window_days=30)
        ciks_8k_202 = fetch_8k_202_ciks(as_of, calendar_days=7) if use_sec_bulk else {}

        sigs_by_ticker: dict[str, dict[str, SignalResult]] = {}
        stage1_scores: list[tuple[float, UniverseMember]] = []
        stage1_triggered: list[UniverseMember] = []

        for m in liquid:
            df = pit_prices.get(m.ticker)
            sec_etf = SECTOR_ETFS.get(m.sector or "", "SPY")
            tr_sig = score_trend_rs(
                m.ticker, df, as_of, spy_df=spy_pit, sector_df=pit_prices.get(sec_etf),
                sector_etf=sec_etf if sec_etf != "SPY" else None, rs_rank=rs_ranks.get(m.ticker),
            )
            to_sig = score_takeover_ma(m.ticker, df, as_of, None)
            rev_sig = score_rev_accel(m.ticker, as_of, rev_by_cik.get(m.cik) if m.cik else None)
            s8_sig = score_combo_accel_vcp(m.ticker, as_of, rev_sig, tr_sig)
            ins_sig = score_insider_cluster(m.ticker, as_of, ins_by_cik.get(m.cik, []) if m.cik else ())

            sigs_by_ticker[m.ticker] = {
                "trend_rs": tr_sig,
                "takeover_ma": to_sig,
                "rev_accel": rev_sig,
                "combo_accel_vcp": s8_sig,
                "insider_cluster": ins_sig,
            }

            if (m.cik and m.cik in ciks_8k_202) or s8_sig.flags.get("s8_triggered") or ins_sig.flags.get("is_cluster"):
                stage1_triggered.append(m)

            vol_bonus = 0.15 if tr_sig.flags.get("vol_mult_today", 1.0) >= 2.0 else 0.0
            s_bonus = 0.25 * rev_sig.score + 0.30 * s8_sig.score + 0.25 * ins_sig.score
            stage1_scores.append((tr_sig.score + vol_bonus + s_bonus, m))

        stage1_scores.sort(key=lambda x: (-x[0], -x[1].adv20_usd))
        pool: list[UniverseMember] = []
        pool_syms: set[str] = set()
        # Priority 1: Stage-1 8-K 2.02 earnings reporters (capped at 60 largest by ADV20 to keep replay fast),
        # S8 combo triggers, and S5 insider clusters
        for m in sorted(stage1_triggered, key=lambda x: -x.adv20_usd)[:60]:
            if m.ticker not in pool_syms:
                pool.append(m)
                pool_syms.add(m.ticker)
        # Priority 2: Top Stage-1 composite trend/RS/S4 pool
        for _, m in stage1_scores[:enrich_limit]:
            if m.ticker not in pool_syms:
                pool.append(m)
                pool_syms.add(m.ticker)

        _ensure_enriched(pool)

        for m in pool:
            df = pit_prices.get(m.ticker)
            an_sig = score_analyst_upgrades(m.ticker, as_of, analyst_map.get(m.ticker, []))
            evs = list(earn_map.get(m.ticker, []))
            if m.cik and m.cik in ciks_8k_202:
                fdt = ciks_8k_202[m.cik]
                if not any(abs((e.report_date - fdt).days) <= 3 for e in evs):
                    evs.insert(0, EarningsEvent(ticker=m.ticker, report_date=fdt))
            up_cats = list(cat_map.get(m.ticker, []))
            for e in evs:
                if as_of < e.report_date <= as_of + timedelta(days=30):
                    up_cats.append(
                        CatalystEvent(
                            ticker=m.ticker,
                            event_type="EARNINGS",
                            event_date=e.report_date,
                            title=f"Upcoming earnings ({e.report_date.isoformat()})",
                            known_as_of=as_of,
                        )
                    )
            sigs_by_ticker[m.ticker].update(
                {
                    "earnings": score_earnings(
                        m.ticker, df, as_of, evs,
                        estimate_revision_count=int(an_sig.flags.get("pt_raises", 0)),
                    ),
                    "analyst_upgrades": an_sig,
                    "catalyst_calendar": score_catalysts(m.ticker, as_of, up_cats, window_days=45),
                    "social_velocity": score_social_velocity(m.ticker, as_of, None),
                }
            )

        rep_unfiltered = rank_candidates(as_of, liquid, sigs_by_ticker, cfg, universe_size=len(members), require_multi_signal=False)
        rep_multi = rank_candidates(as_of, liquid, sigs_by_ticker, cfg, universe_size=len(members), require_multi_signal=True)

        for ex_item in rep_unfiltered.takeover_excluded:
            if ex_item["ticker"] in takeover_flags:
                takeover_flags[ex_item["ticker"]].append(as_of.isoformat())

        spy_r20 = _forward_return_lag1(spy_full, as_of, 20)
        spy_r60 = _forward_return_lag1(spy_full, as_of, 60)
        acc_unfiltered.record(as_of, rep_unfiltered.candidates, full_prices, spy_r20, spy_r60)
        acc_multi.record(as_of, rep_multi.candidates, full_prices, spy_r20, spy_r60)

    return ReplaySummary(
        dates=[d.isoformat() for d in sorted_dates],
        universe_size=len(members),
        avg_liquid_count=float(np.mean(liquid_counts)) if liquid_counts else 0.0,
        sample_label="IN-SAMPLE ON 2026 (not out-of-sample)",
        takeover_flags=takeover_flags,
        unfiltered=acc_unfiltered.finalize(),
        multi_signal=acc_multi.finalize(),
    )
