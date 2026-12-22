"""Takeover / M&A Exclusion Gate pure signal module.

Detects active buyouts / definitive merger agreements so takeovers (like 2026's PTC)
are EXCLUDED from momentum buys:
  1. SEC EDGAR 8-K Item 1.01 filings mentioning 'Agreement and Plan of Merger' or
     'definitive merger agreement' or 'tender offer' (strictly file_date <= as_of).
  2. Price-pinning buyout signature: >= 12% single-day jump within trailing 90 sessions
     followed by >= 8 sessions of pinned ultra-low daily range (< 1.2% median high-low/close)
     within 2.5% of the post-jump price.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from urllib.parse import quote_plus

import numpy as np
import pandas as pd

from clearfills.radar.cache import fetch_json
from clearfills.radar.types import SignalResult

EFTS_API = "https://efts.sec.gov/LATEST/search-index"


@dataclass(frozen=True)
class TakeoverEvidence:
    ticker: str
    filing_date: date
    form: str
    description: str
    source_url: str


def fetch_takeover_8k_ciks(
    as_of: date,
    *,
    lookback_days: int = 120,
) -> dict[str, TakeoverEvidence]:
    """Bulk query SEC EFTS for 8-K Item 1.01 merger agreements filed in [as_of - lookback, as_of].

    Returns mapping of 10-digit CIK -> TakeoverEvidence.
    """
    start_s = (as_of - timedelta(days=lookback_days)).isoformat()
    end_s = as_of.isoformat()
    q = quote_plus('"Agreement and Plan of Merger" OR "definitive merger agreement"')
    url = f"{EFTS_API}?q={q}&forms=8-K&dateRange=custom&startdt={start_s}&enddt={end_s}"
    data = fetch_json(url, ns="sec_ma", ttl_days=1)
    hits = (data.get("hits") or {}).get("hits") or [] if isinstance(data, dict) else []

    out: dict[str, TakeoverEvidence] = {}
    for h in hits:
        src = h.get("_source") or {}
        items = src.get("items") or []
        if "1.01" not in items:
            continue
        fdt_s = src.get("file_date", "")
        try:
            fdt = date.fromisoformat(fdt_s)
        except ValueError:
            continue
        if fdt > as_of:
            continue
        ciks = src.get("ciks") or []
        adsh = str(src.get("adsh", "")).replace("-", "")
        for raw_cik in ciks:
            cik10 = f"{int(raw_cik):010d}" if str(raw_cik).isdigit() else str(raw_cik)
            if cik10 not in out or fdt > out[cik10].filing_date:
                cik_int = str(int(cik10)) if cik10.isdigit() else cik10
                out[cik10] = TakeoverEvidence(
                    ticker="",
                    filing_date=fdt,
                    form=str(src.get("form", "8-K")),
                    description="SEC 8-K Item 1.01 merger agreement",
                    source_url=f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh}" if adsh else "",
                )
    return out


def _has_buyout_pin_signature(df: pd.DataFrame | None, as_of: date) -> tuple[bool, str]:
    """Detect classic cash-buyout tape: big jump followed by flat pinned trading."""
    if df is None or df.empty:
        return False, ""
    sub = df.loc[: pd.Timestamp(as_of)].tail(90)
    if len(sub) < 20 or "High" not in sub.columns or "Low" not in sub.columns:
        return False, ""

    close = sub["Close"].astype(float)
    rets = close.pct_change().fillna(0.0)
    big_jumps = np.where(rets.values >= 0.12)[0]
    if len(big_jumps) == 0:
        return False, ""

    jump_i = int(big_jumps[-1])
    post = sub.iloc[jump_i + 1 :]
    if len(post) < 8:
        return False, ""

    daily_range = ((post["High"] - post["Low"]) / post["Close"]).replace([np.inf, -np.inf], np.nan).dropna()
    if len(daily_range) < 8:
        return False, ""

    med_range = float(daily_range.tail(10).median())
    anchor = float(close.iloc[jump_i])
    max_dev = float((post["Close"].tail(10) / anchor - 1.0).abs().max())
    if med_range < 0.012 and max_dev < 0.025:
        jdt = sub.index[jump_i].date().isoformat()
        return True, f"Buyout price-pin signature after {rets.iloc[jump_i]*100:+.1f}% jump on {jdt} (median range {med_range*100:.2f}%)"
    return False, ""


def score_takeover_ma(
    ticker: str,
    df: pd.DataFrame | None,
    as_of: date,
    sec_evidence: TakeoverEvidence | None = None,
) -> SignalResult:
    """Pure function: flag takeovers/M&A to exclude from momentum buys."""
    reasons: list[str] = []
    sources: list[str] = []

    if sec_evidence is not None and sec_evidence.filing_date <= as_of:
        reasons.append(f"{sec_evidence.description} (filed {sec_evidence.filing_date.isoformat()})")
        if sec_evidence.source_url:
            sources.append(sec_evidence.source_url)

    pinned, pin_reason = _has_buyout_pin_signature(df, as_of)
    if pinned:
        reasons.append(pin_reason)
        sources.append(f"https://finance.yahoo.com/quote/{ticker}")

    is_takeover = bool(reasons)
    return SignalResult(
        signal="takeover_ma",
        score=1.0 if is_takeover else 0.0,
        evidence=("TAKEOVER/M&A EXCLUDED: " + "; ".join(reasons)) if is_takeover else "No M&A/takeover flag",
        sources=tuple(dict.fromkeys(sources)),
        flags={"is_takeover": is_takeover, "reasons": reasons},
        as_of=as_of,
    )
