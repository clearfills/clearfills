"""US-listed common stock & ADR universe builder and bulk OHLCV cache.

Free sources:
  1. Nasdaq Trader symbol directory (nasdaqlisted.txt + otherlisted.txt) for all
     US-listed equities (NYSE, Nasdaq, NYSE American, NYSE Arca, BATS/IEX).
  2. SEC EDGAR company_tickers.json (reusing SEC fair-access conventions) for CIK mapping.
  3. yfinance bulk OHLCV download + local parquet cache (plus Stooq daily fallback).
"""
from __future__ import annotations

import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd
import yfinance as yf

from clearfills.radar.cache import cache_root, fetch_json, fetch_text
from clearfills.radar.sessions import has_session_bar, radar_now, resolve_radar_session, session_close
from clearfills.radar.types import UniverseMember

log = logging.getLogger(__name__)

NASDAQ_LISTED_URL = "https://www.nasdaqtrader.com/dynamic/SymDir/nasdaqlisted.txt"
OTHER_LISTED_URL = "https://www.nasdaqtrader.com/dynamic/SymDir/otherlisted.txt"
SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"

SECTOR_ETFS: dict[str, str] = {
    "Technology": "XLK",
    "Information Technology": "XLK",
    "Financial Services": "XLF",
    "Financials": "XLF",
    "Healthcare": "XLV",
    "Health Care": "XLV",
    "Energy": "XLE",
    "Industrials": "XLI",
    "Consumer Cyclical": "XLY",
    "Consumer Discretionary": "XLY",
    "Consumer Defensive": "XLP",
    "Consumer Staples": "XLP",
    "Utilities": "XLU",
    "Basic Materials": "XLB",
    "Materials": "XLB",
    "Real Estate": "XLRE",
    "Communication Services": "XLC",
}

BENCHMARK_ETFS: tuple[str, ...] = (
    "SPY", "QQQ", "IWM", "XBI",
    "XLK", "XLF", "XLV", "XLE", "XLI", "XLY", "XLP", "XLU", "XLB", "XLRE", "XLC",
)

# Exclude warrants, units, rights, preferreds, notes, trusts, SPAC units, etc.
_EXCLUDE_NAME_RE = re.compile(
    r"\b(warrant|warrants|unit|units|right|rights|preferred|depositary|notes?\s+due|"
    r"debenture|subordinated|trust\s+preferred|etf|etn|fund\b|acquisition\s+corp|"
    r"blank\s+check|spac\b|closed[- ]end|income\s+fund|municipal\s+fund)\b",
    re.IGNORECASE,
)
_ADR_NAME_RE = re.compile(r"\b(adr|ads|american\s+depositary)\b", re.IGNORECASE)
_VALID_SYMBOL_RE = re.compile(r"^[A-Z]{1,5}(?:[.-][A-Z])?$")

EXCHANGE_MAP = {
    "N": "NYSE",
    "A": "NYSE American",
    "P": "NYSE Arca",
    "Z": "CBOE BZX",
    "V": "IEX",
    "Q": "NASDAQ",
}


def load_sec_cik_map() -> dict[str, tuple[str, str]]:
    """Return ticker -> (10-digit CIK, SEC title) from SEC company_tickers.json."""
    data = fetch_json(SEC_TICKERS_URL, ns="sec", ttl_days=1)
    out: dict[str, tuple[str, str]] = {}
    if isinstance(data, dict):
        for v in data.values():
            if not isinstance(v, dict):
                continue
            sym = str(v.get("ticker", "")).upper().strip()
            if not sym:
                continue
            cik = f"{int(v['cik_str']):010d}"
            title = str(v.get("title", "")).strip()
            out[sym] = (cik, title)
    return out


def parse_nasdaq_directories(
    nasdaq_text: str,
    other_text: str,
    cik_map: dict[str, tuple[str, str]] | None = None,
) -> list[UniverseMember]:
    """Pure parser for Nasdaq Trader nasdaqlisted.txt + otherlisted.txt."""
    cik_map = cik_map or {}
    members: dict[str, UniverseMember] = {}

    for line in nasdaq_text.splitlines()[1:]:
        parts = line.split("|")
        if len(parts) < 8 or line.startswith("File Creation Time"):
            continue
        sym, name, _mkt, test_issue, fin_status, _lot, etf, nextshares = parts[:8]
        sym = sym.strip().upper()
        if not sym or test_issue == "Y" or etf == "Y" or nextshares == "Y":
            continue
        if fin_status not in ("N", ""):
            continue
        if not _VALID_SYMBOL_RE.match(sym):
            continue
        if len(sym) == 5 and sym[-1] in ("W", "R", "U", "P", "Q", "L", "M", "O", "Z"):
            continue
        if _EXCLUDE_NAME_RE.search(name):
            continue
        cik, _ = cik_map.get(sym, (None, ""))
        members[sym] = UniverseMember(
            ticker=sym,
            name=name.strip(),
            exchange="NASDAQ",
            cik=cik,
            is_adr=bool(_ADR_NAME_RE.search(name)),
        )

    for line in other_text.splitlines()[1:]:
        parts = line.split("|")
        if len(parts) < 8 or line.startswith("File Creation Time"):
            continue
        act_sym, name, exch, _cqs, etf, _lot, test_issue, _nasdaq_sym = parts[:8]
        sym = act_sym.strip().upper()
        if not sym or test_issue == "Y" or etf == "Y":
            continue
        if "$" in sym or "/" in sym or "^" in sym or "+" in sym:
            continue
        yf_sym = sym.replace(".", "-")
        if not _VALID_SYMBOL_RE.match(yf_sym):
            continue
        if _EXCLUDE_NAME_RE.search(name):
            continue
        cik, _ = cik_map.get(sym, cik_map.get(yf_sym, (None, "")))
        members[yf_sym] = UniverseMember(
            ticker=yf_sym,
            name=name.strip(),
            exchange=EXCHANGE_MAP.get(exch.strip(), exch.strip() or "OTHER"),
            cik=cik,
            is_adr=bool(_ADR_NAME_RE.search(name)),
        )

    return sorted(members.values(), key=lambda m: m.ticker)


def fetch_us_equity_universe() -> list[UniverseMember]:
    """Fetch all US-listed common stocks and ADRs from Nasdaq Trader + SEC CIK map."""
    nasdaq_text = fetch_text(NASDAQ_LISTED_URL, ns="universe", ttl_days=1)
    other_text = fetch_text(OTHER_LISTED_URL, ns="universe", ttl_days=1)
    cik_map = load_sec_cik_map()
    if nasdaq_text or other_text:
        return parse_nasdaq_directories(nasdaq_text, other_text, cik_map)
    return [
        UniverseMember(ticker=sym, name=title, exchange="US", cik=cik)
        for sym, (cik, title) in sorted(cik_map.items())
        if _VALID_SYMBOL_RE.match(sym)
    ]


def _price_cache_dir() -> Path:
    d = cache_root() / "prices_1d"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _normalize_ohlcv(df: pd.DataFrame) -> pd.DataFrame:
    if df is None or df.empty:
        return pd.DataFrame()
    out = df.copy()
    if isinstance(out.columns, pd.MultiIndex):
        out.columns = [c[0] for c in out.columns]
    rename = {}
    for c in out.columns:
        cl = str(c).lower().replace(" ", "_")
        if cl == "open":
            rename[c] = "Open"
        elif cl == "high":
            rename[c] = "High"
        elif cl == "low":
            rename[c] = "Low"
        elif cl == "close":
            rename[c] = "Close"
        elif cl in ("adj_close", "adjclose"):
            rename[c] = "AdjClose"
        elif cl == "volume":
            rename[c] = "Volume"
    out = out.rename(columns=rename)
    keep = [c for c in ("Open", "High", "Low", "Close", "AdjClose", "Volume") if c in out.columns]
    if "Close" not in keep:
        return pd.DataFrame()
    out = out[keep].copy()
    idx = pd.to_datetime(out.index)
    if getattr(idx, "tz", None) is not None:
        idx = idx.tz_localize(None)
    out.index = idx.normalize()
    out = out[~out.index.duplicated(keep="last")].sort_index()
    out = out.dropna(subset=["Close"])
    return out


def _read_cached_price(symbol: str, end_date: date) -> pd.DataFrame | None:
    safe = symbol.replace("/", "_").upper()
    data_root = Path(os.environ.get("CLEARFILLS_DATA_DIR", "")) if os.environ.get("CLEARFILLS_DATA_DIR") else None
    candidates = [_price_cache_dir() / f"{safe}.parquet"]
    if data_root is not None:
        candidates.extend([data_root / "1d" / f"{safe}.parquet", data_root / "1d_sp500" / f"{safe}.parquet"])
    for p in candidates:
        if p.exists():
            try:
                df = _normalize_ohlcv(pd.read_parquet(p))
                if not df.empty and df.index.max().date() >= end_date - timedelta(days=3):
                    return df
            except Exception:
                continue
    return None


def _cache_written_after_close(p: Path, session: date) -> bool:
    written = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc)
    return written >= session_close(session)


def _read_completed_cached_price(symbol: str, session: date, start: date) -> pd.DataFrame | None:
    # Read only a cache containing the exact session, written after that session closed.
    safe = symbol.replace("/", "_").upper()
    candidates = [_price_cache_dir() / f"{safe}.parquet"]
    if os.environ.get("CLEARFILLS_DATA_DIR"):
        data_root = Path(os.environ["CLEARFILLS_DATA_DIR"])
        candidates.extend([data_root / "1d" / f"{safe}.parquet", data_root / "1d_sp500" / f"{safe}.parquet"])
    for p in candidates:
        if p.exists():
            try:
                if not _cache_written_after_close(p, session):
                    continue
                df = _normalize_ohlcv(pd.read_parquet(p))
                if df.empty or df.index.min().date() > start + timedelta(days=30):
                    continue
                df = df.loc[: pd.Timestamp(session)]
                if has_session_bar(df, session):
                    return df
            except Exception:
                continue
    return None


def _write_cached_price(symbol: str, df: pd.DataFrame, *, fetched_at: datetime | None = None) -> None:
    if df.empty:
        return
    safe = symbol.replace("/", "_").upper()
    p = _price_cache_dir() / f"{safe}.parquet"
    tmp = p.with_suffix(".tmp.parquet")
    df.to_parquet(tmp)
    if fetched_at is not None:
        ts = fetched_at.timestamp()
        os.utime(tmp, (ts, ts))
    tmp.replace(p)


def _download_chunk(chunk: list[str], start: str, end: str) -> dict[str, pd.DataFrame]:
    result: dict[str, pd.DataFrame] = {}
    if not chunk:
        return result
    try:
        raw = yf.download(
            tickers=chunk,
            start=start,
            end=end,
            interval="1d",
            auto_adjust=True,
            progress=False,
            threads=True,
            group_by="ticker",
        )
    except Exception as exc:
        log.warning("yfinance bulk chunk failed (%d syms): %s", len(chunk), exc)
        return result

    if raw is None or raw.empty:
        return result

    if len(chunk) == 1:
        df = _normalize_ohlcv(raw)
        if not df.empty:
            result[chunk[0]] = df
        return result

    if isinstance(raw.columns, pd.MultiIndex):
        lvl0 = set(raw.columns.get_level_values(0))
        for sym in chunk:
            if sym in lvl0:
                sub = _normalize_ohlcv(raw[sym])
                if not sub.empty:
                    result[sym] = sub
    return result


def fetch_prices_bulk(
    symbols: Iterable[str],
    *,
    start: date,
    end: date,
    chunk_size: int = 120,
    max_workers: int = 4,
    use_cache: bool = True,
    completed_session: bool = False,
) -> dict[str, pd.DataFrame]:
    """Fetch daily OHLCV for many symbols using cache + chunked yfinance download.

    Strictly returns frames truncated to <= end for point-in-time safety.
    """
    if completed_session:
        return _fetch_completed_prices(
            symbols, start=start, end=end, chunk_size=chunk_size,
            max_workers=max_workers, use_cache=use_cache,
        )
    unique = sorted({s.upper().strip() for s in symbols if s and s.strip()})
    prices: dict[str, pd.DataFrame] = {}
    missing: list[str] = []
    end_ts = pd.Timestamp(end)

    for sym in unique:
        if use_cache:
            cached = _read_cached_price(sym, end)
            if cached is not None and cached.index.min().date() <= start + timedelta(days=30):
                sliced = cached.loc[:end_ts]
                if not sliced.empty:
                    prices[sym] = sliced
                continue
        missing.append(sym)

    if missing:
        start_s = start.isoformat()
        end_s = (end + timedelta(days=1)).isoformat()
        chunks = [missing[i : i + chunk_size] for i in range(0, len(missing), chunk_size)]
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(_download_chunk, ch, start_s, end_s) for ch in chunks]
            for fut in as_completed(futs):
                got = fut.result()
                for sym, df in got.items():
                    if use_cache:
                        _write_cached_price(sym, df)
                    sliced = df.loc[:end_ts]
                    if not sliced.empty:
                        prices[sym] = sliced

    return prices


def _fetch_completed_prices(
    symbols: Iterable[str],
    *,
    start: date,
    end: date,
    chunk_size: int,
    max_workers: int,
    use_cache: bool,
) -> dict[str, pd.DataFrame]:
    session = resolve_radar_session(end)
    unique = sorted({s.upper().strip() for s in symbols if s and s.strip()})
    prices: dict[str, pd.DataFrame] = {}
    missing: list[str] = []

    for sym in unique:
        if use_cache:
            cached = _read_completed_cached_price(sym, session, start)
            if cached is not None:
                prices[sym] = cached
                continue
        missing.append(sym)

    def download(chunk: list[str]) -> tuple[datetime, dict[str, pd.DataFrame]]:
        started = radar_now()
        return started, _download_chunk(chunk, start.isoformat(), (session + timedelta(days=1)).isoformat())

    if missing:
        chunks = [missing[i : i + chunk_size] for i in range(0, len(missing), chunk_size)]
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [ex.submit(download, ch) for ch in chunks]
            for fut in as_completed(futs):
                started, got = fut.result()
                if started < session_close(session):
                    continue
                for sym, raw in got.items():
                    df = _normalize_ohlcv(raw)
                    if df.empty:
                        continue
                    df = df.loc[: pd.Timestamp(session)]
                    if not has_session_bar(df, session):
                        continue
                    prices[sym] = df
                    if use_cache:
                        # A historical run must not replace newer completed data
                        # in the cache shared with other desk components.
                        p = _price_cache_dir() / f"{sym.replace('/', '_').upper()}.parquet"
                        if p.exists():
                            try:
                                existing = _normalize_ohlcv(pd.read_parquet(p))
                                if not existing.empty:
                                    last = existing.index.max().date()
                                    if last > session and _cache_written_after_close(p, last):
                                        continue
                            except Exception:
                                pass
                        _write_cached_price(sym, df, fetched_at=started)
    return prices


def filter_liquid_universe(
    members: list[UniverseMember],
    prices: dict[str, pd.DataFrame],
    as_of: date,
    *,
    min_price_usd: float = 3.0,
    min_adv20_usd: float = 5_000_000.0,
    min_history_days: int = 60,
) -> list[UniverseMember]:
    """Point-in-time liquidity filter on as_of (strictly <= as_of)."""
    as_of_ts = pd.Timestamp(as_of)
    liquid: list[UniverseMember] = []

    for m in members:
        df = prices.get(m.ticker)
        if df is None or df.empty:
            continue
        sub = df.loc[:as_of_ts]
        if len(sub) < min_history_days:
            continue
        last_dt = sub.index[-1].date()
        if (as_of - last_dt).days > 7:
            continue
        close = float(sub["Close"].iloc[-1])
        if not np.isfinite(close) or close <= min_price_usd:
            continue
        tail20 = sub.tail(20)
        if "Volume" not in tail20.columns:
            continue
        dv = (tail20["Close"] * tail20["Volume"]).dropna()
        if len(dv) < 10:
            continue
        adv20 = float(dv.mean())
        if not np.isfinite(adv20) or adv20 < min_adv20_usd:
            continue
        liquid.append(
            UniverseMember(
                ticker=m.ticker,
                name=m.name,
                exchange=m.exchange,
                cik=m.cik,
                sector=m.sector,
                is_adr=m.is_adr,
                price=close,
                adv20_usd=adv20,
            )
        )

    return liquid
