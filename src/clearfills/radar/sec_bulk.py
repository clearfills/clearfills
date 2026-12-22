"""Bulk SEC EDGAR data loaders (100% free, strictly point-in-time).

Provides three Stage-1 universe-wide triggers so fundamental accelerators, earnings
reporters, and insider clusters surface BEFORE price breaks out:
  1. SEC EFTS 8-K Item 2.02 (earnings reports filed in trailing 5 trading days).
  2. SEC DERA Financial Statement Data Sets (quarterly XBRL revenue YoY growth &
     acceleration — research S4_rev_accel, strictly gated on filed < as_of).
  3. SEC DERA Form 3/4/5 Insider Data Sets + SEC EFTS Form 4 open-market purchase
     scanner (research S5_insider_cluster, strictly gated on filing_date <= as_of).
"""
from __future__ import annotations

import io
import logging
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import quote_plus

import numpy as np
import pandas as pd

from clearfills.radar.cache import SEC_UA, cache_root, fetch_json, fetch_text
from clearfills.radar.signals.insider import InsiderPurchase, parse_form4_xml

log = logging.getLogger(__name__)

EFTS_API = "https://efts.sec.gov/LATEST/search-index"
DERA_FS_URL = "https://www.sec.gov/files/dera/data/financial-statement-data-sets/{q}.zip"
DERA_F345_URL = "https://www.sec.gov/files/structureddata/data/insider-transactions-data-sets/{q}_form345.zip"

REVENUE_TAGS: frozenset[str] = frozenset(
    {
        "Revenues",
        "RevenueFromContractWithCustomerExcludingAssessedTax",
        "SalesRevenueNet",
        "RevenueFromContractWithCustomerIncludingAssessedTax",
    }
)


from clearfills.radar.signals.fundamentals import RevAccelFact

def fetch_8k_202_ciks(
    as_of: date,
    *,
    calendar_days: int = 7,
    max_pages: int = 8,
) -> dict[str, date]:
    """Paginated SEC EFTS query for 8-K Item 2.02 filings in [as_of - calendar_days, as_of].

    Default calendar_days=7 covers 5 trading days cleanly across weekends.
    Returns mapping of 10-digit CIK -> latest 8-K Item 2.02 filing date (<= as_of).
    """
    start_s = (as_of - timedelta(days=calendar_days)).isoformat()
    end_s = as_of.isoformat()
    q = quote_plus('"2.02"')
    out: dict[str, date] = {}

    for page in range(max_pages):
        offset = page * 100
        url = f"{EFTS_API}?forms=8-K&q={q}&dateRange=custom&startdt={start_s}&enddt={end_s}&from={offset}"
        data = fetch_json(url, ns="sec_8k202", cache_key=f"8k202:{start_s}:{end_s}:{offset}", ttl_days=30)
        hits = (data.get("hits") or {}).get("hits") or [] if isinstance(data, dict) else []
        if not hits:
            break
        for h in hits:
            src = h.get("_source") or {}
            items = src.get("items") or []
            if "2.02" not in items:
                continue
            fdt_s = src.get("file_date", "")
            try:
                fdt = date.fromisoformat(fdt_s)
            except ValueError:
                continue
            if fdt > as_of:
                continue
            for raw_cik in src.get("ciks") or []:
                cik10 = f"{int(raw_cik):010d}" if str(raw_cik).isdigit() else str(raw_cik)
                if cik10 not in out or fdt > out[cik10]:
                    out[cik10] = fdt
        if len(hits) < 100:
            break
    return out


def _download_binary(url: str, dest: Path, timeout: int = 90) -> bool:
    if dest.exists() and dest.stat().st_size > 1024:
        return True
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": SEC_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            tmp = dest.with_suffix(".tmp")
            with tmp.open("wb") as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
            tmp.replace(dest)
        return True
    except Exception as exc:
        log.debug("Bulk SEC download unavailable for %s: %s", url, exc)
        return False


def default_dera_quarters(as_of: date) -> list[str]:
    """Return trailing 8 calendar quarters up to as_of (for complete YoY + acceleration)."""
    y, q = as_of.year, (as_of.month - 1) // 3 + 1
    out: list[str] = []
    for _ in range(8):
        out.append(f"{y}q{q}")
        q -= 1
        if q == 0:
            q = 4
            y -= 1
    return sorted(out)


def load_dera_rev_accel_table(
    quarters: list[str] | None = None,
    *,
    as_of: date | None = None,
) -> pd.DataFrame:
    """Download & parse SEC DERA Financial Statement Data Sets into a compact PIT revenue table.

    Columns: cik (str10), filed (date), ddate (date), rev (float), rev_yoy (float),
             rev_yoy_prev (float), rev_accel_pp (float), adsh (str).
    Cached as a single parquet under /tmp/radar-cache/dera_fs/ so repeated runs take <50ms.
    """
    qs = sorted(quarters or default_dera_quarters(as_of or date.today()))
    fs_dir = cache_root() / "dera_fs"
    fs_dir.mkdir(parents=True, exist_ok=True)
    table_path = fs_dir / f"rev_accel_v3_{qs[0]}_{qs[-1]}.parquet"
    if table_path.exists():
        try:
            return pd.read_parquet(table_path)
        except Exception:
            pass

    frames: list[pd.DataFrame] = []
    for q in qs:
        zp = fs_dir / f"{q}.zip"
        if not _download_binary(DERA_FS_URL.format(q=q), zp):
            continue
        try:
            with zipfile.ZipFile(zp) as zf:
                with zf.open("sub.txt") as fsub:
                    sub = pd.read_csv(
                        fsub,
                        sep="	",
                        usecols=["adsh", "cik", "form", "filed"],
                        dtype={"adsh": str, "cik": str, "form": str, "filed": str},
                        low_memory=False,
                    )
                sub = sub[sub["form"].isin(("10-Q", "10-K", "10-Q/A", "10-K/A"))].copy()
                adsh_set = set(sub["adsh"])
                with zf.open("num.txt") as fnum:
                    num = pd.read_csv(
                        fnum,
                        sep="	",
                        usecols=["adsh", "tag", "ddate", "qtrs", "uom", "value", "coreg"],
                        dtype={"adsh": str, "tag": str, "ddate": str, "uom": str, "coreg": str},
                        low_memory=False,
                    )
                num = num[
                    num["adsh"].isin(adsh_set)
                    & num["tag"].isin(REVENUE_TAGS)
                    & (num["qtrs"] == 1)
                    & (num["uom"] == "USD")
                    & (num["coreg"].isna() | (num["coreg"] == ""))
                ].copy()
                num["value"] = pd.to_numeric(num["value"], errors="coerce")
                num = num.dropna(subset=["value"])
                num = num[num["value"] > 0]
                if num.empty:
                    continue
                merged = num.merge(sub[["adsh", "cik", "filed"]], on="adsh", how="inner")
                frames.append(merged[["cik", "filed", "ddate", "value", "adsh"]])
        except Exception as exc:
            log.warning("Failed parsing DERA FS %s: %s", q, exc)
            continue

    if not frames:
        return pd.DataFrame(columns=["cik", "filed", "ddate", "rev", "rev_yoy", "rev_yoy_prev", "rev_accel_pp", "adsh"])

    raw = pd.concat(frames, ignore_index=True)
    raw["cik"] = raw["cik"].astype(str).str.strip().str.zfill(10)
    raw["filed_dt"] = pd.to_datetime(raw["filed"], format="%Y%m%d", errors="coerce")
    raw["ddate_dt"] = pd.to_datetime(raw["ddate"], format="%Y%m%d", errors="coerce")
    raw = raw.dropna(subset=["filed_dt", "ddate_dt"])

    # For each (cik, ddate, filed_dt), keep the largest revenue tag (consolidated total)
    raw = raw.sort_values(["cik", "filed_dt", "ddate_dt", "value"], ascending=[True, True, True, False])
    raw = raw.drop_duplicates(subset=["cik", "filed_dt", "ddate_dt"], keep="first")

    # Compute YoY growth strictly using facts filed on or before each filing's filed_dt
    # Each 10-Q/10-K includes comparative prior-year quarter (~365d earlier), so match within [340, 390] days
    out_rows: list[dict] = []
    for cik, grp in raw.groupby("cik", sort=False):
        # Keep the latest ddate reported in each filing (the newly announced quarter)
        grp = grp.sort_values(["filed_dt", "ddate_dt"])
        # Build history of (ddate_dt -> rev) known as of each filed_dt
        known: dict[pd.Timestamp, float] = {}
        yoy_history: list[tuple[pd.Timestamp, pd.Timestamp, float, float, str, float | None]] = []

        for filed_dt, fgrp in grp.groupby("filed_dt", sort=True):
            for _, r in fgrp.iterrows():
                known[r["ddate_dt"]] = float(r["value"])
            # Evaluate the newest quarter reported in this filing
            newest = fgrp.iloc[-1]
            cur_d = newest["ddate_dt"]
            cur_rev = float(newest["value"])
            # Find prior-year same quarter in known (within 340..390 days prior)
            py_rev = None
            best_diff = 999
            for kd, kv in known.items():
                diff = (cur_d - kd).days
                if 340 <= diff <= 390 and abs(diff - 365) < best_diff:
                    best_diff = abs(diff - 365)
                    py_rev = kv
            if py_rev is None or py_rev <= 0:
                continue
            yoy = cur_rev / py_rev - 1.0
            # Prior quarter YoY (most recent earlier ddate ~70..120 days before cur_d)
            prev_yoy = None
            for prev_d, _pf, _pr, py_val, _pa, _pacc in reversed(yoy_history):
                gap = (cur_d - prev_d).days
                if 65 <= gap <= 125:
                    prev_yoy = py_val
                    break
            accel_pp = (yoy - prev_yoy) * 100.0 if prev_yoy is not None else np.nan
            # Detect whether any of the trailing 3 prior quarters (within 365d) had an M&A/step-change
            # jump (>= +50pp single-quarter acceleration to >= 60% YoY), strictly using prior filings.
            prior_4q_step = False
            for idx_h in range(len(yoy_history)):
                h_d, _hf, _hr, h_yoy, _ha, h_acc = yoy_history[idx_h]
                if 0 < (cur_d - h_d).days <= 365:
                    if h_yoy >= 0.60 and h_acc is not None and h_acc >= 50.0:
                        prior_4q_step = True
                        break
            yoy_history.append((cur_d, filed_dt, cur_rev, yoy, str(newest["adsh"]), float(accel_pp) if np.isfinite(accel_pp) else None))
            out_rows.append(
                {
                    "cik": cik,
                    "filed": filed_dt.date(),
                    "ddate": cur_d.date(),
                    "rev": cur_rev,
                    "prior_rev": float(py_rev),
                    "rev_yoy": float(yoy),
                    "rev_yoy_prev": float(prev_yoy) if prev_yoy is not None else np.nan,
                    "rev_accel_pp": float(accel_pp) if np.isfinite(accel_pp) else np.nan,
                    "prior_4q_step_change": bool(prior_4q_step),
                    "adsh": str(newest["adsh"]),
                }
            )

    res = pd.DataFrame(out_rows)
    if not res.empty:
        res = res.sort_values(["cik", "filed", "ddate"]).reset_index(drop=True)
        tmp = table_path.with_suffix(".tmp.parquet")
        res.to_parquet(tmp, index=False)
        tmp.replace(table_path)
    return res


def get_pit_rev_accel(
    rev_df: pd.DataFrame,
    as_of: date,
    *,
    max_age_days: int = 160,
) -> dict[str, RevAccelFact]:
    """Pure point-in-time lookup: latest XBRL revenue fact per CIK with filed < as_of."""
    if rev_df is None or rev_df.empty:
        return {}
    min_filed = as_of - timedelta(days=max_age_days)
    sub = rev_df[(rev_df["filed"] < as_of) & (rev_df["filed"] >= min_filed)]
    if sub.empty:
        return {}
    latest = sub.sort_values(["filed", "ddate"]).drop_duplicates(subset=["cik"], keep="last")
    out: dict[str, RevAccelFact] = {}
    for _, r in latest.iterrows():
        cik = str(r["cik"])
        out[cik] = RevAccelFact(
            cik=cik,
            filed=r["filed"],
            period_end=r["ddate"],
            revenue=float(r["rev"]),
            rev_yoy=float(r["rev_yoy"]),
            rev_yoy_prev=float(r["rev_yoy_prev"]) if pd.notna(r["rev_yoy_prev"]) else None,
            rev_accel_pp=float(r["rev_accel_pp"]) if pd.notna(r["rev_accel_pp"]) else None,
            adsh=str(r.get("adsh", "")),
            prior_revenue=float(r["prior_rev"]) if "prior_rev" in r and pd.notna(r["prior_rev"]) else None,
            prior_4q_step_change=bool(r["prior_4q_step_change"]) if "prior_4q_step_change" in r and pd.notna(r["prior_4q_step_change"]) else False,
        )
    return out


def load_dera_insider_table(quarters: list[str] | None = None, *, as_of: date | None = None) -> pd.DataFrame:
    """Download & parse SEC DERA Form 3/4/5 insider zips for open-market buys (TRANS_CODE == 'P')."""
    qs = sorted(quarters or default_dera_quarters(as_of or date.today())[-5:])
    f_dir = cache_root() / "dera_f345"
    f_dir.mkdir(parents=True, exist_ok=True)
    table_path = f_dir / f"insider_p_{qs[0]}_{qs[-1]}.parquet"
    if table_path.exists():
        try:
            return pd.read_parquet(table_path)
        except Exception:
            pass

    frames: list[pd.DataFrame] = []
    for q in qs:
        zp = f_dir / f"{q}_form345.zip"
        if not _download_binary(DERA_F345_URL.format(q=q), zp):
            continue
        try:
            with zipfile.ZipFile(zp) as zf:
                with zf.open("SUBMISSION.tsv") as fsub:
                    sub = pd.read_csv(
                        fsub,
                        sep="	",
                        usecols=["ACCESSION_NUMBER", "FILING_DATE", "ISSUERCIK", "ISSUERTRADINGSYMBOL"],
                        dtype=str,
                        low_memory=False,
                    )
                with zf.open("REPORTINGOWNER.tsv") as fown:
                    own = pd.read_csv(
                        fown,
                        sep="	",
                        usecols=["ACCESSION_NUMBER", "RPTOWNERNAME", "RPTOWNER_TITLE"],
                        dtype=str,
                        low_memory=False,
                    ).drop_duplicates(subset=["ACCESSION_NUMBER"])
                with zf.open("NONDERIV_TRANS.tsv") as ftx:
                    tx = pd.read_csv(
                        ftx,
                        sep="	",
                        usecols=["ACCESSION_NUMBER", "TRANS_CODE", "TRANS_SHARES", "TRANS_PRICEPERSHARE"],
                        dtype={"ACCESSION_NUMBER": str, "TRANS_CODE": str},
                        low_memory=False,
                    )
                tx = tx[tx["TRANS_CODE"].str.upper().str.strip() == "P"].copy()
                tx["shares"] = pd.to_numeric(tx["TRANS_SHARES"], errors="coerce")
                tx["price"] = pd.to_numeric(tx["TRANS_PRICEPERSHARE"], errors="coerce")
                tx = tx.dropna(subset=["shares", "price"])
                tx = tx[(tx["shares"] > 0) & (tx["price"] > 0)]
                if tx.empty:
                    continue
                tx["value_usd"] = tx["shares"] * tx["price"]
                m = tx.merge(sub, on="ACCESSION_NUMBER", how="inner").merge(own, on="ACCESSION_NUMBER", how="left")
                frames.append(m)
        except Exception as exc:
            log.warning("Failed parsing DERA F345 %s: %s", q, exc)
            continue

    if not frames:
        return pd.DataFrame(columns=["cik", "ticker", "filing_date", "owner_name", "owner_title", "shares", "price", "value_usd", "adsh"])

    raw = pd.concat(frames, ignore_index=True)
    raw["cik"] = raw["ISSUERCIK"].astype(str).str.strip().str.zfill(10)
    raw["ticker"] = raw["ISSUERTRADINGSYMBOL"].astype(str).str.upper().str.strip()
    raw["filing_date"] = pd.to_datetime(raw["FILING_DATE"], format="%d-%b-%Y", errors="coerce").dt.date
    raw = raw.dropna(subset=["filing_date"])
    res = pd.DataFrame(
        {
            "cik": raw["cik"],
            "ticker": raw["ticker"],
            "filing_date": raw["filing_date"],
            "owner_name": raw["RPTOWNERNAME"].fillna("").astype(str).str.strip(),
            "owner_title": raw["RPTOWNER_TITLE"].fillna("").astype(str).str.strip(),
            "shares": raw["shares"].astype(float),
            "price": raw["price"].astype(float),
            "value_usd": raw["value_usd"].astype(float),
            "adsh": raw["ACCESSION_NUMBER"].astype(str),
        }
    )
    tmp = table_path.with_suffix(".tmp.parquet")
    res.to_parquet(tmp, index=False)
    tmp.replace(table_path)
    return res


def get_pit_insider_purchases(
    insider_df: pd.DataFrame,
    as_of: date,
    *,
    window_days: int = 30,
) -> dict[str, list[InsiderPurchase]]:
    """Pure point-in-time lookup of Form 4 open-market purchases by 10-digit CIK in [as_of-window, as_of]."""
    if insider_df is None or insider_df.empty:
        return {}
    cutoff = as_of - timedelta(days=window_days)
    sub = insider_df[(insider_df["filing_date"] >= cutoff) & (insider_df["filing_date"] <= as_of)]
    if sub.empty:
        return {}
    out: dict[str, list[InsiderPurchase]] = {}
    for _, r in sub.iterrows():
        cik = str(r["cik"])
        cik_int = str(int(cik)) if cik.isdigit() else cik
        adsh = str(r.get("adsh", "")).replace("-", "")
        url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh}" if adsh else ""
        out.setdefault(cik, []).append(
            InsiderPurchase(
                ticker=str(r.get("ticker", "")),
                filing_date=r["filing_date"],
                owner_name=str(r["owner_name"]),
                owner_title=str(r.get("owner_title", "")),
                shares=float(r["shares"]),
                price=float(r["price"]),
                value_usd=float(r["value_usd"]),
                source_url=url,
            )
        )
    return out


def fetch_efts_form4_open_market(
    as_of: date,
    *,
    window_days: int = 30,
    max_filings: int = 120,
    valid_ciks: set[str] | None = None,
) -> dict[str, list[InsiderPurchase]]:
    """Live/recent SEC EFTS Form 4 scanner for dates after the latest quarterly DERA zip.

    Searches Form 4 filings containing open-market purchase XML ('transactionCode' + 'P')
    and parses the raw Form 4 XML (cached per accession) strictly <= as_of.
    """
    start_s = (as_of - timedelta(days=window_days)).isoformat()
    end_s = as_of.isoformat()
    q = quote_plus('"open market" OR "Purchase"')
    url = f"{EFTS_API}?forms=4&q={q}&dateRange=custom&startdt={start_s}&enddt={end_s}"
    data = fetch_json(url, ns="sec_f4_efts", cache_key=f"f4om:{start_s}:{end_s}", ttl_days=14)
    hits = (data.get("hits") or {}).get("hits") or [] if isinstance(data, dict) else []

    out: dict[str, list[InsiderPurchase]] = {}
    parsed_count = 0
    for h in hits:
        if parsed_count >= max_filings:
            break
        src = h.get("_source") or {}
        fdt_s = src.get("file_date", "")
        try:
            fdt = date.fromisoformat(fdt_s)
        except ValueError:
            continue
        if fdt > as_of:
            continue
        ciks = [f"{int(c):010d}" for c in (src.get("ciks") or []) if str(c).isdigit()]
        target_cik = next((c for c in ciks if valid_ciks is None or c in valid_ciks), None)
        if not target_cik:
            continue
        adsh = str(src.get("adsh", "")).replace("-", "")
        raw_id = str(h.get("_id", ""))
        xml_name = raw_id.split(":")[-1] if ":" in raw_id else ""
        if not adsh or not xml_name or not xml_name.lower().endswith(".xml"):
            continue
        cik_int = str(int(target_cik))
        xml_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh}/{xml_name}"
        xml_text = fetch_text(xml_url, ns="sec_form4", cache_key=xml_url, ttl_days=30)
        buys = parse_form4_xml(xml_text, ticker="", filing_date=fdt, source_url=xml_url)
        if buys:
            out.setdefault(target_cik, []).extend(buys)
        parsed_count += 1
    return out
