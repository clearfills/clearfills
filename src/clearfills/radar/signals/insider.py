"""Insider Cluster Buying pure signal module (SEC EDGAR Form 4).

Strictly point-in-time: only Form 4 filings with filing_date in [as_of - window_days, as_of].
Filters for open-market purchases (transactionCode == 'P', shares > 0, price > 0) and rewards
cluster buying (>= 2 distinct reporting owners purchasing >= $100k aggregate).
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Sequence

import numpy as np

from clearfills.radar.cache import fetch_json, fetch_text
from clearfills.radar.types import SignalResult

EFTS_API = "https://efts.sec.gov/LATEST/search-index"


@dataclass(frozen=True)
class InsiderPurchase:
    """Single open-market Form 4 purchase (code 'P')."""

    ticker: str
    filing_date: date
    owner_name: str
    owner_title: str = ""
    shares: float = 0.0
    price: float = 0.0
    value_usd: float = 0.0
    source_url: str = ""


def parse_form4_xml(xml_text: str, *, ticker: str, filing_date: date, source_url: str = "") -> list[InsiderPurchase]:
    """Pure XML parser for SEC Form 4 open-market purchases (transactionCode == 'P')."""
    if not xml_text or "<ownershipDocument" not in xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    owner_name = (root.findtext(".//reportingOwner/reportingOwnerId/rptOwnerName") or "").strip()
    owner_title = (root.findtext(".//reportingOwner/reportingOwnerRelationship/officerTitle") or "").strip()
    if not owner_name:
        return []

    purchases: list[InsiderPurchase] = []
    for tx in root.findall(".//nonDerivativeTable/nonDerivativeTransaction"):
        code = (tx.findtext(".//transactionCoding/transactionCode") or "").strip().upper()
        if code != "P":
            continue
        sh_s = tx.findtext(".//transactionAmounts/transactionShares/value")
        pr_s = tx.findtext(".//transactionAmounts/transactionPricePerShare/value")
        try:
            shares = float(sh_s) if sh_s else 0.0
            price = float(pr_s) if pr_s else 0.0
        except ValueError:
            continue
        if shares <= 0 or price <= 0:
            continue
        purchases.append(
            InsiderPurchase(
                ticker=ticker,
                filing_date=filing_date,
                owner_name=owner_name,
                owner_title=owner_title,
                shares=shares,
                price=price,
                value_usd=shares * price,
                source_url=source_url,
            )
        )
    return purchases


def fetch_insider_clusters_bulk(
    ticker_by_cik: dict[str, str],
    as_of: date,
    *,
    window_days: int = 30,
    max_filings: int = 60,
) -> dict[str, list[InsiderPurchase]]:
    """Query SEC EFTS for recent Form 4 filings with open-market buys (free, polite).

    Uses SEC submissions API per targeted CIK when ticker_by_cik is small (<= 40)
    or EFTS bulk scan otherwise.
    """
    start_dt = as_of - timedelta(days=window_days)
    out: dict[str, list[InsiderPurchase]] = {}

    if not ticker_by_cik:
        return out

    # Targeted per-CIK submissions lookup (fast, exact, cached)
    checked = 0
    for cik, ticker in list(ticker_by_cik.items())[:max_filings]:
        cik10 = f"{int(cik):010d}" if cik.isdigit() else cik
        sub = fetch_json(f"https://data.sec.gov/submissions/CIK{cik10}.json", ns="sec_sub", ttl_days=1)
        recent = (sub.get("filings") or {}).get("recent") or {} if isinstance(sub, dict) else {}
        forms = recent.get("form") or []
        dates = recent.get("filingDate") or []
        acc_nums = recent.get("accessionNumber") or []
        prim_docs = recent.get("primaryDocument") or []

        cik_int = str(int(cik10))
        for form, fdt_s, acc, doc in zip(forms, dates, acc_nums, prim_docs):
            if form != "4":
                continue
            try:
                fdt = date.fromisoformat(fdt_s)
            except ValueError:
                continue
            if fdt > as_of:
                continue
            if fdt < start_dt:
                break
            if not doc:
                continue
            # Strip XSL prefix like 'xslF345X05/form4.xml' -> 'form4.xml'
            raw_doc = doc.split("/")[-1]
            acc_nodash = acc.replace("-", "")
            xml_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{raw_doc}"
            xml_text = fetch_text(xml_url, ns="sec_form4", cache_key=xml_url, ttl_days=30)
            buys = parse_form4_xml(xml_text, ticker=ticker, filing_date=fdt, source_url=xml_url)
            if buys:
                out.setdefault(ticker, []).extend(buys)
            checked += 1
            if checked >= max_filings * 3:
                break

    return out


def score_insider_cluster(
    ticker: str,
    as_of: date,
    purchases: Sequence[InsiderPurchase] = (),
    *,
    window_days: int = 30,
) -> SignalResult:
    """Pure function: score Form 4 open-market insider cluster buying strictly <= as_of."""
    cutoff = as_of - timedelta(days=window_days)
    valid = [
        p for p in purchases
        if cutoff <= p.filing_date <= as_of and p.value_usd > 0
    ]
    if not valid:
        return SignalResult(
            signal="insider_cluster",
            score=0.0,
            evidence=f"No Form 4 open-market buys in trailing {window_days}d",
            flags={"distinct_insiders": 0, "total_value_usd": 0.0, "is_cluster": False},
            as_of=as_of,
        )

    owners = sorted({p.owner_name.upper() for p in valid})
    n_insiders = len(owners)
    total_val = float(sum(p.value_usd for p in valid))
    is_cluster = n_insiders >= 2 and total_val >= 100_000.0

    # Score: cluster (>=2 insiders) strongly favored over single-insider buy
    s_count = float(np.clip((n_insiders - 1) / 3.0, 0.0, 1.0)) if n_insiders >= 2 else 0.15
    s_val = float(np.clip(np.log10(max(total_val, 10_000.0) / 10_000.0) / 2.5, 0.0, 1.0))
    score = float(np.clip(0.55 * s_count + 0.45 * s_val, 0.0, 1.0))
    if not is_cluster:
        score = min(score, 0.35)

    sources = tuple(dict.fromkeys(p.source_url for p in valid if p.source_url))
    label = "CLUSTER BUY" if is_cluster else "Insider buy"
    evidence = f"{label}: {n_insiders} insider(s) bought ${total_val:,.0f} open-market in trailing {window_days}d"

    return SignalResult(
        signal="insider_cluster",
        score=score,
        evidence=evidence,
        sources=sources[:5],
        flags={
            "distinct_insiders": n_insiders,
            "total_value_usd": round(total_val, 2),
            "is_cluster": is_cluster,
            "owners": owners[:5],
        },
        as_of=as_of,
    )
