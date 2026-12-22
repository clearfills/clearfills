"""Upcoming Catalyst Calendar pure signal module (BINARY EVENT RISK, NOT A BUY).

Free sources:
  1. ClinicalTrials.gov v2 API: Phase 2/3 primary completion & readout dates for listed biotechs.
  2. SEC EDGAR EFTS 8-K/10-Q mentions of PDUFA dates & FDA Advisory Committee meetings (filed <= as_of).
  3. Upcoming earnings dates from earnings calendar.

Every catalyst returned carries binary_event_risk=True and exact dates so the ranker
places it in 'upcoming catalysts (binary)' and NEVER treats it as a momentum buy.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Sequence
from urllib.parse import quote_plus

from clearfills.radar.cache import fetch_json
from clearfills.radar.signals.earnings import EarningsEvent
from clearfills.radar.types import SignalResult

CTGOV_API = "https://clinicaltrials.gov/api/v2/studies"
EFTS_API = "https://efts.sec.gov/LATEST/search-index"

_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")


@dataclass(frozen=True)
class CatalystEvent:
    """An upcoming binary catalyst knowable as of filed_date / submitted_date."""

    ticker: str
    event_type: str  # "CLINICAL_TRIAL" | "FDA_PDUFA" | "FDA_ADCOM" | "EARNINGS"
    event_date: date
    title: str
    known_as_of: date | None = None
    source_url: str = ""


def _parse_iso_partial(s: str | None) -> date | None:
    if not s:
        return None
    s = s.strip()
    try:
        if len(s) == 7:  # YYYY-MM -> use 15th as midpoint estimate
            y, m = s.split("-")
            return date(int(y), int(m), 15)
        if len(s) >= 10:
            return date.fromisoformat(s[:10])
    except ValueError:
        return None
    return None


def fetch_clinical_trials(
    ticker: str,
    sponsor_query: str,
    as_of: date,
    *,
    window_days: int = 90,
) -> list[CatalystEvent]:
    """Fetch upcoming Phase 2/3 ClinicalTrials.gov primary completion dates knowable by as_of."""
    if not sponsor_query:
        return []
    end_dt = as_of + timedelta(days=window_days)
    url = (
        f"{CTGOV_API}?query.spons={quote_plus(sponsor_query)}"
        f"&filter.overallStatus=ACTIVE_NOT_RECRUITING,RECRUITING,COMPLETED"
        f"&pageSize=25"
    )
    data = fetch_json(url, ns="ctgov", ttl_days=1)
    studies = data.get("studies", []) if isinstance(data, dict) else []
    out: list[CatalystEvent] = []

    for st in studies:
        proto = st.get("protocolSection", {})
        ident = proto.get("identificationModule", {})
        status = proto.get("statusModule", {})
        design = proto.get("designModule", {})
        phases = design.get("phases") or []
        if not any(p in ("PHASE2", "PHASE3") for p in phases):
            continue
        submit_dt = _parse_iso_partial((status.get("studyFirstSubmitDate") or ""))
        if submit_dt and submit_dt > as_of:
            continue  # strict point-in-time guard
        pcd = _parse_iso_partial((status.get("primaryCompletionDateStruct") or {}).get("date"))
        if pcd is None or not (as_of <= pcd <= end_dt):
            continue
        nct = ident.get("nctId", "")
        title = (ident.get("briefTitle") or nct)[:100]
        phase_lbl = "/".join(phases)
        out.append(
            CatalystEvent(
                ticker=ticker,
                event_type="CLINICAL_TRIAL",
                event_date=pcd,
                title=f"{phase_lbl} {nct}: {title}",
                known_as_of=submit_dt,
                source_url=f"https://clinicaltrials.gov/study/{nct}" if nct else "",
            )
        )
    return sorted(out, key=lambda c: c.event_date)


def fetch_fda_sec_catalysts(
    ticker: str,
    cik: str | None,
    as_of: date,
    *,
    lookback_days: int = 180,
) -> list[CatalystEvent]:
    """Check SEC EFTS 8-K/10-Q filings (filed <= as_of) for PDUFA / FDA Advisory Committee notices."""
    if not cik:
        return []
    start_s = (as_of - timedelta(days=lookback_days)).isoformat()
    end_s = as_of.isoformat()
    q = quote_plus('"PDUFA" OR "Advisory Committee" OR "Prescription Drug User Fee"')
    url = f"{EFTS_API}?q={q}&ciks={cik}&forms=8-K,10-Q&dateRange=custom&startdt={start_s}&enddt={end_s}"
    data = fetch_json(url, ns="sec_efts", ttl_days=1)
    hits = (data.get("hits") or {}).get("hits") or [] if isinstance(data, dict) else []
    out: list[CatalystEvent] = []
    for h in hits[:5]:
        src = h.get("_source") or {}
        fdate = _parse_iso_partial(src.get("file_date"))
        if fdate is None or fdate > as_of:
            continue
        adsh = str(src.get("adsh", "")).replace("-", "")
        cik_int = str(int(cik)) if cik.isdigit() else cik
        sec_url = f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{adsh}" if adsh else "https://www.sec.gov/edgar/searchedgar/companysearch"
        out.append(
            CatalystEvent(
                ticker=ticker,
                event_type="FDA_PDUFA",
                event_date=fdate + timedelta(days=30),
                title=f"SEC {src.get('form', '8-K')} FDA/PDUFA/AdCom mention (filed {fdate.isoformat()})",
                known_as_of=fdate,
                source_url=sec_url,
            )
        )
    return out


def fetch_catalysts(
    ticker: str,
    as_of: date,
    *,
    company_name: str = "",
    cik: str | None = None,
    earnings_events: Sequence[EarningsEvent] = (),
    include_biotech: bool = False,
    window_days: int = 45,
) -> list[CatalystEvent]:
    """Aggregate upcoming binary catalysts strictly knowable on as_of."""
    events: list[CatalystEvent] = []
    end_dt = as_of + timedelta(days=window_days)

    for e in earnings_events:
        if as_of < e.report_date <= end_dt and e.reported_eps is None:
            events.append(
                CatalystEvent(
                    ticker=ticker,
                    event_type="EARNINGS",
                    event_date=e.report_date,
                    title=f"Upcoming earnings ({e.report_date.isoformat()})",
                    known_as_of=as_of,
                    source_url=e.source_url or f"https://finance.yahoo.com/quote/{ticker}/analysis",
                )
            )

    if include_biotech and company_name:
        sponsor = company_name.split(",")[0].replace("Inc.", "").replace("Corp.", "").strip()
        events.extend(fetch_clinical_trials(ticker, sponsor, as_of, window_days=max(window_days, 90)))
        events.extend(fetch_fda_sec_catalysts(ticker, cik, as_of))

    return sorted(events, key=lambda c: c.event_date)


def score_catalysts(
    ticker: str,
    as_of: date,
    events: Sequence[CatalystEvent] = (),
    *,
    window_days: int = 60,
) -> SignalResult:
    """Pure function: flag upcoming binary catalysts (FDA/trial/earnings) with dates.

    NOTE: score reflects catalyst proximity/salience for the 'upcoming catalysts (binary)'
    watchlist category ONLY. It is NOT a directional buy signal.
    """
    end_dt = as_of + timedelta(days=window_days)
    upcoming = [
        ev for ev in events
        if as_of <= ev.event_date <= end_dt
        and (ev.known_as_of is None or ev.known_as_of <= as_of)
    ]
    if not upcoming:
        return SignalResult(
            signal="catalyst_calendar",
            score=0.0,
            evidence=f"No upcoming binary catalysts in next {window_days}d",
            flags={"binary_event_risk": False, "events": []},
            as_of=as_of,
        )

    upcoming.sort(key=lambda e: e.event_date)
    nearest = upcoming[0]
    days_away = max(0, (nearest.event_date - as_of).days)

    # Biotech FDA/Phase3 trials carry highest binary event salience
    type_weight = {
        "FDA_PDUFA": 1.0,
        "FDA_ADCOM": 1.0,
        "CLINICAL_TRIAL": 0.90,
        "EARNINGS": 0.65,
    }
    best_w = max(type_weight.get(ev.event_type, 0.5) for ev in upcoming)
    proximity = max(0.30, 1.0 - days_away / max(window_days, 1))
    score = round(min(1.0, best_w * proximity), 4)

    summaries = [f"{ev.event_type} {ev.event_date.isoformat()} ({ev.title[:65]})" for ev in upcoming[:3]]
    sources = tuple(dict.fromkeys(ev.source_url for ev in upcoming if ev.source_url))

    return SignalResult(
        signal="catalyst_calendar",
        score=score,
        evidence="BINARY EVENT RISK (not a buy): " + "; ".join(summaries),
        sources=sources,
        flags={
            "binary_event_risk": True,
            "nearest_date": nearest.event_date.isoformat(),
            "days_away": days_away,
            "event_types": sorted({ev.event_type for ev in upcoming}),
            "events": [
                {
                    "type": ev.event_type,
                    "date": ev.event_date.isoformat(),
                    "title": ev.title,
                    "source_url": ev.source_url,
                }
                for ev in upcoming[:5]
            ],
        },
        as_of=as_of,
    )
