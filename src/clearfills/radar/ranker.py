"""Pure composite ranker and category classifier for the Opportunity Radar (v2).

Categories:
  1. "trend leaders"
  2. "post-earnings follow-through"
  3. "upcoming catalysts (binary)"  -- binary event risk ONLY, never treated as momentum buy
  4. "insider clusters"
  5. "attention spikes"

Takeovers (is_takeover=True) are strictly excluded from momentum buys and listed separately.
Supports an optional predeclared precision filter (require_multi_signal=True) requiring
>= 2 independent directional signal families to agree (score >= 0.35).
"""
from __future__ import annotations

from datetime import date
from typing import Any, Mapping

from clearfills.radar.config import RadarConfig
from clearfills.radar.types import CATEGORIES, RadarCandidate, RadarReport, SignalResult, UniverseMember

# Independent directional signal families for multi-signal confirmation.
# Note: combo_accel_vcp (S8) is derived from rev_accel + trend_rs, so it is NOT counted separately.
INDEPENDENT_FAMILIES: tuple[str, ...] = (
    "earnings",
    "rev_accel",
    "trend_rs",
    "insider_cluster",
    "analyst_upgrades",
    "social_velocity",
)


def count_agreeing_families(
    signals: Mapping[str, SignalResult],
    *,
    min_score: float = 0.35,
) -> list[str]:
    """Return list of independent directional signal families with score >= min_score."""
    active: list[str] = []
    for fam in INDEPENDENT_FAMILIES:
        sr = signals.get(fam)
        if sr is not None and float(sr.score) >= min_score:
            active.append(fam)
    return active


def classify_category(signals: Mapping[str, SignalResult]) -> tuple[str, bool]:
    """Assign primary radar category and binary_event_risk flag from pure SignalResults."""
    cat_sig = signals.get("catalyst_calendar")
    binary_risk = bool(cat_sig and cat_sig.flags.get("binary_event_risk"))
    cat_score = cat_sig.score if cat_sig else 0.0

    earn_s = signals["earnings"].score if "earnings" in signals else 0.0
    trend_s = signals["trend_rs"].score if "trend_rs" in signals else 0.0
    ins_sig = signals.get("insider_cluster")
    ins_s = ins_sig.score if ins_sig else 0.0
    ins_cluster = bool(ins_sig and ins_sig.flags.get("is_cluster"))
    soc_s = signals["social_velocity"].score if "social_velocity" in signals else 0.0

    is_biotech_catalyst = bool(
        cat_sig
        and any(t in ("FDA_PDUFA", "FDA_ADCOM", "CLINICAL_TRIAL") for t in cat_sig.flags.get("event_types", []))
    )
    if is_biotech_catalyst and cat_score >= 0.45 and earn_s < 0.50:
        return "upcoming catalysts (binary)", True
    if ins_cluster and ins_s >= 0.45:
        return "insider clusters", binary_risk
    if earn_s >= 0.45:
        return "post-earnings follow-through", binary_risk
    if soc_s >= 0.55 and soc_s > trend_s:
        return "attention spikes", binary_risk
    if binary_risk and cat_score >= 0.55 and trend_s < 0.55:
        return "upcoming catalysts (binary)", True
    return "trend leaders", binary_risk


def build_evidence_summary(signals: Mapping[str, SignalResult], category: str) -> tuple[str, tuple[str, ...]]:
    """Produce a concise one-line evidence trail and deduplicated source URLs."""
    order = (
        "combo_accel_vcp",
        "rev_accel",
        "earnings",
        "trend_rs",
        "insider_cluster",
        "analyst_upgrades",
        "social_velocity",
        "catalyst_calendar",
    )
    if category == "post-earnings follow-through":
        order = ("earnings", "rev_accel", "trend_rs", "analyst_upgrades", "insider_cluster", "social_velocity", "catalyst_calendar")
    elif category == "upcoming catalysts (binary)":
        order = ("catalyst_calendar", "trend_rs", "rev_accel", "earnings", "analyst_upgrades", "insider_cluster", "social_velocity")
    elif category == "insider clusters":
        order = ("insider_cluster", "rev_accel", "trend_rs", "earnings", "analyst_upgrades", "catalyst_calendar", "social_velocity")
    elif category == "attention spikes":
        order = ("social_velocity", "trend_rs", "earnings", "rev_accel", "analyst_upgrades", "insider_cluster", "catalyst_calendar")

    parts: list[str] = []
    sources: list[str] = []
    for key in order:
        sig = signals.get(key)
        if sig is None or sig.score <= 0.0:
            continue
        parts.append(sig.evidence)
        for u in sig.sources:
            if u and u not in sources:
                sources.append(u)

    if not parts:
        return "No active signals", ()
    return " | ".join(parts[:3]), tuple(sources[:5])


def rank_candidates(
    as_of: date,
    members: list[UniverseMember],
    signals_by_ticker: Mapping[str, dict[str, SignalResult]],
    config: RadarConfig,
    *,
    universe_size: int,
    require_multi_signal: bool = False,
    metadata: dict[str, Any] | None = None,
) -> RadarReport:
    """Pure composite ranker: scores, filters takeovers, optionally enforces multi-signal precision, ranks top N."""
    weights = config.weights
    top_n = int(config.thresholds.get("top_n", 25))
    min_score = float(config.thresholds.get("min_composite_score", 0.22))
    fam_min_score = float(config.thresholds.get("multi_signal_min_score", 0.35))
    min_families = int(config.thresholds.get("multi_signal_min_families", 2))

    takeover_excluded: list[dict[str, Any]] = []
    scored_rows: list[tuple[float, UniverseMember, str, bool, dict[str, SignalResult], str, tuple[str, ...]]] = []

    for m in members:
        sigs = signals_by_ticker.get(m.ticker)
        if not sigs:
            continue
        to_sig = sigs.get("takeover_ma")
        if to_sig and to_sig.flags.get("is_takeover"):
            takeover_excluded.append(
                {
                    "ticker": m.ticker,
                    "name": m.name,
                    "price": round(m.price, 2),
                    "reason": to_sig.evidence,
                    "sources": list(to_sig.sources),
                }
            )
            continue

        comp = 0.0
        for sig_name, w in weights.items():
            sr = sigs.get(sig_name)
            if sr is not None and w > 0:
                comp += w * max(0.0, min(1.0, float(sr.score)))

        agreeing = count_agreeing_families(sigs, min_score=fam_min_score)
        if len(agreeing) >= 2:
            comp = min(1.0, comp + 0.05 * (len(agreeing) - 1))

        category, binary_risk = classify_category(sigs)

        # Predeclared precision filter: require >= 2 independent directional signal families
        if require_multi_signal and category != "upcoming catalysts (binary)":
            if len(agreeing) < min_families:
                continue

        # Alert-only categories (research: S2/S7 post-earnings alerts, S9 biotech binary catalysts)
        # still surface cleanly even when their directional portfolio weight in weights.json is 0.
        rank_score = comp
        if category == "post-earnings follow-through" and "earnings" in sigs:
            rank_score = max(comp, 0.48 * sigs["earnings"].score + 0.35 * comp)
        elif category == "upcoming catalysts (binary)" and "catalyst_calendar" in sigs:
            rank_score = max(comp, 0.45 * sigs["catalyst_calendar"].score + 0.35 * comp)
        elif category == "insider clusters" and "insider_cluster" in sigs:
            rank_score = max(comp, 0.45 * sigs["insider_cluster"].score + 0.40 * comp)
        elif category == "attention spikes" and "social_velocity" in sigs:
            rank_score = max(comp, 0.45 * sigs["social_velocity"].score + 0.35 * comp)

        if rank_score < min_score:
            continue

        ev_summary, sources = build_evidence_summary(sigs, category)
        scored_rows.append((rank_score, m, category, binary_risk, sigs, ev_summary, sources))

    scored_rows.sort(key=lambda r: (-r[0], -r[1].adv20_usd, r[1].ticker))

    # Category-slotted selection: reserve configured quotas per category, then backfill
    # unused slots up to top_n by highest remaining global score across all categories.
    slots = config.category_slots or {}
    if slots:
        picked_indices: set[int] = set()
        per_cat_taken: dict[str, int] = {}
        for i, row in enumerate(scored_rows):
            cat = row[2]
            quota = int(slots.get(cat, 0))
            if quota > 0 and per_cat_taken.get(cat, 0) < quota and len(picked_indices) < top_n:
                picked_indices.add(i)
                per_cat_taken[cat] = per_cat_taken.get(cat, 0) + 1
        # Backfill unused slots by highest remaining score across all categories
        for i in range(len(scored_rows)):
            if len(picked_indices) >= top_n:
                break
            if i not in picked_indices:
                picked_indices.add(i)
        top_rows = [scored_rows[i] for i in sorted(picked_indices)]
    else:
        top_rows = scored_rows[:top_n]

    candidates: list[RadarCandidate] = []
    cat_buckets: dict[str, list[str]] = {c: [] for c in CATEGORIES}
    cat_rank_counter: dict[str, int] = {}

    for idx, (score, m, cat, bin_risk, sigs, ev_summary, sources) in enumerate(top_rows, start=1):
        cat_rank_counter[cat] = cat_rank_counter.get(cat, 0) + 1
        cand = RadarCandidate(
            rank=idx,
            ticker=m.ticker,
            name=m.name,
            exchange=m.exchange,
            sector=m.sector,
            price=m.price,
            adv20_usd=m.adv20_usd,
            composite_score=score,
            category=cat,
            binary_event_risk=bin_risk,
            is_takeover=False,
            signals=sigs,
            evidence_summary=ev_summary,
            sources=sources,
            category_rank=cat_rank_counter[cat],
        )
        candidates.append(cand)
        cat_buckets.setdefault(cat, []).append(m.ticker)

    meta = dict(metadata or {})
    meta["require_multi_signal"] = require_multi_signal
    meta["category_slots"] = dict(slots)

    return RadarReport(
        as_of=as_of,
        universe_size=universe_size,
        liquid_count=len(members),
        takeover_excluded=takeover_excluded,
        weights_source=config.source,
        weights=weights,
        candidates=candidates,
        categories=cat_buckets,
        metadata=meta,
    )
