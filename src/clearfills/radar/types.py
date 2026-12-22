"""Core immutable data structures for the Opportunity Radar."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any


CATEGORIES: tuple[str, ...] = (
    "trend leaders",
    "post-earnings follow-through",
    "upcoming catalysts (binary)",
    "insider clusters",
    "attention spikes",
)


@dataclass(frozen=True)
class SignalResult:
    """Output of any pure signal module.

    score: normalized float in [0.0, 1.0] (higher = stronger signal).
    evidence: concise human-readable evidence trail with key numbers.
    sources: clickable source URLs backing the evidence.
    flags: structured metadata (e.g. binary_event_risk, is_takeover, raw metrics).
    """

    signal: str
    score: float
    evidence: str
    sources: tuple[str, ...] = ()
    flags: dict[str, Any] = field(default_factory=dict)
    as_of: date | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": self.signal,
            "score": round(float(self.score), 4),
            "evidence": self.evidence,
            "sources": list(self.sources),
            "flags": self.flags,
            "as_of": self.as_of.isoformat() if self.as_of else None,
        }


@dataclass(frozen=True)
class UniverseMember:
    """A liquid US-listed common stock or ADR eligible on as_of."""

    ticker: str
    name: str
    exchange: str
    cik: str | None = None
    sector: str | None = None
    is_adr: bool = False
    price: float = 0.0
    adv20_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticker": self.ticker,
            "name": self.name,
            "exchange": self.exchange,
            "cik": self.cik,
            "sector": self.sector,
            "is_adr": self.is_adr,
            "price": round(float(self.price), 4),
            "adv20_usd": round(float(self.adv20_usd), 2),
        }


@dataclass(frozen=True)
class RadarCandidate:
    """Ranked daily radar candidate with full signal breakdown and evidence trail."""

    rank: int
    ticker: str
    name: str
    exchange: str
    sector: str | None
    price: float
    adv20_usd: float
    composite_score: float
    category: str
    binary_event_risk: bool
    is_takeover: bool
    signals: dict[str, SignalResult]
    evidence_summary: str
    sources: tuple[str, ...] = ()
    category_rank: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "category_rank": self.category_rank,
            "ticker": self.ticker,
            "name": self.name,
            "exchange": self.exchange,
            "sector": self.sector,
            "price": round(float(self.price), 4),
            "adv20_usd": round(float(self.adv20_usd), 2),
            "composite_score": round(float(self.composite_score), 4),
            "category": self.category,
            "binary_event_risk": self.binary_event_risk,
            "is_takeover": self.is_takeover,
            "evidence_summary": self.evidence_summary,
            "sources": list(self.sources),
            "signals": {k: v.to_dict() for k, v in self.signals.items()},
        }


@dataclass(frozen=True)
class RadarReport:
    """Complete daily radar output for a given as_of date."""

    as_of: date
    universe_size: int
    liquid_count: int
    takeover_excluded: list[dict[str, Any]]
    weights_source: str
    weights: dict[str, float]
    candidates: list[RadarCandidate]
    categories: dict[str, list[str]]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "as_of": self.as_of.isoformat(),
            "universe_size": self.universe_size,
            "liquid_count": self.liquid_count,
            "takeover_excluded": self.takeover_excluded,
            "weights_source": self.weights_source,
            "weights": {k: round(float(v), 4) for k, v in self.weights.items()},
            "categories": self.categories,
            "candidates": [c.to_dict() for c in self.candidates],
            "metadata": self.metadata,
        }
