"""Weights and thresholds loader for the Opportunity Radar (v2).

Load precedence:
  1. Explicit weights_path argument (e.g. CLI --weights).
  2. workspace radar/weights.json (research research weights).
  3. workspace config/radar_weights.json (shipped defaults).
  4. In-code DEFAULT_WEIGHTS fallback.

Maps research TRACK weights 1-to-1 into canonical radar signal modules:
  S4_rev_accel       -> rev_accel (0.30)
  S8_combo_accel_vcp -> combo_accel_vcp (0.30)
  S3a_rs_rank        -> trend_rs (0.25)
  S5_insider_cluster -> insider_cluster (0.15)
Alert-only signals (S2_pead_gap_clv, S7_combo_earn_rs, S9_biotech_cat) surface via
their dedicated categories without inflating directional portfolio weights.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RESEARCH_WEIGHTS_PATH: Path | None = None
DEFAULT_WEIGHTS_PATH: Path | None = None

CANONICAL_SIGNALS: tuple[str, ...] = (
    "rev_accel",
    "combo_accel_vcp",
    "earnings",
    "trend_rs",
    "insider_cluster",
    "analyst_upgrades",
    "social_velocity",
)

DEFAULT_WEIGHTS: dict[str, float] = {
    "rev_accel": 0.25,
    "combo_accel_vcp": 0.25,
    "earnings": 0.15,
    "trend_rs": 0.20,
    "insider_cluster": 0.15,
    "analyst_upgrades": 0.0,
    "social_velocity": 0.0,
}

DEFAULT_CATEGORY_SLOTS: dict[str, int] = {
    "trend leaders": 10,
    "post-earnings follow-through": 8,
    "upcoming catalysts (binary)": 4,
    "insider clusters": 3,
}

DEFAULT_THRESHOLDS: dict[str, Any] = {
    "min_price_usd": 3.0,
    "min_adv20_usd": 5_000_000.0,
    "top_n": 25,
    "min_composite_score": 0.22,
    "catalyst_window_days": 45,
    "insider_window_days": 30,
    "analyst_window_days": 30,
    "earnings_lookback_days": 20,
    "multi_signal_min_score": 0.35,
    "multi_signal_min_families": 2,
}

RESEARCH_SIGNAL_MAP: dict[str, tuple[tuple[str, float], ...]] = {
    "earn_accel": (("earnings", 1.0),),
    "S1": (("earnings", 1.0),),
    "S1_earn_accel": (("earnings", 1.0),),
    "pead_gap_clv": (("earnings", 1.0),),
    "S2": (("earnings", 1.0),),
    "S2_pead_gap_clv": (("earnings", 1.0),),
    "rs_rank": (("trend_rs", 1.0),),
    "S3a": (("trend_rs", 1.0),),
    "S3a_rs_rank": (("trend_rs", 1.0),),
    "hi52_rs": (("trend_rs", 1.0),),
    "S3b": (("trend_rs", 1.0),),
    "S3b_hi52_rs": (("trend_rs", 1.0),),
    "rev_accel": (("rev_accel", 1.0),),
    "S4": (("rev_accel", 1.0),),
    "S4_rev_accel": (("rev_accel", 1.0),),
    "insider_cluster": (("insider_cluster", 1.0),),
    "S5": (("insider_cluster", 1.0),),
    "S5_insider_cluster": (("insider_cluster", 1.0),),
    "vol_accum_vcp": (("trend_rs", 1.0),),
    "S6": (("trend_rs", 1.0),),
    "S6_vol_accum_vcp": (("trend_rs", 1.0),),
    "combo_earn_rs": (("earnings", 0.5), ("trend_rs", 0.5)),
    "S7": (("earnings", 0.5), ("trend_rs", 0.5)),
    "S7_combo_earn_rs": (("earnings", 0.5), ("trend_rs", 0.5)),
    "combo_accel_vcp": (("combo_accel_vcp", 1.0),),
    "S8": (("combo_accel_vcp", 1.0),),
    "S8_combo_accel_vcp": (("combo_accel_vcp", 1.0),),
}


@dataclass(frozen=True)
class RadarConfig:
    weights: dict[str, float]
    thresholds: dict[str, Any]
    source: str
    raw: dict[str, Any]
    category_slots: dict[str, int] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.category_slots is None:
            object.__setattr__(self, "category_slots", dict(DEFAULT_CATEGORY_SLOTS))


def _normalize_weights(raw_weights: dict[str, Any]) -> dict[str, float]:
    acc: dict[str, float] = {k: 0.0 for k in CANONICAL_SIGNALS}
    for key, val in raw_weights.items():
        try:
            w = float(val)
        except (TypeError, ValueError):
            continue
        if w <= 0:
            continue
        if key in acc:
            acc[key] += w
        elif key in RESEARCH_SIGNAL_MAP:
            for target, share in RESEARCH_SIGNAL_MAP[key]:
                acc[target] += w * share
    total = sum(acc.values())
    if total <= 0:
        return dict(DEFAULT_WEIGHTS)
    return {k: v / total for k, v in acc.items()}


def load_radar_config(
    weights_path: str | Path | None = None,
    *,
    workspace: Any | None = None,
) -> RadarConfig:
    """Load radar weights and thresholds with clean fallback precedence."""
    candidates: list[Path] = []
    if weights_path is not None:
        p = Path(weights_path)
        if not p.exists():
            raise FileNotFoundError(f"Radar weights file not found: {p}")
        candidates.append(p)
    else:
        if workspace is not None:
            for ws_p in (workspace.radar_weights_path, workspace.config_dir / "radar_weights.json"):
                if ws_p.exists():
                    candidates.append(ws_p)
        if RESEARCH_WEIGHTS_PATH is not None and RESEARCH_WEIGHTS_PATH.exists():
            candidates.append(RESEARCH_WEIGHTS_PATH)
        if DEFAULT_WEIGHTS_PATH is not None and DEFAULT_WEIGHTS_PATH.exists():
            candidates.append(DEFAULT_WEIGHTS_PATH)

    # Load default category_slots from default weights file if present
    base_slots = dict(DEFAULT_CATEGORY_SLOTS)
    if DEFAULT_WEIGHTS_PATH is not None and DEFAULT_WEIGHTS_PATH.exists():
        try:
            dflt_data = json.loads(DEFAULT_WEIGHTS_PATH.read_text(encoding="utf-8"))
            if isinstance(dflt_data.get("category_slots"), dict):
                base_slots = {str(k): max(0, int(v)) for k, v in dflt_data["category_slots"].items()}
        except Exception:
            pass

    for path in candidates:
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_w = data.get("weights", data if isinstance(data, dict) else {})
        weights = _normalize_weights(raw_w)
        thresholds = dict(DEFAULT_THRESHOLDS)
        if isinstance(data.get("thresholds"), dict):
            thresholds.update(data["thresholds"])
        slots = dict(base_slots)
        if isinstance(data.get("category_slots"), dict):
            slots = {str(k): max(0, int(v)) for k, v in data["category_slots"].items()}
        return RadarConfig(
            weights=weights,
            thresholds=thresholds,
            source=str(path),
            raw=data,
            category_slots=slots,
        )

    return RadarConfig(
        weights=dict(DEFAULT_WEIGHTS),
        thresholds=dict(DEFAULT_THRESHOLDS),
        source="builtin:DEFAULT_WEIGHTS",
        raw={"weights": dict(DEFAULT_WEIGHTS), "thresholds": dict(DEFAULT_THRESHOLDS)},
        category_slots=base_slots,
    )
