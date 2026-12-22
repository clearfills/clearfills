"""Pure signal modules for the Opportunity Radar (v2)."""
from clearfills.radar.signals.analysts import AnalystAction, fetch_analyst_actions, score_analyst_upgrades
from clearfills.radar.signals.catalysts import CatalystEvent, fetch_catalysts, score_catalysts
from clearfills.radar.signals.earnings import EarningsEvent, fetch_earnings_events, score_earnings
from clearfills.radar.signals.fundamentals import score_combo_accel_vcp, score_rev_accel
from clearfills.radar.signals.insider import InsiderPurchase, fetch_insider_clusters_bulk, score_insider_cluster
from clearfills.radar.signals.social import (
    NullSocialProvider,
    SocialProvider,
    SocialSnapshot,
    XaiSocialProvider,
    score_social_velocity,
)
from clearfills.radar.signals.takeover import TakeoverEvidence, fetch_takeover_8k_ciks, score_takeover_ma
from clearfills.radar.signals.trend import compute_universe_rs_ranks, score_trend_rs

__all__ = [
    "AnalystAction",
    "CatalystEvent",
    "EarningsEvent",
    "InsiderPurchase",
    "NullSocialProvider",
    "SocialProvider",
    "SocialSnapshot",
    "TakeoverEvidence",
    "XaiSocialProvider",
    "compute_universe_rs_ranks",
    "fetch_analyst_actions",
    "fetch_catalysts",
    "fetch_earnings_events",
    "fetch_insider_clusters_bulk",
    "fetch_takeover_8k_ciks",
    "score_analyst_upgrades",
    "score_catalysts",
    "score_combo_accel_vcp",
    "score_earnings",
    "score_insider_cluster",
    "score_rev_accel",
    "score_social_velocity",
    "score_takeover_ma",
    "score_trend_rs",
]
