"""Paper-only simulated strategy sleeve engines for ClearFills."""

from .momentum import (
    SLEEVE_ID,
    SleeveConfig,
    compute_sleeve_score,
    mark_sleeve,
    rebalance_sleeve,
    render_portfolio_markdown,
    render_scorecard_markdown,
    select_targets,
)

__all__ = [
    "SLEEVE_ID",
    "SleeveConfig",
    "compute_sleeve_score",
    "mark_sleeve",
    "rebalance_sleeve",
    "render_portfolio_markdown",
    "render_scorecard_markdown",
    "select_targets",
]
