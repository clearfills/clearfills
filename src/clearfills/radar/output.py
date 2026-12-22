"""Output writers (JSON + Markdown) and downstream agent watchlist hook."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from clearfills.radar.types import CATEGORIES, RadarReport

RADAR_DAILY_DIR = Path.cwd() / "radar_daily"
WATCHLISTS_DIR = Path.cwd() / "watchlists"
WATCHLIST_LATEST_JSON = WATCHLISTS_DIR / "radar_latest.json"
WATCHLIST_LATEST_MD = WATCHLISTS_DIR / "radar_latest.md"


def render_markdown(report: RadarReport) -> str:
    """Render a concise, evidence-rich daily radar report in Markdown."""
    lines: list[str] = [
        f"# Daily Opportunity Radar — {report.as_of.isoformat()}",
        "",
        f"- **Universe scanned:** {report.universe_size:,} US-listed common stocks & ADRs | **Liquid (>$3, >$5M ADV20):** {report.liquid_count:,}",
        f"- **Weights source:** `{report.weights_source}` ("
        + ", ".join(f"{k}={v:.2f}" for k, v in report.weights.items())
        + ")",
        f"- **Takeover / M&A excluded:** {len(report.takeover_excluded)} name(s)",
        f"- **Paper-only research watchlist:** No orders placed. Upcoming catalysts are flagged as binary event risk, NOT directional buys.",
        "",
        "## Category Breakdown",
        "",
    ]

    for cat in CATEGORIES:
        syms = report.categories.get(cat, [])
        lines.append(f"- **{cat}** ({len(syms)}): " + (", ".join(syms) if syms else "_none_"))

    lines.extend(
        [
            "",
            f"## Top {len(report.candidates)} Ranked Opportunities",
            "",
            "| Rank | Ticker | Category | Cat Rank | Score | Price | ADV20 ($M) | Binary Risk | Evidence Trail |",
            "|---:|---|---|---:|---:|---:|---:|---|---|",
        ]
    )

    for c in report.candidates:
        adv_m = c.adv20_usd / 1e6
        bin_lbl = "YES (event)" if c.binary_event_risk else "no"
        ev = c.evidence_summary.replace("|", "/").replace("\n", " ")
        if len(ev) > 180:
            ev = ev[:177] + "..."
        link_str = f" ([src]({c.sources[0]}))" if c.sources else ""
        lines.append(
            f"| {c.rank} | **{c.ticker}** | {c.category} | #{c.category_rank} | {c.composite_score:.3f} | "
            f"${c.price:.2f} | {adv_m:.1f} | {bin_lbl} | {ev}{link_str} |"
        )

    if report.takeover_excluded:
        lines.extend(["", "## Takeover / M&A Exclusions (Removed from Momentum Buys)", ""])
        for ex in report.takeover_excluded[:25]:
            src = f" ([filing]({ex['sources'][0]}))" if ex.get("sources") else ""
            lines.append(f"- **{ex['ticker']}** ({ex.get('name', '')}, ${ex.get('price', 0):.2f}): {ex.get('reason', '')}{src}")

    lines.extend(
        [
            "",
            "## Scout / Strategist Consumption Hook",
            "",
            "- Machine-readable latest watchlist: `workspace radar/radar_latest.json`",
            "- Human-readable latest watchlist: `workspace radar/radar_latest.md`",
            "- Python loader: `from clearfills.radar.output import load_latest_radar_watchlist`",
            "",
        ]
    )
    return "\n".join(lines)


def write_radar_outputs(
    report: RadarReport,
    *,
    output_dir: Path | None = None,
    watchlists_dir: Path | None = None,
    workspace: Any | None = None,
    update_watchlist_hook: bool = True,
) -> tuple[Path, Path]:
    """Write YYYYMMDD.json + YYYYMMDD.md and optionally update latest watchlist hook or UserWorkspace."""
    stamp = report.as_of.strftime("%Y%m%d")
    md_text = render_markdown(report)
    if workspace is not None:
        latest_json, latest_md = workspace.put_radar_latest(
            report.to_dict(),
            md_text,
            stamp=stamp,
        )
        return workspace.radar_daily_dir / f"{stamp}.json", workspace.radar_daily_dir / f"{stamp}.md"

    out_dir = output_dir or RADAR_DAILY_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{stamp}.json"
    md_path = out_dir / f"{stamp}.md"

    payload = json.dumps(report.to_dict(), indent=2) + "\n"
    json_path.write_text(payload, encoding="utf-8")
    md_path.write_text(md_text, encoding="utf-8")

    if update_watchlist_hook:
        wl_dir = watchlists_dir or WATCHLISTS_DIR
        wl_dir.mkdir(parents=True, exist_ok=True)
        (wl_dir / "radar_latest.json").write_text(payload, encoding="utf-8")
        (wl_dir / "radar_latest.md").write_text(md_text, encoding="utf-8")

    return json_path, md_path


def load_latest_radar_watchlist(path: Path | None = None, *, workspace: Any | None = None) -> dict[str, Any]:
    """Hook for downstream agents to consume the latest daily radar watchlist."""
    if workspace is not None and path is None:
        data = workspace.get_radar_latest()
        return data if data is not None else {"as_of": None, "candidates": [], "categories": {}, "takeover_excluded": []}
    p = path or WATCHLIST_LATEST_JSON
    if not p.exists():
        return {"as_of": None, "candidates": [], "categories": {}, "takeover_excluded": []}
    return json.loads(p.read_text(encoding="utf-8"))
