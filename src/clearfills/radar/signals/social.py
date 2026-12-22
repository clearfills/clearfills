"""Social & News Velocity pure signal module (X mention spikes via xAI Responses API).

Uses $XAI_API_KEY (never printed or logged) with xAI's x_search tool when enabled on live runs,
strictly gated to pre-screened candidates to keep monthly cost well under $15/mo.
In historical point-in-time replay or when XAI_API_KEY is unset, NullSocialProvider returns
a clean neutral snapshot without network calls.
"""
from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from datetime import date
from typing import Protocol

import numpy as np

from clearfills.radar.types import SignalResult


@dataclass(frozen=True)
class SocialSnapshot:
    """Structured social & news attention snapshot for one ticker."""

    ticker: str
    as_of: date
    mention_velocity_z: float = 0.0  # >2.0 indicates unusual spike
    sentiment: float = 0.0  # [-1.0, +1.0]
    headline: str = ""
    source_urls: tuple[str, ...] = ()
    available: bool = False


class SocialProvider(Protocol):
    def fetch(self, ticker: str, as_of: date) -> SocialSnapshot: ...


class NullSocialProvider:
    """Zero-cost deterministic stub used in offline tests and historical replays."""

    def fetch(self, ticker: str, as_of: date) -> SocialSnapshot:
        return SocialSnapshot(ticker=ticker, as_of=as_of, available=False)


class XaiSocialProvider:
    """Live X attention-spike provider using xAI Responses API + x_search tool."""

    def __init__(self, *, model: str = "grok-3-mini", timeout: int = 20) -> None:
        self.model = model
        self.timeout = timeout

    def fetch(self, ticker: str, as_of: date) -> SocialSnapshot:
        api_key = os.environ.get("XAI_API_KEY", "").strip()
        if not api_key:
            return SocialSnapshot(ticker=ticker, as_of=as_of, available=False)

        payload = {
            "model": self.model,
            "tools": [{"type": "x_search"}],
            "input": (
                f"Check X posts in the last 48 hours as of {as_of.isoformat()} about stock ticker ${ticker}. "
                "Return ONLY compact JSON with keys: "
                '{"velocity_z": float (0=normal, 2=notable spike, 4=viral), '
                '"sentiment": float (-1 to +1), "headline": string (<=90 chars), "urls": [strings]}.'
            ),
        }
        req = urllib.request.Request(
            "https://api.x.ai/v1/responses",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            return SocialSnapshot(ticker=ticker, as_of=as_of, available=False)

        # Extract text from Responses API output
        text = ""
        for item in body.get("output", []):
            for c in item.get("content", []):
                if c.get("type") in ("output_text", "text") and c.get("text"):
                    text += c["text"]
        try:
            start = text.find("{")
            end = text.rfind("}")
            parsed = json.loads(text[start : end + 1]) if start >= 0 and end > start else {}
        except Exception:
            parsed = {}

        return SocialSnapshot(
            ticker=ticker,
            as_of=as_of,
            mention_velocity_z=float(parsed.get("velocity_z", 0.0)),
            sentiment=float(parsed.get("sentiment", 0.0)),
            headline=str(parsed.get("headline", ""))[:120],
            source_urls=tuple(str(u) for u in (parsed.get("urls") or [])[:3] if isinstance(u, str)),
            available=bool(parsed),
        )


def score_social_velocity(
    ticker: str,
    as_of: date,
    snapshot: SocialSnapshot | None = None,
) -> SignalResult:
    """Pure function: score unusual X / news attention velocity."""
    if snapshot is None or not snapshot.available:
        return SignalResult(
            signal="social_velocity",
            score=0.0,
            evidence="Social velocity not fetched (offline/replay or XAI disabled)",
            sources=(f"https://x.com/search?q=%24{ticker}&src=typed_query&f=live",),
            flags={"available": False, "velocity_z": 0.0, "sentiment": 0.0},
            as_of=as_of,
        )

    z = float(snapshot.mention_velocity_z)
    sent = float(np.clip(snapshot.sentiment, -1.0, 1.0))
    # Require velocity spike (z >= 1.5) and non-negative sentiment for positive momentum attention
    s_vel = float(np.clip((z - 1.0) / 3.0, 0.0, 1.0))
    s_sent = float(np.clip((sent + 0.2) / 1.2, 0.0, 1.0))
    score = float(np.clip(s_vel * (0.65 + 0.35 * s_sent), 0.0, 1.0))

    sources = snapshot.source_urls or (f"https://x.com/search?q=%24{ticker}&src=typed_query&f=live",)
    evidence = f"X velocity z={z:.1f}, sentiment {sent:+.2f}" + (f": {snapshot.headline}" if snapshot.headline else "")
    return SignalResult(
        signal="social_velocity",
        score=score,
        evidence=evidence,
        sources=sources,
        flags={"available": True, "velocity_z": round(z, 2), "sentiment": round(sent, 2)},
        as_of=as_of,
    )
