"""Broker-connection / risk-monitor heartbeat guard.

A separate monitor process (one that watches the broker connection, P&L and the kill switch) writes a small JSON
heartbeat every few seconds. While ``RiskPolicy.require_monitor_heartbeat`` is on, new exposure is allowed only
when that heartbeat is fresh and reports ``OK``. Missing, unreadable, malformed, future-dated, stale or non-OK
heartbeats block new entries (fail closed). Risk-reducing exits are never blocked by this guard: if the monitor
dies you can still get out.

Heartbeat file format (either time field is accepted)::

    {"status": "OK", "checked_at": "2026-11-27T15:00:00Z", "detail": "broker connected"}
    {"status": "OK", "checked_at_unix": 1795820400.0, "detail": "broker connected"}

Statuses other than ``OK`` (e.g. ``BLIND`` = broker disconnected, ``TRIPPED``, ``IDLE``) block new entries.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import utc_now

DEFAULT_MAX_HEARTBEAT_AGE_SECONDS = 180.0
MAX_HEARTBEAT_AGE_CAP_SECONDS = 600.0
FUTURE_SKEW_TOLERANCE_SECONDS = 5.0


class HeartbeatUnavailable(Exception):
    """The heartbeat could not be read or parsed (callers must fail closed)."""


class MonitorHeartbeat(BaseModel):
    """Latest heartbeat written by an out-of-process risk / broker-connection monitor."""

    model_config = ConfigDict(extra="ignore")

    status: str = Field(..., min_length=1)
    checked_at: datetime
    detail: str = Field(default="")

    @field_validator("checked_at")
    @classmethod
    def _aware_utc(cls, v: datetime) -> datetime:
        # Naive timestamps are interpreted as UTC so age arithmetic never mixes naive and aware datetimes.
        return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)


def read_heartbeat_file(path: str | Path) -> MonitorHeartbeat:
    """Read a heartbeat JSON file. Raises :class:`HeartbeatUnavailable` on any problem."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise HeartbeatUnavailable(f"heartbeat file missing: {p.name}") from exc
    except (OSError, ValueError) as exc:
        raise HeartbeatUnavailable(f"heartbeat file unreadable ({type(exc).__name__})") from exc
    if not isinstance(raw, dict):
        raise HeartbeatUnavailable("heartbeat file malformed (not a JSON object)")
    status = raw.get("status")
    if not isinstance(status, str) or not status.strip():
        raise HeartbeatUnavailable("heartbeat has no status")
    checked_at: Optional[datetime] = None
    if raw.get("checked_at") is not None:
        try:
            checked_at = datetime.fromisoformat(str(raw["checked_at"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise HeartbeatUnavailable("heartbeat checked_at is not ISO-8601") from exc
        if checked_at.tzinfo is None:
            raise HeartbeatUnavailable("heartbeat checked_at has no timezone")
    elif raw.get("checked_at_unix") is not None:
        try:
            ts = float(raw["checked_at_unix"])
        except (TypeError, ValueError) as exc:
            raise HeartbeatUnavailable("heartbeat checked_at_unix is not a number") from exc
        if not math.isfinite(ts):
            raise HeartbeatUnavailable("heartbeat checked_at_unix is not finite")
        checked_at = datetime.fromtimestamp(ts, tz=timezone.utc)
    if checked_at is None:
        raise HeartbeatUnavailable("heartbeat has no time (checked_at / checked_at_unix)")
    return MonitorHeartbeat(status=status.strip(), checked_at=checked_at, detail=str(raw.get("detail") or "")[:500])


def write_heartbeat_file(
    path: str | Path,
    status: str = "OK",
    detail: str = "",
    *,
    now: Optional[datetime] = None,
) -> MonitorHeartbeat:
    """Atomically write a heartbeat (for monitor processes). Mode 0600, temp file + ``os.replace``."""
    hb = MonitorHeartbeat(status=status, checked_at=(now or utc_now()).astimezone(timezone.utc), detail=detail)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(
        {
            "status": hb.status,
            "checked_at": hb.checked_at.isoformat(),
            "checked_at_unix": hb.checked_at.timestamp(),
            "detail": hb.detail,
        }
    )
    fd, tmp = tempfile.mkstemp(prefix=".hb_", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return hb


def heartbeat_block_reason(
    heartbeat: Optional[MonitorHeartbeat],
    *,
    now: datetime,
    max_age_seconds: float,
    error: Optional[str] = None,
) -> Optional[tuple[str, str, Optional[float]]]:
    """Return ``(code, reason, age_seconds)`` when new exposure must be blocked, else ``None``."""
    limit = min(float(max_age_seconds), MAX_HEARTBEAT_AGE_CAP_SECONDS)
    if heartbeat is None:
        why = error or "no monitor heartbeat supplied"
        return "MONITOR_HEARTBEAT_MISSING", f"Monitor heartbeat unavailable ({why}): new entries blocked", None
    age = (now.astimezone(timezone.utc) - heartbeat.checked_at.astimezone(timezone.utc)).total_seconds()
    if age < -FUTURE_SKEW_TOLERANCE_SECONDS or age > limit:
        return (
            "MONITOR_HEARTBEAT_STALE",
            f"Monitor heartbeat is {age:.0f}s old (max {limit:.0f}s): new entries blocked",
            age,
        )
    if heartbeat.status.strip().upper() != "OK":
        return (
            "MONITOR_NOT_OK",
            f"Monitor status {heartbeat.status!r} ({heartbeat.detail[:160]}): new entries blocked",
            age,
        )
    return None
