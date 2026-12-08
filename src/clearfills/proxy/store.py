"""Passive portfolio hydration provider and atomic held-order confirmation store."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional
from uuid import uuid4

from clearfills_firewall import PortfolioProvider, PortfolioSnapshot, Position
from pydantic import BaseModel, ConfigDict, Field


class PassivePortfolioProvider(PortfolioProvider):
    """Fail-closed `PortfolioProvider` hydrated from upstream read tool responses."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._snapshot: Optional[PortfolioSnapshot] = None
        self._pending_positions: Optional[list[Position]] = None
        self._dirty: bool = True

    def update_account(self, snapshot: PortfolioSnapshot) -> PortfolioSnapshot:
        """Record a freshly hydrated account snapshot, preserving any pending positions."""
        with self._lock:
            positions = (
                list(self._pending_positions)
                if self._pending_positions is not None
                else list(snapshot.open_positions)
            )
            merged = snapshot.model_copy(update={"open_positions": positions})
            self._snapshot = merged
            self._pending_positions = None
            self._dirty = False
            return merged

    def update_positions(self, positions: list[Position]) -> None:
        """Record open positions hydrated from upstream `get_positions` / `get_all_positions`."""
        with self._lock:
            if self._snapshot is not None:
                self._snapshot = self._snapshot.model_copy(update={"open_positions": list(positions)})
            else:
                self._pending_positions = list(positions)

    def mark_dirty(self) -> None:
        """Invalidate cached cash/positions after an order is forwarded to upstream."""
        with self._lock:
            self._dirty = True

    def current_snapshot(self) -> Optional[PortfolioSnapshot]:
        with self._lock:
            return self._snapshot

    def needs_hydration(self, now: datetime, max_snapshot_age_seconds: float) -> bool:
        with self._lock:
            if self._snapshot is None or self._dirty:
                return True
            age = (now.astimezone(timezone.utc) - self._snapshot.timestamp.astimezone(timezone.utc)).total_seconds()
            return age > max_snapshot_age_seconds or age < -5.0

    def get_snapshot(self) -> PortfolioSnapshot:
        with self._lock:
            if self._snapshot is None:
                raise RuntimeError(
                    "Portfolio snapshot has not been hydrated yet; call get_account / get_positions first."
                )
            if self._dirty:
                raise RuntimeError(
                    "Cached portfolio snapshot was invalidated after prior order execution; re-read account state."
                )
            return self._snapshot


class HeldOrder(BaseModel):
    """Compliant order held locally for out-of-band human confirmation."""

    model_config = ConfigDict(extra="forbid")

    hold_id: str = Field(default_factory=lambda: f"hold_{uuid4().hex[:16]}")
    status: Literal["pending", "confirmed", "rejected"] = "pending"
    created_at: datetime
    decided_at: Optional[datetime] = None
    decided_by: Optional[str] = None
    decision_reason: Optional[str] = None
    tool_name: str
    arguments: dict[str, Any]
    proposal: dict[str, Any]
    order_hash: str
    attestation_id: str
    order_notional_usd: float
    confirm_above_usd: float
    principal: Optional[dict[str, Any]] = None
    upstream_result: Optional[dict[str, Any]] = None


class HeldOrderStore:
    """Thread-safe, atomic-write JSON store (`0600`) for orders held for human confirmation."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        return self._path

    def _load_all_locked(self) -> dict[str, HeldOrder]:
        if not self._path.exists():
            return {}
        raw = self._path.read_text(encoding="utf-8").strip()
        if not raw:
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("HeldOrderStore JSON must be an object mapping hold_id -> HeldOrder")
        return {k: HeldOrder.model_validate(v) for k, v in data.items()}

    def _save_all_locked(self, items: dict[str, HeldOrder]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {k: v.model_dump(mode="json") for k, v in items.items()},
            indent=2,
            sort_keys=True,
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".held_orders_", suffix=".tmp", dir=str(self._path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self._path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def add(self, order: HeldOrder) -> HeldOrder:
        with self._lock:
            items = self._load_all_locked()
            items[order.hold_id] = order
            self._save_all_locked(items)
            return order

    def get(self, hold_id: str) -> Optional[HeldOrder]:
        with self._lock:
            return self._load_all_locked().get(hold_id)

    def list_orders(self, status: Optional[str] = None) -> list[HeldOrder]:
        with self._lock:
            orders = list(self._load_all_locked().values())
        if status:
            orders = [o for o in orders if o.status == status]
        orders.sort(key=lambda o: o.created_at)
        return orders

    def update(self, order: HeldOrder) -> HeldOrder:
        with self._lock:
            items = self._load_all_locked()
            items[order.hold_id] = order
            self._save_all_locked(items)
            return order
