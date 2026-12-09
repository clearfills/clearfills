"""Passive portfolio hydration provider and atomic held-order confirmation store."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Literal, Optional
from uuid import uuid4

try:
    import fcntl
except ImportError:  # pragma: no cover (Windows fallback)
    fcntl = None  # type: ignore[assignment]

from clearfills_firewall import (
    PortfolioProvider,
    PortfolioSnapshot,
    Position,
    TradeProposal,
    canonical_order_hash,
)
from clearfills_firewall.canonical import canonical_json_bytes
from pydantic import BaseModel, ConfigDict, Field


class PassivePortfolioProvider(PortfolioProvider):
    """Fail-closed `PortfolioProvider` hydrated from upstream read tool responses."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._snapshot: Optional[PortfolioSnapshot] = None
        self._pending_positions: Optional[list[Position]] = None
        self._account_hydrated: bool = False
        self._positions_hydrated: bool = False
        self._dirty: bool = True

    def update_account(self, snapshot: PortfolioSnapshot) -> PortfolioSnapshot:
        """Record a freshly hydrated account snapshot; clears `_dirty` only once positions are also hydrated."""
        with self._lock:
            if self._pending_positions is not None:
                positions = list(self._pending_positions)
            elif self._positions_hydrated:
                positions = list(snapshot.open_positions)
            else:
                positions = []
            merged = snapshot.model_copy(update={"open_positions": positions})
            self._snapshot = merged
            self._pending_positions = None
            self._account_hydrated = True
            self._dirty = not (self._account_hydrated and self._positions_hydrated)
            return merged

    def update_positions(self, positions: list[Position]) -> None:
        """Record open positions hydrated from upstream `get_positions` / `get_all_positions`."""
        with self._lock:
            copied = list(positions)
            self._positions_hydrated = True
            if self._snapshot is not None:
                self._snapshot = self._snapshot.model_copy(update={"open_positions": copied})
            if not self._account_hydrated:
                self._pending_positions = copied
            self._dirty = not (self._account_hydrated and self._positions_hydrated)

    def mark_dirty(self) -> None:
        """Invalidate cached cash/positions after an order is forwarded to upstream."""
        with self._lock:
            self._dirty = True
            self._account_hydrated = False
            self._positions_hydrated = False
            self._pending_positions = None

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


def compute_arguments_hash(tool_name: str, arguments: dict[str, Any]) -> str:
    """Compute RFC 8785 JCS SHA-256 digest binding raw MCP tool name and arguments."""
    payload = {"tool_name": str(tool_name), "arguments": arguments}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


class HeldOrder(BaseModel):
    """Compliant order held locally for out-of-band human confirmation."""

    model_config = ConfigDict(extra="forbid")

    hold_id: str = Field(default_factory=lambda: f"hold_{uuid4().hex[:16]}")
    status: Literal["pending", "confirming", "confirmed", "rejected"] = "pending"
    created_at: datetime
    decided_at: Optional[datetime] = None
    decided_by: Optional[str] = None
    decision_reason: Optional[str] = None
    tool_name: str
    arguments: dict[str, Any]
    arguments_hash: Optional[str] = None
    proposal: dict[str, Any]
    order_hash: str
    attestation_id: Optional[str] = None
    order_notional_usd: float
    confirm_above_usd: Optional[float] = None
    hold_reason_codes: list[str] = Field(default_factory=list)
    principal: Optional[dict[str, Any]] = None
    upstream_result: Optional[dict[str, Any]] = None


def verify_held_order_integrity(order: HeldOrder) -> TradeProposal:
    """Verify canonical_order_hash and raw arguments hash integrity (fail closed)."""
    proposal = TradeProposal.model_validate(order.proposal)
    expected_order_hash = canonical_order_hash(proposal)
    if not hmac.compare_digest(order.order_hash, expected_order_hash):
        raise ValueError("Held order canonical_order_hash mismatch (integrity check failed).")
    expected_args_hash = compute_arguments_hash(order.tool_name, order.arguments)
    if not order.arguments_hash or not hmac.compare_digest(order.arguments_hash, expected_args_hash):
        raise ValueError("Held order raw arguments hash missing or mismatch (integrity check failed).")
    return proposal


class HeldOrderStore:
    """Thread- and cross-process-safe (`fcntl.flock`), atomic-write JSON store (`0600`) for held orders."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        return self._path

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        if fcntl is None:
            yield
            return
        lock_path = self._path.parent / f".{self._path.name}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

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
            os.chmod(self._path, 0o600)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def add(self, order: HeldOrder) -> HeldOrder:
        bound = order
        if bound.arguments_hash is None:
            bound = bound.model_copy(update={"arguments_hash": compute_arguments_hash(bound.tool_name, bound.arguments)})
        verify_held_order_integrity(bound)
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            if bound.hold_id in items:
                raise ValueError(f"Held order already exists: {bound.hold_id}")
            items[bound.hold_id] = bound
            self._save_all_locked(items)
            return bound

    def get(self, hold_id: str) -> Optional[HeldOrder]:
        with self._lock, self._file_lock():
            order = self._load_all_locked().get(hold_id)
        if order is not None:
            verify_held_order_integrity(order)
        return order

    def list_orders(self, status: Optional[str] = None) -> list[HeldOrder]:
        with self._lock, self._file_lock():
            orders = list(self._load_all_locked().values())
        if status:
            orders = [o for o in orders if o.status == status]
        orders.sort(key=lambda o: o.created_at)
        return orders

    def update(self, order: HeldOrder) -> HeldOrder:
        verify_held_order_integrity(order)
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            items[order.hold_id] = order
            self._save_all_locked(items)
            return order

    def claim_for_confirmation(self, hold_id: str, *, actor: str = "operator") -> HeldOrder:
        """Atomically transition a pending held order to `confirming` under `fcntl.flock`."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is None:
                raise KeyError(f"Held order not found: {hold_id}")
            verify_held_order_integrity(held)
            if held.status != "pending":
                raise ValueError(f"Held order {hold_id} is already {held.status}")
            claimed = held.model_copy(update={"status": "confirming", "decided_by": actor})
            items[hold_id] = claimed
            self._save_all_locked(items)
            return claimed

    def release_claim(self, hold_id: str) -> Optional[HeldOrder]:
        """Revert a `confirming` held order back to `pending` if pre-dispatch checks aborted."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is not None and held.status == "confirming":
                reverted = held.model_copy(update={"status": "pending", "decided_by": None})
                items[hold_id] = reverted
                self._save_all_locked(items)
                return reverted
            return held

    def reject(
        self,
        hold_id: str,
        *,
        actor: str = "operator",
        decided_at: datetime,
        reason: str = "Rejected by operator",
        allow_confirming: bool = False,
    ) -> HeldOrder:
        """Atomically transition a pending (or confirming) held order to `rejected` under `fcntl.flock`."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is None:
                raise KeyError(f"Held order not found: {hold_id}")
            allowed_states = {"pending", "confirming"} if allow_confirming else {"pending"}
            if held.status not in allowed_states:
                raise ValueError(f"Held order {hold_id} is already {held.status}")
            updated = held.model_copy(
                update={
                    "status": "rejected",
                    "decided_at": decided_at,
                    "decided_by": actor,
                    "decision_reason": reason,
                }
            )
            items[hold_id] = updated
            self._save_all_locked(items)
            return updated
