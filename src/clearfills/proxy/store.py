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
    EquitySnapshotRecord,
    PortfolioProvider,
    PortfolioSnapshot,
    Position,
    SQLiteFirewallStateStore,
    TradeProposal,
    VenueType,
    canonical_order_hash,
    contract_multiplier_for,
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
        self._reference_prices: dict[str, float] = {}
        self._quote_timestamps: dict[str, datetime] = {}
        self._pending_buy_notional_usd: Optional[float] = None
        self._pending_open_notional_by_symbol: Optional[dict[str, float]] = None
        self._pending_gross_exposure_usd: Optional[float] = None
        self._pending_closing_sell_qty_by_symbol: Optional[dict[str, float]] = None
        self._pending_closing_buy_qty_by_symbol: Optional[dict[str, float]] = None

    def _with_overlay_locked(self, snap: PortfolioSnapshot) -> PortfolioSnapshot:
        updates: dict[str, Any] = {}
        merged_refs: dict[str, float] = {}
        if snap.reference_prices:
            merged_refs.update(snap.reference_prices)
        merged_refs.update(self._reference_prices)
        if merged_refs:
            updates["reference_prices"] = merged_refs
        merged_qts: dict[str, datetime] = {}
        if snap.quote_timestamps:
            merged_qts.update(snap.quote_timestamps)
        merged_qts.update(self._quote_timestamps)
        if merged_qts:
            updates["quote_timestamps"] = merged_qts
        if self._pending_buy_notional_usd is not None and self._pending_buy_notional_usd > 0:
            updates["pending_buy_notional_usd"] = round(self._pending_buy_notional_usd, 4)
        else:
            updates["pending_buy_notional_usd"] = None
        if self._pending_open_notional_by_symbol:
            updates["pending_open_notional_by_symbol"] = {
                k: round(v, 4) for k, v in self._pending_open_notional_by_symbol.items() if v > 0
            }
        else:
            updates["pending_open_notional_by_symbol"] = None
        if self._pending_gross_exposure_usd is not None and self._pending_gross_exposure_usd > 0:
            updates["pending_gross_exposure_usd"] = round(self._pending_gross_exposure_usd, 4)
        else:
            updates["pending_gross_exposure_usd"] = None
        if self._pending_closing_sell_qty_by_symbol:
            updates["pending_closing_sell_qty_by_symbol"] = {
                k: round(v, 8) for k, v in self._pending_closing_sell_qty_by_symbol.items() if v > 0
            }
        else:
            updates["pending_closing_sell_qty_by_symbol"] = None
        if self._pending_closing_buy_qty_by_symbol:
            updates["pending_closing_buy_qty_by_symbol"] = {
                k: round(v, 8) for k, v in self._pending_closing_buy_qty_by_symbol.items() if v > 0
            }
        else:
            updates["pending_closing_buy_qty_by_symbol"] = None
        return snap.model_copy(update=updates)

    def update_account(self, snapshot: PortfolioSnapshot) -> PortfolioSnapshot:
        """Record a freshly hydrated account snapshot; clears `_dirty` only once positions are also hydrated."""
        with self._lock:
            if self._pending_positions is not None:
                positions = list(self._pending_positions)
            elif self._positions_hydrated:
                positions = list(snapshot.open_positions)
            else:
                positions = []
            merged = self._with_overlay_locked(snapshot.model_copy(update={"open_positions": positions}))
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
            for pos in copied:
                if pos.current_price > 0:
                    self._reference_prices.setdefault(pos.symbol, pos.current_price)
            if self._snapshot is not None:
                self._snapshot = self._with_overlay_locked(
                    self._snapshot.model_copy(update={"open_positions": copied})
                )
            if not self._account_hydrated:
                self._pending_positions = copied
            self._dirty = not (self._account_hydrated and self._positions_hydrated)

    def update_reference_price(
        self,
        symbol: str,
        price: float,
        *,
        timestamp: Optional[datetime] = None,
    ) -> None:
        """Record a trusted live quote/reference price (and optional UTC quote timestamp) for `symbol`."""
        sym = symbol.strip().upper()
        if not sym or price <= 0:
            return
        with self._lock:
            self._reference_prices[sym] = float(price)
            if timestamp is not None:
                ts_utc = timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=timezone.utc)
                self._quote_timestamps[sym] = ts_utc
            if self._snapshot is not None:
                self._snapshot = self._with_overlay_locked(self._snapshot)

    def update_open_orders(self, open_orders: list[dict[str, Any]]) -> None:
        """Fold non-reducing working broker orders into pending buy & exposure fields."""
        with self._lock:
            positions = (
                list(self._snapshot.open_positions)
                if self._snapshot is not None
                else (list(self._pending_positions) if self._pending_positions is not None else [])
            )
            remaining_long: dict[str, float] = {}
            remaining_short: dict[str, float] = {}
            pos_prices: dict[str, float] = {}
            for pos in positions:
                if pos.quantity > 0:
                    remaining_long[pos.symbol] = remaining_long.get(pos.symbol, 0.0) + pos.quantity
                elif pos.quantity < 0:
                    remaining_short[pos.symbol] = remaining_short.get(pos.symbol, 0.0) + abs(pos.quantity)
                if pos.current_price > 0:
                    pos_prices[pos.symbol] = pos.current_price

            pending_buy = 0.0
            pending_gross = 0.0
            pending_by_sym: dict[str, float] = {}
            closing_sell_by_sym: dict[str, float] = {}
            closing_buy_by_sym: dict[str, float] = {}
            for ord_item in open_orders:
                if not isinstance(ord_item, dict):
                    continue
                if ord_item.get("is_protective_stop"):
                    continue
                sym = str(ord_item.get("symbol") or "").strip().upper()
                side = str(ord_item.get("side") or "").strip().upper()
                rem_qty = float(ord_item.get("remaining_qty") or 0.0)
                if not sym or rem_qty <= 0 or side not in {"BUY", "SELL"}:
                    continue

                # Subtract any portion of the open order that strictly closes existing opposite inventory,
                # and record that committed closing quantity so subsequent close orders cannot reuse it.
                exposure_qty = rem_qty
                if side == "SELL":
                    held_l = remaining_long.get(sym, 0.0)
                    close_l = min(held_l, rem_qty)
                    if close_l > 0:
                        closing_sell_by_sym[sym] = closing_sell_by_sym.get(sym, 0.0) + close_l
                    remaining_long[sym] = max(0.0, held_l - close_l)
                    exposure_qty = max(0.0, rem_qty - close_l)
                elif side == "BUY":
                    held_s = remaining_short.get(sym, 0.0)
                    close_s = min(held_s, rem_qty)
                    if close_s > 0:
                        closing_buy_by_sym[sym] = closing_buy_by_sym.get(sym, 0.0) + close_s
                    remaining_short[sym] = max(0.0, held_s - close_s)
                    # Note: a resting BUY cover still reserves BUY cash if not short-exempt,
                    # while we only add net non-reducing exposure to gross/concentration.
                    exposure_qty = max(0.0, rem_qty - close_s)

                px = (
                    ord_item.get("limit_price")
                    or self._reference_prices.get(sym)
                    or pos_prices.get(sym)
                    or ord_item.get("stop_price")
                )
                if px is None or float(px) <= 0:
                    continue
                vtype = ord_item.get("venue_type")
                resolved_vtype = vtype if isinstance(vtype, VenueType) else VenueType.EQUITY
                mult = contract_multiplier_for(sym, resolved_vtype)
                full_notional = rem_qty * float(px) * mult
                exp_notional = exposure_qty * float(px) * mult

                if side == "BUY" and exposure_qty > 0:
                    pending_buy += exp_notional
                elif side == "BUY":
                    pending_buy += full_notional
                if exp_notional > 0:
                    pending_gross += exp_notional
                    pending_by_sym[sym] = pending_by_sym.get(sym, 0.0) + exp_notional

            self._pending_buy_notional_usd = pending_buy if pending_buy > 0 else None
            self._pending_open_notional_by_symbol = pending_by_sym or None
            self._pending_gross_exposure_usd = pending_gross if pending_gross > 0 else None
            self._pending_closing_sell_qty_by_symbol = closing_sell_by_sym or None
            self._pending_closing_buy_qty_by_symbol = closing_buy_by_sym or None
            if self._snapshot is not None:
                self._snapshot = self._with_overlay_locked(self._snapshot)

    def mark_dirty(self) -> None:
        """Invalidate cached cash/positions after an order is forwarded to upstream."""
        with self._lock:
            self._dirty = True
            self._account_hydrated = False
            self._positions_hydrated = False
            self._pending_positions = None
            self._pending_buy_notional_usd = None
            self._pending_open_notional_by_symbol = None
            self._pending_gross_exposure_usd = None
            self._pending_closing_sell_qty_by_symbol = None
            self._pending_closing_buy_qty_by_symbol = None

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
    status: Literal[
        "pending",
        "confirming",
        "confirmed",
        "rejected",
        "dispatch_unknown",
        "broker_rejected",
        "failed",
    ] = "pending"
    created_at: datetime
    decided_at: Optional[datetime] = None
    decided_by: Optional[str] = None
    decision_reason: Optional[str] = None
    tool_name: str
    arguments: dict[str, Any]
    arguments_hash: Optional[str] = None
    proposal: dict[str, Any]
    order_hash: str
    idempotency_key: Optional[str] = None
    attestation_id: Optional[str] = None
    order_notional_usd: float
    confirm_above_usd: Optional[float] = None
    hold_reason_codes: list[str] = Field(default_factory=list)
    approval_id: Optional[str] = None
    approval_url: Optional[str] = None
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
            idem_key = held.idempotency_key or f"cf_{held.hold_id}_{held.order_hash[:16]}"
            claimed = held.model_copy(
                update={
                    "status": "confirming",
                    "decided_by": actor,
                    "idempotency_key": idem_key,
                }
            )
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

    def mark_dispatch_unknown(
        self,
        hold_id: str,
        *,
        actor: str = "operator",
        decided_at: datetime,
        reason: str,
        idempotency_key: Optional[str] = None,
    ) -> HeldOrder:
        """Persistently mark an order as `dispatch_unknown` after an ambiguous upstream transport failure."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is None:
                raise KeyError(f"Held order not found: {hold_id}")
            verify_held_order_integrity(held)
            idem = idempotency_key or held.idempotency_key or f"cf_{held.hold_id}_{held.order_hash[:16]}"
            updated = held.model_copy(
                update={
                    "status": "dispatch_unknown",
                    "decided_at": decided_at,
                    "decided_by": actor,
                    "decision_reason": reason,
                    "idempotency_key": idem,
                }
            )
            items[hold_id] = updated
            self._save_all_locked(items)
            return updated

    def mark_broker_rejected(
        self,
        hold_id: str,
        *,
        actor: str = "operator",
        decided_at: datetime,
        reason: str,
        upstream_result: Optional[dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> HeldOrder:
        """Persistently mark a dispatched held order as `broker_rejected` when upstream returned an error."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is None:
                raise KeyError(f"Held order not found: {hold_id}")
            verify_held_order_integrity(held)
            idem = idempotency_key or held.idempotency_key or f"cf_{held.hold_id}_{held.order_hash[:16]}"
            updated = held.model_copy(
                update={
                    "status": "broker_rejected",
                    "decided_at": decided_at,
                    "decided_by": actor,
                    "decision_reason": reason,
                    "idempotency_key": idem,
                    "upstream_result": upstream_result,
                }
            )
            items[hold_id] = updated
            self._save_all_locked(items)
            return updated

    def reconcile_dispatch_unknown(
        self,
        hold_id: str,
        *,
        outcome: Literal["confirmed", "rejected", "broker_rejected"],
        actor: str = "operator",
        decided_at: datetime,
        reason: str = "Reconciled with broker state",
        upstream_result: Optional[dict[str, Any]] = None,
    ) -> HeldOrder:
        """Explicitly transition a `dispatch_unknown` order once broker state is verified."""
        with self._lock, self._file_lock():
            items = self._load_all_locked()
            held = items.get(hold_id)
            if held is None:
                raise KeyError(f"Held order not found: {hold_id}")
            verify_held_order_integrity(held)
            if held.status != "dispatch_unknown":
                raise ValueError(f"Held order {hold_id} is {held.status}, not dispatch_unknown")
            updated = held.model_copy(
                update={
                    "status": outcome,
                    "decided_at": decided_at,
                    "decided_by": actor,
                    "decision_reason": reason,
                    "upstream_result": upstream_result if upstream_result is not None else held.upstream_result,
                }
            )
            items[hold_id] = updated
            self._save_all_locked(items)
            return updated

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
