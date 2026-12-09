"""Active Post-Trade Orphan-Stop Watchdog for ClearFills Desk OS.

Deterministically reconciles open portfolio positions against working protective stop-loss
orders on every poll cycle (or standalone CLI check), emitting CRITICAL alerts when any
non-exempt position is uncovered or partially covered, recording `ORPHAN_STOP_DETECTED` to
the tamper-evident `AuditLedger`, optionally tripping `KillSwitch`, and computing exact
replacement protective stop orders.
"""

from __future__ import annotations

import math
import tempfile
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Iterable, Literal, Mapping, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field

from clearfills_firewall import AuditLedger, KillSwitch, Position, RiskPolicy

DEFAULT_STOP_EXEMPT_SYMBOLS: frozenset[str] = frozenset(
    {
        "SGOV",
        "BIL",
        "CBIL",
        "SHV",
        "USFR",
        "TFLO",
        "VT",
        "VTI",
        "VOO",
        "SPY",
        "QQQ",
        "VEQT",
        "VBAL",
        "XEQT",
        "VXUS",
        "BND",
    }
)

_PROTECTIVE_STOP_ORDER_TYPES: frozenset[str] = frozenset(
    {
        "STP",
        "STP LMT",
        "STP_LMT",
        "STOP",
        "STOP_LIMIT",
        "STOP_LOSS",
        "TRAILING_STOP",
        "TRAIL",
        "TRAIL LIMIT",
        "TRAIL_LIMIT",
    }
)

_TERMINAL_OR_INACTIVE_STATUSES: frozenset[str] = frozenset(
    {
        "filled",
        "canceled",
        "cancelled",
        "apicanceled",
        "apicancelled",
        "api_canceled",
        "api_cancelled",
        "expired",
        "rejected",
        "done_for_day",
        "inactive",
        "pendingcancel",
        "pending_cancel",
    }
)


def _opt_finite_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or abs(num) >= 1e100:
        return None
    return num


class OrphanPositionAlert(BaseModel):
    """Critical alert emitted when an active non-exempt position lacks full stop-loss coverage."""

    model_config = ConfigDict(extra="forbid")

    symbol: str
    position_qty: float
    covered_stop_qty: float
    uncovered_qty: float
    severity: Literal["CRITICAL"] = "CRITICAL"
    reason_code: Literal["ORPHAN_UNPROTECTED_POSITION"] = "ORPHAN_UNPROTECTED_POSITION"
    reference_price: Optional[float] = None
    venue: str = "ibkr"


class WatchdogReconcileResult(BaseModel):
    """Deterministic reconciliation output from `OrphanStopWatchdog.reconcile()`."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    checked_positions: int
    exempt_positions: int
    protected_positions: int
    alerts: list[OrphanPositionAlert] = Field(default_factory=list)
    kill_switch_tripped: bool = False
    audit_logged: bool = False
    protective_orders: list[dict[str, Any]] = Field(default_factory=list)


def build_protective_stop_order(
    alert: OrphanPositionAlert,
    *,
    stop_pct: float = 0.05,
    reference_price: Optional[float] = None,
) -> dict[str, Any]:
    """Compute the exact protective STOP order specification to close an orphan position."""
    if not math.isfinite(stop_pct) or stop_pct <= 0.0 or stop_pct >= 1.0:
        raise ValueError(f"stop_pct must be strictly between 0 and 1 (got {stop_pct!r})")

    ref_px = reference_price if (reference_price is not None and reference_price > 0) else alert.reference_price
    exit_side = "SELL" if alert.position_qty > 0 else "BUY"
    stop_price: Optional[float] = None
    if ref_px is not None and ref_px > 0:
        multiplier = (1.0 - stop_pct) if alert.position_qty > 0 else (1.0 + stop_pct)
        stop_price = round(ref_px * multiplier, 4)

    return {
        "symbol": alert.symbol,
        "venue": alert.venue,
        "side": exit_side,
        "order_type": "STOP",
        "quantity": round(alert.uncovered_qty, 8),
        "stop_price": stop_price,
        "stop_pct": stop_pct,
        "reference_price": ref_px,
        "time_in_force": "GTC",
        "reason_code": alert.reason_code,
        "is_protective_stop": True,
        "order_ref": f"clearfills:stop:watchdog:{alert.symbol}",
    }


def _extract_position_entry(raw: Any) -> Optional[tuple[str, float, Optional[float], str]]:
    if isinstance(raw, Position):
        qty = float(raw.quantity)
        if qty == 0.0:
            return None
        return raw.symbol.strip().upper(), qty, float(raw.current_price), raw.venue.strip().lower()
    if not isinstance(raw, Mapping):
        return None
    sym = str(raw.get("symbol") or raw.get("ticker") or "").strip().upper()
    if not sym:
        return None
    qty = None
    for key in ("quantity", "qty", "position", "size", "shares"):
        qty = _opt_finite_float(raw.get(key))
        if qty is not None:
            break
    if qty is None or qty == 0.0:
        return None
    side_str = str(raw.get("side") or "").strip().lower()
    if side_str == "short":
        qty = -abs(qty)
    elif side_str == "long":
        qty = abs(qty)

    ref_px: Optional[float] = None
    for px_key in ("current_price", "market_price", "price", "avg_entry_price", "avg_cost", "entry_price"):
        cand = _opt_finite_float(raw.get(px_key))
        if cand is not None and cand > 0.0:
            ref_px = cand
            break

    venue = str(raw.get("venue") or "ibkr").strip().lower() or "ibkr"
    return sym, qty, ref_px, venue


def _extract_working_stop_coverage(raw: Any) -> Optional[tuple[str, str, float]]:
    """Return `(symbol, action, remaining_qty)` if `raw` is an active working protective stop order."""
    if not isinstance(raw, Mapping):
        return None
    sym = str(raw.get("symbol") or raw.get("ticker") or "").strip().upper()
    if not sym:
        return None

    status_raw = raw.get("status")
    if status_raw is not None:
        status = str(status_raw).strip().lower()
        if status in _TERMINAL_OR_INACTIVE_STATUSES:
            return None

    order_type = str(raw.get("order_type") or raw.get("type") or raw.get("orderType") or "").strip().upper()
    order_ref = str(raw.get("order_ref") or raw.get("orderRef") or "").strip()
    is_stop = (
        bool(raw.get("is_protective_stop"))
        or order_type in _PROTECTIVE_STOP_ORDER_TYPES
        or order_ref.startswith("clearfills:stop:")
    )
    if not is_stop:
        return None

    action = str(raw.get("action") or raw.get("side") or "").strip().upper()
    if action not in {"BUY", "SELL"}:
        return None

    rem_explicit = None
    for rem_key in ("remaining_qty", "remaining"):
        rem_explicit = _opt_finite_float(raw.get(rem_key))
        if rem_explicit is not None:
            break
    if rem_explicit is not None:
        remaining = max(0.0, rem_explicit)
    else:
        total_qty = None
        for key in ("quantity", "qty", "totalQuantity", "size", "shares"):
            total_qty = _opt_finite_float(raw.get(key))
            if total_qty is not None:
                break
        if total_qty is None or total_qty <= 0.0:
            return None
        filled_qty = None
        for fill_key in ("filled_qty", "filled"):
            filled_qty = _opt_finite_float(raw.get(fill_key))
            if filled_qty is not None:
                break
        remaining = max(0.0, total_qty - max(0.0, filled_qty if filled_qty is not None else 0.0))

    if remaining <= 0.0:
        return None
    return sym, action, remaining


class OrphanStopWatchdog:
    """Reconciles open positions against working stop-loss orders and flags uncovered exposure."""

    build_protective_stop_order = staticmethod(build_protective_stop_order)

    def __init__(
        self,
        *,
        stop_exempt_symbols: Optional[Iterable[str]] = None,
        policy: Optional[RiskPolicy] = None,
        ledger: Optional[AuditLedger] = None,
        kill_switch: Optional[KillSwitch] = None,
        halt_on_orphan: bool = False,
        actor: str = "orphan-stop-watchdog",
        default_stop_pct: float = 0.05,
    ) -> None:
        if stop_exempt_symbols is not None:
            exempt = {s.strip().upper() for s in stop_exempt_symbols if isinstance(s, str) and s.strip()}
        else:
            exempt = set(DEFAULT_STOP_EXEMPT_SYMBOLS)
            if policy is not None:
                for sleeve in policy.sleeves.values():
                    syms = {s.strip().upper() for s in sleeve.symbols if isinstance(s, str) and s.strip()}
                    if sleeve.require_stop_loss is False:
                        exempt |= syms
                    elif sleeve.require_stop_loss is True:
                        exempt -= syms
        self.stop_exempt_symbols: frozenset[str] = frozenset(exempt)
        self.policy = policy
        self.ledger = ledger
        self.kill_switch = kill_switch
        self.halt_on_orphan = bool(halt_on_orphan)
        self.actor = actor.strip() or "orphan-stop-watchdog"
        self.default_stop_pct = float(default_stop_pct)

    def record_alerts(self, result: WatchdogReconcileResult) -> bool:
        """Append an `ORPHAN_STOP_DETECTED` audit entry to `self.ledger` when alerts exist."""
        if not result.alerts or self.ledger is None:
            return False
        self.ledger.append(
            event_type="ORPHAN_STOP_DETECTED",
            actor=self.actor,
            payload={
                "orphan_count": len(result.alerts),
                "symbols": [a.symbol for a in result.alerts],
                "alerts": [a.model_dump(mode="json") for a in result.alerts],
                "protective_orders": result.protective_orders,
                "halt_on_orphan": self.halt_on_orphan,
                "kill_switch_tripped": result.kill_switch_tripped,
            },
        )
        return True

    def reconcile(
        self,
        positions: Sequence[Any],
        open_orders: Sequence[Any],
        *,
        log_audit: bool = True,
    ) -> WatchdogReconcileResult:
        """Deterministically reconcile open positions vs working protective stop orders."""
        agg_positions: dict[str, dict[str, Any]] = {}
        for raw_pos in positions or []:
            parsed = _extract_position_entry(raw_pos)
            if parsed is None:
                continue
            sym, qty, ref_px, venue = parsed
            cur = agg_positions.get(sym)
            if cur is None:
                agg_positions[sym] = {"qty": qty, "ref_px": ref_px, "venue": venue}
            else:
                cur["qty"] += qty
                if ref_px is not None:
                    cur["ref_px"] = ref_px

        stop_coverage: dict[tuple[str, str], float] = {}
        for raw_ord in open_orders or []:
            parsed_ord = _extract_working_stop_coverage(raw_ord)
            if parsed_ord is None:
                continue
            sym, action, rem_qty = parsed_ord
            key = (sym, action)
            stop_coverage[key] = stop_coverage.get(key, 0.0) + rem_qty

        checked = 0
        exempt_count = 0
        protected_count = 0
        alerts: list[OrphanPositionAlert] = []
        protective_orders: list[dict[str, Any]] = []

        for sym in sorted(agg_positions):
            info = agg_positions[sym]
            pos_qty = float(info["qty"])
            if abs(pos_qty) <= 1e-9:
                continue
            checked += 1
            if sym in self.stop_exempt_symbols:
                exempt_count += 1
                continue

            expected_stop_action = "SELL" if pos_qty > 0 else "BUY"
            covered_qty = stop_coverage.get((sym, expected_stop_action), 0.0)
            required_qty = abs(pos_qty)
            if covered_qty + 1e-9 < required_qty:
                uncovered = max(0.0, round(required_qty - covered_qty, 8))
                alert = OrphanPositionAlert(
                    symbol=sym,
                    position_qty=round(pos_qty, 8),
                    covered_stop_qty=round(covered_qty, 8),
                    uncovered_qty=uncovered,
                    severity="CRITICAL",
                    reason_code="ORPHAN_UNPROTECTED_POSITION",
                    reference_price=info["ref_px"],
                    venue=info["venue"],
                )
                alerts.append(alert)
                protective_orders.append(
                    build_protective_stop_order(
                        alert,
                        stop_pct=self.default_stop_pct,
                    )
                )
            else:
                protected_count += 1

        ks_tripped = False
        if alerts and self.halt_on_orphan and self.kill_switch is not None:
            self.kill_switch.trip(
                reason=f"ORPHAN_STOP_DETECTED: {', '.join(a.symbol for a in alerts)}",
                actor=self.actor,
            )
            ks_tripped = True

        result = WatchdogReconcileResult(
            ok=len(alerts) == 0,
            checked_positions=checked,
            exempt_positions=exempt_count,
            protected_positions=protected_count,
            alerts=alerts,
            kill_switch_tripped=ks_tripped,
            audit_logged=False,
            protective_orders=protective_orders,
        )
        if log_audit and alerts and self.record_alerts(result):
            result = result.model_copy(update={"audit_logged": True})
        return result

    check = reconcile


def run_watchdog_demo(
    *,
    state_dir: Optional[str | Path] = None,
    stop_pct: float = 0.05,
    halt_on_orphan: bool = True,
) -> dict[str, Any]:
    """Run a zero-dependency OrphanStopWatchdog demonstration with AuditLedger + KillSwitch."""
    dir_ctx = (
        tempfile.TemporaryDirectory(prefix="clearfills_watchdog_demo_")
        if state_dir is None
        else nullcontext(state_dir)
    )
    with dir_ctx as resolved:
        base = Path(resolved)
        ks = KillSwitch(base / "killswitch.json")
        ks.initialize_armed(actor="watchdog-demo", reason="Demo initial armed state")
        ledger = AuditLedger(base / "audit_ledger.jsonl")

        demo_positions = [
            {"symbol": "SGOV", "quantity": 100.0, "market_price": 100.25},
            {"symbol": "AAPL", "quantity": 50.0, "market_price": 220.0},
            {"symbol": "NVDA", "quantity": 100.0, "market_price": 135.0},
            {"symbol": "TSLA", "quantity": -30.0, "market_price": 250.0},
        ]
        demo_orders = [
            {"order_id": 101, "symbol": "AAPL", "action": "SELL", "order_type": "STP", "quantity": 50.0, "aux_price": 209.0, "status": "PreSubmitted"},
            {"order_id": 102, "symbol": "NVDA", "action": "SELL", "order_type": "STP", "quantity": 40.0, "aux_price": 128.25, "status": "Submitted"},
        ]

        watchdog = OrphanStopWatchdog(
            ledger=ledger,
            kill_switch=ks,
            halt_on_orphan=halt_on_orphan,
            default_stop_pct=stop_pct,
        )
        result = watchdog.reconcile(demo_positions, demo_orders)
        chain_valid, chain_err, entry_count = ledger.verify_chain()

        # Verify demo detected the exact two orphans (NVDA 60 uncovered, TSLA 30 uncovered)
        by_sym = {a.symbol: a for a in result.alerts}
        demo_ok = (
            (not result.ok)
            and result.exempt_positions == 1
            and result.protected_positions == 1
            and set(by_sym.keys()) == {"NVDA", "TSLA"}
            and by_sym["NVDA"].uncovered_qty == 60.0
            and by_sym["TSLA"].uncovered_qty == 30.0
            and result.audit_logged is True
            and (result.kill_switch_tripped is halt_on_orphan)
            and chain_valid is True
            and chain_err is None
        )
        return {
            "demo_ok": demo_ok,
            "state_dir": "(ephemeral)" if state_dir is None else str(base),
            "audit_chain_valid": chain_valid,
            "audit_entry_count": entry_count,
            "reconciliation": result.model_dump(mode="json"),
        }


__all__ = [
    "DEFAULT_STOP_EXEMPT_SYMBOLS",
    "OrphanPositionAlert",
    "OrphanStopWatchdog",
    "WatchdogReconcileResult",
    "build_protective_stop_order",
    "run_watchdog_demo",
]
