"""ACID SQLite WAL persistent state store for ClearFills firewall quotas, rate limits, and reservations."""

from __future__ import annotations

import math
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Literal, Optional


@dataclass(frozen=True)
class EquitySnapshotRecord:
    """Broker-synced intraday equity & net exposure snapshot persisted in SQLite WAL."""

    trading_date: str
    account_key: str
    day_start_equity_usd: float
    day_high_water_mark_usd: float
    current_equity_usd: float
    net_exposure_usd: float
    updated_at_utc: str

    @property
    def updated_at_dt(self) -> datetime:
        parsed = datetime.fromisoformat(self.updated_at_utc)
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)

    @property
    def drawdown_usd(self) -> float:
        hwm = max(self.day_high_water_mark_usd, self.day_start_equity_usd, self.current_equity_usd)
        return max(0.0, hwm - self.current_equity_usd)

    @property
    def drawdown_pct(self) -> float:
        hwm = max(self.day_high_water_mark_usd, self.day_start_equity_usd, self.current_equity_usd)
        if hwm <= 0.0:
            return 0.0
        return (max(0.0, hwm - self.current_equity_usd) / hwm) * 100.0


@dataclass(frozen=True)
class FirewallQuotaState:
    """Point-in-time persistent quotas and active reservations for an account."""

    daily_notional_usd: float = 0.0
    recent_order_count_1m: int = 0
    reserved_daily_notional_usd: float = 0.0
    reserved_buy_notional_usd: float = 0.0
    reserved_gross_exposure_usd: float = 0.0
    reserved_notional_by_symbol: dict[str, float] = field(default_factory=dict)
    reserved_closing_sell_qty_by_symbol: dict[str, float] = field(default_factory=dict)
    reserved_closing_buy_qty_by_symbol: dict[str, float] = field(default_factory=dict)
    reserved_count_1m: int = 0


class SQLiteFirewallStateStore:
    """Thread- and multi-process-safe SQLite WAL persistence for daily notional, rate window, and reservations."""

    def __init__(self, db_path: Optional[str | Path] = None) -> None:
        self._path: Optional[Path] = Path(db_path) if db_path is not None else None
        self._lock = threading.RLock()
        self._tx_depth = 0
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            dsn = str(self._path)
        else:
            dsn = ":memory:"
        self._conn = sqlite3.connect(
            dsn,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        if self._path is not None and self._path.exists():
            try:
                os.chmod(self._path, 0o600)
            except OSError:
                pass

    @property
    def db_path(self) -> Optional[Path]:
        return self._path

    def _init_schema(self) -> None:
        with self._lock:
            if self._path is not None:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA busy_timeout=10000;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS daily_notional (
                    account_key TEXT NOT NULL,
                    utc_day TEXT NOT NULL,
                    notional_usd REAL NOT NULL DEFAULT 0.0,
                    updated_at_ts REAL NOT NULL,
                    PRIMARY KEY (account_key, utc_day)
                );

                CREATE TABLE IF NOT EXISTS order_timestamps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_key TEXT NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_order_ts_acct
                    ON order_timestamps (account_key, ts);

                CREATE TABLE IF NOT EXISTS pending_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    account_key TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    side TEXT NOT NULL,
                    quantity REAL NOT NULL,
                    notional_usd REAL NOT NULL,
                    status TEXT NOT NULL,
                    order_hash TEXT,
                    is_reducing INTEGER NOT NULL DEFAULT 0,
                    expires_at_ts REAL NOT NULL,
                    created_at_ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_res_acct
                    ON pending_reservations (account_key, status, expires_at_ts);

                CREATE TABLE IF NOT EXISTS equity_snapshots (
                    trading_date TEXT NOT NULL,
                    account_key TEXT NOT NULL,
                    day_start_equity_usd REAL NOT NULL,
                    day_high_water_mark_usd REAL NOT NULL,
                    current_equity_usd REAL NOT NULL,
                    net_exposure_usd REAL NOT NULL DEFAULT 0.0,
                    updated_at_utc TEXT NOT NULL,
                    PRIMARY KEY (trading_date, account_key)
                );
                """
            )

    @contextmanager
    def transaction(self) -> Iterator["SQLiteFirewallStateStore"]:
        """Re-entrant exclusive transaction (`RLock` + SQLite `BEGIN IMMEDIATE`)."""
        with self._lock:
            outer = self._tx_depth == 0
            if outer:
                self._conn.execute("BEGIN IMMEDIATE")
            self._tx_depth += 1
            try:
                yield self
            except BaseException:
                self._tx_depth -= 1
                if outer and self._conn.in_transaction:
                    try:
                        self._conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            else:
                self._tx_depth -= 1
                if outer and self._conn.in_transaction:
                    self._conn.execute("COMMIT")

    def _prune_locked(self, now_ts: float, *, account_key: Optional[str] = None) -> None:
        cutoff = now_ts - 60.0
        if account_key is not None:
            self._conn.execute(
                "DELETE FROM order_timestamps WHERE account_key = ? AND ts <= ?",
                (account_key, cutoff),
            )
            self._conn.execute(
                "DELETE FROM pending_reservations WHERE account_key = ? AND expires_at_ts <= ?",
                (account_key, now_ts),
            )
        else:
            self._conn.execute("DELETE FROM order_timestamps WHERE ts <= ?", (cutoff,))
            self._conn.execute("DELETE FROM pending_reservations WHERE expires_at_ts <= ?", (now_ts,))

    def get_daily_notional(self, account_key: Optional[str], utc_day: str) -> float:
        with self._lock:
            if account_key is None:
                row = self._conn.execute(
                    "SELECT COALESCE(SUM(notional_usd), 0.0) AS total FROM daily_notional WHERE utc_day = ?",
                    (utc_day,),
                ).fetchone()
                return float(row["total"]) if row is not None else 0.0
            row = self._conn.execute(
                "SELECT notional_usd FROM daily_notional WHERE account_key = ? AND utc_day = ?",
                (account_key, utc_day),
            ).fetchone()
            return float(row["notional_usd"]) if row is not None else 0.0

    def get_recent_order_count(self, account_key: Optional[str], now_ts: float) -> int:
        with self.transaction():
            self._prune_locked(now_ts, account_key=account_key)
            if account_key is None:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM order_timestamps WHERE ts > ?",
                    (now_ts - 60.0,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM order_timestamps WHERE account_key = ? AND ts > ?",
                    (account_key, now_ts - 60.0),
                ).fetchone()
            return int(row["cnt"]) if row is not None else 0

    def read_quota_state(
        self,
        account_key: str,
        utc_day: str,
        now_ts: float,
        *,
        exclude_reservation_id: Optional[str] = None,
    ) -> FirewallQuotaState:
        """Read committed quotas, 60s rate count, and active non-reducing reservations atomically."""
        with self.transaction():
            self._prune_locked(now_ts, account_key=account_key)
            row_dn = self._conn.execute(
                "SELECT notional_usd FROM daily_notional WHERE account_key = ? AND utc_day = ?",
                (account_key, utc_day),
            ).fetchone()
            daily_notional_usd = float(row_dn["notional_usd"]) if row_dn is not None else 0.0

            row_cnt = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM order_timestamps WHERE account_key = ? AND ts > ?",
                (account_key, now_ts - 60.0),
            ).fetchone()
            recent_order_count_1m = int(row_cnt["cnt"]) if row_cnt is not None else 0

            params: list[object] = [account_key, now_ts]
            sql = (
                "SELECT reservation_id, symbol, side, quantity, notional_usd, status, is_reducing, created_at_ts "
                "FROM pending_reservations "
                "WHERE account_key = ? AND expires_at_ts > ?"
            )
            if exclude_reservation_id:
                sql += " AND reservation_id != ?"
                params.append(exclude_reservation_id)
            res_rows = self._conn.execute(sql, tuple(params)).fetchall()

            reserved_daily = 0.0
            reserved_buy = 0.0
            reserved_gross = 0.0
            reserved_by_sym: dict[str, float] = {}
            reserved_closing_sell: dict[str, float] = {}
            reserved_closing_buy: dict[str, float] = {}
            reserved_count_1m = 0

            for r in res_rows:
                is_red = bool(r["is_reducing"])
                amt = float(r["notional_usd"])
                qty = float(r["quantity"])
                sym = str(r["symbol"]).strip().upper()
                side = str(r["side"]).strip().upper()
                status = str(r["status"]).strip().upper()
                created_ts = float(r["created_at_ts"])
                if is_red and qty > 0.0:
                    if side == "SELL":
                        reserved_closing_sell[sym] = reserved_closing_sell.get(sym, 0.0) + qty
                    elif side == "BUY":
                        reserved_closing_buy[sym] = reserved_closing_buy.get(sym, 0.0) + qty
                if not is_red and amt > 0.0:
                    reserved_daily += amt
                    reserved_gross += amt
                    reserved_by_sym[sym] = reserved_by_sym.get(sym, 0.0) + amt
                    if side == "BUY":
                        reserved_buy += amt
                if not is_red and status in ("RESERVED", "DISPATCH_UNKNOWN") and created_ts > now_ts - 60.0:
                    reserved_count_1m += 1

            return FirewallQuotaState(
                daily_notional_usd=daily_notional_usd,
                recent_order_count_1m=recent_order_count_1m,
                reserved_daily_notional_usd=reserved_daily,
                reserved_buy_notional_usd=reserved_buy,
                reserved_gross_exposure_usd=reserved_gross,
                reserved_notional_by_symbol=reserved_by_sym,
                reserved_closing_sell_qty_by_symbol=reserved_closing_sell,
                reserved_closing_buy_qty_by_symbol=reserved_closing_buy,
                reserved_count_1m=reserved_count_1m,
            )

    def record_committed_order(
        self,
        *,
        account_key: str,
        utc_day: str,
        now_ts: float,
        notional_usd: float,
        is_reducing: bool = False,
    ) -> None:
        with self.transaction():
            self._prune_locked(now_ts, account_key=account_key)
            if not is_reducing:
                self._conn.execute(
                    "INSERT INTO order_timestamps (account_key, ts) VALUES (?, ?)",
                    (account_key, now_ts),
                )
                if notional_usd > 0.0:
                    self._conn.execute(
                        """
                        INSERT INTO daily_notional (account_key, utc_day, notional_usd, updated_at_ts)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(account_key, utc_day) DO UPDATE SET
                            notional_usd = daily_notional.notional_usd + excluded.notional_usd,
                            updated_at_ts = excluded.updated_at_ts
                        """,
                        (account_key, utc_day, float(notional_usd), now_ts),
                    )

    def upsert_reservation(
        self,
        *,
        reservation_id: str,
        account_key: str,
        symbol: str,
        side: str,
        quantity: float,
        notional_usd: float,
        status: Literal["HOLD_FOR_APPROVAL", "RESERVED", "DISPATCH_UNKNOWN"] = "RESERVED",
        order_hash: Optional[str] = None,
        is_reducing: bool = False,
        ttl_seconds: float = 120.0,
        now_ts: Optional[float] = None,
    ) -> None:
        ts_now = float(now_ts if now_ts is not None else time.time())
        expires_at = ts_now + max(1.0, float(ttl_seconds))
        with self.transaction():
            self._prune_locked(ts_now, account_key=account_key)
            self._conn.execute(
                """
                INSERT INTO pending_reservations (
                    reservation_id, account_key, symbol, side, quantity,
                    notional_usd, status, order_hash, is_reducing, expires_at_ts, created_at_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(reservation_id) DO UPDATE SET
                    account_key = excluded.account_key,
                    symbol = excluded.symbol,
                    side = excluded.side,
                    quantity = excluded.quantity,
                    notional_usd = excluded.notional_usd,
                    status = excluded.status,
                    order_hash = excluded.order_hash,
                    is_reducing = excluded.is_reducing,
                    expires_at_ts = excluded.expires_at_ts
                """,
                (
                    reservation_id,
                    account_key,
                    symbol.strip().upper(),
                    side.strip().upper(),
                    float(quantity),
                    float(notional_usd),
                    status,
                    order_hash,
                    1 if is_reducing else 0,
                    expires_at,
                    ts_now,
                ),
            )

    def commit_reservation(
        self,
        reservation_id: str,
        *,
        utc_day: str,
        now_ts: float,
    ) -> bool:
        """Promote a reservation into committed daily_notional + order_timestamps and remove pending row."""
        with self.transaction():
            row = self._conn.execute(
                "SELECT account_key, notional_usd, is_reducing FROM pending_reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if row is None:
                return False
            acct = str(row["account_key"])
            amt = float(row["notional_usd"])
            is_red = bool(row["is_reducing"])
            self._conn.execute("DELETE FROM pending_reservations WHERE reservation_id = ?", (reservation_id,))
            self.record_committed_order(
                account_key=acct,
                utc_day=utc_day,
                now_ts=now_ts,
                notional_usd=amt,
                is_reducing=is_red,
            )
            return True

    def release_reservation(self, reservation_id: str) -> bool:
        """Delete a reservation without consuming daily quota or rate window."""
        with self.transaction():
            cur = self._conn.execute(
                "DELETE FROM pending_reservations WHERE reservation_id = ?",
                (reservation_id,),
            )
            return cur.rowcount > 0

    def list_reservations(self, *, account_key: Optional[str] = None, now_ts: Optional[float] = None) -> list[dict[str, object]]:
        ts_now = float(now_ts if now_ts is not None else time.time())
        with self.transaction():
            self._prune_locked(ts_now, account_key=account_key)
            if account_key is not None:
                rows = self._conn.execute(
                    "SELECT * FROM pending_reservations WHERE account_key = ? ORDER BY created_at_ts ASC",
                    (account_key,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM pending_reservations ORDER BY created_at_ts ASC",
                ).fetchall()
            return [dict(r) for r in rows]

    def upsert_equity_snapshot(
        self,
        *,
        current_equity_usd: float,
        net_exposure_usd: Optional[float] = None,
        day_start_equity_usd: Optional[float] = None,
        account_key: str = "default",
        trading_date: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> EquitySnapshotRecord:
        """Persist or update a broker-synced equity snapshot in SQLite WAL (tracks intraday high-water mark)."""
        if isinstance(current_equity_usd, bool) or not math.isfinite(float(current_equity_usd)) or float(current_equity_usd) <= 0.0:
            raise ValueError(f"current_equity_usd must be a positive finite number (got {current_equity_usd!r})")
        cur_eq = float(current_equity_usd)
        if day_start_equity_usd is not None:
            if isinstance(day_start_equity_usd, bool) or not math.isfinite(float(day_start_equity_usd)) or float(day_start_equity_usd) <= 0.0:
                raise ValueError(f"day_start_equity_usd must be a positive finite number (got {day_start_equity_usd!r})")
        if net_exposure_usd is not None:
            if isinstance(net_exposure_usd, bool) or not math.isfinite(float(net_exposure_usd)):
                raise ValueError(f"net_exposure_usd must be a finite number (got {net_exposure_usd!r})")

        eval_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        t_date = (trading_date or eval_now.date().isoformat()).strip()
        acct = (account_key or "default").strip() or "default"
        updated_iso = eval_now.isoformat()

        with self.transaction():
            existing = self._conn.execute(
                """
                SELECT day_start_equity_usd, day_high_water_mark_usd, net_exposure_usd
                FROM equity_snapshots
                WHERE trading_date = ? AND account_key = ?
                """,
                (t_date, acct),
            ).fetchone()

            if existing is not None:
                eff_day_start = (
                    float(day_start_equity_usd)
                    if day_start_equity_usd is not None
                    else float(existing["day_start_equity_usd"])
                )
                eff_hwm = max(float(existing["day_high_water_mark_usd"]), eff_day_start, cur_eq)
                eff_net = (
                    float(net_exposure_usd)
                    if net_exposure_usd is not None
                    else float(existing["net_exposure_usd"])
                )
            else:
                eff_day_start = float(day_start_equity_usd) if day_start_equity_usd is not None else cur_eq
                eff_hwm = max(eff_day_start, cur_eq)
                eff_net = float(net_exposure_usd) if net_exposure_usd is not None else 0.0

            self._conn.execute(
                """
                INSERT INTO equity_snapshots (
                    trading_date, account_key, day_start_equity_usd,
                    day_high_water_mark_usd, current_equity_usd, net_exposure_usd, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(trading_date, account_key) DO UPDATE SET
                    day_start_equity_usd = excluded.day_start_equity_usd,
                    day_high_water_mark_usd = excluded.day_high_water_mark_usd,
                    current_equity_usd = excluded.current_equity_usd,
                    net_exposure_usd = excluded.net_exposure_usd,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (t_date, acct, eff_day_start, eff_hwm, cur_eq, eff_net, updated_iso),
            )
            return EquitySnapshotRecord(
                trading_date=t_date,
                account_key=acct,
                day_start_equity_usd=eff_day_start,
                day_high_water_mark_usd=eff_hwm,
                current_equity_usd=cur_eq,
                net_exposure_usd=eff_net,
                updated_at_utc=updated_iso,
            )

    def get_equity_snapshot(
        self,
        *,
        account_key: str = "default",
        trading_date: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Optional[EquitySnapshotRecord]:
        """Fetch the persisted equity snapshot for `(trading_date, account_key)`, or None if absent."""
        eval_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        t_date = (trading_date or eval_now.date().isoformat()).strip()
        acct = (account_key or "default").strip() or "default"
        with self._lock:
            row = self._conn.execute(
                """
                SELECT trading_date, account_key, day_start_equity_usd,
                       day_high_water_mark_usd, current_equity_usd, net_exposure_usd, updated_at_utc
                FROM equity_snapshots
                WHERE trading_date = ? AND account_key = ?
                """,
                (t_date, acct),
            ).fetchone()
            if row is None:
                return None
            return EquitySnapshotRecord(
                trading_date=str(row["trading_date"]),
                account_key=str(row["account_key"]),
                day_start_equity_usd=float(row["day_start_equity_usd"]),
                day_high_water_mark_usd=float(row["day_high_water_mark_usd"]),
                current_equity_usd=float(row["current_equity_usd"]),
                net_exposure_usd=float(row["net_exposure_usd"]),
                updated_at_utc=str(row["updated_at_utc"]),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


__all__ = ["EquitySnapshotRecord", "FirewallQuotaState", "SQLiteFirewallStateStore"]
