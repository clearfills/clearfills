"""Tests for Active Post-Trade Orphan-Stop Watchdog (`clearfills_desk.watchdog`) & ApprovalWorker hook."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from clearfills_desk import (
    ApprovalWorker,
    DeskConfig,
    DeskRuntime,
    IBKRConnectionConfig,
    IBKRExecutionAdapter,
    OrphanPositionAlert,
    OrphanStopWatchdog,
    build_protective_stop_order,
    run_watchdog_demo,
)
from clearfills_firewall import AuditLedger, KillSwitch, Position, RiskPolicy, default_allocation_sleeves


def test_watchdog_detects_uncovered_partial_and_short_positions_and_respects_exemptions(tmp_path: Path) -> None:
    ks = KillSwitch(tmp_path / "killswitch.json")
    ks.initialize_armed(actor="test", reason="init")
    ledger = AuditLedger(tmp_path / "audit_ledger.jsonl")

    positions = [
        Position(symbol="SGOV", venue="ibkr", quantity=500.0, avg_entry_price=100.2, current_price=100.25),
        Position(symbol="VOO", venue="ibkr", quantity=25.0, avg_entry_price=500.0, current_price=510.0),
        Position(symbol="AAPL", venue="ibkr", quantity=50.0, avg_entry_price=215.0, current_price=220.0),
        Position(symbol="NVDA", venue="ibkr", quantity=100.0, avg_entry_price=130.0, current_price=135.0),
        Position(symbol="TSLA", venue="ibkr", quantity=-30.0, avg_entry_price=255.0, current_price=250.0),
        Position(symbol="MSFT", venue="ibkr", quantity=40.0, avg_entry_price=400.0, current_price=410.0),
    ]
    open_orders = [
        # AAPL fully covered by active working SELL STP (50)
        {"order_id": 1, "symbol": "AAPL", "action": "SELL", "order_type": "STP", "quantity": 50.0, "status": "PreSubmitted"},
        # NVDA only partially covered (40 remaining out of 100: order 2 has 60 total, 20 filled -> 40 remaining)
        {"order_id": 2, "symbol": "NVDA", "action": "SELL", "order_type": "STP", "quantity": 60.0, "filled_qty": 20.0, "status": "Submitted"},
        # Cancelled stop on NVDA must NOT count
        {"order_id": 3, "symbol": "NVDA", "action": "SELL", "order_type": "STP", "quantity": 100.0, "status": "Cancelled"},
        # Wrong-direction stop on TSLA short (SELL STP instead of BUY STP) must NOT count
        {"order_id": 4, "symbol": "TSLA", "action": "SELL", "order_type": "STP", "quantity": 30.0, "status": "Submitted"},
        # Take-profit LIMIT order on MSFT is NOT a protective stop-loss!
        {"order_id": 5, "symbol": "MSFT", "action": "SELL", "order_type": "LMT", "quantity": 40.0, "status": "Submitted"},
    ]

    wd = OrphanStopWatchdog(
        stop_exempt_symbols=["SGOV", "VOO"],
        ledger=ledger,
        kill_switch=ks,
        halt_on_orphan=True,
        default_stop_pct=0.05,
    )
    res = wd.reconcile(positions, open_orders)

    assert res.ok is False
    assert res.checked_positions == 6
    assert res.exempt_positions == 2
    assert res.protected_positions == 1  # AAPL
    assert res.audit_logged is True
    assert res.kill_switch_tripped is True
    assert ks.is_tripped() is True

    by_sym = {a.symbol: a for a in res.alerts}
    assert set(by_sym.keys()) == {"MSFT", "NVDA", "TSLA"}

    assert by_sym["NVDA"].position_qty == 100.0
    assert by_sym["NVDA"].covered_stop_qty == 40.0
    assert by_sym["NVDA"].uncovered_qty == 60.0
    assert by_sym["NVDA"].severity == "CRITICAL"
    assert by_sym["NVDA"].reason_code == "ORPHAN_UNPROTECTED_POSITION"

    assert by_sym["TSLA"].position_qty == -30.0
    assert by_sym["TSLA"].covered_stop_qty == 0.0
    assert by_sym["TSLA"].uncovered_qty == 30.0

    assert by_sym["MSFT"].uncovered_qty == 40.0

    # Protective orders calculated accurately
    orders_by_sym = {o["symbol"]: o for o in res.protective_orders}
    assert orders_by_sym["NVDA"]["side"] == "SELL"
    assert orders_by_sym["NVDA"]["quantity"] == 60.0
    assert orders_by_sym["NVDA"]["stop_price"] == pytest.approx(128.25)

    assert orders_by_sym["TSLA"]["side"] == "BUY"
    assert orders_by_sym["TSLA"]["quantity"] == 30.0
    assert orders_by_sym["TSLA"]["stop_price"] == pytest.approx(262.5)

    assert orders_by_sym["MSFT"]["side"] == "SELL"
    assert orders_by_sym["MSFT"]["quantity"] == 40.0
    assert orders_by_sym["MSFT"]["stop_price"] == pytest.approx(389.5)

    # Tamper-evident AuditLedger recorded ORPHAN_STOP_DETECTED and chain is valid
    valid, err, count = ledger.verify_chain()
    assert valid is True and err is None and count == 1
    entries = ledger.read_entries()
    assert entries[0].event_type == "ORPHAN_STOP_DETECTED"
    assert set(entries[0].payload["symbols"]) == {"MSFT", "NVDA", "TSLA"}


def test_watchdog_clean_portfolio_and_build_protective_stop_order(tmp_path: Path) -> None:
    ks = KillSwitch(tmp_path / "ks.json")
    ks.initialize_armed(actor="test", reason="init")
    ledger = AuditLedger(tmp_path / "audit_ledger.jsonl")

    wd = OrphanStopWatchdog(ledger=ledger, kill_switch=ks, halt_on_orphan=True)
    res = wd.reconcile(
        positions=[
            {"symbol": "SGOV", "quantity": 100, "market_price": 100.2},
            {"symbol": "AAPL", "quantity": 25, "market_price": 220.0},
            {"symbol": "AMD", "quantity": -20, "market_price": 150.0},
        ],
        open_orders=[
            {"symbol": "AAPL", "action": "SELL", "order_type": "STP", "quantity": 25, "status": "Submitted"},
            {"symbol": "AMD", "action": "BUY", "order_type": "STP LMT", "quantity": 20, "status": "PreSubmitted"},
        ],
    )
    assert res.ok is True
    assert res.alerts == []
    assert res.kill_switch_tripped is False
    assert ks.is_tripped() is False
    assert res.audit_logged is False

    # Standalone build_protective_stop_order helper
    alert = OrphanPositionAlert(
        symbol="META",
        position_qty=10.0,
        covered_stop_qty=0.0,
        uncovered_qty=10.0,
        reference_price=500.0,
    )
    ord_spec = build_protective_stop_order(alert, stop_pct=0.05)
    assert ord_spec["side"] == "SELL"
    assert ord_spec["quantity"] == 10.0
    assert ord_spec["stop_price"] == pytest.approx(475.0)


def test_approval_worker_orphan_watchdog_hook(tmp_path: Path) -> None:
    class _OrphanIB:
        def isConnected(self) -> bool:
            return True

        def connect(self, host: str, port: int, clientId: int = 1, readonly: bool = False) -> None:
            return None

        def disconnect(self) -> None:
            return None

        def managedAccounts(self) -> list[str]:
            return ["DU0000001"]

        def accountSummary(self, account: str = "") -> list[Any]:
            return [
                SimpleNamespace(tag="NetLiquidation", currency="USD", value="100000.00"),
                SimpleNamespace(tag="SettledCash", currency="USD", value="80000.00"),
                SimpleNamespace(tag="DailyPnL", currency="USD", value="0.00"),
            ]

        def portfolio(self, account: str = "") -> list[Any]:
            return [
                SimpleNamespace(
                    contract=SimpleNamespace(symbol="NVDA", currency="USD"),
                    position=50.0,
                    averageCost=130.0,
                    marketPrice=135.0,
                    marketValue=6750.0,
                    unrealizedPNL=250.0,
                )
            ]

        def openTrades(self) -> list[Any]:
            return []  # Unprotected NVDA position!

        def qualifyContracts(self, *contracts: Any) -> list[Any]:
            return list(contracts)

        def placeOrder(self, contract: Any, order: Any) -> Any:
            raise AssertionError("Should not place orders")

    cfg = DeskConfig(
        desk_id="wd-desk",
        desk_name="Watchdog Desk",
        execution_mode="paper",
        ibkr=IBKRConnectionConfig(host="127.0.0.1", port=4002, account_id="DU0000001"),
        risk=RiskPolicy(sleeves=default_allocation_sleeves()),
    )
    rt = DeskRuntime(cfg, state_dir=tmp_path / "state")
    adapter = IBKRExecutionAdapter(rt, ib_client=_OrphanIB())

    def fake_transport(method: str, path: str, body: Any) -> Any:
        if path == "/api/v1/cloud/worker/heartbeat":
            return {"ok": True}
        if path.startswith("/api/v1/cloud/approvals"):
            return []
        raise AssertionError(f"Unexpected call {method} {path}")

    worker = ApprovalWorker(
        adapter=adapter,
        api_key="cf_test",
        cloud_transport=fake_transport,
        check_orphan_stops=True,
        halt_on_orphan_stop=True,
    )
    worker.poll_once()

    assert worker.last_watchdog_result is not None
    assert worker.last_watchdog_result.ok is False
    assert worker.last_watchdog_result.alerts[0].symbol == "NVDA"
    assert rt.firewall.kill_switch.is_tripped() is True
    assert rt.firewall.verify_audit().valid is True


def test_run_watchdog_demo() -> None:
    res = run_watchdog_demo()
    assert res["demo_ok"] is True
    assert res["audit_chain_valid"] is True
    assert res["reconciliation"]["kill_switch_tripped"] is True


def test_watchdog_zero_remaining_qty_and_api_cancelled_trigger_orphan_alert(tmp_path: Path) -> None:
    wd = OrphanStopWatchdog(
        ledger=AuditLedger(tmp_path / "audit.jsonl"),
        halt_on_orphan=False,
    )

    # 1. remaining_qty=0.0 on a stop with quantity=100.0 must NOT fall back to quantity=100.0
    res_zero_rem = wd.reconcile(
        positions=[Position(symbol="NVDA", venue="ibkr", quantity=100.0, avg_entry_price=130.0, current_price=135.0)],
        open_orders=[
            {
                "order_id": 10,
                "symbol": "NVDA",
                "action": "SELL",
                "order_type": "STP",
                "quantity": 100.0,
                "remaining_qty": 0.0,
                "status": "Submitted",
            }
        ],
    )
    assert res_zero_rem.ok is False
    assert len(res_zero_rem.alerts) == 1
    assert res_zero_rem.alerts[0].symbol == "NVDA"
    assert res_zero_rem.alerts[0].covered_stop_qty == 0.0
    assert res_zero_rem.alerts[0].uncovered_qty == 100.0
    assert res_zero_rem.alerts[0].reason_code == "ORPHAN_UNPROTECTED_POSITION"

    # Also test `remaining: 0.0` alias
    res_zero_rem_alias = wd.reconcile(
        positions=[Position(symbol="AAPL", venue="ibkr", quantity=50.0, avg_entry_price=200.0, current_price=210.0)],
        open_orders=[
            {
                "order_id": 11,
                "symbol": "AAPL",
                "action": "SELL",
                "order_type": "STP",
                "quantity": 50.0,
                "remaining": 0.0,
                "status": "PreSubmitted",
            }
        ],
        log_audit=False,
    )
    assert res_zero_rem_alias.ok is False
    assert res_zero_rem_alias.alerts[0].uncovered_qty == 50.0

    # 2. ApiCancelled / api_cancelled treated as terminal/inactive -> ORPHAN_UNPROTECTED_POSITION
    res_api_cancel = wd.reconcile(
        positions=[Position(symbol="MSFT", venue="ibkr", quantity=40.0, avg_entry_price=400.0, current_price=410.0)],
        open_orders=[
            {"order_id": 12, "symbol": "MSFT", "action": "SELL", "order_type": "STP", "quantity": 40.0, "status": "ApiCancelled"},
            {"order_id": 13, "symbol": "MSFT", "action": "SELL", "order_type": "STP", "quantity": 40.0, "status": "api_cancelled"},
        ],
        log_audit=False,
    )
    assert res_api_cancel.ok is False
    assert res_api_cancel.alerts[0].symbol == "MSFT"
    assert res_api_cancel.alerts[0].covered_stop_qty == 0.0
    assert res_api_cancel.alerts[0].uncovered_qty == 40.0


def test_worker_deduplicates_consecutive_identical_orphan_audit_entries(tmp_path: Path) -> None:
    open_orders_box: list[list[Any]] = [[]]

    class _DynamicIB:
        def isConnected(self) -> bool:
            return True

        def connect(self, host: str, port: int, clientId: int = 1, readonly: bool = False) -> None:
            return None

        def disconnect(self) -> None:
            return None

        def managedAccounts(self) -> list[str]:
            return ["DU0000001"]

        def accountSummary(self, account: str = "") -> list[Any]:
            return [
                SimpleNamespace(tag="NetLiquidation", currency="USD", value="100000.00"),
                SimpleNamespace(tag="SettledCash", currency="USD", value="80000.00"),
                SimpleNamespace(tag="DailyPnL", currency="USD", value="0.00"),
            ]

        def portfolio(self, account: str = "") -> list[Any]:
            return [
                SimpleNamespace(
                    contract=SimpleNamespace(symbol="NVDA", currency="USD"),
                    position=50.0,
                    averageCost=130.0,
                    marketPrice=135.0,
                    marketValue=6750.0,
                    unrealizedPNL=250.0,
                )
            ]

        def openTrades(self) -> list[Any]:
            return list(open_orders_box[0])

        def qualifyContracts(self, *contracts: Any) -> list[Any]:
            return list(contracts)

        def placeOrder(self, contract: Any, order: Any) -> Any:
            raise AssertionError("Should not place orders")

    cfg = DeskConfig(
        desk_id="dedup-desk",
        desk_name="Dedup Watchdog Desk",
        execution_mode="paper",
        ibkr=IBKRConnectionConfig(host="127.0.0.1", port=4002, account_id="DU0000001"),
        risk=RiskPolicy(sleeves=default_allocation_sleeves()),
    )
    rt = DeskRuntime(cfg, state_dir=tmp_path / "state")
    adapter = IBKRExecutionAdapter(rt, ib_client=_DynamicIB())

    def fake_transport(method: str, path: str, body: Any) -> Any:
        if path == "/api/v1/cloud/worker/heartbeat":
            return {"ok": True}
        if path.startswith("/api/v1/cloud/approvals"):
            return []
        raise AssertionError(f"Unexpected call {method} {path}")

    worker = ApprovalWorker(
        adapter=adapter,
        api_key="cf_test",
        cloud_transport=fake_transport,
        check_orphan_stops=True,
        halt_on_orphan_stop=False,
    )

    # Three consecutive identical polls with NVDA uncovered=50 -> only ONE ORPHAN_STOP_DETECTED audit entry
    worker.poll_once()
    worker.poll_once()
    worker.poll_once()
    orphan_entries = [e for e in rt.firewall.ledger.read_entries() if e.event_type == "ORPHAN_STOP_DETECTED"]
    assert len(orphan_entries) == 1

    # Partial stop changes uncovered_qty from 50 -> 30 -> logs a second audit entry (and subsequent poll deduplicates)
    open_orders_box[0] = [
        SimpleNamespace(
            contract=SimpleNamespace(symbol="NVDA"),
            order=SimpleNamespace(orderId=99, action="SELL", orderType="STP", totalQuantity=20.0),
            orderStatus=SimpleNamespace(status="Submitted", filled=0.0, remaining=20.0),
        )
    ]
    worker.poll_once()
    worker.poll_once()
    orphan_entries = [e for e in rt.firewall.ledger.read_entries() if e.event_type == "ORPHAN_STOP_DETECTED"]
    assert len(orphan_entries) == 2

    # Position becomes fully protected -> next time orphan re-appears, logs a third entry
    open_orders_box[0] = [
        SimpleNamespace(
            contract=SimpleNamespace(symbol="NVDA"),
            order=SimpleNamespace(orderId=100, action="SELL", orderType="STP", totalQuantity=50.0),
            orderStatus=SimpleNamespace(status="Submitted", filled=0.0, remaining=50.0),
        )
    ]
    worker.poll_once()
    open_orders_box[0] = []
    worker.poll_once()
    orphan_entries = [e for e in rt.firewall.ledger.read_entries() if e.event_type == "ORPHAN_STOP_DETECTED"]
    assert len(orphan_entries) == 3
    assert rt.firewall.verify_audit().valid is True


def test_cli_watch_exposes_watchdog_and_halt_on_orphan_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import importlib.util
    import clearfills_desk.cli as desk_cli
    top_cli_main = pytest.importorskip("clearfills.cli").main

    cfg_path = tmp_path / "desk.yaml"
    cfg_path.write_text("desk_id: wd-cli\ndesk_name: Watchdog CLI\nexecution_mode: paper\n", encoding="utf-8")
    captured: dict[str, Any] = {}

    class _FakeWorker:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

        def poll_once(self) -> list[dict[str, Any]]:
            return [{"polled": True}]

    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_test_watch")
    monkeypatch.setattr(desk_cli, "IBKRExecutionAdapter", lambda rt: SimpleNamespace(runtime=rt))
    monkeypatch.setattr(desk_cli, "ApprovalWorker", _FakeWorker)
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object() if name == "ib_async" else None)

    rc = top_cli_main(
        [
            "watch",
            "--config",
            str(cfg_path),
            "--state-dir",
            str(tmp_path / "state"),
            "--once",
            "--dry-run",
            "--watchdog",
            "--halt-on-orphan",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    assert captured["check_orphan_stops"] is True
    assert captured["halt_on_orphan_stop"] is True
