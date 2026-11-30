"""Broker-connection / risk-monitor heartbeat guard (stale monitor blocks new entries, never exits)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from clearfills_firewall import (
    FirewallService,
    KillSwitch,
    MonitorHeartbeat,
    PortfolioSnapshot,
    Position,
    RiskFirewall,
    RiskPolicy,
    Side,
    TradeProposal,
    evaluate_proposal,
    read_heartbeat_file,
    write_heartbeat_file,
)
from clearfills_firewall.heartbeat import HeartbeatUnavailable

NOW = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)  # Tue 10:00 ET
PF = PortfolioSnapshot(nav_usd=100_000.0, cash_usd=100_000.0)
HOLDING = PortfolioSnapshot(
    nav_usd=100_000.0, cash_usd=99_000.0,
    open_positions=[Position(symbol="AAPL", venue="ibkr", quantity=10, avg_entry_price=100, current_price=101,
                             stop_price=95)],
)


@pytest.fixture()
def ks(tmp_path: Path) -> KillSwitch:
    k = KillSwitch(tmp_path / "ks.json")
    k.initialize_armed(actor="test", reason="test")
    return k


def _buy() -> TradeProposal:
    return TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.BUY, quantity=10.0,
                         limit_price=100.0, stop_price=95.0, created_at=NOW)


def _sell() -> TradeProposal:
    return TradeProposal(agent_id="t", venue="ibkr", symbol="AAPL", side=Side.SELL, quantity=10.0,
                         limit_price=101.0, created_at=NOW)


def _pol(**kw) -> RiskPolicy:
    return RiskPolicy(enforce_kelly_sizing=False, require_monitor_heartbeat=True, **kw)


def _hb(age_s: float, status: str = "OK") -> MonitorHeartbeat:
    return MonitorHeartbeat(status=status, checked_at=NOW - timedelta(seconds=age_s), detail="d")


def test_fresh_ok_heartbeat_allows_entry(ks: KillSwitch) -> None:
    d = evaluate_proposal(_buy(), PF, _pol(), ks, monitor_heartbeat=_hb(10))
    assert d.approved is True, d.reasons
    assert d.metrics["monitor_status"] == "OK"


@pytest.mark.parametrize(
    "hb,code",
    [
        (None, "MONITOR_HEARTBEAT_MISSING"),
        (_hb(181), "MONITOR_HEARTBEAT_STALE"),
        (_hb(-30), "MONITOR_HEARTBEAT_STALE"),
        (_hb(5, "BLIND"), "MONITOR_NOT_OK"),
        (_hb(5, "TRIPPED"), "MONITOR_NOT_OK"),
        (_hb(5, "IDLE"), "MONITOR_NOT_OK"),
    ],
)
def test_bad_heartbeat_blocks_entry(ks: KillSwitch, hb, code) -> None:
    d = evaluate_proposal(_buy(), PF, _pol(), ks, monitor_heartbeat=hb)
    assert d.approved is False and code in d.reason_codes


@pytest.mark.parametrize("hb", [None, _hb(999), _hb(5, "BLIND")])
def test_exits_never_blocked(ks: KillSwitch, hb) -> None:
    assert evaluate_proposal(_sell(), HOLDING, _pol(), ks, monitor_heartbeat=hb).approved is True


def test_configurable_max_age(ks: KillSwitch) -> None:
    assert evaluate_proposal(_buy(), PF, _pol(max_monitor_heartbeat_age_seconds=60), ks,
                             monitor_heartbeat=_hb(90)).approved is False
    assert evaluate_proposal(_buy(), PF, _pol(max_monitor_heartbeat_age_seconds=120), ks,
                             monitor_heartbeat=_hb(90)).approved is True


def test_max_age_capped_at_600() -> None:
    with pytest.raises(ValueError):
        RiskPolicy(max_monitor_heartbeat_age_seconds=3600)


def test_off_by_default(ks: KillSwitch) -> None:
    assert evaluate_proposal(_buy(), PF, RiskPolicy(enforce_kelly_sizing=False), ks).approved is True


def test_file_round_trip_and_unix_format(tmp_path: Path) -> None:
    p = tmp_path / "hb.json"
    write_heartbeat_file(p, "OK", "broker connected", now=NOW)
    hb = read_heartbeat_file(p)
    assert hb.status == "OK" and hb.checked_at == NOW
    assert (p.stat().st_mode & 0o777) == 0o600
    p.write_text(json.dumps({"status": "BLIND", "checked_at_unix": NOW.timestamp(), "detail": "gw down"}))
    assert read_heartbeat_file(p).status == "BLIND"


@pytest.mark.parametrize(
    "body",
    ["", "not json", "[]", json.dumps({"checked_at_unix": 1.0}), json.dumps({"status": "OK"}),
     json.dumps({"status": "OK", "checked_at_unix": "nan"}), json.dumps({"status": "OK", "checked_at": "2026-12-01T10:00:00"})],
)
def test_malformed_files_raise(tmp_path: Path, body: str) -> None:
    p = tmp_path / "hb.json"
    p.write_text(body)
    with pytest.raises(HeartbeatUnavailable):
        read_heartbeat_file(p)


def test_firewall_reads_file_and_fails_closed(tmp_path: Path, ks: KillSwitch) -> None:
    p = tmp_path / "mon" / "hb.json"
    fw = RiskFirewall(policy=_pol(monitor_heartbeat_path=str(p)), kill_switch=ks, clock=lambda: NOW,
                      enforce_server_clock=True)
    d = fw.evaluate_proposal(_buy(), PF, record_approval=False)
    assert "MONITOR_HEARTBEAT_MISSING" in d.reason_codes
    write_heartbeat_file(p, "OK", now=NOW - timedelta(seconds=30))
    assert fw.evaluate_proposal(_buy(), PF, record_approval=False).approved is True
    write_heartbeat_file(p, "OK", now=NOW - timedelta(seconds=200))
    assert "MONITOR_HEARTBEAT_STALE" in fw.evaluate_proposal(_buy(), PF, record_approval=False).reason_codes


def test_firewall_source_exception_fails_closed(ks: KillSwitch) -> None:
    def boom() -> MonitorHeartbeat:
        raise RuntimeError("x")
    fw = RiskFirewall(policy=_pol(), kill_switch=ks, clock=lambda: NOW, heartbeat_source=boom)
    assert "MONITOR_HEARTBEAT_MISSING" in fw.evaluate_proposal(_buy(), PF, record_approval=False).reason_codes


def test_firewall_no_source_configured_fails_closed(ks: KillSwitch) -> None:
    fw = RiskFirewall(policy=_pol(), kill_switch=ks, clock=lambda: NOW)
    assert "MONITOR_HEARTBEAT_MISSING" in fw.evaluate_proposal(_buy(), PF, record_approval=False).reason_codes


def test_service_propose_uses_injected_source(tmp_path: Path) -> None:
    state = {"hb": _hb(5)}
    svc = FirewallService.from_data_dir(tmp_path / "svc", policy=_pol(), initialize_armed=True,
                                        clock=lambda: NOW, heartbeat_source=lambda: state["hb"])
    ok = svc.propose(_buy(), PF)
    assert ok.approved is True and ok.attestation is not None
    state["hb"] = _hb(5, "BLIND")
    bad = svc.propose(_buy(), PF)
    assert bad.approved is False and "MONITOR_NOT_OK" in bad.reason_codes and bad.attestation is None


def test_naive_checked_at_is_treated_as_utc(ks: KillSwitch) -> None:
    hb = MonitorHeartbeat(status="OK", checked_at=(NOW - timedelta(seconds=5)).replace(tzinfo=None))
    assert evaluate_proposal(_buy(), PF, _pol(), ks, monitor_heartbeat=hb).approved is True


def test_firewall_source_wrong_type_fails_closed(ks: KillSwitch) -> None:
    fw = RiskFirewall(policy=_pol(), kill_switch=ks, clock=lambda: NOW, heartbeat_source=lambda: {"status": "OK"})
    assert "MONITOR_HEARTBEAT_MISSING" in fw.evaluate_proposal(_buy(), PF, record_approval=False).reason_codes
