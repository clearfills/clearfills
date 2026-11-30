"""clearfills.desk/v1 spec: load, tighten-only overlays, ceilings, sleeves, public lint, CLI."""

from __future__ import annotations

import json
import stat
from datetime import date
from pathlib import Path

import pytest
import yaml

from clearfills_firewall import RiskPolicy
from clearfills_desk.cli import main as desk_main
from clearfills_desk.spec import (
    DeskSpecError,
    deep_merge,
    example_spec,
    load_desk_spec,
    public_leaks,
)

EXAMPLE_FILE = Path(__file__).resolve().parents[1] / "config" / "desk.v1.example.yaml"


def _write(tmp_path: Path, name: str, data: dict) -> Path:
    p = tmp_path / name
    p.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return p


def _base(tmp_path: Path, **risk_over) -> Path:
    spec = example_spec()
    spec["risk"].update(risk_over)
    return _write(tmp_path, "desk.yaml", spec)


def test_example_spec_is_complete_strict_and_public(tmp_path: Path) -> None:
    compiled = load_desk_spec(_base(tmp_path), strict=True, public=True, env={})
    assert compiled.defaulted_risk_fields == []
    assert isinstance(compiled.policy, RiskPolicy)
    assert compiled.desk_config.execution_mode == "paper"
    assert compiled.desk_config.ibkr.allow_live is False
    assert compiled.desk_config.risk == compiled.policy
    assert len(compiled.policy_sha256) == 64


def test_shipped_example_file_matches_code(tmp_path: Path) -> None:
    assert yaml.safe_load(EXAMPLE_FILE.read_text(encoding="utf-8")) == example_spec()
    load_desk_spec(EXAMPLE_FILE, strict=True, public=True, env={})


def test_policy_hash_is_stable_and_value_sensitive(tmp_path: Path) -> None:
    a = load_desk_spec(_base(tmp_path), env={}).policy_sha256
    b = load_desk_spec(_base(tmp_path), env={}).policy_sha256
    c = load_desk_spec(_base(tmp_path, max_open_positions=3), env={}).policy_sha256
    assert a == b != c


def test_strict_refuses_defaulted_fields(tmp_path: Path) -> None:
    spec = example_spec()
    del spec["risk"]["max_daily_loss_pct"]
    p = _write(tmp_path, "desk.yaml", spec)
    load_desk_spec(p, env={})  # fine without --strict, reported in the summary
    assert "max_daily_loss_pct" in load_desk_spec(p, env={}).defaulted_risk_fields
    with pytest.raises(DeskSpecError, match="defaulted"):
        load_desk_spec(p, strict=True, env={})


def test_existing_risk_defaults_are_unchanged_by_the_spec_layer(tmp_path: Path) -> None:
    # A spec with an empty risk block compiles to exactly RiskPolicy() (no new defaults introduced).
    spec = example_spec()
    spec["risk"] = {}
    spec["ceilings"] = {}
    compiled = load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    assert compiled.policy == RiskPolicy()


def test_overlay_may_tighten(tmp_path: Path) -> None:
    base = _base(tmp_path)
    ov = _write(tmp_path, "desk.private.yaml", {
        "broker": {"account": "${DESK_ACCOUNT}"},
        "risk": {"max_open_positions": 3, "max_risk_per_trade_pct": 0.5, "blocked_symbols": ["XYZ"],
                 "no_entries_after_et": "15:00", "monitor_heartbeat_path": "/srv/x/hb.json"},
        "ceilings": {"max_total_heat_pct": 6.0},
        "telemetry": {"trace_delay_hours": 48},
    })
    compiled = load_desk_spec(base, [ov], env={"DESK_ACCOUNT": "DU0000001"})
    assert compiled.policy.max_open_positions == 3
    assert compiled.policy.max_risk_per_trade_pct == 0.5
    assert compiled.desk_config.ibkr.account_id == "DU0000001"
    assert compiled.sources == ["desk.yaml", "desk.private.yaml"]


@pytest.mark.parametrize(
    "overlay, needle",
    [
        ({"risk": {"max_risk_per_trade_pct": 2.0}}, "risk.max_risk_per_trade_pct"),
        ({"risk": {"max_entries_per_session": None}}, "risk.max_entries_per_session: turned off"),
        ({"risk": {"allow_shorting": True}}, "risk.allow_shorting"),
        ({"risk": {"allowed_venues": ["ibkr", "alpaca"]}}, "risk.allowed_venues"),
        ({"risk": {"no_entries_after_et": "15:55"}}, "risk.no_entries_after_et"),
        ({"risk": {"require_monitor_heartbeat": False}}, "risk.require_monitor_heartbeat"),
        ({"risk": {"market_calendar": "WEEKDAYS"}}, "risk.market_calendar"),
        ({"ceilings": {"max_daily_loss_pct": 3.0}}, "ceilings.max_daily_loss_pct: raised"),
        ({"gate": {"mode": "shadow"}}, "gate.mode"),
        ({"telemetry": {"trace_delay_hours": 1}}, "telemetry.trace_delay_hours"),
        ({"desk": {"id": "other-desk"}}, "desk.id"),
        ({"broker": {"venue": "paper"}}, "broker.venue"),
    ],
)
def test_overlay_may_not_loosen(tmp_path: Path, overlay: dict, needle: str) -> None:
    ov = _write(tmp_path, "desk.private.yaml", overlay)
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(_base(tmp_path), [ov], env={})
    assert any(needle in e for e in ei.value.errors), ei.value.errors


def test_overlay_cannot_loosen_by_deleting_a_base_value(tmp_path: Path) -> None:
    # Overlays merge, so "deleting" means setting null; a null cap is "rule off" and refused.
    ov = _write(tmp_path, "o.yaml", {"risk": {"max_gross_exposure_pct": None}})
    with pytest.raises(DeskSpecError, match="max_gross_exposure_pct"):
        load_desk_spec(_base(tmp_path), [ov], env={})


def test_ceilings_and_floors_apply_to_the_base_too(tmp_path: Path) -> None:
    spec = example_spec()
    spec["ceilings"]["max_risk_per_trade_pct"] = 0.5
    spec["floors"] = {"early_close_entry_cutoff_minutes": 90}
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    joined = "\n".join(ei.value.errors)
    assert "exceeds ceiling 0.5" in joined
    assert "below floor 90" in joined
    spec["ceilings"] = {"nonexistent_field": 1.0}
    spec["floors"] = {}
    with pytest.raises(DeskSpecError, match="unknown RiskPolicy field"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})


def _lane_spec(expires_on: str) -> dict:
    spec = example_spec()
    spec["risk"]["sleeves"] = {"lane": {"symbols": ["SPY"], "max_total_heat_pct": 12.0}}
    spec["sleeve_approvals"] = {"lane": {"approved_by": "Operator", "approved_on": "2026-01-01",
                                         "expires_on": expires_on}}
    return spec


def test_expired_sleeve_is_dropped_so_parent_limits_apply(tmp_path: Path) -> None:
    p = _write(tmp_path, "desk.yaml", _lane_spec("2026-03-31"))
    live = load_desk_spec(p, env={}, today=date(2026, 3, 31))
    assert live.active_sleeves == ["lane"] and "lane" in live.policy.sleeves
    gone = load_desk_spec(p, env={}, today=date(2026, 4, 1))
    assert gone.expired_sleeves == ["lane"] and gone.policy.sleeves == {}


def test_overlay_may_shorten_but_not_extend_a_sleeve_approval(tmp_path: Path) -> None:
    base = _write(tmp_path, "desk.yaml", _lane_spec("2026-03-31"))
    ok = _write(tmp_path, "a.yaml", {"sleeve_approvals": {"lane": {"expires_on": "2026-02-28"}}})
    load_desk_spec(base, [ok], env={}, today=date(2026, 1, 2))
    bad = _write(tmp_path, "b.yaml", {"sleeve_approvals": {"lane": {"expires_on": "2026-12-31"}}})
    with pytest.raises(DeskSpecError, match="extended"):
        load_desk_spec(base, [bad], env={}, today=date(2026, 1, 2))
    add = _write(tmp_path, "c.yaml", {"risk": {"sleeves": {"lane": {"symbols": ["SPY"], "max_total_heat_pct": 12.0},
                                                          "extra": {"symbols": ["TSLA"]}}}})
    with pytest.raises(DeskSpecError, match="new sleeve"):
        load_desk_spec(base, [add], env={}, today=date(2026, 1, 2))


def test_sleeve_approval_must_name_a_sleeve(tmp_path: Path) -> None:
    spec = example_spec()
    spec["sleeve_approvals"] = {"ghost": {"approved_by": "x", "approved_on": "2026-01-01"}}
    with pytest.raises(DeskSpecError, match="no such sleeve"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})


def test_paper_only_and_broker_guards(tmp_path: Path) -> None:
    spec = example_spec()
    spec["desk"]["mode"] = "live"
    with pytest.raises(DeskSpecError, match="desk.mode"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    spec = example_spec()
    spec["broker"]["port"] = 4001
    with pytest.raises(DeskSpecError, match="Paper mode refuses port 4001"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    spec = example_spec()
    spec["broker"]["host"] = "8.8.8.8"
    with pytest.raises(DeskSpecError, match="non-loopback"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})


def test_live_account_id_is_refused_and_never_echoed(tmp_path: Path) -> None:
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(_base(tmp_path), env={"DESK_ACCOUNT": "U7777777"})
    joined = "\n".join(ei.value.errors)
    assert "non-paper account" in joined
    assert "U7777777" not in joined


def test_public_lint_refuses_identifiers(tmp_path: Path) -> None:
    spec = example_spec()
    spec["broker"]["account"] = "DU1112223"
    spec["agents"][0]["prompt"] = "see gateway.example-0000.ts.net"
    p = _write(tmp_path, "desk.yaml", spec)
    load_desk_spec(p, env={})  # allowed in a private file
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(p, env={}, public=True)
    joined = "\n".join(ei.value.errors)
    assert "IBKR account id" in joined and "tailnet hostname" in joined
    assert "env reference" in joined
    assert "DU1112223" not in joined
    assert public_leaks("token cf_sk_abcdefgh1234") == ["ClearFills API key (line 1)"]
    assert public_leaks("max_open_positions: 5") == []


def test_unknown_keys_and_bad_schema_fail_closed(tmp_path: Path) -> None:
    spec = example_spec()
    spec["surprise"] = 1
    with pytest.raises(DeskSpecError, match="surprise"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    spec = example_spec()
    spec["schema"] = "clearfills.desk/v0"
    with pytest.raises(DeskSpecError, match="schema"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    spec = example_spec()
    spec["risk"]["max_risk_per_trade_pct"] = -1
    with pytest.raises(DeskSpecError, match="risk.max_risk_per_trade_pct"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})


def test_agents_warnings_and_duplicates(tmp_path: Path) -> None:
    spec = example_spec()
    spec["agents"].append({"role": "chart_analyst", "broker_access": "trade"})
    compiled = load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})
    assert any("chart_analyst" in w for w in compiled.warnings)
    assert any("broker_access=trade" in w for w in compiled.warnings)
    spec["agents"].append({"role": "trader"})
    with pytest.raises(DeskSpecError, match="duplicate agent roles"):
        load_desk_spec(_write(tmp_path, "desk.yaml", spec), env={})


def test_deep_merge_replaces_lists_and_keeps_base_untouched() -> None:
    base = {"a": {"b": 1, "l": [1, 2]}, "c": 3}
    out = deep_merge(base, {"a": {"l": [9]}, "d": 4})
    assert out == {"a": {"b": 1, "l": [9]}, "c": 3, "d": 4}
    assert base == {"a": {"b": 1, "l": [1, 2]}, "c": 3}


def test_cli_init_and_check_config(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch) -> None:
    monkeypatch.delenv("DESK_ACCOUNT", raising=False)
    spec, ov = tmp_path / "desk.yaml", tmp_path / "desk.private.yaml"
    assert desk_main(["init", "--output", str(spec), "--overlay", str(ov)]) == 0
    assert stat.S_IMODE(ov.stat().st_mode) == 0o600
    assert desk_main(["init", "--output", str(spec)]) == 1  # refuses to overwrite
    capsys.readouterr()

    assert desk_main(["check-config", str(spec), "--strict", "--public"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True and out["schema"] == "clearfills.desk/v1"

    assert desk_main(["check-config", str(spec), "--overlay", str(ov)]) == 0
    capsys.readouterr()

    bad = _write(tmp_path, "bad.yaml", {"risk": {"max_daily_loss_pct": 5.0}})
    assert desk_main(["check-config", str(spec), "--overlay", str(bad)]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is False and any("max_daily_loss_pct" in e for e in out["errors"])


def test_overlay_tightens_opt_in_desk_rules(tmp_path: Path) -> None:
    base = _base(tmp_path, min_signal_score=7.0, max_sector_positions=2, allowed_listing_countries=["US"])
    ok = _write(tmp_path, "ok.yaml", {"risk": {"min_signal_score": 8.0, "max_sector_positions": 1,
                                              "max_drawdown_from_peak_pct": 10.0}})
    compiled = load_desk_spec(base, [ok], env={})
    assert compiled.policy.min_signal_score == 8.0
    assert compiled.policy.max_drawdown_from_peak_pct == 10.0
    bad = _write(tmp_path, "bad.yaml", {"risk": {"min_signal_score": 5.0, "allowed_listing_countries": None}})
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(base, [bad], env={})
    joined = "\n".join(ei.value.errors)
    assert "risk.min_signal_score" in joined and "risk.allowed_listing_countries" in joined


# --- review fixes (0.9.3) ---------------------------------------------------------------------------------


def _tight_sleeve_base(tmp_path: Path) -> Path:
    spec = example_spec()
    spec["risk"]["sleeves"] = {"spec": {"symbols": ["GME", "AMC"], "max_order_notional_usd": 1000.0,
                                        "max_risk_per_trade_pct": 0.25}}
    return _write(tmp_path, "desk.yaml", spec)


def test_overlay_that_invalidates_the_policy_is_refused_not_skipped(tmp_path: Path) -> None:
    base = _tight_sleeve_base(tmp_path)
    ov = _write(tmp_path, "ov.yaml", {
        "risk": {"sleeves": None, "max_order_notional_usd": 1e9, "allow_shorting": True, "require_stop_loss": False},
        "gate": {"mode": "shadow"}, "telemetry": {"trace_delay_hours": 0},
    })
    with pytest.raises(DeskSpecError) as exc:
        load_desk_spec(base, [ov], env={})
    joined = " | ".join(exc.value.errors)
    assert "not a valid RiskPolicy" in joined
    # The other blocks are still checked, so every loosening is reported.
    assert "gate.mode" in joined and "trace_delay_hours" in joined


def test_overlay_may_not_move_symbols_out_of_a_tighter_sleeve(tmp_path: Path) -> None:
    base = _tight_sleeve_base(tmp_path)
    shrink = _write(tmp_path, "a.yaml", {"risk": {"sleeves": {"spec": {"symbols": ["AMC"]}}}})
    with pytest.raises(DeskSpecError, match="fall back to a looser parent"):
        load_desk_spec(base, [shrink], env={})


def test_expired_tighter_sleeve_keeps_its_stricter_limits(tmp_path: Path) -> None:
    spec = example_spec()
    spec["risk"]["sleeves"] = {"spec": {"symbols": ["GME"], "max_order_notional_usd": 1000.0,
                                        "max_total_heat_pct": 50.0, "exempt_session_cutoff": True}}
    spec["sleeve_approvals"] = {"spec": {"approved_by": "r", "approved_on": "2026-01-01", "expires_on": "2026-03-31"}}
    p = _write(tmp_path, "desk.yaml", spec)
    gone = load_desk_spec(p, env={}, today=date(2026, 4, 1))
    assert gone.expired_sleeves == ["spec"] and gone.active_sleeves == []
    kept = gone.policy.sleeves["spec"]
    assert kept.max_order_notional_usd == 1000.0  # stricter than the parent: stays
    assert kept.max_total_heat_pct is None  # looser than the parent: back to the parent's limit
    assert kept.exempt_session_cutoff is False  # exemptions end with the approval


def test_overlay_may_not_turn_on_the_tailnet_relay_or_break_the_cutoff(tmp_path: Path) -> None:
    base = _write(tmp_path, "desk.yaml", example_spec())
    relay = _write(tmp_path, "a.yaml", {"broker": {"allow_tailnet_relay": True}})
    with pytest.raises(DeskSpecError, match="allow_tailnet_relay"):
        load_desk_spec(base, [relay], env={})
    for bad in ("", "15:30:00"):
        cut = _write(tmp_path, "b.yaml", {"risk": {"no_entries_after_et": bad}})
        with pytest.raises(DeskSpecError):
            load_desk_spec(base, [cut], env={})
