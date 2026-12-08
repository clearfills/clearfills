"""Tests for v0.9.8 agent-native schemas, policy prover, adapter verifier, and watchdog CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from clearfills.cli import main as cli_main
from clearfills.schema_tools import (
    get_clearfills_schemas,
    validate_adapter_spec,
    validate_and_prove_policy,
)


def test_get_clearfills_schemas_all_and_single_targets() -> None:
    all_schemas = get_clearfills_schemas("all")
    assert set(all_schemas.keys()) == {"policy", "adapter", "rule"}
    for key in ("policy", "adapter", "rule"):
        assert all_schemas[key]["additionalProperties"] is False
        assert "properties" in all_schemas[key]

    assert list(get_clearfills_schemas("policy").keys()) == ["policy"]
    assert list(get_clearfills_schemas("adapter").keys()) == ["adapter"]
    assert list(get_clearfills_schemas("rule").keys()) == ["rule"]

    with pytest.raises(ValueError):
        get_clearfills_schemas("nonexistent")


def test_validate_and_prove_policy_tighten_only_and_adversarial_checks() -> None:
    # 1. Valid tightened policy with composable rule -> passes 100%
    strict_policy = {
        "policy_version": "2.0.0",
        "max_order_notional_usd": 25_000.0,
        "blocked_symbols": ["TQQQ", "SQQQ"],
        "composable_rules": [
            {
                "schema": "clearfills.rule/v1",
                "id": "veto-meme-size",
                "description": "Block GME orders > $1,000",
                "when": {
                    "all": [
                        {"field": "order.symbol", "op": "eq", "value": "GME"},
                        {"field": "order.notional_usd", "op": "gt", "value": 1_000.0},
                    ]
                },
                "action": "VETO",
                "reason_code": "MEME_NOTIONAL_VETO",
            }
        ],
    }
    res_ok = validate_and_prove_policy(strict_policy)
    assert res_ok["valid"] is True
    assert res_ok["schema_valid"] is True
    assert res_ok["tighten_only"] is True
    assert res_ok["loosened_fields"] == []
    assert res_ok["adversarial_checks_passed"] == res_ok["adversarial_checks_total"]
    assert any(c["name"] == "Composable rule 'veto-meme-size'" and c["passed"] for c in res_ok["checks"])

    # 2. Loosened against explicit baseline -> valid=False and flags loosened_fields
    looser_than_base = {
        "max_order_notional_usd": 40_000.0,
        "blocked_symbols": ["TQQQ"],
    }
    res_loose = validate_and_prove_policy(looser_than_base, baseline_policy=strict_policy)
    assert res_loose["valid"] is False
    assert res_loose["schema_valid"] is True
    assert res_loose["tighten_only"] is False
    joined_loose = "\n".join(res_loose["loosened_fields"])
    assert "max_order_notional_usd" in joined_loose
    assert "blocked_symbols" in joined_loose
    assert "composable_rules" in joined_loose

    # 3. Unsafe policy (market orders + no stop loss + shorting) -> fails adversarial prover
    unsafe = {
        "allow_market_orders": True,
        "require_stop_loss": False,
        "allow_shorting": True,
    }
    res_unsafe = validate_and_prove_policy(unsafe)
    assert res_unsafe["valid"] is False
    by_id = {c["id"]: c for c in res_unsafe["checks"]}
    assert by_id["PROVE-02"]["passed"] is False  # market order not blocked
    assert by_id["PROVE-04"]["passed"] is False  # missing stop not blocked
    assert by_id["PROVE-06"]["passed"] is False  # shorting not blocked

    # 4. Invalid schema field -> extra="forbid" rejects cleanly
    res_bad = validate_and_prove_policy({"unknown_risk_knob": 999})
    assert res_bad["valid"] is False
    assert res_bad["schema_valid"] is False
    assert res_bad["errors"]


def test_validate_adapter_spec_strict_and_adversarial_dry_run() -> None:
    good_adapter = {
        "schema": "clearfills.adapter/v1",
        "venue": "custom_exchange",
        "tools": {
            "submit_order": {
                "symbol": "ticker",
                "side": "action",
                "qty": "count",
                "limit_price": "price",
                "stop_price": "stop",
                "order_type": "type",
                "side_map": {"bid": "BUY", "ask": "SELL"},
                "order_type_map": {"lmt": "limit", "mkt": "market"},
            }
        },
        "read_tools": {
            "account": "get_account",
            "positions": "get_positions",
            "order_lookup": {"tool": "get_order", "order_id_arg": "id"},
            "orders": "list_orders",
        },
        "cancel_tools": ["cancel_order"],
        "blocked_tools": ["withdraw_funds"],
    }
    res = validate_adapter_spec(
        good_adapter,
        sample_tool_calls=[
            {
                "tool": "submit_order",
                "arguments": {"ticker": "AAPL", "action": "bid", "count": 10, "price": 200.0, "stop": 190.0, "type": "lmt"},
                "expected_outcome": "APPROVED",
            },
            {
                "tool": "wire_money",
                "arguments": {"amount": 50000},
                "expected_outcome": "BLOCKED",
            },
        ],
    )
    assert res["valid"] is True
    assert res["schema_valid"] is True
    assert res["venue"] == "custom_exchange"
    assert res["adversarial_checks_passed"] == res["adversarial_checks_total"] == 7

    # Bad adapter with unknown key (extra="forbid") fails closed
    bad_adapter = dict(good_adapter, unexpected_top_key=True)
    res_bad = validate_adapter_spec(bad_adapter)
    assert res_bad["valid"] is False
    assert res_bad["schema_valid"] is False
    assert res_bad["errors"]


def test_cli_schema_prove_validate_adapter_and_watchdog(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. `clearfills schema --json` and `clearfills schema rule --json`
    assert cli_main(["schema", "--json"]) == 0
    schemas_all = json.loads(capsys.readouterr().out)
    assert set(schemas_all.keys()) == {"policy", "adapter", "rule"}

    assert cli_main(["schema", "rule", "--json"]) == 0
    schema_rule = json.loads(capsys.readouterr().out)
    assert list(schema_rule.keys()) == ["rule"]

    # 2. `clearfills prove <policy.yaml> [--baseline <base.yaml>] [--json]`
    base_yaml = tmp_path / "base.yaml"
    tight_yaml = tmp_path / "tight.yaml"
    loose_yaml = tmp_path / "loose.yaml"
    base_yaml.write_text(yaml.safe_dump({"max_order_notional_usd": 30_000.0}), encoding="utf-8")
    tight_yaml.write_text(
        yaml.safe_dump({"max_order_notional_usd": 20_000.0, "blocked_symbols": ["TQQQ"]}),
        encoding="utf-8",
    )
    loose_yaml.write_text(yaml.safe_dump({"max_order_notional_usd": 45_000.0}), encoding="utf-8")

    assert cli_main(["prove", str(tight_yaml), "--baseline", str(base_yaml), "--json"]) == 0
    prove_ok = json.loads(capsys.readouterr().out)
    assert prove_ok["valid"] is True
    assert prove_ok["loosened_fields"] == []

    assert cli_main(["prove", str(loose_yaml), "--baseline", str(base_yaml), "--json"]) == 1
    prove_fail = json.loads(capsys.readouterr().out)
    assert prove_fail["valid"] is False
    assert any("max_order_notional_usd" in f for f in prove_fail["loosened_fields"])

    # Backwards-compatible TLSNotary prove mode still works without positional policy path
    assert cli_main(["prove", "--install-hint"]) == 0
    assert "tlsn" in capsys.readouterr().out

    # 3. `clearfills validate-adapter <adapter.yaml> [--json]`
    adp_yaml = tmp_path / "adapter.yaml"
    adp_yaml.write_text(
        yaml.safe_dump(
            {
                "venue": "demo_broker",
                "tools": {
                    "place_order": {
                        "symbol": "symbol",
                        "side": "side",
                        "qty": "qty",
                        "limit_price": "limit_price",
                        "stop_price": "stop_price",
                        "order_type": "order_type",
                    }
                },
                "read_tools": {"account": "get_account", "positions": "get_positions"},
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["validate-adapter", str(adp_yaml), "--json"]) == 0
    adp_ok = json.loads(capsys.readouterr().out)
    assert adp_ok["valid"] is True

    bad_adp_yaml = tmp_path / "bad_adapter.yaml"
    bad_adp_yaml.write_text(yaml.safe_dump({"venue": "bad", "tools": {}}), encoding="utf-8")
    assert cli_main(["validate-adapter", str(bad_adp_yaml), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False

    # 4. `clearfills watchdog --demo --json`
    assert cli_main(["watchdog", "--demo", "--json"]) == 0
    wd_demo = json.loads(capsys.readouterr().out)
    assert wd_demo["demo_ok"] is True
    assert wd_demo["audit_chain_valid"] is True
    assert {a["symbol"] for a in wd_demo["reconciliation"]["alerts"]} == {"NVDA", "TSLA"}

    # 5. `clearfills watchdog --check --positions-json ... --orders-json ...`
    pos_file = tmp_path / "positions.json"
    ord_file = tmp_path / "orders.json"
    pos_file.write_text(
        json.dumps([{"symbol": "SGOV", "quantity": 100, "market_price": 100.2}, {"symbol": "NVDA", "quantity": 50, "market_price": 135.0}]),
        encoding="utf-8",
    )
    ord_file.write_text(json.dumps([]), encoding="utf-8")
    wd_state = tmp_path / "wd_state"
    assert (
        cli_main(
            [
                "watchdog",
                "--check",
                "--positions-json",
                str(pos_file),
                "--orders-json",
                str(ord_file),
                "--halt-on-orphan",
                "--state-dir",
                str(wd_state),
                "--json",
            ]
        )
        == 1
    )
    wd_orphan = json.loads(capsys.readouterr().out)
    assert wd_orphan["ok"] is False
    assert wd_orphan["kill_switch_tripped"] is True
    assert wd_orphan["audit_logged"] is True
    assert wd_orphan["alerts"][0]["symbol"] == "NVDA"

    # Now add covering stop order -> exit 0
    ord_file.write_text(
        json.dumps([{"symbol": "NVDA", "action": "SELL", "order_type": "STP", "quantity": 50, "status": "Submitted"}]),
        encoding="utf-8",
    )
    assert (
        cli_main(
            [
                "watchdog",
                "--check",
                "--positions-json",
                str(pos_file),
                "--orders-json",
                str(ord_file),
                "--json",
            ]
        )
        == 0
    )
    wd_clean = json.loads(capsys.readouterr().out)
    assert wd_clean["ok"] is True
    assert wd_clean["protected_positions"] == 1
    assert wd_clean["exempt_positions"] == 1
