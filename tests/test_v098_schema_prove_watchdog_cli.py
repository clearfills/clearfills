"""Tests for v0.9.8 strict JSON Schemas, policy prover, adapter verifier, and watchdog CLI."""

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
    assert res["adversarial_checks_passed"] == res["adversarial_checks_total"] == 9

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


def test_v099_adapter_disjoint_kalshi_and_prove_01_never_skipped(tmp_path: Path) -> None:
    from pydantic import ValidationError
    from clearfills.proxy.config_adapter import generate_starter_adapter_yaml
    from clearfills.schema_tools import BrokerAdapterSpec

    # 1. BrokerAdapterSpec rejects overlapping tool sets and empty tool/field names, and accepts None for optional fields
    with pytest.raises(ValidationError, match="disjoint"):
        BrokerAdapterSpec.model_validate(
            {
                "venue": "custom",
                "tools": {"place_order": {"symbol": "ticker", "side": "action", "qty": "count"}},
                "read_tools": {"account": "get_account", "passthrough": ["place_order"]},
            }
        )
    with pytest.raises(ValidationError, match="disjoint"):
        BrokerAdapterSpec.model_validate(
            {
                "venue": "custom",
                "tools": {"place_order": {"symbol": "ticker", "side": "action", "qty": "count"}},
                "cancel_tools": ["place_order"],
            }
        )
    with pytest.raises(ValidationError):
        BrokerAdapterSpec.model_validate(
            {
                "venue": "custom",
                "tools": {"place_order": {"symbol": "   ", "side": "action", "qty": "count"}},
            }
        )
    spec_none_lists = BrokerAdapterSpec.model_validate(
        {
            "venue": "custom",
            "tools": {"place_order": {"symbol": "ticker", "side": "action", "qty": "count", "side_map": None, "order_type_map": None, "defaults": None}},
            "blocked_tools": None,
            "account_fields": None,
            "positions_fields": None,
        }
    )
    assert spec_none_lists.blocked_tools == []

    # 2. Kalshi starter YAML generated by `proxy --inspect` passes validate_adapter_spec 5/5 (valid=True)
    kalshi_tools = [
        {
            "name": "create_order",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ticker": {"type": "string"},
                    "action": {"type": "string"},
                    "count": {"type": "integer"},
                    "yes_price": {"type": "number"},
                    "type": {"type": "string"},
                },
            },
        },
        {"name": "get_balance", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "get_positions", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "get_orders", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "cancel_order", "inputSchema": {"type": "object", "properties": {"order_id": {"type": "string"}}}},
    ]
    starter_yaml = generate_starter_adapter_yaml(kalshi_tools, server_info={"name": "kalshi-mcp", "version": "1.0"})
    adp_path = tmp_path / "kalshi_adapter.yaml"
    adp_path.write_text(starter_yaml, encoding="utf-8")

    kalshi_res = validate_adapter_spec(adp_path)
    assert kalshi_res["valid"] is True
    assert kalshi_res["venue"] == "kalshi"
    assert kalshi_res["adversarial_checks_passed"] == 6
    assert kalshi_res["adversarial_checks_total"] == 6
    by_adp_id = {c["id"]: c for c in kalshi_res["checks"]}
    assert by_adp_id["ADAPTER-04"]["passed"] is True
    assert "bounded-collateral" in by_adp_id["ADAPTER-04"]["name"].lower()

    # Also verify explicit PREDICTION_MARKET venue_type with Polymarket passes 5/5
    poly_res = validate_adapter_spec(
        {
            "venue": "polymarket",
            "venue_type": "PREDICTION_MARKET",
            "tools": {"submit_order": {"symbol": "market_id", "side": "side", "qty": "size", "limit_price": "price"}},
            "read_tools": {"account": "get_balance", "positions": "get_positions"},
        }
    )
    assert poly_res["valid"] is True
    assert poly_res["adversarial_checks_passed"] == poly_res["adversarial_checks_total"] == 5

    # 3. PROVE-01 is NEVER silently skipped when composable_rules is non-empty
    rule_policy = {
        "composable_rules": [
            {
                "id": "block-nvda-only",
                "when": {"field": "order.symbol", "op": "==", "value": "NVDA"},
                "action": "VETO",
                "reason_code": "NVDA_BLOCKED",
            }
        ]
    }
    res_with_rule = validate_and_prove_policy(rule_policy)
    assert res_with_rule["valid"] is True
    assert any(c["id"] == "PROVE-01" and c["passed"] is True for c in res_with_rule["checks"])

    # Catch-all HOLD_FOR_APPROVAL emits clear warning while keeping PROVE-01 passed
    catchall_hold_policy = {
        "composable_rules": [
            {
                "id": "hold-all-buys",
                "when": {"field": "order.side", "op": "==", "value": "BUY"},
                "action": "HOLD_FOR_APPROVAL",
                "reason_code": "HOLD_EVERY_BUY",
            }
        ]
    }
    res_hold_all = validate_and_prove_policy(catchall_hold_policy)
    assert res_hold_all["valid"] is True
    assert res_hold_all["warnings"]
    assert any("Catch-all HOLD_FOR_APPROVAL" in w for w in res_hold_all["warnings"])
    prove01_hold = next(c for c in res_hold_all["checks"] if c["id"] == "PROVE-01")
    assert prove01_hold["passed"] is True

    # Catch-all VETO fails PROVE-01 and warns clearly
    catchall_veto_policy = {
        "composable_rules": [
            {
                "id": "veto-all-buys",
                "when": {"field": "order.side", "op": "==", "value": "BUY"},
                "action": "VETO",
                "reason_code": "VETO_EVERY_BUY",
            }
        ]
    }
    res_veto_all = validate_and_prove_policy(catchall_veto_policy)
    assert res_veto_all["valid"] is False
    assert any("Catch-all composable VETO" in w for w in res_veto_all["warnings"])
    prove01_veto = next(c for c in res_veto_all["checks"] if c["id"] == "PROVE-01")
    assert prove01_veto["passed"] is False


def test_v0910_multi_tool_adapter_defaults_hold_actual_and_inspect_px() -> None:
    from clearfills.proxy.config_adapter import generate_starter_adapter_yaml

    # 1a. Multi-tool adapter runs ADAPTER-02..ADAPTER-05 across ALL order tools
    multi_valid_adapter = {
        "venue": "custom_multi",
        "tools": {
            "place_equity_order": {
                "symbol": "symbol",
                "side": "side",
                "qty": "qty",
                "limit_price": "limit_px",
                "stop_price": "stop_px",
                "order_type": "order_type",
            },
            "place_event_order": {
                "venue": "kalshi",
                "venue_type": "PREDICTION_MARKET",
                "symbol": "ticker",
                "side": "action",
                "qty": "count",
                "limit_price": "yes_price",
                "order_type": "type",
            },
        },
        "read_tools": {"account": "get_account", "positions": "get_positions"},
    }
    res_multi = validate_adapter_spec(multi_valid_adapter)
    assert res_multi["valid"] is True
    assert res_multi["errors"] == []
    assert res_multi["adversarial_checks_passed"] == res_multi["adversarial_checks_total"] == 10
    by_multi_id = {c["id"]: c for c in res_multi["checks"]}
    for tool_name in ("place_equity_order", "place_event_order"):
        for cid in ("ADAPTER-02", "ADAPTER-03", "ADAPTER-04", "ADAPTER-05"):
            assert by_multi_id[f"{cid}:{tool_name}"]["passed"] is True

    # 1b. Forbidden defaults.order_type (MARKET, MKT, STOP, STP, defaults.type, or mapped alias) fails validation
    # even when it appears on a secondary order tool
    forbidden_cases = [
        ("MARKET", {"order_type": "MARKET"}, {}),
        ("MKT", {"order_type": "MKT"}, {}),
        ("STOP", {"order_type": "STOP"}, {}),
        ("STP", {"order_type": "STP"}, {}),
        ("type:MARKET", {"type": "MARKET"}, {}),
        ("alias->market", {"order_type": "mkt_alias"}, {"mkt_alias": "market"}),
    ]
    for label, defaults_cfg, ot_map_cfg in forbidden_cases:
        bad_multi = {
            "venue": "custom_multi",
            "tools": {
                "place_limit": {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                    "order_type": "order_type",
                },
                "place_bad": {
                    "symbol": "symbol",
                    "side": "side",
                    "qty": "qty",
                    "limit_price": "limit_price",
                    "stop_price": "stop_price",
                    **({"order_type_map": ot_map_cfg} if ot_map_cfg else {}),
                    "defaults": defaults_cfg,
                },
            },
            "read_tools": {"account": "get_account", "positions": "get_positions"},
        }
        res_bad_def = validate_adapter_spec(bad_multi)
        assert res_bad_def["valid"] is False, label
        assert any("place_bad" in err and "forbidden default order_type" in err for err in res_bad_def["errors"]), label
        by_bad = {c["id"]: c for c in res_bad_def["checks"]}
        assert by_bad["ADAPTER-05:place_limit"]["passed"] is True, label
        assert by_bad["ADAPTER-05:place_bad"]["passed"] is False, label
        assert "FORBIDDEN_DEFAULT_ORDER_TYPE" in by_bad["ADAPTER-05:place_bad"]["actual"], label

    # Safe defaults.order_type="limit" passes cleanly
    safe_default_adapter = {
        "venue": "custom_safe",
        "tools": {
            "place_limit": {
                "symbol": "symbol",
                "side": "side",
                "qty": "qty",
                "limit_price": "limit_price",
                "stop_price": "stop_price",
                "defaults": {"order_type": "limit"},
            }
        },
        "read_tools": {"account": "get_account", "positions": "get_positions"},
    }
    res_safe_def = validate_adapter_spec(safe_default_adapter)
    assert res_safe_def["valid"] is True
    assert res_safe_def["adversarial_checks_passed"] == res_safe_def["adversarial_checks_total"] == 6

    # 2. validate_and_prove_policy reports actual="HOLD_FOR_APPROVAL" when hold_for_approval=True (and no hard vetoes)
    rule_actual_policy = {
        "blocked_symbols": ["TQQQ"],
        "composable_rules": [
            {
                "id": "hold-nvda-review",
                "when": {"field": "order.symbol", "op": "==", "value": "NVDA"},
                "action": "HOLD_FOR_APPROVAL",
                "reason_code": "HOLD_NVDA_REVIEW",
            },
            {
                "id": "veto-gme",
                "when": {"field": "order.symbol", "op": "==", "value": "GME"},
                "action": "VETO",
                "reason_code": "VETO_GME",
            },
            {
                "id": "hold-plus-hard-veto",
                "when": {"field": "order.symbol", "op": "==", "value": "TQQQ"},
                "action": "HOLD_FOR_APPROVAL",
                "reason_code": "HOLD_TQQQ_ALSO_BLOCKED",
            },
        ],
    }
    res_rules = validate_and_prove_policy(rule_actual_policy)
    assert res_rules["valid"] is True
    by_rule_id = {c["id"]: c for c in res_rules["checks"]}
    assert by_rule_id["PROVE-RULE-01"]["passed"] is True
    assert by_rule_id["PROVE-RULE-01"]["expected"] == "HOLD_FOR_APPROVAL (HOLD_NVDA_REVIEW)"
    assert by_rule_id["PROVE-RULE-01"]["actual"] == "HOLD_FOR_APPROVAL"
    assert by_rule_id["PROVE-RULE-02"]["passed"] is True
    assert by_rule_id["PROVE-RULE-02"]["actual"] == "VETOED"
    assert by_rule_id["PROVE-RULE-03"]["passed"] is True
    assert by_rule_id["PROVE-RULE-03"]["actual"] == "VETOED"

    # 3. `--inspect` detects limit_px / stop_px and emits `# TODO: map limit_price / stop_price` when either is missing
    full_px_yaml = generate_starter_adapter_yaml(
        [
            {
                "name": "place_order",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "side": {"type": "string"},
                        "qty": {"type": "number"},
                        "limit_px": {"type": "number"},
                        "stop_px": {"type": "number"},
                    },
                },
            }
        ]
    )
    full_px_doc = yaml.safe_load(full_px_yaml)
    assert full_px_doc["tools"]["place_order"]["limit_price"] == "limit_px"
    assert full_px_doc["tools"]["place_order"]["stop_price"] == "stop_px"
    assert "# TODO: map limit_price / stop_price" not in full_px_yaml

    missing_stop_yaml = generate_starter_adapter_yaml(
        [
            {
                "name": "place_order",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "side": {"type": "string"},
                        "qty": {"type": "number"},
                        "limit_px": {"type": "number"},
                    },
                },
            }
        ]
    )
    missing_stop_doc = yaml.safe_load(missing_stop_yaml)
    assert missing_stop_doc["tools"]["place_order"]["limit_price"] == "limit_px"
    assert "stop_price" not in missing_stop_doc["tools"]["place_order"]
    assert "# TODO: map limit_price / stop_price" in missing_stop_yaml
    assert "stop_price" in [ln for ln in missing_stop_yaml.splitlines() if ln.startswith("# TODO:")][0]

    missing_limit_yaml = generate_starter_adapter_yaml(
        [
            {
                "name": "place_order",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol": {"type": "string"},
                        "side": {"type": "string"},
                        "qty": {"type": "number"},
                        "stop_px": {"type": "number"},
                    },
                },
            }
        ]
    )
    missing_limit_doc = yaml.safe_load(missing_limit_yaml)
    assert missing_limit_doc["tools"]["place_order"]["stop_price"] == "stop_px"
    assert "limit_price" not in missing_limit_doc["tools"]["place_order"]
    assert "# TODO: map limit_price / stop_price" in missing_limit_yaml
    assert "limit_price" in [ln for ln in missing_limit_yaml.splitlines() if ln.startswith("# TODO:")][0]
