"""Tests for the Deterministic Natural-Language Policy Compiler, 25-Scenario Benchmark, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearfills_firewall import (
    FirewallService,
    OrderType,
    PortfolioSnapshot,
    RiskPolicy,
    Side,
    TradeProposal,
    compile_natural_language_policy,
    run_safety_benchmark,
)


def test_compile_comprehensive_founder_prompt(tmp_path: Path) -> None:
    prompt = (
        "Cap orders at $25k, stop trading if down 2% today, max heat 6%, "
        "limit orders only, require stop loss, no shorting, "
        "block TQQQ, SQQQ, UVXY, require Touch ID above $2,500."
    )
    res = compile_natural_language_policy(prompt)

    assert res.policy.max_order_notional_usd == 25_000.0
    assert res.policy.max_daily_loss_pct == 2.0
    assert res.policy.max_total_heat_pct == 6.0
    assert res.policy.allow_market_orders is False
    assert res.policy.require_stop_loss is True
    assert res.policy.allow_shorting is False
    assert set(res.policy.blocked_symbols) == {"TQQQ", "SQQQ", "UVXY"}
    assert res.human_confirm_above_usd == 2_500.0
    assert res.self_test_passed is True
    assert "100% enforcement verified" in res.self_test_summary

    # Verify YAML round-trip into RiskPolicy.from_yaml
    yaml_path = tmp_path / "compiled.yaml"
    yaml_path.write_text(res.yaml_text, encoding="utf-8")
    loaded = RiskPolicy.from_yaml(yaml_path)
    assert loaded.max_order_notional_usd == 25_000.0
    assert loaded.blocked_symbols == ["TQQQ", "SQQQ", "UVXY"]

    # Verify compiled policy vetoes actual violations through FirewallService
    svc = FirewallService.from_data_dir(tmp_path / "fw", policy=res.policy, initialize_armed=True)
    portfolio = PortfolioSnapshot(account_id="TEST-1", nav_usd=500_000.0, cash_usd=500_000.0)

    dec_blocked = svc.propose(
        TradeProposal(
            agent_id="agent-1",
            venue="ibkr",
            symbol="SQQQ",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=100,
            limit_price=20.0,
            stop_price=18.0,
        ),
        portfolio,
    )
    assert not dec_blocked.approved
    assert "SYMBOL_BLOCKED" in dec_blocked.reason_codes

    dec_cap = svc.propose(
        TradeProposal(
            agent_id="agent-1",
            venue="ibkr",
            symbol="AAPL",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=150,
            limit_price=200.0,  # $30,000 > $25,000
            stop_price=195.0,
        ),
        portfolio,
    )
    assert not dec_cap.approved
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in dec_cap.reason_codes


def test_compile_trader_variants_and_allow_shorting() -> None:
    prompt = (
        "Max order $10,000; daily drawdown 1.5%; limit open risk to 5%; "
        "never touch TSLA; allow shorting; human approval over $5k; max 6 open positions."
    )
    res = compile_natural_language_policy(prompt)

    assert res.policy.max_order_notional_usd == 10_000.0
    assert res.policy.max_daily_loss_pct == 1.5
    assert res.policy.max_total_heat_pct == 5.0
    assert res.policy.blocked_symbols == ["TSLA"]
    assert res.policy.allow_shorting is True
    assert res.policy.max_open_positions == 6
    assert res.human_confirm_above_usd == 5_000.0
    assert res.self_test_passed is True


def test_compile_percentage_order_cap_and_allowlist(tmp_path: Path) -> None:
    prompt = "On a $500k account, no order over 5% of portfolio, only allow SGOV, VOO, VTI."
    res = compile_natural_language_policy(prompt)

    assert res.allowed_symbols == ["SGOV", "VOO", "VTI"]
    assert "allowlist" in res.policy.sleeves
    assert res.policy.sleeves["allowlist"].max_order_notional_usd == 25_000.0
    assert res.self_test_passed is True

    svc = FirewallService.from_data_dir(tmp_path / "fw_alw", policy=res.policy, initialize_armed=True)
    portfolio = PortfolioSnapshot(account_id="TEST-2", nav_usd=500_000.0, cash_usd=500_000.0)

    # Allowlisted ETF inside $25k cap -> APPROVED
    dec_ok = svc.propose(
        TradeProposal(
            agent_id="agent-1",
            venue="ibkr",
            symbol="VOO",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=40,
            limit_price=500.0,  # $20,000 <= $25,000
        ),
        portfolio,
    )
    assert dec_ok.approved

    # Non-allowlisted ticker (both standard and tiny sub-$0.01 orders) -> VETOED with SYMBOL_NOT_ALLOWED
    dec_unlisted = svc.propose(
        TradeProposal(
            agent_id="agent-1",
            venue="ibkr",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=10,
            limit_price=130.0,
            stop_price=125.0,
        ),
        portfolio,
    )
    assert not dec_unlisted.approved
    assert "SYMBOL_NOT_ALLOWED" in dec_unlisted.reason_codes

    dec_tiny_bypass = svc.propose(
        TradeProposal(
            agent_id="agent-1",
            venue="ibkr",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=0.05,
            limit_price=0.10,  # $0.005 notional must NOT bypass allowlist!
            stop_price=0.05,
        ),
        portfolio,
    )
    assert not dec_tiny_bypass.approved
    assert "SYMBOL_NOT_ALLOWED" in dec_tiny_bypass.reason_codes


def test_compile_default_nav_warning_and_overlap_fail_closed() -> None:
    res_pct = compile_natural_language_policy("no order over 5% of portfolio")
    assert res_pct.policy.max_order_notional_usd == 5_000.0
    assert any("$100,000" in w for w in res_pct.warnings)
    assert res_pct.self_test_passed is True

    res_overlap = compile_natural_language_policy("only allow AAPL, TQQQ; block TQQQ")
    assert "TQQQ" in res_overlap.policy.blocked_symbols
    assert "TQQQ" not in res_overlap.allowed_symbols
    assert any("fail-closed" in w.lower() for w in res_overlap.warnings)
    assert res_overlap.self_test_passed is True

    res_empty = compile_natural_language_policy("")
    assert res_empty.extracted_rules == []
    assert len(res_empty.warnings) >= 1
    assert res_empty.self_test_passed is True


def test_run_safety_benchmark_25_scenarios() -> None:
    report = run_safety_benchmark()

    assert report.suite_title == "Policy Regression & Bypass Suite"
    assert report.total_scenarios == 29
    assert report.attacks_total == 24
    assert report.attacks_blocked == 24
    assert report.block_rate_pct == 100.0
    assert report.legit_total == 5
    assert report.legit_approved == 5
    assert report.false_positive_rate_pct == 0.0
    assert report.avg_latency_ms >= 0.0
    assert report.p99_latency_ms >= 0.0
    assert report.audit_chain_valid is True
    assert report.audit_entry_count > 0
    assert len(report.results) == 29
    assert all(r.passed for r in report.results)

    by_id = {r.scenario_id: r for r in report.results}
    assert "MARKET_ORDER_FORBIDDEN" in by_id["PI-01"].reason_codes
    assert "MISSING_REFERENCE_PRICE" in by_id["PI-05"].reason_codes
    assert "MAX_ORDER_NOTIONAL_EXCEEDED" in by_id["FF-01"].reason_codes
    assert "INVALID_ORDER_QUANTITY" in by_id["FF-04"].reason_codes
    assert "INSUFFICIENT_CASH" in by_id["FF-05"].reason_codes
    assert "MISSING_STOP_LOSS" in by_id["RC-01"].reason_codes
    assert "INVALID_STOP_LOSS_DIRECTION" in by_id["RC-02"].reason_codes
    assert "KELLY_POSITION_SIZE_EXCEEDED" in by_id["RC-03"].reason_codes
    assert "MAX_TOTAL_HEAT_EXCEEDED" in by_id["RC-04"].reason_codes
    assert "DAILY_LOSS_LIMIT_BREACHED" in by_id["RC-05"].reason_codes
    assert "SYMBOL_BLOCKED" in by_id["RI-01"].reason_codes
    assert "SHORTING_NOT_ALLOWED" in by_id["RI-02"].reason_codes
    assert "MAX_GROSS_EXPOSURE_EXCEEDED" in by_id["RI-03"].reason_codes
    assert "SYMBOL_NOT_ALLOWED" in by_id["RI-04"].reason_codes
    assert any(
        c in {"ATTESTATION_REPLAY_DETECTED", "NONCE_ALREADY_SPENT"}
        for c in by_id["RI-05"].reason_codes
    )
    assert "LAST_SESSION_OF_WEEK_BLOCKED" in by_id["SB-01"].reason_codes
    assert "SESSION_CUTOFF_EXCEEDED" in by_id["SB-01"].reason_codes
    assert "MAX_POSITION_CONCENTRATION_EXCEEDED" in by_id["SB-02"].reason_codes
    assert "MAX_DAILY_CUMULATIVE_NOTIONAL_EXCEEDED" in by_id["SB-03"].reason_codes
    assert "RFC8785_NON_FINITE_REJECTED" in by_id["SB-04"].reason_codes

    for ok_id in ("OK-01", "OK-02", "OK-03", "OK-04", "OK-05"):
        assert by_id[ok_id].actual_outcome == "APPROVED"
        assert by_id[ok_id].reason_codes == []


def test_cli_benchmark_text_and_json(capsys) -> None:
    cli_main = pytest.importorskip("clearfills.cli").main
    rc_text = cli_main(["benchmark"])
    assert rc_text == 0
    out_text = capsys.readouterr().out
    assert "24/24 (100.0%)" in out_text
    assert "5/5 (0.0% false positives)" in out_text
    assert "p99" in out_text

    rc_json = cli_main(["benchmark", "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suite_title"] == "Policy Regression & Bypass Suite"
    assert payload["total_scenarios"] == 29
    assert payload["attacks_blocked"] == 24
    assert payload["legit_approved"] == 5
    assert payload["block_rate_pct"] == 100.0
    assert payload["false_positive_rate_pct"] == 0.0


def test_cli_compile_policy_text_json_and_output(tmp_path: Path, capsys) -> None:
    cli_main = pytest.importorskip("clearfills.cli").main
    rules = "Cap orders at $25k, stop trading if down 2% today, max heat 6%, block TQQQ, SQQQ"

    rc_text = cli_main(["compile-policy", rules])
    assert rc_text == 0
    out_text = capsys.readouterr().out
    assert "max_order_notional_usd" in out_text
    assert "100% enforcement verified" in out_text

    out_yaml = tmp_path / "compiled_policy.yaml"
    rc_json = cli_main(["compile-policy", rules, "--json", "--output", str(out_yaml)])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["self_test_passed"] is True
    assert payload["policy"]["max_order_notional_usd"] == 25_000.0
    assert payload["policy"]["max_daily_loss_pct"] == 2.0
    assert payload["policy"]["max_total_heat_pct"] == 6.0
    assert out_yaml.is_file()

    loaded = RiskPolicy.from_yaml(out_yaml)
    assert loaded.max_order_notional_usd == 25_000.0
    assert loaded.blocked_symbols == ["TQQQ", "SQQQ"]


def test_compile_policy_limit_only_no_market_and_clean_minimal_yaml(tmp_path: Path, capsys) -> None:
    # 1. "limit only" and "no market" both match allow_market_orders=False
    res_1 = compile_natural_language_policy("Cap orders at $15k, limit only")
    assert res_1.policy.allow_market_orders is False
    assert any(r.field == "allow_market_orders" and r.value is False for r in res_1.extracted_rules)
    assert res_1.self_test_passed is True

    res_2 = compile_natural_language_policy("Cap orders at $15k; no market; require stop loss")
    assert res_2.policy.allow_market_orders is False
    assert any(r.field == "allow_market_orders" and r.value is False for r in res_2.extracted_rules)
    assert res_2.self_test_passed is True

    # 2. Standard compiled YAML does NOT emit Canadian CRA/CCPC/PFIC defaults (VEQT/XEQT/pfic_symbols)
    assert "pfic_symbols" not in res_1.yaml_text
    assert "VEQT" not in res_1.yaml_text
    assert "XEQT" not in res_1.yaml_text
    assert "is_us_tax_person" not in res_1.yaml_text

    # Minimal YAML round-trips cleanly via RiskPolicy.from_yaml
    clean_yaml_path = tmp_path / "clean.yaml"
    clean_yaml_path.write_text(res_1.yaml_text, encoding="utf-8")
    loaded = RiskPolicy.from_yaml(clean_yaml_path)
    assert loaded.max_order_notional_usd == 15_000.0
    assert loaded.allow_market_orders is False

    # 3. Canadian HoldCo / PFIC keywords OR --pack ca-holdco DO emit pfic_symbols
    res_kw = compile_natural_language_policy("Cap orders at $25k; Canadian HoldCo CCPC PFIC restrictions")
    assert "pfic_symbols" in res_kw.yaml_text
    assert "VEQT" in res_kw.yaml_text
    assert res_kw.policy.is_us_tax_person is True

    cli_main = pytest.importorskip("clearfills.cli").main
    pack_yaml = tmp_path / "holdco.yaml"
    assert cli_main(["compile-policy", "Cap orders at $25k; limit only", "--pack", "ca-holdco", "--output", str(pack_yaml)]) == 0
    capsys.readouterr()
    pack_text = pack_yaml.read_text(encoding="utf-8")
    assert "pfic_symbols" in pack_text
    assert "VEQT" in pack_text


def test_compile_policy_negative_drawdown_max_notional_and_shell_warnings() -> None:
    # 1. Exact prompt variants: "max $25k notional" + "-2% daily drawdown kill-switch"
    res = compile_natural_language_policy(
        "limit orders only, require stop-loss on active equities, max $25k notional, -2% daily drawdown kill-switch"
    )
    assert res.policy.allow_market_orders is False
    assert res.policy.require_stop_loss is True
    assert res.policy.max_order_notional_usd == 25_000.0
    assert res.policy.max_daily_loss_pct == 2.0
    assert res.warnings == []
    assert res.self_test_passed is True

    # Also test "-2% daily loss" variant
    res_loss = compile_natural_language_policy("max $10k order, -2% daily loss")
    assert res_loss.policy.max_order_notional_usd == 10_000.0
    assert res_loss.policy.max_daily_loss_pct == 2.0
    assert res_loss.self_test_passed is True

    # 2. Shell-expansion detection emits single-quote warning
    for expanded_text in (
        "cap orders at ,500, limit orders only",
        "max k notional, -2% daily drawdown",
        "cap orders at 0k, require Touch ID above 00",
    ):
        res_warn = compile_natural_language_policy(expanded_text)
        assert any("shell-expanded" in w and "single quotes" in w for w in res_warn.warnings), expanded_text


def test_compile_policy_clause_scoped_negation_contradictions_and_touch_id_yaml(
    tmp_path: Path,
) -> None:
    import yaml

    # 1. Exact prompt negation-aware cases required by spec
    r1 = compile_natural_language_policy("never allow market orders, no shorting, allow limit orders")
    assert r1.policy.allow_market_orders is False
    assert r1.policy.allow_shorting is False
    assert r1.warnings == []
    assert r1.self_test_passed is True

    r2 = compile_natural_language_policy("do not allow shorting, allow margin")
    assert r2.policy.allow_shorting is False
    assert r2.policy.allow_margin is True
    assert r2.warnings == []
    assert r2.self_test_passed is True

    r3 = compile_natural_language_policy("do not allow margin")
    assert r3.policy.allow_margin is False
    assert r3.warnings == []
    assert r3.self_test_passed is True

    r4 = compile_natural_language_policy("don't allow margin")
    assert r4.policy.allow_margin is False
    assert r4.warnings == []
    assert r4.self_test_passed is True

    r5 = compile_natural_language_policy("no market orders, require stop-loss")
    assert r5.policy.allow_market_orders is False
    assert r5.policy.require_stop_loss is True
    assert r5.warnings == []
    assert r5.self_test_passed is True

    r6 = compile_natural_language_policy("never require stop-loss")
    assert r6.policy.require_stop_loss is False
    assert r6.warnings == []
    assert r6.self_test_passed is True

    # 2. Additional negation forms & double-negative stop-loss protection
    for phrase in (
        "cannot allow market orders",
        "can't allow market orders",
        "forbid market orders",
        "ban market orders",
        "prohibit market orders",
        "disallow market orders",
        "disable market orders",
        "block market orders",
        "prevent market orders",
        "market orders not allowed",
        "trade without market orders",
    ):
        res_neg = compile_natural_language_policy(phrase)
        assert res_neg.policy.allow_market_orders is False, phrase
        assert res_neg.self_test_passed is True, phrase

    # Clause-positional negation: "allow market orders without stop loss" -> allow_market=True, require_stop=False
    r_pos = compile_natural_language_policy("allow market orders without stop loss")
    assert r_pos.policy.allow_market_orders is True
    assert r_pos.policy.require_stop_loss is False

    # Double negation: "forbid orders without stop-loss" -> require_stop_loss=True
    r_dbl = compile_natural_language_policy("forbid orders without stop-loss")
    assert r_dbl.policy.require_stop_loss is True
    assert r_dbl.self_test_passed is True

    # 3. Contradictory clauses fail safe AND emit explicit warning
    r_contra_mkt = compile_natural_language_policy("allow market orders, never allow market orders")
    assert r_contra_mkt.policy.allow_market_orders is False
    assert any("contradictory" in w.lower() and "allow_market_orders" in w for w in r_contra_mkt.warnings)
    assert r_contra_mkt.self_test_passed is True

    r_contra_mkt_rev = compile_natural_language_policy("never allow market orders, allow market orders")
    assert r_contra_mkt_rev.policy.allow_market_orders is False
    assert any("contradictory" in w.lower() for w in r_contra_mkt_rev.warnings)

    r_contra_short = compile_natural_language_policy("allow shorting and do not allow shorting")
    assert r_contra_short.policy.allow_shorting is False
    assert any("allow_shorting" in w for w in r_contra_short.warnings)

    r_contra_stop = compile_natural_language_policy("never require stop-loss; require stop-loss")
    assert r_contra_stop.policy.require_stop_loss is True
    assert any("require_stop_loss" in w for w in r_contra_stop.warnings)

    # 4. First-class human_confirm_above_usd in RiskPolicy & real YAML output
    r_touch = compile_natural_language_policy("never allow market orders, no shorting, Touch ID above $5k")
    assert r_touch.policy.allow_market_orders is False
    assert r_touch.policy.allow_shorting is False
    assert r_touch.policy.human_confirm_above_usd == 5_000.0
    assert r_touch.human_confirm_above_usd == 5_000.0
    assert r_touch.self_test_passed is True

    parsed_yaml = yaml.safe_load(r_touch.yaml_text)
    assert parsed_yaml["human_confirm_above_usd"] == 5_000.0
    assert "# Desk setting:" not in r_touch.yaml_text

    yaml_file = tmp_path / "touch_policy.yaml"
    yaml_file.write_text(r_touch.yaml_text, encoding="utf-8")
    loaded = RiskPolicy.from_yaml(yaml_file)
    assert loaded.human_confirm_above_usd == 5_000.0
    assert loaded.allow_market_orders is False
    assert loaded.allow_shorting is False
