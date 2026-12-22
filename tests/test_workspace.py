"""Tests for ClearFills per-user workspace isolation, hygiene guardrails, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from clearfills.cli import main as cli_main
from clearfills.workspace import (
    HygieneError,
    UserContentStore,
    mask_account_id,
    sanitize_text,
    scan_for_secrets,
    validate_user_id,
)


def test_mask_account_id_and_hygiene_scan() -> None:
    assert mask_account_id("DU9988731") == "DU***731"
    assert mask_account_id("U9988360") == "***360"
    assert mask_account_id("DU***731") == "DU***731"

    assert scan_for_secrets("Account DU***731 and ***360 are masked") == []
    assert scan_for_secrets("Placeholder DU1234567 is allowed") == []

    findings = scan_for_secrets("Leaked DU9988731 and xai-abcdefghijklmnop123456")
    assert any("unmasked_account:DU***731" in f for f in findings)
    assert any("secret_pattern:xai_api_key" in f for f in findings)

    cleaned = sanitize_text("Paper DU9988731 Live U9988360 key xai-abcdefghijklmnop123456")
    assert "DU9988731" not in cleaned
    assert "U9988360" not in cleaned
    assert "xai-abcdefghijklmnop123456" not in cleaned
    assert "DU***731" in cleaned
    assert "***360" in cleaned


def test_user_id_and_path_traversal_rejection(tmp_path: Path) -> None:
    store = UserContentStore(tmp_path)
    for bad in ("", "..", "../etc", "alice/bob", "user with spaces", ".hidden"):
        with pytest.raises(ValueError):
            validate_user_id(bad)
        with pytest.raises(ValueError):
            store.for_user(bad)

    ws = store.for_user("alice", ensure=True)
    with pytest.raises(ValueError):
        ws.put_config("../escape.yaml", {"a": 1})
    with pytest.raises(ValueError):
        ws.put_receipt("../../secret.md", "nope")


def test_multi_user_isolation_and_crud(tmp_path: Path) -> None:
    store = UserContentStore(tmp_path)
    alice = store.for_user("alice", ensure=True)
    bob = store.for_user("bob", ensure=True)

    alice.put_config("desk_rules.yaml", {"capital": {"mode": "paper", "account": "DU***731"}})
    alice.put_receipt("claims/claims_20261221.json", {"date": "2026-12-21", "claims": []})
    alice.put_forward_calls_md("# Forward Calls\n- AAPL long\n")
    alice.put_trial_ledger({"trials": [{"id": "t1"}, {"id": "t2"}], "adjustments": [{"count": 4}]})
    alice.put_radar_weights({"weights": {"trend_rs": 0.5, "rev_accel": 0.5}})
    alice.put_radar_latest({"as_of": "2026-12-21", "candidates": [{"ticker": "NVDA"}]}, "# Radar\n", stamp="20261221")
    alice.put_sleeve_ledger("momentum", {"sleeve_id": "paper_momentum_sleeve_v1", "cash": 1000.0})
    alice.put_sleeve_artifact("momentum", "scorecard.md", "# Scorecard\n")

    assert store.list_users() == ["alice", "bob"]
    assert alice.get_config("desk_rules.yaml")["capital"]["account"] == "DU***731"
    assert bob.get_config("desk_rules.yaml") is None
    assert alice.list_receipts() == ["claims/claims_20261221.json"]
    assert bob.list_receipts() == []
    assert alice.get_radar_latest()["candidates"][0]["ticker"] == "NVDA"
    assert bob.get_radar_latest() is None
    assert alice.list_sleeves() == ["momentum"]
    assert bob.list_sleeves() == []

    summary = alice.summary()
    assert summary["user_id"] == "alice"
    assert summary["trial_ledger_json_n"] == 6
    assert summary["radar_candidates"] == 1
    assert summary["has_forward_calls_md"] is True
    assert alice.check_hygiene() == {}


def test_strict_hygiene_blocks_secrets_and_auto_redact_cleans(tmp_path: Path) -> None:
    store = UserContentStore(tmp_path, strict_hygiene=True)
    ws = store.for_user("trader1", ensure=True)

    with pytest.raises(HygieneError):
        ws.put_receipt("leak.md", "Account DU8877665 leaked")

    with pytest.raises(HygieneError):
        ws.put_config("bad.yaml", "key: -----BEGIN PRIVATE KEY-----\nabc")

    ws_redact = UserContentStore(tmp_path, auto_redact=True).for_user("trader2", ensure=True)
    ws_redact.put_receipt("sanitized.md", "Paper DU8877665 live U4455360")
    txt = ws_redact.get_receipt("sanitized.md")
    assert txt is not None
    assert "DU***665" in txt
    assert "***360" in txt
    assert ws_redact.check_hygiene() == {}


def test_workspace_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["workspace", "--root", str(tmp_path), "init", "--user", "demo-user"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["user_id"] == "demo-user"

    rc = cli_main(["workspace", "--root", str(tmp_path), "list"])
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["users"] == ["demo-user"]

    rc = cli_main(["workspace", "--root", str(tmp_path), "check-hygiene", "--user", "demo-user"])
    assert rc == 0
    hyg = json.loads(capsys.readouterr().out)
    assert hyg["clean"] is True
