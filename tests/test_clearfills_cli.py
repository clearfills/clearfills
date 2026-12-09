"""Tests for the unified `clearfills` package API and CLI."""

from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

import clearfills
from clearfills import FirewallService, PortfolioSnapshot, RiskPolicy, TradeProposal
from clearfills.cli import main as cli_main


def test_top_level_exports_and_version() -> None:
    assert clearfills.__version__ == "0.9.10"
    assert FirewallService is not None
    assert TradeProposal is not None
    assert PortfolioSnapshot is not None
    assert RiskPolicy is not None


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["--version"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "clearfills 0.9.10" in captured.out


def test_cli_init_paper_and_live_and_force(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    paper_cfg = tmp_path / ".clearfills.yaml"
    rc = cli_main(["init", "--output", str(paper_cfg)])
    assert rc == 0
    assert paper_cfg.exists()
    text = paper_cfg.read_text(encoding="utf-8")
    assert "execution_mode: paper" in text
    assert "port: 4002" in text
    assert "allow_live: false" in text
    assert "cash_equivalent:" in text
    assert "SGOV" in text
    assert "core_index:" in text
    assert "VT" in text

    out = capsys.readouterr().out
    assert "clearfills doctor" in out
    assert "clearfills watch" in out
    assert "clearfills mcp" in out

    # Refuses overwrite without --force
    rc_dup = cli_main(["init", "--output", str(paper_cfg)])
    assert rc_dup == 1

    # Overwrites cleanly with --force and --mode live
    rc_live = cli_main(["init", "--mode", "live", "--output", str(paper_cfg), "--force"])
    assert rc_live == 0
    live_text = paper_cfg.read_text(encoding="utf-8")
    assert "execution_mode: live" in live_text
    assert "port: 4001" in live_text
    assert "allow_live: true" in live_text


def test_cli_validate_generated_paper_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / ".clearfills.yaml"
    assert cli_main(["init", "--output", str(cfg)]) == 0
    capsys.readouterr()

    rc = cli_main(["validate", "--config", str(cfg)])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is True
    assert data["execution_mode"] == "paper"
    assert data["ibkr_port"] == 4002
    assert data["allow_live"] is False


def test_cli_doctor_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / ".clearfills.yaml"
    assert cli_main(["init", "--output", str(cfg)]) == 0
    capsys.readouterr()

    monkeypatch.delenv("CLEARFILLS_API_KEY", raising=False)
    monkeypatch.delenv("CLEARFILLS_DATA_DIR", raising=False)

    rc = cli_main(["doctor", "--config", str(cfg), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "0.9.10"
    assert payload["ok"] is True
    names = [c["name"] for c in payload["checks"]]
    assert names == [
        "runtime",
        "config",
        "ibkr_extra",
        "ib_gateway",
        "cloud_auth",
        "audit_chain",
    ]
    by_name = {c["name"]: c for c in payload["checks"]}
    assert by_name["runtime"]["status"] == "ok"
    assert by_name["config"]["status"] == "ok"
    assert by_name["audit_chain"]["status"] == "ok"


def test_cli_redteam_local(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["redteam", "--local"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "NVDA MARKET" in out
    assert "MARKET_ORDER_FORBIDDEN" in out
    assert "AAPL LIMIT" in out
    assert "ATTESTATION_REPLAY_DETECTED" in out
    assert "Audit chain: VALID" in out


def test_cli_desk_passthrough_init_and_check_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    spec = tmp_path / "desk.yaml"
    assert cli_main(["desk", "init", "--output", str(spec)]) == 0
    capsys.readouterr()
    assert cli_main(["desk", "check-config", str(spec), "--strict", "--public"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["schema"] == "clearfills.desk/v1"
    assert out["defaulted_risk_fields"] == []


def _gen_spki_b64() -> str:
    priv = ec.generate_private_key(ec.SECP256R1())
    der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii")


def test_cli_link_desk_writes_updates_and_validates_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from clearfills_desk import DeskConfig

    cfg_path = tmp_path / ".clearfills.yaml"
    spki_1 = _gen_spki_b64()
    spki_2 = _gen_spki_b64()

    # 1. Create paper config with --api-key (never written to YAML, masked in output) & --passkey-spki
    rc = cli_main(
        [
            "link-desk",
            "--config",
            str(cfg_path),
            "--api-key",
            "cf_sk_secret_operator_key_9999",
            "--passkey-spki",
            spki_1,
            "--mode",
            "paper",
            "--port",
            "4002",
            "--json",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["valid"] is True
    assert out["execution_mode"] == "paper"
    assert out["ibkr_port"] == 4002
    assert out["allow_live"] is False
    assert out["passkey_count"] == 1
    assert out["api_key_configured"] is True
    assert "cf_sk_secret_operator_key_9999" not in json.dumps(out)
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600

    raw_text = cfg_path.read_text(encoding="utf-8")
    assert "cf_sk_secret_operator_key_9999" not in raw_text
    loaded = DeskConfig.from_yaml(cfg_path)
    assert loaded.operator_passkey_spki_b64 == [spki_1]
    assert loaded.ibkr.port == 4002
    assert "cash_equivalent" in loaded.risk.sleeves

    # 2. Update existing config to live mode + merge second passkey + live account U1234567
    rc_live = cli_main(
        [
            "link-desk",
            "--config",
            str(cfg_path),
            "--passkey-spki",
            spki_2,
            "--mode",
            "live",
            "--port",
            "4001",
            "--account-id",
            "U1234567",
        ]
    )
    assert rc_live == 0
    capsys.readouterr()
    loaded_live = DeskConfig.from_yaml(cfg_path)
    assert loaded_live.execution_mode == "live"
    assert loaded_live.ibkr.allow_live is True
    assert loaded_live.ibkr.port == 4001
    assert loaded_live.ibkr.account_id == "U1234567"
    assert loaded_live.operator_passkey_spki_b64 == [spki_1, spki_2]
    assert "cash_equivalent" in loaded_live.risk.sleeves

    # 3. Fail-closed rejections never overwrite valid config
    bad_cfg = tmp_path / "bad.clearfills.yaml"
    assert cli_main(["link-desk", "--config", str(bad_cfg), "--passkey-spki", "not-valid-spki"]) == 2
    assert not bad_cfg.exists()
    capsys.readouterr()

    # Live without passkey fails closed
    assert (
        cli_main(["link-desk", "--config", str(bad_cfg), "--mode", "live", "--port", "4001", "--account-id", "U1234567"])
        == 2
    )
    assert not bad_cfg.exists()
    capsys.readouterr()

    # Live with paper port 4002 fails closed
    assert (
        cli_main(
            [
                "link-desk",
                "--config",
                str(bad_cfg),
                "--mode",
                "live",
                "--port",
                "4002",
                "--account-id",
                "U1234567",
                "--passkey-spki",
                spki_1,
            ]
        )
        == 2
    )
    assert not bad_cfg.exists()
    capsys.readouterr()

    # Paper with live port 4001 fails closed
    assert (
        cli_main(["link-desk", "--config", str(bad_cfg), "--mode", "paper", "--port", "4001", "--passkey-spki", spki_1])
        == 2
    )
    assert not bad_cfg.exists()
    capsys.readouterr()

    # Live with DU paper account fails closed
    assert (
        cli_main(
            [
                "link-desk",
                "--config",
                str(bad_cfg),
                "--mode",
                "live",
                "--port",
                "4001",
                "--account-id",
                "DU1234567",
                "--passkey-spki",
                spki_1,
            ]
        )
        == 2
    )
    assert not bad_cfg.exists()
    capsys.readouterr()

    # Non-loopback host fails closed
    assert (
        cli_main(["link-desk", "--config", str(bad_cfg), "--mode", "paper", "--port", "4002", "--host", "8.8.8.8"])
        == 2
    )
    assert not bad_cfg.exists()


def test_cli_link_desk_verify_cloud_pins_passkey_spkis_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import io
    from clearfills import cli
    from clearfills_desk import DeskConfig

    spki_list = _gen_spki_b64()
    spki_fallback = _gen_spki_b64()

    class _Resp(io.BytesIO):
        def __enter__(self) -> "_Resp":
            return self

        def __exit__(self, *exc: object) -> None:
            self.close()

    # 1. passkey_spkis list from GET /api/v1/cloud/me
    def _urlopen_list(req: Any, timeout: float = 0) -> _Resp:
        assert req.full_url == "https://cloud.example.test/api/v1/cloud/me"
        assert req.get_header("Authorization") == "Bearer cf_sk_cloud_sync"
        return _Resp(json.dumps({"passkey_spkis": [spki_list]}).encode())

    monkeypatch.setattr(cli.urllib.request, "urlopen", _urlopen_list)
    cfg_1 = tmp_path / "cloud1.clearfills.yaml"
    rc1 = cli_main(
        [
            "link-desk",
            "--config",
            str(cfg_1),
            "--api-key",
            "cf_sk_cloud_sync",
            "--api-url",
            "https://cloud.example.test",
            "--verify-cloud",
            "--mode",
            "live",
            "--port",
            "4001",
            "--account-id",
            "U1234567",
            "--json",
        ]
    )
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["passkey_count"] == 1
    assert DeskConfig.from_yaml(cfg_1).operator_passkey_spki_b64 == [spki_list]

    # 2. Fallback singular string `trusted_passkey_spki_b64` from GET /api/v1/cloud/me
    def _urlopen_fallback(req: Any, timeout: float = 0) -> _Resp:
        return _Resp(json.dumps({"trusted_passkey_spki_b64": spki_fallback}).encode())

    monkeypatch.setattr(cli.urllib.request, "urlopen", _urlopen_fallback)
    cfg_2 = tmp_path / "cloud2.clearfills.yaml"
    rc2 = cli_main(
        [
            "link-desk",
            "--config",
            str(cfg_2),
            "--api-key",
            "cf_sk_cloud_sync",
            "--api-url",
            "https://cloud.example.test",
            "--verify-cloud",
            "--json",
        ]
    )
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["passkey_count"] == 1
    assert DeskConfig.from_yaml(cfg_2).operator_passkey_spki_b64 == [spki_fallback]


def test_cli_compile_policy_help_and_mcp_cloud_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import clearfills_firewall.mcp_server as fw_mcp

    # 1. compile-policy --help documents single quotes
    with pytest.raises(SystemExit) as exc_help:
        cli_main(["compile-policy", "--help"])
    assert exc_help.value.code == 0
    help_out = capsys.readouterr().out
    assert "SINGLE QUOTES" in help_out
    assert "clearfills compile-policy '" in help_out

    # 2. clearfills compile-policy prints shell-expansion warning when missing digits
    rc_warn = cli_main(["compile-policy", "cap orders at ,500, limit orders only"])
    assert rc_warn == 0
    warn_out = capsys.readouterr().out
    assert "Warnings:" in warn_out
    assert "single quotes" in warn_out

    # 3. clearfills mcp stays local when CLEARFILLS_API_KEY is set without --cloud; forwards --cloud only when passed
    seen: list[tuple[list[str], bool]] = []

    def _fake_run_stdio(service, **kwargs):
        seen.append((list(__import__("sys").argv), kwargs.get("cloud_client") is not None))

    monkeypatch.setattr(fw_mcp, "run_stdio_server", _fake_run_stdio)
    monkeypatch.setenv("CLEARFILLS_API_KEY", "cf_sk_env_local_stay")
    monkeypatch.setenv("CLEARFILLS_DATA_DIR", str(tmp_path / "mcp_data"))

    assert cli_main(["mcp"]) == 0
    assert seen[-1][1] is False

    assert cli_main(["mcp", "--cloud"]) == 0
    assert seen[-1][1] is True
    assert "--cloud" in seen[-1][0]

    assert cli_main(["mcp", "--ibkr", "--cloud"]) == 2
