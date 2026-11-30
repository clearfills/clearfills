"""CF-3: `clearfills desk init --kit` starter desk."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
import yaml

from clearfills_desk.cli import main as desk_main
from clearfills_desk.ibkr import LiveExecutionSafetyError, validate_ibkr_connection
from clearfills_desk.mcp_server import BROKER_TOOL_DEFINITIONS
from clearfills_desk.runtime import DeskConfig
from clearfills_desk.spec import DeskSpecError, load_desk_spec, public_leaks
from clearfills_desk.starter_kit import (
    BROKER_MCP,
    DISCLAIMER,
    FIREWALL_MCP,
    CLOUD_ROLE_TOOLS,
    ROLE_TOOLS,
    LiveOptInRequired,
    kit_spec,
    live_config,
    mcp_config,
    render_prompt,
    write_kit,
)
from clearfills_firewall.mcp_server import CLOUD_TOOL_DEFINITIONS, TOOL_DEFINITIONS

ROLES = ("scout", "strategist", "risk_officer", "trader")


def _write(path: Path, data: dict) -> Path:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def test_kit_writes_paper_desk_that_passes_strict_public_checks(tmp_path: Path) -> None:
    written = write_kit(tmp_path)
    names = {p.relative_to(tmp_path).as_posix() for p in written}
    assert {"desk.yaml", "desk.private.yaml", "mcp.example.json", "DISCLAIMER.md", "README.md", ".gitignore"} <= names
    assert {f"prompts/{r}.md" for r in ROLES} <= names
    assert "desk.live.yaml" not in names
    compiled = load_desk_spec(tmp_path / "desk.yaml", env={}, strict=True, public=True)
    assert compiled.spec.desk.mode == "paper"
    assert compiled.desk_config.execution_mode == "paper" and compiled.desk_config.ibkr.allow_live is False
    assert not [w for w in compiled.warnings if "roles not in" in w]
    load_desk_spec(tmp_path / "desk.yaml", [tmp_path / "desk.private.yaml"], env={"DESK_ACCOUNT": "DU0000000"})
    assert stat.S_IMODE((tmp_path / "desk.private.yaml").stat().st_mode) == 0o600
    assert "desk.private.yaml" in (tmp_path / ".gitignore").read_text()


def test_every_kit_file_is_publishable_and_generic(tmp_path: Path) -> None:
    for p in write_kit(tmp_path):
        if p.name in ("desk.private.yaml",):
            continue
        text = p.read_text(encoding="utf-8")
        assert public_leaks(text) == [], p


def test_prompts_have_disclaimer_and_only_real_tools() -> None:
    firewall_tools = {t["name"] for t in TOOL_DEFINITIONS}
    broker_tools = {t["name"] for t in BROKER_TOOL_DEFINITIONS}
    for role in ROLES:
        text = render_prompt(role)
        assert DISCLAIMER in text and "NOT FINANCIAL ADVICE" in text
        assert "VETOED" in text
        assert set(ROLE_TOOLS[role][FIREWALL_MCP]) <= firewall_tools
        assert set(ROLE_TOOLS[role][BROKER_MCP]) <= broker_tools
        assert set(CLOUD_ROLE_TOOLS[role]) <= {t["name"] for t in CLOUD_TOOL_DEFINITIONS}
    assert "propose_trade" in ROLE_TOOLS["risk_officer"][FIREWALL_MCP]
    # only the trader can place orders; scout/strategist get no broker write tools
    writers = {"preview_order", "execute_attested_order", "execute_approved_order", "cancel_order"}
    for role in ("scout", "strategist", "risk_officer"):
        assert not writers & set(ROLE_TOOLS[role][BROKER_MCP])
    roles = {a["role"]: a for a in kit_spec()["agents"]}
    assert [r for r, a in roles.items() if a["broker_access"] == "trade"] == ["trader"]
    assert mcp_config()["roles"]["trader"] == roles["trader"]["tools"]


def test_risk_officer_cannot_be_removed(tmp_path: Path) -> None:
    spec = kit_spec()
    spec["agents"] = [a for a in spec["agents"] if a["role"] != "risk_officer"]
    with pytest.raises(DeskSpecError, match="risk_officer agent is required"):
        load_desk_spec(_write(tmp_path / "no_ro.yaml", spec), env={})

    base = _write(tmp_path / "desk.yaml", kit_spec())
    drop = {"agents": [a for a in kit_spec()["agents"] if a["role"] != "risk_officer"]}
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(base, [_write(tmp_path / "o1.yaml", drop)], env={})
    assert any("agents.risk_officer: may not be removed" in e for e in ei.value.errors)

    weaker = kit_spec()["agents"]
    for a in weaker:
        if a["role"] == "risk_officer":
            a["tools"] = [t for t in a["tools"] if not t.endswith("propose_trade")]
        if a["role"] == "scout":
            a["broker_access"] = "trade"
    with pytest.raises(DeskSpecError) as ei:
        load_desk_spec(base, [_write(tmp_path / "o2.yaml", {"agents": weaker})], env={})
    joined = "\n".join(ei.value.errors)
    assert "agents.risk_officer.tools" in joined and "agents.scout.broker_access" in joined


def test_live_needs_explicit_opt_in(tmp_path: Path) -> None:
    with pytest.raises(LiveOptInRequired):
        write_kit(tmp_path / "a", live=True)
    assert not (tmp_path / "a").exists()
    written = write_kit(tmp_path / "b", live=True, accept_live_risk=True)
    live = tmp_path / "b" / "desk.live.yaml"
    assert live in written and stat.S_IMODE(live.stat().st_mode) == 0o600
    assert "desk.live.yaml" in (tmp_path / "b" / ".gitignore").read_text()
    # the public spec stays paper; the live file is the separate two-key DeskConfig and fails closed as written
    assert load_desk_spec(tmp_path / "b" / "desk.yaml", env={}).spec.desk.mode == "paper"
    cfg = DeskConfig.model_validate(yaml.safe_load(live.read_text()))
    assert cfg.execution_mode == "live" and cfg.ibkr.allow_live is True
    with pytest.raises(LiveExecutionSafetyError, match="CLEARFILLS_ALLOW_LIVE"):
        validate_ibkr_connection(cfg.ibkr, "live", env={})
    assert live_config()["ibkr"]["account_id"] == "REPLACE_WITH_LIVE_ACCOUNT"


def test_cli_kit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert desk_main(["init", "--kit", str(tmp_path / "k")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "paper" and "NOT FINANCIAL ADVICE" in out["disclaimer"]
    assert desk_main(["init", "--kit", str(tmp_path / "k")]) == 1  # refuses to overwrite
    capsys.readouterr()
    assert desk_main(["init", "--kit", str(tmp_path / "l"), "--live"]) == 2
    assert "accept-live-risk" in json.loads(capsys.readouterr().out)["error"]
    assert desk_main(["init", "--live"]) == 2
    capsys.readouterr()
    assert desk_main(["init", "--kit", str(tmp_path / "l"), "--live", "--accept-live-risk"]) == 0
    assert (tmp_path / "l" / "desk.live.yaml").exists()
    assert desk_main(["check-config", str(tmp_path / "k" / "desk.yaml"), "--strict", "--public"]) == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_existing_cf1_init_unchanged(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert desk_main(["init", "--output", str(tmp_path / "desk.yaml")]) == 0
    assert json.loads(capsys.readouterr().out)["written"] == [str(tmp_path / "desk.yaml")]
    assert not (tmp_path / "prompts").exists()
