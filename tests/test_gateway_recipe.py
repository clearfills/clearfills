"""Open gateway Docker recipe: static safety properties (no Docker needed)."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
GW = ROOT / "deploy" / "gateway"


def _compose() -> dict:
    return yaml.safe_load((GW / "docker-compose.yml").read_text(encoding="utf-8"))


def test_every_published_port_is_loopback_only() -> None:
    for name, svc in _compose()["services"].items():
        for mapping in svc.get("ports", []):
            assert str(mapping).startswith("127.0.0.1:"), (name, mapping)


def test_gateway_image_pinned_by_digest_and_paper_read_only_by_default() -> None:
    gw = _compose()["services"]["ib-gateway"]
    assert re.fullmatch(r"ghcr\.io/gnzsnz/ib-gateway@sha256:[0-9a-f]{64}", gw["image"])
    env = gw["environment"]
    # Namespaced: an exported TRADING_MODE / READ_ONLY_API in the shell must not flip these.
    assert env["TRADING_MODE"] == "${CLEARFILLS_GATEWAY_TRADING_MODE:-paper}"
    assert env["READ_ONLY_API"] == "${CLEARFILLS_GATEWAY_READ_ONLY_API:-yes}"
    assert gw["env_file"] == ".env"


def test_no_secrets_committed() -> None:
    assert (GW / ".gitignore").read_text().strip() == ".env"
    example = (GW / ".env.example").read_text()
    for line in example.splitlines():
        if line.startswith(("TWS_USERID=", "TWS_PASSWORD=")):
            assert line.split("=", 1)[1].startswith("your-")
    for f in GW.iterdir():
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"\b(?:DU|U)\d{5,}\b", text), f
        assert "ts.net" not in text and "tskey-" not in text, f


def test_dockerfile_copies_what_the_wheel_needs_and_drops_root() -> None:
    df = (GW / "Dockerfile").read_text()
    for path in ("pyproject.toml", "src", "packages/risk-firewall/src", "packages/clearfills-desk/src"):
        assert path in df
    assert "USER clearfills" in df
    check = _compose()["services"]["gateway-check"]
    assert check["profiles"] == ["check"] and "clearfills_desk.gateway_health" in check["command"]


def test_clearfills_containers_are_hardened() -> None:
    for name in ("clearfills", "gateway-check"):
        svc = _compose()["services"][name]
        assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
