"""Unit and CLI tests for `clearfills wrap` and `clearfills unwrap`."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from clearfills.cli import main as cli_main
from clearfills.proxy.wrap import (
    default_proxy_state_dir,
    discover_mcp_configs,
    unwrap_mcp_configs,
    wrap_mcp_configs,
)


def test_wrap_discover_json_and_toml_idempotent_and_unwrap_roundtrip(tmp_path: Path) -> None:
    # Populate canonical locations under a temporary home directory
    claude_json = tmp_path / ".claude.json"
    claude_desktop = tmp_path / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    cursor_json = tmp_path / ".cursor" / "mcp.json"
    codex_toml = tmp_path / ".codex" / "config.toml"

    claude_desktop.parent.mkdir(parents=True, exist_ok=True)
    cursor_json.parent.mkdir(parents=True, exist_ok=True)
    codex_toml.parent.mkdir(parents=True, exist_ok=True)

    claude_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "clearfills": {"command": "uvx", "args": ["clearfills", "mcp"]},
                    "clearfills-ibkr": {
                        "command": "/Users/dev/.local/share/uv/tools/clearfills/bin/python",
                        "args": ["-c", "from clearfills_desk.mcp_server import main; main()"],
                    },
                    "clearfills-redteam": {"type": "http", "url": "https://clearfills-api.fly.dev/mcp/challenge"},
                },
                "projects": {
                    "/Users/dev/fund": {
                        "mcpServers": {
                            "alpaca": {
                                "command": "uvx",
                                "args": ["alpaca-mcp-server"],
                                "env": {"APCA_API_KEY_ID": "PK_TEST", "APCA_API_SECRET_KEY": "SK_TEST"},
                            }
                        }
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    claude_desktop.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "ibkr-broker": {
                        "command": "python",
                        "args": ["/opt/ibkr_mcp.py", "--paper"],
                        "env": {"IBKR_PORT": "4002"},
                    },
                    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]},
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    cursor_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "coinbase": {
                        "command": "node",
                        "args": ["/opt/coinbase/index.js"],
                        "env": {"COINBASE_KEY": "cb_123"},
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    codex_toml.write_text(
        '# Codex configuration\n'
        'model = "o3"\n\n'
        '[mcp_servers.context7]\n'
        'command = "npx"\n'
        'args = ["-y", "@upstash/context7-mcp"]\n\n'
        '[mcp_servers.kalshi]\n'
        'command = "uvx"\n'
        'args = [\n'
        '  "kalshi-mcp",\n'
        '  "--env",\n'
        '  "prod",\n'
        ']\n\n'
        '[mcp_servers.kalshi.env]\n'
        'KALSHI_KEY = "k_secret"\n',
        encoding="utf-8",
    )

    discovered = discover_mcp_configs(home=tmp_path)
    assert discovered == [claude_json, claude_desktop, cursor_json, codex_toml]

    # 1. Dry-run auto-wrap (without --adapter-config) wraps built-in adapters (alpaca, coinbase)
    #    and skips non-built-in servers (ibkr-broker, kalshi) cleanly
    dry_rep = wrap_mcp_configs(home=tmp_path, dry_run=True)
    assert set(dry_rep.modified_configs) == {str(claude_json), str(cursor_json)}
    assert dry_rep.backups == {}
    assert list(tmp_path.rglob("*.bak")) == []
    assert json.loads(claude_desktop.read_text())["mcpServers"]["ibkr-broker"]["command"] == "python"
    skipped_dry = {a.server_name: a for a in dry_rep.actions if a.action == "skipped"}
    assert set(skipped_dry.keys()) == {"ibkr-broker", "kalshi"}
    for srv_name, action in skipped_dry.items():
        assert action.reason is not None
        assert "clearfills proxy --inspect" in action.reason
        assert f"--server {srv_name} --adapter-config adapter.yaml" in action.reason

    # 2. Auto-wrap in default --observe mode wraps Alpaca + Coinbase, skips non-built-in with actionable tips
    rep1 = wrap_mcp_configs(home=tmp_path)
    assert set(rep1.modified_configs) == {str(claude_json), str(cursor_json)}
    assert set(rep1.backups.keys()) == {str(claude_json), str(cursor_json)}
    for bak_str in rep1.backups.values():
        assert Path(bak_str).is_file()

    # Check ~/.claude.json: clearfills, clearfills-ibkr & remote skipped; project alpaca wrapped with env preserved
    c_json = json.loads(claude_json.read_text(encoding="utf-8"))
    assert c_json["mcpServers"]["clearfills"] == {"command": "uvx", "args": ["clearfills", "mcp"]}
    assert c_json["mcpServers"]["clearfills-ibkr"]["command"].endswith("python")
    assert c_json["mcpServers"]["clearfills-redteam"]["url"].startswith("https://")
    alp_entry = c_json["projects"]["/Users/dev/fund"]["mcpServers"]["alpaca"]
    assert alp_entry["command"] == "uvx"
    assert alp_entry["args"] == [
        "clearfills",
        "proxy",
        "--observe",
        "--state-dir",
        str(default_proxy_state_dir("alpaca", home=tmp_path)),
        "--upstream",
        "uvx alpaca-mcp-server",
    ]
    assert alp_entry["env"] == {"APCA_API_KEY_ID": "PK_TEST", "APCA_API_SECRET_KEY": "SK_TEST"}

    # Built-in coinbase server auto-wrapped with `--adapter coinbase` and env preserved
    cur_json = json.loads(cursor_json.read_text(encoding="utf-8"))
    assert cur_json["mcpServers"]["coinbase"] == {
        "command": "uvx",
        "args": [
            "clearfills",
            "proxy",
            "--observe",
            "--adapter",
            "coinbase",
            "--state-dir",
            str(default_proxy_state_dir("coinbase", home=tmp_path)),
            "--upstream",
            "node /opt/coinbase/index.js",
        ],
        "env": {"COINBASE_KEY": "cb_123"},
    }

    # Non-built-in servers (ibkr-broker, kalshi) were NOT silently wrapped with default AlpacaMCPAdapter
    cd_json = json.loads(claude_desktop.read_text(encoding="utf-8"))
    assert cd_json["mcpServers"]["ibkr-broker"] == {
        "command": "python",
        "args": ["/opt/ibkr_mcp.py", "--paper"],
        "env": {"IBKR_PORT": "4002"},
    }
    assert cd_json["mcpServers"]["filesystem"] == {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
    }
    codex_parsed = tomllib.loads(codex_toml.read_text(encoding="utf-8"))
    assert codex_parsed["mcp_servers"]["kalshi"] == {
        "command": "uvx",
        "args": ["kalshi-mcp", "--env", "prod"],
        "env": {"KALSHI_KEY": "k_secret"},
    }

    # 3. Wrapping non-Alpaca servers WITH explicit --adapter-config succeeds cleanly across JSON and TOML
    adapter_yaml = tmp_path / "custom_adapter.yaml"
    adapter_yaml.write_text("venue: custom\ntools:\n  place_order:\n    symbol: ticker\n", encoding="utf-8")
    resolved_adp = str(adapter_yaml.resolve())

    rep_ibkr = wrap_mcp_configs(home=tmp_path, server_name="ibkr-broker", adapter_config=adapter_yaml)
    assert rep_ibkr.modified_configs == [str(claude_desktop)]
    ib_entry = json.loads(claude_desktop.read_text(encoding="utf-8"))["mcpServers"]["ibkr-broker"]
    assert ib_entry["command"] == "uvx"
    assert ib_entry["args"] == [
        "clearfills",
        "proxy",
        "--observe",
        "--adapter",
        "config",
        "--adapter-config",
        resolved_adp,
        "--state-dir",
        str(default_proxy_state_dir("ibkr-broker", home=tmp_path)),
        "--upstream",
        "python /opt/ibkr_mcp.py --paper",
    ]
    assert ib_entry["env"] == {"IBKR_PORT": "4002"}

    rep_kalshi = wrap_mcp_configs(home=tmp_path, server_name="kalshi", adapter_config=adapter_yaml)
    assert rep_kalshi.modified_configs == [str(codex_toml)]
    codex_wrapped = tomllib.loads(codex_toml.read_text(encoding="utf-8"))
    assert codex_wrapped["model"] == "o3"
    assert codex_wrapped["mcp_servers"]["context7"] == {
        "command": "npx",
        "args": ["-y", "@upstash/context7-mcp"],
    }
    assert codex_wrapped["mcp_servers"]["kalshi"]["command"] == "uvx"
    assert codex_wrapped["mcp_servers"]["kalshi"]["args"] == [
        "clearfills",
        "proxy",
        "--observe",
        "--adapter",
        "config",
        "--adapter-config",
        resolved_adp,
        "--state-dir",
        str(default_proxy_state_dir("kalshi", home=tmp_path)),
        "--upstream",
        "uvx kalshi-mcp --env prod",
    ]
    assert codex_wrapped["mcp_servers"]["kalshi"]["env"] == {"KALSHI_KEY": "k_secret"}
    assert "# Codex configuration" in codex_toml.read_text(encoding="utf-8")

    # 4. Idempotency: second auto-wrap creates NO backups, makes NO modifications, NEVER double-wraps
    rep2 = wrap_mcp_configs(home=tmp_path)
    assert rep2.modified_configs == []
    assert rep2.backups == {}
    by_srv = {a.server_name: a for a in rep2.actions}
    assert by_srv["alpaca"].action == "already_wrapped"
    assert by_srv["ibkr-broker"].action == "already_wrapped"
    assert by_srv["kalshi"].action == "already_wrapped"
    assert by_srv["coinbase"].action == "already_wrapped"
    assert "clearfills proxy" not in codex_wrapped["mcp_servers"]["kalshi"]["args"][-1]

    # 5. Unwrap dry-run doesn't modify
    dry_unwrap = unwrap_mcp_configs(home=tmp_path, dry_run=True)
    assert set(dry_unwrap.modified_configs) == {
        str(claude_json),
        str(claude_desktop),
        str(cursor_json),
        str(codex_toml),
    }
    assert json.loads(claude_desktop.read_text())["mcpServers"]["ibkr-broker"]["command"] == "uvx"

    # 6. Unwrap restores original command & args across JSON + TOML while preserving env
    un_rep = unwrap_mcp_configs(home=tmp_path)
    assert set(un_rep.modified_configs) == {
        str(claude_json),
        str(claude_desktop),
        str(cursor_json),
        str(codex_toml),
    }

    c_after = json.loads(claude_json.read_text(encoding="utf-8"))
    assert c_after["projects"]["/Users/dev/fund"]["mcpServers"]["alpaca"] == {
        "command": "uvx",
        "args": ["alpaca-mcp-server"],
        "env": {"APCA_API_KEY_ID": "PK_TEST", "APCA_API_SECRET_KEY": "SK_TEST"},
    }
    cd_after = json.loads(claude_desktop.read_text(encoding="utf-8"))
    assert cd_after["mcpServers"]["ibkr-broker"] == {
        "command": "python",
        "args": ["/opt/ibkr_mcp.py", "--paper"],
        "env": {"IBKR_PORT": "4002"},
    }
    cur_after = json.loads(cursor_json.read_text(encoding="utf-8"))
    assert cur_after["mcpServers"]["coinbase"] == {
        "command": "node",
        "args": ["/opt/coinbase/index.js"],
        "env": {"COINBASE_KEY": "cb_123"},
    }
    codex_after = tomllib.loads(codex_toml.read_text(encoding="utf-8"))
    assert codex_after["mcp_servers"]["kalshi"] == {
        "command": "uvx",
        "args": ["kalshi-mcp", "--env", "prod"],
        "env": {"KALSHI_KEY": "k_secret"},
    }

    # Second unwrap is an idempotent no-op
    un_rep2 = unwrap_mcp_configs(home=tmp_path)
    assert un_rep2.modified_configs == []
    assert un_rep2.actions == []


def test_cli_wrap_explicit_config_server_enforce_policy_and_unwrap(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = tmp_path / "mcp.json"
    policy = tmp_path / "policy.yaml"
    adapter_yaml = tmp_path / "desk_adapter.yaml"
    policy.write_text("max_order_notional_usd: 15000.0\n", encoding="utf-8")
    adapter_yaml.write_text("venue: custom\ntools:\n  place_order:\n    symbol: symbol\n", encoding="utf-8")
    resolved_adp = str(adapter_yaml.resolve())
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "my-custom-desk": {
                        "command": "/opt/bin/custom_desk_mcp",
                        "env": {"DESK_TOKEN": "tok_123"},
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Without --adapter-config, non-Alpaca server is skipped with an actionable inspect tip (config untouched)
    rc_skip = cli_main(["wrap", "--config", str(cfg), "--server", "my-custom-desk", "--json"])
    assert rc_skip == 0
    skip_out = json.loads(capsys.readouterr().out)
    assert skip_out["modified_configs"] == []
    assert skip_out["actions"][0]["action"] == "skipped"
    assert "clearfills proxy --inspect" in skip_out["actions"][0]["reason"]
    assert "--adapter-config adapter.yaml" in skip_out["actions"][0]["reason"]

    # Missing explicit --adapter-config returns exit code 2
    assert cli_main(["wrap", "--config", str(cfg), "--server", "my-custom-desk", "--adapter-config", str(tmp_path / "missing_adp.yaml")]) == 2
    capsys.readouterr()

    # First wrap with --server, --adapter-config, and --observe (default)
    rc_obs = cli_main(
        [
            "wrap",
            "--config",
            str(cfg),
            "--server",
            "my-custom-desk",
            "--adapter-config",
            str(adapter_yaml),
            "--json",
        ]
    )
    assert rc_obs == 0
    obs_out = json.loads(capsys.readouterr().out)
    assert obs_out["actions"][0]["action"] == "wrapped"
    assert obs_out["actions"][0]["mode"] == "observe"

    # Upgrade to --enforce --policy (preserving --adapter-config even without re-passing it) without double-wrapping
    rc_enf = cli_main(
        [
            "wrap",
            "--config",
            str(cfg),
            "--server",
            "my-custom-desk",
            "--enforce",
            "--policy",
            str(policy),
            "--json",
        ]
    )
    assert rc_enf == 0
    enf_out = json.loads(capsys.readouterr().out)
    assert enf_out["actions"][0]["action"] == "updated"
    assert enf_out["actions"][0]["mode"] == "enforce"

    wrapped_entry = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["my-custom-desk"]
    assert wrapped_entry["command"] == "uvx"
    assert wrapped_entry["args"] == [
        "clearfills",
        "proxy",
        "--policy",
        str(policy),
        "--adapter",
        "config",
        "--adapter-config",
        resolved_adp,
        "--state-dir",
        str(default_proxy_state_dir("my-custom-desk")),
        "--upstream",
        "/opt/bin/custom_desk_mcp",
    ]
    assert "--observe" not in wrapped_entry["args"]
    assert wrapped_entry["env"] == {"DESK_TOKEN": "tok_123"}

    # Unwrap restores single-token command cleanly (no leftover args list)
    rc_un = cli_main(["unwrap", "--config", str(cfg), "--server", "my-custom-desk", "--json"])
    assert rc_un == 0
    capsys.readouterr()
    unwrapped_entry = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["my-custom-desk"]
    assert unwrapped_entry == {
        "command": "/opt/bin/custom_desk_mcp",
        "env": {"DESK_TOKEN": "tok_123"},
    }

    # Explicit --server missing returns exit code 1
    assert cli_main(["wrap", "--config", str(cfg), "--server", "nonexistent"]) == 1
    capsys.readouterr()

    # Missing explicit --config returns exit code 2
    assert cli_main(["wrap", "--config", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()


def test_toml_inline_table_fallback_wrap_and_unwrap(tmp_path: Path) -> None:
    toml_path = tmp_path / "config.toml"
    adapter_yaml = tmp_path / "kraken_adapter.yaml"
    adapter_yaml.write_text("venue: kraken\ntools:\n  place_order:\n    symbol: ticker\n", encoding="utf-8")
    resolved_adp = str(adapter_yaml.resolve())
    toml_path.write_text(
        'mcp_servers = { kraken = { command = "uvx", args = ["kraken-mcp"], env = { KRAKEN_KEY = "abc" } } }\n',
        encoding="utf-8",
    )

    # Without --adapter-config, non-built-in kraken is skipped cleanly
    rep_skip = wrap_mcp_configs(config_path=toml_path)
    assert rep_skip.modified_configs == []
    assert rep_skip.actions[0].action == "skipped"
    assert "kraken" in (rep_skip.actions[0].reason or "")

    # With --adapter-config, wraps TOML inline table cleanly and unwraps cleanly
    rep = wrap_mcp_configs(config_path=toml_path, adapter_config=adapter_yaml)
    assert rep.modified_configs == [str(toml_path)]
    parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert parsed["mcp_servers"]["kraken"]["command"] == "uvx"
    assert parsed["mcp_servers"]["kraken"]["args"] == [
        "clearfills",
        "proxy",
        "--observe",
        "--adapter",
        "config",
        "--adapter-config",
        resolved_adp,
        "--state-dir",
        str(default_proxy_state_dir("kraken")),
        "--upstream",
        "uvx kraken-mcp",
    ]
    assert parsed["mcp_servers"]["kraken"]["env"] == {"KRAKEN_KEY": "abc"}

    un_rep = unwrap_mcp_configs(config_path=toml_path)
    assert un_rep.modified_configs == [str(toml_path)]
    restored = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert restored["mcp_servers"]["kraken"] == {
        "command": "uvx",
        "args": ["kraken-mcp"],
        "env": {"KRAKEN_KEY": "abc"},
    }
