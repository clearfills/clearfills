"""Auto-discover and wrap/unwrap trading MCP servers in Claude, Cursor, and Codex configs."""

from __future__ import annotations

import copy
import json
import os
import re
import shlex
import shutil
import stat
import tempfile
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

TRADING_SERVER_KEYWORDS: tuple[str, ...] = (
    "alpaca",
    "ibkr",
    "interactive_brokers",
    "interactive-brokers",
    "kalshi",
    "polymarket",
    "coinbase",
    "robinhood",
    "x402",
    "kraken",
    "schwab",
    "tradier",
    "broker",
    "trading",
    "hyperliquid",
    "binance",
    "bybit",
    "okx",
    "etrade",
    "tastytrade",
    "webull",
)

BUILTIN_ADAPTER_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("alpaca", ("alpaca",)),
    ("polymarket", ("polymarket",)),
    ("hyperliquid", ("hyperliquid",)),
    ("robinhood", ("robinhood",)),
    ("coinbase", ("coinbase",)),
    ("x402", ("x402",)),
)

_TRADE_WORD_RE = re.compile(r"(?:^|[-_.\s])trade(?:$|[-_.\s])", re.IGNORECASE)
_CLEARFILLS_SELF_SERVER_RE = re.compile(
    r"(?:^|[/\\])clearfills(?:-(?:firewall|desk))?-mcp$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class WrapServerAction:
    """Single server inspection/transformation outcome inside an MCP config file."""

    config_path: str
    server_name: str
    action: str  # "wrapped" | "updated" | "unwrapped" | "already_wrapped" | "skipped"
    mode: Optional[str] = None
    original_command: Optional[str] = None
    wrapped_command: Optional[str] = None
    backup_path: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class WrapReport:
    """Aggregate report returned by `wrap_mcp_configs` and `unwrap_mcp_configs`."""

    operation: str  # "wrap" | "unwrap"
    dry_run: bool
    scanned_configs: list[str] = field(default_factory=list)
    modified_configs: list[str] = field(default_factory=list)
    backups: dict[str, str] = field(default_factory=dict)
    actions: list[WrapServerAction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "dry_run": self.dry_run,
            "scanned_configs": list(self.scanned_configs),
            "modified_configs": list(self.modified_configs),
            "backups": dict(self.backups),
            "actions": [
                {
                    "config_path": a.config_path,
                    "server_name": a.server_name,
                    "action": a.action,
                    "mode": a.mode,
                    "original_command": a.original_command,
                    "wrapped_command": a.wrapped_command,
                    "backup_path": a.backup_path,
                    "reason": a.reason,
                }
                for a in self.actions
            ],
            "warnings": list(self.warnings),
        }


def default_mcp_config_candidates(home: Optional[Path] = None) -> list[Path]:
    """Return canonical MCP client config paths for Claude Code, Claude Desktop, Cursor, and Codex."""
    base = (home or Path.home()).expanduser()
    candidates = [
        base / ".claude.json",
        base / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        base / ".cursor" / "mcp.json",
        base / ".codex" / "config.toml",
    ]
    return candidates


def discover_mcp_configs(
    *,
    config_path: Optional[str | Path] = None,
    home: Optional[Path] = None,
) -> list[Path]:
    """Return existing MCP config paths to inspect, or validate an explicit `--config` path."""
    if config_path is not None:
        explicit = Path(config_path).expanduser()
        if not explicit.exists():
            raise FileNotFoundError(f"MCP config file not found: {explicit}")
        return [explicit]

    found: list[Path] = []
    seen: set[Path] = set()
    for cand in default_mcp_config_candidates(home=home):
        if cand.exists() and cand.is_file():
            resolved = cand.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(cand)
    return found


def _entry_tokens(entry: Mapping[str, Any]) -> Optional[list[str]]:
    raw_cmd = entry.get("command")
    if not isinstance(raw_cmd, str) or not raw_cmd.strip():
        return None
    raw_args = entry.get("args")
    args: list[str] = []
    if raw_args is not None:
        if not isinstance(raw_args, list) or not all(isinstance(x, str) for x in raw_args):
            return None
        args = list(raw_args)
    cmd_parts = shlex.split(raw_cmd) if (" " in raw_cmd.strip() and not Path(raw_cmd).exists()) else [raw_cmd]
    return [*cmd_parts, *args]


def _is_clearfills_own_server(server_name: str, tokens: list[str]) -> bool:
    if not tokens:
        return False
    low_tokens = [t.lower() for t in tokens]
    joined = " ".join(low_tokens)
    if any(_CLEARFILLS_SELF_SERVER_RE.search(t) for t in low_tokens):
        return True
    if any(mod in joined for mod in ("clearfills_desk", "clearfills_firewall", "clearfills.cli")):
        return True
    for idx, tok in enumerate(low_tokens):
        base = os.path.basename(tok)
        if base in {"clearfills", "clearfills.cli"} or tok == "clearfills.cli":
            nxt = low_tokens[idx + 1] if idx + 1 < len(low_tokens) else ""
            if nxt in {"mcp", "serve", "watch", "desk"}:
                return True
    norm_name = server_name.strip().lower()
    if norm_name == "clearfills" or norm_name.startswith(("clearfills-", "clearfills_")):
        if "proxy" not in low_tokens:
            return True
    return False


def parse_wrapped_entry(entry: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    """If `entry` launches `clearfills proxy`, extract upstream command/args and proxy flags."""
    tokens = _entry_tokens(entry)
    if not tokens:
        return None

    proxy_idx: Optional[int] = None
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        base = os.path.basename(low)
        if idx > 0 and low == "proxy":
            prev_base = os.path.basename(tokens[idx - 1].lower())
            if prev_base in {"clearfills", "clearfills.cli"}:
                proxy_idx = idx
                break

    if proxy_idx is None:
        return None

    proxy_args = tokens[proxy_idx + 1 :]
    upstream_cmd: Optional[str] = None
    observe = False
    policy: Optional[str] = None
    adapter: Optional[str] = None
    adapter_config: Optional[str] = None
    state_dir: Optional[str] = None

    i = 0
    while i < len(proxy_args):
        arg = proxy_args[i]
        if arg == "--observe":
            observe = True
        elif arg == "--upstream" and i + 1 < len(proxy_args):
            upstream_cmd = proxy_args[i + 1]
            i += 1
        elif arg.startswith("--upstream="):
            upstream_cmd = arg.split("=", 1)[1]
        elif arg == "--policy" and i + 1 < len(proxy_args):
            policy = proxy_args[i + 1]
            i += 1
        elif arg.startswith("--policy="):
            policy = arg.split("=", 1)[1]
        elif arg == "--adapter" and i + 1 < len(proxy_args):
            adapter = proxy_args[i + 1]
            i += 1
        elif arg.startswith("--adapter="):
            adapter = arg.split("=", 1)[1]
        elif arg == "--adapter-config" and i + 1 < len(proxy_args):
            adapter_config = proxy_args[i + 1]
            i += 1
        elif arg.startswith("--adapter-config="):
            adapter_config = arg.split("=", 1)[1]
        elif arg == "--state-dir" and i + 1 < len(proxy_args):
            state_dir = proxy_args[i + 1]
            i += 1
        elif arg.startswith("--state-dir="):
            state_dir = arg.split("=", 1)[1]
        i += 1

    orig_tokens = shlex.split(upstream_cmd) if upstream_cmd and upstream_cmd.strip() else []
    return {
        "upstream": upstream_cmd,
        "orig_command": orig_tokens[0] if orig_tokens else None,
        "orig_args": orig_tokens[1:] if len(orig_tokens) > 1 else [],
        "observe": observe,
        "policy": policy,
        "adapter": adapter,
        "adapter_config": adapter_config,
        "state_dir": state_dir,
        "proxy_args": proxy_args,
    }


def detect_builtin_adapter(server_name: str, entry: Mapping[str, Any]) -> Optional[str]:
    """Return built-in ClearFills adapter name if `server_name`/command matches a first-class venue, else None."""
    tokens = _entry_tokens(entry)
    if not tokens or _is_clearfills_own_server(server_name, tokens):
        return None
    wrapped = parse_wrapped_entry(entry)
    haystack_parts = [server_name, *tokens]
    if wrapped and wrapped.get("upstream"):
        haystack_parts.append(str(wrapped["upstream"]))
    haystack = " ".join(haystack_parts).lower()
    for adapter_name, keywords in BUILTIN_ADAPTER_KEYWORDS:
        if any(kw in haystack for kw in keywords):
            return adapter_name
    return None


def is_alpaca_mcp_server(server_name: str, entry: Mapping[str, Any]) -> bool:
    """Return True if `server_name` or its stdio command/args look like an Alpaca MCP server."""
    return detect_builtin_adapter(server_name, entry) == "alpaca"


def _non_alpaca_skip_reason(server_name: str, upstream_cmd: str) -> str:
    return (
        f"Server '{server_name}' has no built-in ClearFills adapter and requires a declarative adapter YAML "
        f"(default AlpacaMCPAdapter would block all tools with BLOCKED_UNKNOWN_TOOL). "
        f'Run: uvx clearfills proxy --inspect "{upstream_cmd}" > adapter.yaml && '
        f"uvx clearfills wrap --server {shlex.quote(server_name)} --adapter-config adapter.yaml"
    )


def is_trading_mcp_server(server_name: str, entry: Mapping[str, Any]) -> bool:
    """Return True if `server_name` or its stdio command/args look like a trading MCP server."""
    tokens = _entry_tokens(entry)
    if not tokens or _is_clearfills_own_server(server_name, tokens):
        return False

    wrapped = parse_wrapped_entry(entry)
    haystack_parts = [server_name, *tokens]
    if wrapped and wrapped.get("upstream"):
        haystack_parts.append(str(wrapped["upstream"]))
    haystack = " ".join(haystack_parts).lower()

    if any(kw in haystack for kw in TRADING_SERVER_KEYWORDS):
        return True
    return _TRADE_WORD_RE.search(haystack) is not None


def default_proxy_state_dir(server_name: str, *, home: Optional[Path] = None) -> str:
    """Return a deterministic shared ClearFills proxy state directory for `server_name`."""
    slug = re.sub(r"[^a-z0-9_-]+", "-", (server_name or "").strip().lower()).strip("-") or "default"
    base = (home or Path.home()).expanduser()
    return str(base / ".clearfills" / "proxy-state" / slug)


def _build_wrapped_args(
    *,
    upstream_cmd: str,
    observe: bool,
    policy_path: Optional[str] = None,
    adapter_name: Optional[str] = None,
    adapter_config_path: Optional[str] = None,
    state_dir_path: Optional[str] = None,
) -> list[str]:
    args = ["clearfills", "proxy"]
    if observe:
        args.append("--observe")
    if policy_path:
        args.extend(["--policy", policy_path])
    if adapter_config_path:
        args.extend(["--adapter", "config", "--adapter-config", adapter_config_path])
    elif adapter_name and adapter_name != "alpaca":
        args.extend(["--adapter", adapter_name])
    if state_dir_path:
        args.extend(["--state-dir", state_dir_path])
    args.extend(["--upstream", upstream_cmd])
    return args


def _format_command(command: str, args: list[str]) -> str:
    return shlex.join([command, *args])


def _create_timestamped_backup(path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.{stamp}.bak")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.{stamp}.{counter}.bak")
        counter += 1
    shutil.copy2(path, candidate)
    return candidate


def _write_text_atomic_preserve_mode(path: Path, text: str) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _parse_config_document(path: Path) -> tuple[str, dict[str, Any], str]:
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".toml":
        data = tomllib.loads(raw_text) if raw_text.strip() else {}
        if not isinstance(data, dict):
            raise ValueError(f"TOML config must parse to a top-level table: {path}")
        return "toml", data, raw_text
    data = json.loads(raw_text) if raw_text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError(f"JSON config must be a top-level object: {path}")
    return "json", data, raw_text


def _iter_json_server_containers(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    containers: list[tuple[str, dict[str, Any]]] = []
    for key in ("mcpServers", "servers"):
        section = data.get(key)
        if isinstance(section, dict):
            containers.append((key, section))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj_path, proj_cfg in projects.items():
            if isinstance(proj_cfg, dict) and isinstance(proj_cfg.get("mcpServers"), dict):
                containers.append((f"projects.{proj_path}.mcpServers", proj_cfg["mcpServers"]))
    return containers


# ---------------------------------------------------------------------------
# TOML formatting & safe surgical updating (with tomllib round-trip guarantee)
# ---------------------------------------------------------------------------

_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_TOML_SECTION_HEADER_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
_TOML_KEY_ASSIGN_RE = re.compile(r"^\s*([A-Za-z0-9_\"'\-]+)\s*=\s*(.*)$")


def _toml_quote_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_format_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.match(key):
        return key
    return _toml_quote_string(key)


def _toml_format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return _toml_quote_string(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, time):
        return value.isoformat()
    if isinstance(value, list):
        items = ", ".join(_toml_format_value(item) for item in value)
        return f"[{items}]"
    if isinstance(value, dict):
        pairs = ", ".join(f"{_toml_format_key(str(k))} = {_toml_format_value(v)}" for k, v in value.items())
        return f"{{ {pairs} }}"
    raise TypeError(f"Unsupported TOML value type: {type(value).__name__}")


def _dumps_toml(data: Mapping[str, Any]) -> str:
    """Serialize a Python dict into valid TOML 1.0 text (verified via stdlib `tomllib`)."""
    lines: list[str] = []

    def _emit_table(table: Mapping[str, Any], prefix: tuple[str, ...] = ()) -> None:
        scalars: list[tuple[str, Any]] = []
        subtables: list[tuple[str, Mapping[str, Any]]] = []
        array_tables: list[tuple[str, list[Mapping[str, Any]]]] = []

        for k, v in table.items():
            key_str = str(k)
            if isinstance(v, Mapping):
                subtables.append((key_str, v))
            elif isinstance(v, list) and v and all(isinstance(item, Mapping) for item in v):
                array_tables.append((key_str, v))
            else:
                scalars.append((key_str, v))

        if prefix and (scalars or not subtables and not array_tables):
            if lines and lines[-1] != "":
                lines.append("")
            lines.append("[" + ".".join(_toml_format_key(p) for p in prefix) + "]")

        for k, v in scalars:
            lines.append(f"{_toml_format_key(k)} = {_toml_format_value(v)}")

        for k, sub in subtables:
            _emit_table(sub, (*prefix, k))

        for k, items in array_tables:
            arr_prefix = (*prefix, k)
            header = "[[" + ".".join(_toml_format_key(p) for p in arr_prefix) + "]]"
            for item in items:
                if lines and lines[-1] != "":
                    lines.append("")
                lines.append(header)
                for sub_k, sub_v in item.items():
                    if isinstance(sub_v, Mapping):
                        _emit_table(sub_v, (*arr_prefix, str(sub_k)))
                    else:
                        lines.append(f"{_toml_format_key(str(sub_k))} = {_toml_format_value(sub_v)}")

    _emit_table(data)
    return "\n".join(lines).lstrip("\n") + "\n"


def _split_toml_header_parts(header_inner: str) -> list[str]:
    """Parse `mcp_servers."my-server"` or `mcp_servers.alpaca` into path segments."""
    parts: list[str] = []
    i = 0
    n = len(header_inner)
    while i < n:
        while i < n and header_inner[i] in " \t.":
            i += 1
        if i >= n:
            break
        ch = header_inner[i]
        if ch in ('"', "'"):
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n:
                c = header_inner[i]
                if quote == '"' and c == "\\" and i + 1 < n:
                    buf.append(header_inner[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                buf.append(c)
                i += 1
            parts.append("".join(buf))
        else:
            start = i
            while i < n and header_inner[i] not in ". \t":
                i += 1
            parts.append(header_inner[start:i])
    return parts


def _toml_bracket_balance(text: str) -> int:
    """Count unmatched `[` minus `]` outside quoted TOML strings and `#` comments."""
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    for ch in text:
        if in_quote is not None:
            if in_quote == '"' and not escaped and ch == "\\":
                escaped = True
                continue
            if not escaped and ch == in_quote:
                in_quote = None
            escaped = False
            continue
        if ch == "#":
            break
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
    return depth


def _surgical_update_toml_sections(
    raw_text: str,
    server_updates: Mapping[str, tuple[str, Optional[list[str]]]],
) -> Optional[str]:
    """Update `[mcp_servers.<name>]` command/args in place while preserving unrelated comments/sections."""
    lines = raw_text.splitlines(keepends=True)
    out: list[str] = []
    replaced_servers: set[str] = set()
    idx = 0
    n = len(lines)

    while idx < n:
        line = lines[idx]
        hdr_m = _TOML_SECTION_HEADER_RE.match(line.rstrip("\r\n"))
        if hdr_m is not None and not line.lstrip().startswith("[["):
            parts = _split_toml_header_parts(hdr_m.group(1))
            if len(parts) == 2 and parts[0] == "mcp_servers" and parts[1] in server_updates:
                srv_name = parts[1]
                new_cmd, new_args = server_updates[srv_name]
                replaced_servers.add(srv_name)
                out.append(line)
                idx += 1

                section_lines: list[str] = []
                while idx < n and not lines[idx].lstrip().startswith("["):
                    section_lines.append(lines[idx])
                    idx += 1

                # Rewrite/replace `command` and `args` within section_lines
                filtered_lines: list[str] = []
                s_idx = 0
                wrote_cmd = False
                wrote_args = False
                cmd_line = f"command = {_toml_quote_string(new_cmd)}\n"
                args_line = (
                    f"args = {_toml_format_value(new_args)}\n"
                    if new_args is not None
                    else None
                )

                while s_idx < len(section_lines):
                    s_line = section_lines[s_idx]
                    kv_m = _TOML_KEY_ASSIGN_RE.match(s_line.rstrip("\r\n"))
                    if kv_m is not None:
                        raw_k = kv_m.group(1).strip().strip('"').strip("'")
                        if raw_k in {"command", "args"}:
                            balance = _toml_bracket_balance(kv_m.group(2))
                            s_idx += 1
                            while balance > 0 and s_idx < len(section_lines):
                                balance += _toml_bracket_balance(section_lines[s_idx].rstrip("\r\n"))
                                s_idx += 1
                            if raw_k == "command" and not wrote_cmd:
                                filtered_lines.append(cmd_line)
                                wrote_cmd = True
                            elif raw_k == "args" and args_line is not None and not wrote_args:
                                filtered_lines.append(args_line)
                                wrote_args = True
                            continue
                    filtered_lines.append(s_line)
                    s_idx += 1

                insert_at = len(filtered_lines)
                while insert_at > 0 and filtered_lines[insert_at - 1].strip() == "":
                    insert_at -= 1
                extra: list[str] = []
                if not wrote_cmd:
                    extra.append(cmd_line)
                if args_line is not None and not wrote_args:
                    extra.append(args_line)
                if extra:
                    filtered_lines[insert_at:insert_at] = extra

                out.extend(filtered_lines)
                continue

        out.append(line)
        idx += 1

    if replaced_servers != set(server_updates.keys()):
        return None
    return "".join(out)


def _render_updated_toml(
    raw_text: str,
    updated_data: dict[str, Any],
    server_updates: Mapping[str, tuple[str, Optional[list[str]]]],
) -> str:
    if server_updates:
        surgical = _surgical_update_toml_sections(raw_text, server_updates)
        if surgical is not None:
            try:
                if tomllib.loads(surgical) == updated_data:
                    return surgical
            except tomllib.TOMLDecodeError:
                pass

    dumped = _dumps_toml(updated_data)
    if tomllib.loads(dumped) != updated_data:
        raise ValueError("Failed to round-trip TOML config cleanly without data loss.")
    return dumped


def _find_backup_entry(config_path: Path, server_name: str) -> Optional[dict[str, Any]]:
    """Look up the newest `.bak` alongside `config_path` for an unwrapped copy of `server_name`."""
    candidates = sorted(
        config_path.parent.glob(f"{config_path.name}.*.bak"),
        key=lambda p: p.name,
        reverse=True,
    )
    for bak in candidates:
        try:
            fmt, data, _ = _parse_config_document(bak)
        except Exception:
            continue
        if fmt == "toml":
            servers = data.get("mcp_servers")
            entry = servers.get(server_name) if isinstance(servers, dict) else None
            if isinstance(entry, dict) and parse_wrapped_entry(entry) is None and entry.get("command"):
                return entry
        else:
            for _, container in _iter_json_server_containers(data):
                entry = container.get(server_name)
                if isinstance(entry, dict) and parse_wrapped_entry(entry) is None and entry.get("command"):
                    return entry
    return None


def _wrap_single_entry(
    *,
    config_path: Path,
    server_name: str,
    entry: dict[str, Any],
    observe: bool,
    policy_arg: Optional[str],
    adapter_config_arg: Optional[str] = None,
    explicit_server: bool = False,
    home: Optional[Path] = None,
) -> tuple[WrapServerAction, Optional[tuple[str, Optional[list[str]]]]]:
    """Mutate `entry` in place if wrapping is needed; return action + optional (cmd, args) tuple."""
    wrapped_info = parse_wrapped_entry(entry)
    mode_label = "observe" if observe else "enforce"
    builtin_adapter = detect_builtin_adapter(server_name, entry)

    if wrapped_info is not None:
        upstream_cmd = wrapped_info.get("upstream")
        if not upstream_cmd:
            return (
                WrapServerAction(
                    config_path=str(config_path),
                    server_name=server_name,
                    action="already_wrapped",
                    mode="observe" if wrapped_info.get("observe") else "enforce",
                    wrapped_command=_format_command(
                        str(entry.get("command", "")),
                        list(entry.get("args") or []),
                    ),
                    reason="Already wrapped by ClearFills.",
                ),
                None,
            )

        # Never downgrade an already-enforced entry back to observe unless explicitly left untouched,
        # and avoid unnecessary rewrites when mode/policy match.
        currently_observe = bool(wrapped_info.get("observe"))
        current_policy = wrapped_info.get("policy")
        current_adapter = wrapped_info.get("adapter")
        current_adapter_config = wrapped_info.get("adapter_config")
        target_observe = observe if currently_observe else False
        target_policy = policy_arg if policy_arg is not None else current_policy
        per_server_adapter_cfg = adapter_config_arg if (explicit_server or builtin_adapter is None) else None
        target_adapter_config = (
            per_server_adapter_cfg if per_server_adapter_cfg is not None else current_adapter_config
        )
        target_adapter = None if target_adapter_config else (current_adapter or builtin_adapter)
        target_state_dir = wrapped_info.get("state_dir") or default_proxy_state_dir(server_name, home=home)

        if target_adapter is None and not target_adapter_config:
            return (
                WrapServerAction(
                    config_path=str(config_path),
                    server_name=server_name,
                    action="skipped",
                    original_command=str(upstream_cmd),
                    reason=_non_alpaca_skip_reason(server_name, str(upstream_cmd)),
                ),
                None,
            )

        new_args = _build_wrapped_args(
            upstream_cmd=str(upstream_cmd),
            observe=target_observe,
            policy_path=target_policy,
            adapter_name=target_adapter,
            adapter_config_path=target_adapter_config,
            state_dir_path=target_state_dir,
        )
        cur_cmd = str(entry.get("command") or "")
        cur_args = list(entry.get("args") or []) if isinstance(entry.get("args"), list) else []
        if cur_cmd == "uvx" and cur_args == new_args:
            return (
                WrapServerAction(
                    config_path=str(config_path),
                    server_name=server_name,
                    action="already_wrapped",
                    mode="observe" if target_observe else "enforce",
                    original_command=str(upstream_cmd),
                    wrapped_command=_format_command(cur_cmd, cur_args),
                    reason="Already wrapped by ClearFills (idempotent skip).",
                ),
                None,
            )

        entry["command"] = "uvx"
        entry["args"] = new_args
        return (
            WrapServerAction(
                config_path=str(config_path),
                server_name=server_name,
                action="updated",
                mode="observe" if target_observe else "enforce",
                original_command=str(upstream_cmd),
                wrapped_command=_format_command("uvx", new_args),
                reason="Updated ClearFills wrapper flags without double-wrapping.",
            ),
            ("uvx", new_args),
        )

    tokens = _entry_tokens(entry)
    if not tokens:
        return (
            WrapServerAction(
                config_path=str(config_path),
                server_name=server_name,
                action="skipped",
                reason="Non-stdio server (no command).",
            ),
            None,
        )

    upstream_cmd = shlex.join(tokens)
    per_server_adapter_cfg = adapter_config_arg if (explicit_server or adapter_config_arg is not None) else None
    if builtin_adapter is None and not per_server_adapter_cfg:
        return (
            WrapServerAction(
                config_path=str(config_path),
                server_name=server_name,
                action="skipped",
                original_command=upstream_cmd,
                reason=_non_alpaca_skip_reason(server_name, upstream_cmd),
            ),
            None,
        )

    new_args = _build_wrapped_args(
        upstream_cmd=upstream_cmd,
        observe=observe,
        policy_path=policy_arg,
        adapter_name=None if per_server_adapter_cfg else builtin_adapter,
        adapter_config_path=per_server_adapter_cfg,
        state_dir_path=default_proxy_state_dir(server_name, home=home),
    )
    entry["command"] = "uvx"
    entry["args"] = new_args
    return (
        WrapServerAction(
            config_path=str(config_path),
            server_name=server_name,
            action="wrapped",
            mode=mode_label,
            original_command=upstream_cmd,
            wrapped_command=_format_command("uvx", new_args),
        ),
        ("uvx", new_args),
    )


def _unwrap_single_entry(
    *,
    config_path: Path,
    server_name: str,
    entry: dict[str, Any],
) -> Optional[tuple[WrapServerAction, tuple[str, Optional[list[str]]]]]:
    """Mutate `entry` in place if it is ClearFills-wrapped; return action + (cmd, args) or None."""
    wrapped_info = parse_wrapped_entry(entry)
    if wrapped_info is None:
        return None

    wrapped_cmd_str = _format_command(
        str(entry.get("command") or ""),
        list(entry.get("args") or []) if isinstance(entry.get("args"), list) else [],
    )

    orig_command = wrapped_info.get("orig_command")
    orig_args = list(wrapped_info.get("orig_args") or [])

    if not orig_command:
        bak_entry = _find_backup_entry(config_path, server_name)
        if bak_entry is not None:
            orig_command = str(bak_entry["command"])
            orig_args = list(bak_entry.get("args") or []) if isinstance(bak_entry.get("args"), list) else []

    if not orig_command:
        return None

    entry["command"] = orig_command
    if orig_args:
        entry["args"] = orig_args
        toml_args: Optional[list[str]] = orig_args
    else:
        entry.pop("args", None)
        toml_args = None

    return (
        WrapServerAction(
            config_path=str(config_path),
            server_name=server_name,
            action="unwrapped",
            original_command=_format_command(orig_command, orig_args),
            wrapped_command=wrapped_cmd_str,
        ),
        (orig_command, toml_args),
    )


def wrap_mcp_configs(
    *,
    config_path: Optional[str | Path] = None,
    server_name: Optional[str] = None,
    enforce: bool = False,
    policy_path: Optional[str | Path] = None,
    adapter_config: Optional[str | Path] = None,
    dry_run: bool = False,
    home: Optional[Path] = None,
) -> WrapReport:
    """Wrap trading MCP servers in discovered (or explicit) MCP config files with `clearfills proxy`."""
    observe = not enforce
    resolved_policy_arg: Optional[str] = None
    if policy_path is not None:
        resolved_policy_arg = os.path.abspath(str(Path(policy_path).expanduser()))

    resolved_adapter_arg: Optional[str] = None
    if adapter_config is not None:
        from .config_adapter import ConfigMCPAdapter

        adapter_path = Path(adapter_config).expanduser()
        if not adapter_path.is_file():
            raise FileNotFoundError(f"Adapter config file not found: {adapter_path}")
        resolved_adapter_arg = os.path.abspath(str(adapter_path))
        ConfigMCPAdapter.from_yaml(resolved_adapter_arg)

    configs = discover_mcp_configs(config_path=config_path, home=home)
    report = WrapReport(operation="wrap", dry_run=dry_run)
    target_server_norm = server_name.strip().lower() if server_name else None
    matched_explicit_server = False

    for cfg_path in configs:
        report.scanned_configs.append(str(cfg_path))
        fmt, data, raw_text = _parse_config_document(cfg_path)
        updated_data = copy.deepcopy(data)
        toml_updates: dict[str, tuple[str, Optional[list[str]]]] = {}
        file_actions: list[WrapServerAction] = []
        changed = False

        if fmt == "toml":
            servers = updated_data.get("mcp_servers")
            containers = [("mcp_servers", servers)] if isinstance(servers, dict) else []
        else:
            containers = _iter_json_server_containers(updated_data)

        for _, container in containers:
            for srv_key, raw_entry in container.items():
                if not isinstance(raw_entry, dict):
                    continue
                if target_server_norm is not None:
                    if srv_key.strip().lower() != target_server_norm:
                        continue
                    matched_explicit_server = True
                    tokens = _entry_tokens(raw_entry)
                    if not tokens:
                        file_actions.append(
                            WrapServerAction(
                                config_path=str(cfg_path),
                                server_name=srv_key,
                                action="skipped",
                                reason="Server has no stdio command (URL-only or invalid).",
                            )
                        )
                        continue
                    if _is_clearfills_own_server(srv_key, tokens):
                        file_actions.append(
                            WrapServerAction(
                                config_path=str(cfg_path),
                                server_name=srv_key,
                                action="skipped",
                                reason="Refusing to wrap ClearFills' own MCP server.",
                            )
                        )
                        continue
                else:
                    if not is_trading_mcp_server(srv_key, raw_entry):
                        continue

                action, toml_pair = _wrap_single_entry(
                    config_path=cfg_path,
                    server_name=srv_key,
                    entry=raw_entry,
                    observe=observe,
                    policy_arg=resolved_policy_arg,
                    adapter_config_arg=resolved_adapter_arg,
                    explicit_server=target_server_norm is not None,
                    home=home,
                )
                file_actions.append(action)
                if action.action in {"wrapped", "updated"}:
                    changed = True
                    if fmt == "toml" and toml_pair is not None:
                        toml_updates[srv_key] = toml_pair

        if changed:
            if not dry_run:
                bak_path = _create_timestamped_backup(cfg_path)
                report.backups[str(cfg_path)] = str(bak_path)
                if fmt == "toml":
                    new_text = _render_updated_toml(raw_text, updated_data, toml_updates)
                else:
                    new_text = json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n"
                _write_text_atomic_preserve_mode(cfg_path, new_text)
                for act in file_actions:
                    if act.action in {"wrapped", "updated"}:
                        act = WrapServerAction(
                            config_path=act.config_path,
                            server_name=act.server_name,
                            action=act.action,
                            mode=act.mode,
                            original_command=act.original_command,
                            wrapped_command=act.wrapped_command,
                            backup_path=str(bak_path),
                            reason=act.reason,
                        )
                    report.actions.append(act)
            else:
                report.actions.extend(file_actions)
            report.modified_configs.append(str(cfg_path))
        else:
            report.actions.extend(file_actions)

    if server_name and not matched_explicit_server:
        report.warnings.append(f"Server {server_name!r} was not found in scanned MCP config files.")

    return report


def unwrap_mcp_configs(
    *,
    config_path: Optional[str | Path] = None,
    server_name: Optional[str] = None,
    dry_run: bool = False,
    home: Optional[Path] = None,
) -> WrapReport:
    """Restore ClearFills-wrapped MCP servers back to their original upstream command & args."""
    configs = discover_mcp_configs(config_path=config_path, home=home)
    report = WrapReport(operation="unwrap", dry_run=dry_run)
    target_server_norm = server_name.strip().lower() if server_name else None
    matched_explicit_server = False

    for cfg_path in configs:
        report.scanned_configs.append(str(cfg_path))
        fmt, data, raw_text = _parse_config_document(cfg_path)
        updated_data = copy.deepcopy(data)
        toml_updates: dict[str, tuple[str, Optional[list[str]]]] = {}
        file_actions: list[WrapServerAction] = []
        changed = False

        if fmt == "toml":
            servers = updated_data.get("mcp_servers")
            containers = [("mcp_servers", servers)] if isinstance(servers, dict) else []
        else:
            containers = _iter_json_server_containers(updated_data)

        for _, container in containers:
            for srv_key, raw_entry in container.items():
                if not isinstance(raw_entry, dict):
                    continue
                if target_server_norm is not None:
                    if srv_key.strip().lower() != target_server_norm:
                        continue
                    matched_explicit_server = True

                res = _unwrap_single_entry(
                    config_path=cfg_path,
                    server_name=srv_key,
                    entry=raw_entry,
                )
                if res is None:
                    if target_server_norm is not None:
                        file_actions.append(
                            WrapServerAction(
                                config_path=str(cfg_path),
                                server_name=srv_key,
                                action="skipped",
                                reason="Server is not wrapped by ClearFills.",
                            )
                        )
                    continue
                action, toml_pair = res
                file_actions.append(action)
                changed = True
                if fmt == "toml":
                    toml_updates[srv_key] = toml_pair

        if changed:
            if not dry_run:
                bak_path = _create_timestamped_backup(cfg_path)
                report.backups[str(cfg_path)] = str(bak_path)
                if fmt == "toml":
                    new_text = _render_updated_toml(raw_text, updated_data, toml_updates)
                else:
                    new_text = json.dumps(updated_data, indent=2, ensure_ascii=False) + "\n"
                _write_text_atomic_preserve_mode(cfg_path, new_text)
                for act in file_actions:
                    if act.action == "unwrapped":
                        act = WrapServerAction(
                            config_path=act.config_path,
                            server_name=act.server_name,
                            action=act.action,
                            mode=act.mode,
                            original_command=act.original_command,
                            wrapped_command=act.wrapped_command,
                            backup_path=str(bak_path),
                            reason=act.reason,
                        )
                    report.actions.append(act)
            else:
                report.actions.extend(file_actions)
            report.modified_configs.append(str(cfg_path))
        else:
            report.actions.extend(file_actions)

    if server_name and not matched_explicit_server:
        report.warnings.append(f"Server {server_name!r} was not found in scanned MCP config files.")

    return report


def format_wrap_report(report: WrapReport) -> str:
    """Format a clear human-readable summary of a `wrap` / `unwrap` run."""
    lines: list[str] = []
    title = "ClearFills MCP Wrap" if report.operation == "wrap" else "ClearFills MCP Unwrap"
    if report.dry_run:
        title += " (dry-run)"
    lines.append(title)
    lines.append("-" * 72)

    if not report.scanned_configs:
        lines.append("  No MCP config files found at default locations:")
        for cand in default_mcp_config_candidates():
            lines.append(f"    - {cand}")
        lines.append("  Tip: pass --config <path/to/mcp.json|config.toml> to target a specific config.")
        lines.append("-" * 72)
        return "\n".join(lines)

    lines.append(f"  Scanned configs ({len(report.scanned_configs)}):")
    for p in report.scanned_configs:
        bak = report.backups.get(p)
        bak_note = f" (backup: {bak})" if bak else ""
        lines.append(f"    - {p}{bak_note}")

    if not report.actions:
        lines.append("  No trading MCP servers detected in scanned configs.")
        lines.append("  Tip: pass --server <name> to wrap a custom MCP server name explicitly.")
    else:
        lines.append("  Servers:")
        for act in report.actions:
            tag = act.action.upper()
            mode_info = f" [{act.mode}]" if act.mode else ""
            lines.append(f"    [{tag:<15s}] {act.server_name}{mode_info} ({act.config_path})")
            if act.original_command and act.wrapped_command:
                if report.operation == "wrap":
                    lines.append(f"      {act.original_command}  ->  {act.wrapped_command}")
                else:
                    lines.append(f"      {act.wrapped_command}  ->  {act.original_command}")
            if act.reason:
                lines.append(f"      Note: {act.reason}")

    for warn in report.warnings:
        lines.append(f"  Warning: {warn}")

    lines.append("-" * 72)
    return "\n".join(lines)


__all__ = [
    "BUILTIN_ADAPTER_KEYWORDS",
    "TRADING_SERVER_KEYWORDS",
    "WrapReport",
    "WrapServerAction",
    "default_mcp_config_candidates",
    "default_proxy_state_dir",
    "detect_builtin_adapter",
    "discover_mcp_configs",
    "format_wrap_report",
    "is_alpaca_mcp_server",
    "is_trading_mcp_server",
    "parse_wrapped_entry",
    "unwrap_mcp_configs",
    "wrap_mcp_configs",
]
