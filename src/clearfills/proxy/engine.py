"""Stdio JSON-RPC 2.0 MCP policy proxy engine wrapping upstream broker MCP servers."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Protocol, TextIO
from uuid import uuid4

try:
    import fcntl
except ImportError:  # pragma: no cover (Windows fallback)
    fcntl = None  # type: ignore[assignment]

import yaml
from clearfills_desk.webauthn_verifier import (
    DEFAULT_WEBAUTHN_ORIGIN,
    DEFAULT_WEBAUTHN_RP_ID,
    extract_client_challenge,
    extract_credential_id,
    extract_webauthn_assertion,
    verify_webauthn_assertion,
)
from clearfills_firewall import (
    AuditLedger,
    FirewallService,
    OrderType,
    PortfolioSnapshot,
    RiskDecision,
    RiskPolicy,
    TradeProposal,
    VenueType,
    canonical_order_hash,
    contract_multiplier_for,
)
from clearfills_firewall.mcp_server import client_header_value, client_info_from_initialize
from pydantic import BaseModel

from .adapters import OrderNormalizationError, UpstreamMCPAdapter, extract_mcp_payload, get_adapter
from .store import (
    HeldOrder,
    HeldOrderStore,
    PassivePortfolioProvider,
    compute_arguments_hash,
)

DEFAULT_CLOUD_API_URL = "https://api.clearfills.com"
_UNSET_CONFIRM: Any = object()

_SAFE_SUBPROCESS_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONIOENCODING",
        "PYTHONUTF8",
        "UV_CACHE_DIR",
        "UV_PYTHON",
        "UV_TOOL_DIR",
        "UV_INDEX_URL",
        "PIP_INDEX_URL",
        "NPM_CONFIG_REGISTRY",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        # Test harness fixtures for mock stdio servers in unit/integration tests
        "MOCK_UPSTREAM_LOG",
        "MOCK_ACCOUNT_EQUITY",
        "MOCK_ACCOUNT_CASH",
        "MOCK_LAST_EQUITY",
        "MOCK_POSITIONS_JSON",
    }
)

_CLEARFILLS_CHECK_HOLD_TOOL: dict[str, Any] = {
    "name": "clearfills_check_hold",
    "description": (
        "Check status of a ClearFills held order (e.g. Touch ID approval or async hold) and "
        "dispatch upstream once approved."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "hold_id": {
                "type": "string",
                "description": "The ClearFills hold_id returned with status HELD_FOR_CONFIRMATION.",
            }
        },
        "required": ["hold_id"],
    },
}


class CloudBridgeHTTPError(RuntimeError):
    """Raised when ClearFills Cloud returns a non-2xx HTTP response."""

    def __init__(self, status_code: int, detail: str = "") -> None:
        self.status_code = int(status_code)
        self.detail = detail
        super().__init__(f"HTTP {self.status_code}: {detail}" if detail else f"HTTP {self.status_code}")


@dataclass(frozen=True)
class ProxyPolicyConfig:
    """Loaded risk policy plus optional confirmation threshold and passkey pinning for `clearfills proxy`."""

    policy: RiskPolicy
    human_confirm_above_usd: Optional[float] = None
    source_format: str = "default"
    operator_passkey_spki_b64: tuple[str, ...] = ()
    trusted_credential_ids: tuple[str, ...] = ()
    webauthn_rp_id: Optional[str] = None
    webauthn_origin: Optional[str] = None
    explicit_allowed_venues: bool = False


def load_proxy_policy(
    policy_path: Optional[str | Path] = None,
    *,
    confirm_above_usd: Optional[float] = None,
    disable_confirm: bool = False,
) -> ProxyPolicyConfig:
    """Load `RiskPolicy` from a RiskPolicy YAML, `.clearfills.yaml` DeskConfig, or `clearfills.desk/v1` spec."""
    resolved_path: Optional[Path] = Path(policy_path) if policy_path is not None else None
    if resolved_path is None:
        env_path = os.environ.get("CLEARFILLS_POLICY_YAML", "").strip()
        if env_path:
            resolved_path = Path(env_path)

    if resolved_path is None:
        threshold = None if disable_confirm else confirm_above_usd
        return ProxyPolicyConfig(
            policy=RiskPolicy(),
            human_confirm_above_usd=threshold,
            source_format="default",
            explicit_allowed_venues=False,
        )

    if not resolved_path.exists():
        raise FileNotFoundError(f"Policy YAML file not found: {resolved_path}")

    raw = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
    if raw is None:
        threshold = None if disable_confirm else confirm_above_usd
        return ProxyPolicyConfig(
            policy=RiskPolicy(),
            human_confirm_above_usd=threshold,
            source_format="risk_policy",
            explicit_allowed_venues=False,
        )
    if not isinstance(raw, dict):
        raise ValueError(f"Policy YAML must be a mapping at top level: {resolved_path}")

    file_confirm: Optional[float] = None
    passkey_spkis: tuple[str, ...] = ()
    trusted_cred_ids: tuple[str, ...] = ()
    rp_id: Optional[str] = None
    origin: Optional[str] = None
    explicit_allowed_venues = False

    if raw.get("schema") == "clearfills.desk/v1":
        from clearfills_desk.spec import load_desk_spec

        compiled = load_desk_spec(resolved_path)
        policy = compiled.policy
        file_confirm = (
            float(policy.human_confirm_above_usd)
            if policy.human_confirm_above_usd is not None
            else compiled.desk_config.human_confirm_above_usd
        )
        passkey_spkis = tuple(compiled.desk_config.operator_passkey_spki_b64)
        trusted_cred_ids = tuple(compiled.desk_config.trusted_credential_ids)
        rp_id = compiled.desk_config.webauthn_rp_id
        origin = compiled.desk_config.webauthn_origin
        explicit_allowed_venues = "allowed_venues" in compiled.spec.risk
        source_fmt = "desk_spec_v1"
    elif "risk" in raw and isinstance(raw["risk"], dict):
        policy = RiskPolicy.model_validate(raw["risk"])
        if raw.get("human_confirm_above_usd") is not None:
            file_confirm = float(raw["human_confirm_above_usd"])
        elif policy.human_confirm_above_usd is not None:
            file_confirm = float(policy.human_confirm_above_usd)
        raw_spkis = raw.get("operator_passkey_spki_b64") or raw.get("trusted_passkey_spki_b64")
        if isinstance(raw_spkis, list):
            passkey_spkis = tuple(str(k).strip() for k in raw_spkis if isinstance(k, str) and k.strip())
        elif isinstance(raw_spkis, str) and raw_spkis.strip():
            passkey_spkis = (raw_spkis.strip(),)
        raw_creds = raw.get("trusted_credential_ids")
        if isinstance(raw_creds, list):
            trusted_cred_ids = tuple(
                dict.fromkeys(str(c).strip() for c in raw_creds if isinstance(c, str) and c.strip())
            )
        elif isinstance(raw_creds, str) and raw_creds.strip():
            trusted_cred_ids = (raw_creds.strip(),)
        if isinstance(raw.get("webauthn_rp_id"), str) and raw["webauthn_rp_id"].strip():
            rp_id = raw["webauthn_rp_id"].strip()
        if isinstance(raw.get("webauthn_origin"), str) and raw["webauthn_origin"].strip():
            origin = raw["webauthn_origin"].strip()
        explicit_allowed_venues = "allowed_venues" in raw["risk"]
        source_fmt = "desk_config"
    else:
        policy = RiskPolicy.model_validate(raw)
        if policy.human_confirm_above_usd is not None:
            file_confirm = float(policy.human_confirm_above_usd)
        explicit_allowed_venues = "allowed_venues" in raw
        source_fmt = "risk_policy"

    if disable_confirm:
        effective_confirm = None
    elif confirm_above_usd is not None:
        effective_confirm = confirm_above_usd
    else:
        effective_confirm = file_confirm

    return ProxyPolicyConfig(
        policy=policy,
        human_confirm_above_usd=effective_confirm,
        source_format=source_fmt,
        operator_passkey_spki_b64=passkey_spkis,
        trusted_credential_ids=trusted_cred_ids,
        webauthn_rp_id=rp_id,
        webauthn_origin=origin,
        explicit_allowed_venues=explicit_allowed_venues,
    )


def apply_adapter_default_venues(
    policy_cfg: ProxyPolicyConfig,
    adapter: UpstreamMCPAdapter,
    *,
    adapter_name: str,
) -> RiskPolicy:
    """Include the selected adapter's declared venue(s) when no explicit allowed_venues restriction was configured."""
    del adapter_name
    policy = policy_cfg.policy
    if policy_cfg.explicit_allowed_venues:
        return policy

    candidates: set[str] = set()
    if getattr(adapter, "venue", None):
        candidates.add(str(adapter.venue).strip().lower())
    for spec in getattr(adapter, "_order_tools", {}).values():
        if isinstance(spec, dict) and isinstance(spec.get("venue"), str) and spec["venue"].strip():
            candidates.add(spec["venue"].strip().lower())

    existing = {v.strip().lower() for v in policy.allowed_venues}
    missing = [v for v in sorted(candidates) if v and v not in existing]
    if not missing:
        return policy
    return policy.model_copy(update={"allowed_venues": [*policy.allowed_venues, *missing]})


class UpstreamTransport(Protocol):
    """Transport interface to an upstream MCP server."""

    def send_request(
        self,
        request: dict[str, Any],
        *,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        """Send a JSON-RPC request and return the matching JSON-RPC response."""

    def send_notification(self, notification: dict[str, Any]) -> None:
        """Forward a JSON-RPC notification (no response expected)."""

    def close(self) -> None:
        """Terminate or detach from the upstream MCP server."""


class SubprocessMCPClient:
    """Line-delimited JSON-RPC 2.0 stdio subprocess client for an upstream MCP server."""

    def __init__(
        self,
        command: str | list[str],
        *,
        env: Optional[dict[str, str]] = None,
        env_allowlist: Optional[list[str] | tuple[str, ...]] = None,
    ) -> None:
        if isinstance(command, str):
            argv = shlex.split(command)
        else:
            argv = list(command)
        if not argv:
            raise ValueError("Upstream MCP command must be non-empty.")

        self.argv = argv
        allowed = set(_SAFE_SUBPROCESS_ENV_KEYS)
        if env_allowlist:
            allowed.update(str(k).strip() for k in env_allowlist if isinstance(k, str) and str(k).strip())
        extra_env_raw = os.environ.get("CLEARFILLS_UPSTREAM_ENV_ALLOWLIST", "")
        if extra_env_raw.strip():
            allowed.update(tok.strip() for tok in extra_env_raw.split(",") if tok.strip())

        proc_env: dict[str, str] = {k: v for k, v in os.environ.items() if k in allowed}
        if env:
            proc_env.update(env)
        proc_stderr: Any = subprocess.DEVNULL
        if sys.stderr is not None:
            try:
                sys.stderr.fileno()
            except (AttributeError, ValueError, OSError, io.UnsupportedOperation):
                proc_stderr = subprocess.DEVNULL
            else:
                proc_stderr = sys.stderr
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=proc_stderr,
            text=True,
            bufsize=1,
            env=proc_env,
        )

    def send_notification(self, notification: dict[str, Any]) -> None:
        if self._proc.stdin is None or self._proc.poll() is not None:
            raise RuntimeError("Upstream MCP process is not running.")
        self._proc.stdin.write(json.dumps(notification) + "\n")
        self._proc.stdin.flush()

    def send_request(
        self,
        request: dict[str, Any],
        *,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        if self._proc.stdin is None or self._proc.stdout is None or self._proc.poll() is not None:
            raise RuntimeError("Upstream MCP process is not running.")

        expected_id = request.get("id")
        self._proc.stdin.write(json.dumps(request) + "\n")
        self._proc.stdin.flush()

        while True:
            raw_line = self._proc.stdout.readline()
            if raw_line == "":
                rc = self._proc.poll()
                raise RuntimeError(f"Upstream MCP process exited unexpectedly (exit code {rc}).")
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                sys.stderr.write(f"[clearfills-proxy] ignoring non-JSON stdout line from upstream: {line[:200]}\n")
                continue
            if not isinstance(msg, dict):
                continue

            # Forward asynchronous notifications from upstream while waiting for our response id
            if "method" in msg and "result" not in msg and "error" not in msg:
                if "id" in msg and msg["id"] is not None:
                    # Reply cleanly to unexpected server-to-client requests so upstream doesn't block
                    self.send_notification(_jsonrpc_error(msg["id"], -32601, f"Unsupported server request: {msg['method']}"))
                elif on_notification is not None:
                    on_notification(msg)
                continue

            if msg.get("id") == expected_id:
                return msg

    def close(self) -> None:
        if self._proc.stdin is not None and not self._proc.stdin.closed:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
        if self._proc.poll() is None:
            try:
                self._proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait()


_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def is_http_mcp_url(target: Any) -> bool:
    """Return True if *target* is an HTTP(S) Streamable MCP endpoint URL."""
    if not isinstance(target, str):
        return False
    low = target.strip().lower()
    return low.startswith("https://") or low.startswith("http://")


def parse_upstream_headers(
    raw_headers: Optional[list[str] | tuple[str, ...] | dict[str, str]],
    *,
    env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """Parse repeatable `Name: Value` headers with `${ENV_VAR}` expansion and CRLF rejection."""
    if not raw_headers:
        return {}
    lookup = os.environ if env is None else env
    pairs: list[tuple[str, str]] = []
    if isinstance(raw_headers, dict):
        pairs = [(str(k), str(v)) for k, v in raw_headers.items()]
    else:
        for item in raw_headers:
            if not isinstance(item, str) or ":" not in item:
                raise ValueError(
                    "Upstream header must use 'Header-Name: value' format."
                )
            k, v = item.split(":", 1)
            pairs.append((k, v))

    resolved: dict[str, str] = {}
    for raw_k, raw_v in pairs:
        name = raw_k.strip()
        if not name or any(ch in name for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid upstream HTTP header name: {name!r}")
        raw_val = raw_v.strip()

        def _expand(match: re.Match[str]) -> str:
            var = match.group(1)
            val = lookup.get(var, "")
            if not val:
                raise ValueError(
                    f"Environment variable '${{{var}}}' referenced in upstream header '{name}' is unset or empty."
                )
            return val

        value = _ENV_VAR_PATTERN.sub(_expand, raw_val)
        if any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid control characters in upstream HTTP header '{name}'.")
        resolved[name] = value
    return resolved


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so Authorization headers never leak across hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) blocked by ClearFills fail-closed transport",
            headers,
            fp,
        )


def _iter_sse_json_messages(raw_body: bytes) -> Iterator[Any]:
    """Yield parsed JSON objects from a buffered text/event-stream (SSE) payload."""
    text = raw_body.decode("utf-8", errors="replace")
    data_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines).strip()
                data_lines.clear()
                if payload and payload != "[DONE]":
                    try:
                        yield json.loads(payload)
                    except json.JSONDecodeError:
                        pass
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        payload = "\n".join(data_lines).strip()
        if payload and payload != "[DONE]":
            try:
                yield json.loads(payload)
            except json.JSONDecodeError:
                pass


def _iter_sse_json_stream(stream: Any) -> Iterator[Any]:
    """Incrementally yield parsed JSON objects from a live HTTP text/event-stream response.

    Reads line-by-line and yields each event immediately on the blank-line SSE delimiter
    without waiting for EOF, so persistent MCP Streamable HTTP SSE responses never hang.
    """
    data_lines: list[str] = []
    while True:
        raw_line = stream.readline()
        if not raw_line:
            break
        if isinstance(raw_line, bytes):
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        else:
            line = str(raw_line).rstrip("\r\n")
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines).strip()
                data_lines.clear()
                if payload and payload != "[DONE]":
                    try:
                        yield json.loads(payload)
                    except json.JSONDecodeError:
                        pass
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        payload = "\n".join(data_lines).strip()
        if payload and payload != "[DONE]":
            try:
                yield json.loads(payload)
            except json.JSONDecodeError:
                pass


def _is_upstream_rpc_error(resp: Any) -> tuple[bool, str]:
    """Return `(is_error, detail)` for an upstream JSON-RPC 2.0 / MCP tool response."""
    if not isinstance(resp, dict):
        return True, "Upstream returned a non-object JSON-RPC response."
    if "error" in resp and resp["error"] is not None:
        err = resp["error"]
        if isinstance(err, dict):
            msg = str(err.get("message") or f"JSON-RPC error {err.get('code')}")
        else:
            msg = str(err)
        return True, msg
    res = resp.get("result")
    if isinstance(res, dict) and res.get("isError") is True:
        detail = ""
        content = res.get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            detail = str(content[0].get("text") or "").strip()[:240]
        return True, detail or "Upstream MCP tool returned isError=true."
    return False, ""


def default_global_proxy_state_dir() -> Path:
    """Return the fixed home-directory default proxy state dir (`~/.clearfills/proxy-state`)."""
    return (Path.home() / ".clearfills" / "proxy-state").expanduser()


class StreamableHTTPMCPClient:
    """MCP Streamable HTTP (JSON-RPC 2.0 + SSE) client for hosted broker MCP servers.

    Implements `UpstreamTransport` with fail-closed HTTPS enforcement for remote hosts,
    no cross-host redirects, `Mcp-Session-Id` persistence, `MCP-Protocol-Version` tracking,
    and support for both `application/json` and `text/event-stream` responses.
    """

    def __init__(
        self,
        url: str,
        *,
        headers: Optional[dict[str, str] | list[str] | tuple[str, ...]] = None,
        timeout_seconds: float = 30.0,
        allow_insecure_http: bool = False,
        env: Optional[dict[str, str]] = None,
    ) -> None:
        cleaned = (url or "").strip()
        parsed = urllib.parse.urlparse(cleaned)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError(f"Invalid upstream MCP URL (must be https:// or loopback http://): {url!r}")
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme == "http" and not allow_insecure_http and host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Plaintext http:// upstream MCP URLs are only permitted on loopback hosts ({sorted(_LOOPBACK_HOSTS)}); "
                f"use https:// for remote host '{host}'."
            )
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")

        self.url = cleaned
        self.timeout_seconds = float(timeout_seconds)
        self._headers = parse_upstream_headers(headers, env=env)
        self._session_id: Optional[str] = None
        self._protocol_version: str = "2025-03-26"
        self._opener = urllib.request.build_opener(_NoRedirectHandler())
        self._closed = False

    @property
    def session_id(self) -> Optional[str]:
        return self._session_id

    @property
    def protocol_version(self) -> str:
        return self._protocol_version

    def _build_headers(self, *, include_body: bool = True) -> dict[str, str]:
        hdrs: dict[str, str] = {
            "Accept": "application/json, text/event-stream",
            "User-Agent": "clearfills-mcp-proxy",
            "MCP-Protocol-Version": self._protocol_version,
        }
        if include_body:
            hdrs["Content-Type"] = "application/json"
        if self._session_id:
            hdrs["Mcp-Session-Id"] = self._session_id
        hdrs.update(self._headers)
        return hdrs

    def _capture_session_id(self, resp_headers: Any) -> None:
        if resp_headers is None:
            return
        sid = resp_headers.get("Mcp-Session-Id") or resp_headers.get("mcp-session-id")
        if isinstance(sid, str) and sid.strip():
            self._session_id = sid.strip()

    def _open_post_stream(self, payload: dict[str, Any]) -> Any:
        if self._closed:
            raise RuntimeError("Upstream HTTP MCP client is closed.")
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=self._build_headers(include_body=True),
            method="POST",
        )
        try:
            return self._opener.open(req, timeout=self.timeout_seconds)
        except urllib.error.HTTPError as exc:
            body_preview = ""
            try:
                body_preview = exc.read().decode("utf-8", errors="replace").strip()[:240]
            except Exception:
                pass
            detail = f": {body_preview}" if body_preview else ""
            raise RuntimeError(f"Upstream HTTP MCP error (HTTP {exc.code}){detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Upstream HTTP MCP connection failed: {exc.reason}") from exc

    def send_notification(self, notification: dict[str, Any]) -> None:
        with self._open_post_stream(notification) as resp:
            self._capture_session_id(resp.headers)
            status = int(resp.status)
            if status not in (200, 202, 204):
                raise RuntimeError(f"Upstream HTTP MCP rejected notification with HTTP {status}.")
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            if status == 200 and "text/event-stream" not in ctype:
                resp.read()

    def send_request(
        self,
        request: dict[str, Any],
        *,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        expected_id = request.get("id")
        matched: Optional[dict[str, Any]] = None
        with self._open_post_stream(request) as resp:
            self._capture_session_id(resp.headers)
            status = int(resp.status)
            content_type = str(resp.headers.get("Content-Type") or "").lower()
            if status not in (200, 202):
                raise RuntimeError(f"Upstream HTTP MCP returned unexpected HTTP {status}.")

            if "text/event-stream" in content_type:
                for msg in _iter_sse_json_stream(resp):
                    if not isinstance(msg, dict):
                        continue
                    if "method" in msg and "result" not in msg and "error" not in msg:
                        if "id" not in msg or msg["id"] is None:
                            if on_notification is not None:
                                on_notification(msg)
                        continue
                    if msg.get("id") == expected_id:
                        matched = msg
                        break
            else:
                raw_body = resp.read()
                if not raw_body.strip():
                    raise RuntimeError("Upstream HTTP MCP returned an empty body for a JSON-RPC request.")
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except json.JSONDecodeError as exc:
                    raise RuntimeError(f"Upstream HTTP MCP returned invalid JSON: {exc}") from exc
                messages = parsed if isinstance(parsed, list) else [parsed]
                for msg in messages:
                    if not isinstance(msg, dict):
                        continue
                    if "method" in msg and "result" not in msg and "error" not in msg:
                        if "id" not in msg or msg["id"] is None:
                            if on_notification is not None:
                                on_notification(msg)
                        continue
                    if msg.get("id") == expected_id:
                        matched = msg

        if matched is None:
            raise RuntimeError(
                f"Upstream HTTP MCP response did not include a JSON-RPC reply for id={expected_id!r}."
            )
        if request.get("method") == "initialize" and isinstance(matched.get("result"), dict):
            negotiated = matched["result"].get("protocolVersion")
            if isinstance(negotiated, str) and negotiated.strip():
                self._protocol_version = negotiated.strip()
        return matched

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._session_id:
            req = urllib.request.Request(
                self.url,
                headers=self._build_headers(include_body=False),
                method="DELETE",
            )
            try:
                with self._opener.open(req, timeout=min(5.0, self.timeout_seconds)):
                    pass
            except Exception:
                pass


def create_upstream_transport(
    upstream: str | list[str],
    *,
    env: Optional[dict[str, str]] = None,
    env_allowlist: Optional[list[str] | tuple[str, ...]] = None,
    headers: Optional[dict[str, str] | list[str] | tuple[str, ...]] = None,
    timeout_seconds: float = 30.0,
    allow_insecure_http: bool = False,
) -> UpstreamTransport:
    """Create either a `StreamableHTTPMCPClient` (for http/https URLs) or `SubprocessMCPClient`."""
    if is_http_mcp_url(upstream):
        assert isinstance(upstream, str)
        return StreamableHTTPMCPClient(
            upstream,
            headers=headers,
            timeout_seconds=timeout_seconds,
            allow_insecure_http=allow_insecure_http,
            env=env,
        )
    return SubprocessMCPClient(upstream, env=env, env_allowlist=env_allowlist)


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2, default=str),
            }
        ],
        "isError": is_error,
    }


class MCPProxyEngine:
    """Transparent MCP JSON-RPC 2.0 proxy enforcing ClearFills firewall & SHA-256 ledger."""

    def __init__(
        self,
        *,
        service: FirewallService,
        adapter: UpstreamMCPAdapter,
        upstream: Optional[UpstreamTransport] = None,
        portfolio_provider: Optional[PassivePortfolioProvider] = None,
        held_store: Optional[HeldOrderStore] = None,
        confirm_above_usd: Any = _UNSET_CONFIRM,
        auto_hydrate: bool = True,
        allow_unhydrated: bool = False,
        allow_passthrough: bool = False,
        pin_schema: bool = True,
        observe: bool = False,
        cloud: bool = False,
        cloud_url: str = DEFAULT_CLOUD_API_URL,
        cloud_api_key: Optional[str] = None,
        cloud_timeout_seconds: float = 300.0,
        cloud_poll_interval_seconds: float = 2.0,
        cloud_heartbeat_interval_seconds: float = 5.0,
        cloud_transport: Optional[Callable[[str, str, Optional[dict[str, Any]]], Any]] = None,
        trusted_passkey_spki_b64: Optional[list[str]] = None,
        trusted_credential_ids: Optional[list[str]] = None,
        allow_unpinned_cloud: bool = False,
        webauthn_rp_id: str = DEFAULT_WEBAUTHN_RP_ID,
        webauthn_origin: str = DEFAULT_WEBAUTHN_ORIGIN,
        async_holds: bool = False,
        wait_for_approval_seconds: Optional[float] = None,
        stdout: Optional[TextIO] = None,
        stderr: TextIO = sys.stderr,
        on_upstream_notification: Optional[Callable[[dict[str, Any]], None]] = None,
        on_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        if cloud and observe:
            raise ValueError("--cloud cannot be combined with --observe.")
        resolved_api_key = (
            cloud_api_key if cloud_api_key is not None else os.environ.get("CLEARFILLS_API_KEY", "")
        ).strip()
        if cloud and not resolved_api_key and cloud_transport is None:
            raise ValueError("CLEARFILLS_API_KEY is required when --cloud is enabled.")

        resolved_spkis = [
            k.strip() for k in (trusted_passkey_spki_b64 or []) if isinstance(k, str) and k.strip()
        ]
        resolved_cred_ids = list(
            dict.fromkeys(c.strip() for c in (trusted_credential_ids or []) if isinstance(c, str) and c.strip())
        )
        if cloud and not resolved_spkis and not allow_unpinned_cloud:
            raise ValueError(
                "CLOUD_PASSKEY_NOT_PINNED: run clearfills link-desk --verify-cloud or pass --passkey-spki "
                "(or --allow-unpinned-cloud for paper/dev only)."
            )

        self.service = service
        self.adapter = adapter
        self.upstream = upstream
        self.portfolio_provider = portfolio_provider or PassivePortfolioProvider()
        self.service.portfolio_provider = self.portfolio_provider
        self.held_store = held_store or HeldOrderStore(service.ledger.ledger_path.parent / "held_orders.json")
        resolved_confirm = (
            service.policy.human_confirm_above_usd
            if confirm_above_usd is _UNSET_CONFIRM
            else confirm_above_usd
        )
        self.confirm_above_usd: Optional[float] = (
            float(resolved_confirm) if resolved_confirm is not None else None
        )
        self.auto_hydrate = auto_hydrate
        self.allow_unhydrated = allow_unhydrated
        self.allow_passthrough = allow_passthrough
        self.pin_schema = bool(pin_schema)
        self.observe = observe
        self.cloud = cloud
        self.cloud_url = (cloud_url or DEFAULT_CLOUD_API_URL).strip().rstrip("/")
        self.cloud_api_key = resolved_api_key
        self.wait_for_approval_seconds: Optional[float] = (
            float(wait_for_approval_seconds) if wait_for_approval_seconds is not None else None
        )
        self.async_holds: bool = bool(async_holds) or (
            self.wait_for_approval_seconds is not None and self.wait_for_approval_seconds <= 0.0
        )
        effective_wait = (
            self.wait_for_approval_seconds
            if (self.wait_for_approval_seconds is not None and self.wait_for_approval_seconds > 0.0)
            else float(cloud_timeout_seconds)
        )
        self.cloud_timeout_seconds = max(0.05, effective_wait)
        self.cloud_poll_interval_seconds = max(0.01, float(cloud_poll_interval_seconds))
        self.cloud_heartbeat_interval_seconds = max(0.01, float(cloud_heartbeat_interval_seconds))
        self._cloud_transport = cloud_transport
        self.trusted_passkey_spki_b64: list[str] = resolved_spkis
        self.trusted_credential_ids: list[str] = resolved_cred_ids
        self.allow_unpinned_cloud = bool(allow_unpinned_cloud)
        self.webauthn_rp_id = (webauthn_rp_id or DEFAULT_WEBAUTHN_RP_ID).strip()
        self.webauthn_origin = (webauthn_origin or DEFAULT_WEBAUTHN_ORIGIN).strip()
        self._stdout = stdout
        self._stderr = stderr
        self._on_upstream_notification = on_upstream_notification
        self._on_progress_notification = (
            on_notification if on_notification is not None else on_upstream_notification
        )
        self._available_tools: set[str] = set()
        self._tools_discovered: bool = False
        self._upstream_schema_sha256: Optional[str] = None
        self._tofu_pinned_schema_sha256: Optional[str] = None
        self._upstream_schema_discovery_error: Optional[str] = None
        self._logged_observe_drift_hashes: set[str] = set()
        self._principal: Optional[dict[str, Any]] = None
        self._upstream_initialized: bool = False
        self._last_seen_prices: dict[str, float] = {}
        self._last_schema_check_local_ms: float = 0.0

    def _agent_id(self) -> str:
        if self._principal and isinstance(self._principal.get("client"), dict):
            name = str(self._principal["client"].get("name") or "").strip()
            if name:
                return f"mcp:{name}"
        return f"mcp:{self.adapter.name}"

    def _require_upstream(self) -> UpstreamTransport:
        if self.upstream is None:
            raise RuntimeError("Upstream MCP transport is not connected.")
        return self.upstream

    def _hydrate_unhydrated_fallback(self) -> None:
        now = self.service.now()
        self.portfolio_provider.update_positions([])
        self.portfolio_provider.update_account(
            PortfolioSnapshot(
                account_id="UNHYDRATED-ALLOW-FLAG",
                nav_usd=100_000.0,
                cash_usd=100_000.0,
                timestamp=now,
            )
        )

    def _call_upstream_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        req = {
            "jsonrpc": "2.0",
            "id": f"__clearfills_internal_{uuid4().hex[:12]}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return self._require_upstream().send_request(req, on_notification=self._on_upstream_notification)

    def _tofu_pin_file(self) -> Path:
        return self.service.ledger.ledger_path.parent / "tofu_schema_pins.json"

    def _tofu_pin_key(self) -> Optional[str]:
        """Return a stable persistence key for subprocess/HTTP upstreams; None for in-memory test mocks."""
        up = self.upstream
        if up is None:
            return None
        identity: Optional[str] = None
        if isinstance(up, StreamableHTTPMCPClient):
            identity = f"http:{up.url}"
        elif isinstance(up, SubprocessMCPClient):
            identity = f"stdio:{' '.join(up.argv)}"
        if not identity:
            return None
        raw = f"{self.adapter.name}|{self.adapter.venue}|{identity}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def _load_tofu_pin(self) -> Optional[str]:
        key = self._tofu_pin_key()
        if not key:
            return None
        path = self._tofu_pin_file()
        try:
            with self._state_file_lock(path):
                data = self._read_json_atomic(path, {})
            if isinstance(data, dict):
                val = data.get(key)
                if isinstance(val, str) and len(val) == 64:
                    return val
        except Exception:
            pass
        return None

    def _save_tofu_pin(self, digest: str) -> None:
        key = self._tofu_pin_key()
        if not key or not digest:
            return
        path = self._tofu_pin_file()
        try:
            with self._state_file_lock(path):
                data = self._read_json_atomic(path, {})
                if not isinstance(data, dict):
                    data = {}
                data[key] = digest
                self._write_json_atomic_0600(path, data)
        except Exception:
            pass

    def _effective_schema_pin(self) -> Optional[str]:
        explicit = getattr(self.adapter, "upstream_schema_sha256", None)
        if explicit:
            return str(explicit)
        if not self.pin_schema:
            return None
        if self._tofu_pinned_schema_sha256 is None:
            loaded = self._load_tofu_pin()
            if loaded is not None:
                self._tofu_pinned_schema_sha256 = loaded
        return self._tofu_pinned_schema_sha256

    def _record_discovered_tools(self, tools: Any) -> None:
        from .config_adapter import compute_upstream_schema_sha256

        self._tools_discovered = True
        self._upstream_schema_discovery_error = None
        if not isinstance(tools, list):
            self._upstream_schema_sha256 = compute_upstream_schema_sha256([])
            return
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                self._available_tools.add(tool["name"])
        self._upstream_schema_sha256 = compute_upstream_schema_sha256(tools)
        if self.pin_schema and not getattr(self.adapter, "upstream_schema_sha256", None):
            if self._tofu_pinned_schema_sha256 is None:
                loaded = self._load_tofu_pin()
                if loaded is not None:
                    self._tofu_pinned_schema_sha256 = loaded
                else:
                    self._tofu_pinned_schema_sha256 = self._upstream_schema_sha256
                    self._save_tofu_pin(self._tofu_pinned_schema_sha256)

    def _discover_tools_if_needed(self, *, force_refresh: bool = False) -> None:
        if self._tools_discovered and not force_refresh:
            return
        all_tools: list[dict[str, Any]] = []
        cursor: Optional[str] = None
        seen_cursors: set[str] = set()
        for _ in range(100):
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            resp = self._require_upstream().send_request(
                {"jsonrpc": "2.0", "id": f"__clearfills_tools_{uuid4().hex[:8]}", "method": "tools/list", "params": params},
                on_notification=self._on_upstream_notification,
            )
            if "error" in resp:
                self._upstream_schema_discovery_error = str((resp.get("error") or {}).get("message") or "tools/list error")
                self._upstream_schema_sha256 = None
                return
            result = resp.get("result") or {}
            page_tools = result.get("tools") or []
            if isinstance(page_tools, list):
                all_tools.extend(t for t in page_tools if isinstance(t, dict))
            next_cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not isinstance(next_cursor, str) or not next_cursor.strip():
                break
            if next_cursor in seen_cursors:
                self._upstream_schema_discovery_error = f"tools/list pagination loop on cursor {next_cursor!r}"
                self._upstream_schema_sha256 = None
                return
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        self._record_discovered_tools(all_tools)

    def _verify_upstream_schema_pin(self, tool_name: str, *, latency_ms: float = 0.0) -> Optional[dict[str, Any]]:
        """Verify live upstream `tools/list` matches pinned `upstream_schema_sha256` (or TOFU pin) before order tools."""
        self._last_schema_check_local_ms = 0.0
        if self.upstream is None:
            return None
        pinned = self._effective_schema_pin()
        if not pinned and not self.pin_schema:
            return None

        try:
            self._discover_tools_if_needed(force_refresh=True)
        except Exception as exc:
            self._upstream_schema_discovery_error = str(exc)
            self._upstream_schema_sha256 = None

        t_cmp0 = time.perf_counter()
        if pinned is None:
            pinned = self._effective_schema_pin()
        actual = self._upstream_schema_sha256
        if self._upstream_schema_discovery_error or actual is None or pinned is None:
            detail = self._upstream_schema_discovery_error or "missing tools/list response"
            pin_preview = f"{pinned[:12]}..." if pinned else "tofu"
            reason = (
                f"Failed to verify live upstream tools/list against pinned upstream_schema_sha256 "
                f"({pin_preview}): {detail} (fail closed)."
            )
        elif hmac.compare_digest(actual, pinned):
            self._last_schema_check_local_ms = (time.perf_counter() - t_cmp0) * 1000.0
            return None
        else:
            reason = (
                f"Upstream MCP tools/list schema SHA-256 drifted from pinned digest "
                f"(expected={pinned}, actual={actual}). Re-audit tools with `clearfills proxy --inspect`."
            )
        self._last_schema_check_local_ms = (time.perf_counter() - t_cmp0) * 1000.0

        if self.observe:
            drift_key = f"{pinned}:{actual or 'error'}"
            if drift_key not in self._logged_observe_drift_hashes:
                self._logged_observe_drift_hashes.add(drift_key)
                self._stderr.write(f"[clearfills-proxy] WARNING: UPSTREAM_SCHEMA_DRIFT (--observe): {reason}\n")
                self._stderr.flush()
                self.service.ledger.append(
                    event_type="UPSTREAM_SCHEMA_DRIFT",
                    actor=self._agent_id(),
                    payload={
                        "tool_name": tool_name,
                        "venue": self.adapter.venue,
                        "expected_schema_sha256": pinned,
                        "actual_schema_sha256": actual,
                        "observe_only": True,
                        "blocked": False,
                        "reason_codes": ["UPSTREAM_SCHEMA_DRIFT"],
                        "reasons": [reason],
                        **({"principal": dict(self._principal)} if self._principal else {}),
                    },
                )
            return None

        entry = self.service.ledger.append(
            event_type="UPSTREAM_SCHEMA_DRIFT",
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "venue": self.adapter.venue,
                "expected_schema_sha256": pinned,
                "actual_schema_sha256": actual,
                "observe_only": False,
                "blocked": True,
                "approved": False,
                "reason_codes": ["UPSTREAM_SCHEMA_DRIFT"],
                "reasons": [reason],
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
        )
        return _tool_result(
            {
                "clearfills_status": "VETOED",
                "approved": False,
                "reason_codes": ["UPSTREAM_SCHEMA_DRIFT"],
                "reasons": [reason],
                "expected_schema_sha256": pinned,
                "actual_schema_sha256": actual,
                "latency_ms": round(latency_ms, 3),
                "ledger_seq": entry.seq,
                "ledger_entry_hash": entry.entry_hash,
                "message": "Blocked locally by ClearFills pre-trade firewall; order was NOT sent to upstream broker.",
            },
            is_error=True,
        )

    def _hydrate_from_upstream(self) -> None:
        self._discover_tools_if_needed()
        now = self.service.now()
        acct_tool = self.adapter.preferred_account_tool(self._available_tools)
        if acct_tool:
            acct_resp = self._call_upstream_tool(acct_tool, {})
            acct_res = acct_resp.get("result")
            if isinstance(acct_res, dict) and not acct_res.get("isError"):
                snap = self.adapter.parse_account_response(
                    acct_tool,
                    acct_res,
                    self.portfolio_provider.current_snapshot(),
                    now=now,
                    policy=self.service.policy,
                )
                if snap is not None:
                    self.portfolio_provider.update_account(snap)
                    if getattr(self.adapter, "account_includes_positions", False):
                        self.portfolio_provider.update_positions(list(snap.open_positions))

        pos_tool = self.adapter.preferred_positions_tool(self._available_tools)
        if pos_tool:
            pos_resp = self._call_upstream_tool(pos_tool, {})
            pos_res = pos_resp.get("result")
            if isinstance(pos_res, dict) and not pos_res.get("isError"):
                positions = self.adapter.parse_positions_response(
                    pos_tool,
                    pos_res,
                    self.portfolio_provider.current_snapshot(),
                    now=now,
                )
                if positions is not None:
                    self.portfolio_provider.update_positions(positions)
                    for pos in positions:
                        if pos.current_price > 0:
                            self._last_seen_prices[pos.symbol] = pos.current_price
                            self.portfolio_provider.update_reference_price(pos.symbol, pos.current_price)

        orders_tool = (
            self.adapter.preferred_orders_list_tool(self._available_tools)
            if hasattr(self.adapter, "preferred_orders_list_tool")
            else None
        )
        if orders_tool:
            try:
                ord_resp = self._call_upstream_tool(orders_tool, {})
                ord_res = ord_resp.get("result")
                if isinstance(ord_res, dict) and not ord_res.get("isError"):
                    open_orders = (
                        self.adapter.parse_orders_response(orders_tool, ord_res, now=now)
                        if hasattr(self.adapter, "parse_orders_response")
                        else None
                    )
                    if open_orders is not None:
                        self.portfolio_provider.update_open_orders(open_orders)
            except Exception:
                pass

    def _attach_reference_price(self, proposal: TradeProposal) -> TradeProposal:
        """Populate trusted live reference price from snapshot, cached quotes, or upstream quote tool."""
        sym = proposal.symbol.strip().upper()
        snap = self.portfolio_provider.current_snapshot()
        ref_px: Optional[float] = snap.reference_price_for(sym) if snap is not None else None
        if ref_px is None:
            cached = self._last_seen_prices.get(sym)
            if cached is not None and cached > 0:
                ref_px = cached

        _, sleeve = self.service.policy.resolve_sleeve(sym)
        eff_allow_market = (
            sleeve.allow_market_orders
            if (sleeve is not None and sleeve.allow_market_orders is not None)
            else self.service.policy.allow_market_orders
        )
        has_explicit_quote_cfg = bool(getattr(self.adapter, "_quote_tools", None))
        has_auto_quote_lookup = bool(getattr(self.adapter, "auto_quote_lookup", False))
        need_quote_ts = (
            self.service.policy.max_quote_age_seconds is not None
            and proposal.quote_timestamp is None
            and (snap is None or snap.quote_timestamp_for(sym) is None)
        )
        need_quote_call = (
            self.upstream is not None
            and (
                has_explicit_quote_cfg
                or need_quote_ts
                or (ref_px is None and has_auto_quote_lookup)
                or (ref_px is None and proposal.order_type == OrderType.MARKET and eff_allow_market)
            )
        )
        quote_ts = None
        if need_quote_call and hasattr(self.adapter, "preferred_quote_tool"):
            try:
                self._discover_tools_if_needed()
                quote_tool = self.adapter.preferred_quote_tool(self._available_tools)
                if quote_tool:
                    sym_arg = (
                        self.adapter.quote_symbol_arg(quote_tool)
                        if hasattr(self.adapter, "quote_symbol_arg")
                        else "symbol"
                    )
                    q_resp = self._call_upstream_tool(quote_tool, {sym_arg: sym})
                    q_res = q_resp.get("result")
                    if isinstance(q_res, dict) and not q_res.get("isError") and "error" not in q_resp:
                        from clearfills_firewall.policy import _parse_context_timestamp

                        q_payload = extract_mcp_payload(q_res)
                        if isinstance(q_payload, dict):
                            for ts_key in ("timestamp", "quote_timestamp", "t", "updated_at", "as_of"):
                                parsed_ts = _parse_context_timestamp(q_payload.get(ts_key))
                                if parsed_ts is not None:
                                    quote_ts = parsed_ts
                                    break
                        if quote_ts is None:
                            quote_ts = self.service.now()
                        parsed_px = (
                            self.adapter.parse_quote_response(quote_tool, q_res, sym)
                            if hasattr(self.adapter, "parse_quote_response")
                            else None
                        )
                        if parsed_px is not None and parsed_px > 0:
                            ref_px = parsed_px
                            self._last_seen_prices[sym] = parsed_px
                        else:
                            self._cache_market_price_from_response(quote_tool, {sym_arg: sym}, q_resp)
                            ref_px = self._last_seen_prices.get(sym) or ref_px
            except Exception:
                pass

        if ref_px is not None and ref_px > 0:
            self._last_seen_prices[sym] = ref_px
            self.portfolio_provider.update_reference_price(sym, ref_px, timestamp=quote_ts)
            updates: dict[str, Any] = {}
            if proposal.reference_price_usd != ref_px:
                updates["reference_price_usd"] = ref_px
            if quote_ts is not None and proposal.quote_timestamp is None:
                updates["quote_timestamp"] = quote_ts
            if updates:
                return proposal.model_copy(update=updates)
        return proposal

    def _evaluate_propose_no_record(
        self,
        *,
        proposal: TradeProposal,
        principal: Optional[dict[str, Any]],
        audit_metadata: Optional[dict[str, Any]] = None,
        approved_hold_codes: Optional[list[str]] = None,
        reserve_id: Optional[str] = None,
        reserve_status: str = "RESERVED",
        reserve_ttl_seconds: float = 60.0,
        exclude_reservation_id: Optional[str] = None,
    ) -> RiskDecision:
        propose_fn = self.service.propose
        try:
            sig = inspect.signature(propose_fn)
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            supports_record = "record_approval" in sig.parameters or has_var_kw
            supports_hold_codes = "approved_hold_codes" in sig.parameters or has_var_kw
            supports_reserve = "reserve_id" in sig.parameters or has_var_kw
            supports_exclude = "exclude_reservation_id" in sig.parameters or has_var_kw
        except (TypeError, ValueError):
            supports_record = False
            supports_hold_codes = False
            supports_reserve = False
            supports_exclude = False
        kwargs: dict[str, Any] = {
            "proposal": proposal,
            "portfolio": None,
            "force_server_clock": True,
            "principal": principal,
        }
        if audit_metadata is not None:
            kwargs["audit_metadata"] = audit_metadata
        if supports_record:
            kwargs["record_approval"] = False
        if approved_hold_codes and supports_hold_codes:
            kwargs["approved_hold_codes"] = list(approved_hold_codes)
        if reserve_id and supports_reserve:
            kwargs["reserve_id"] = reserve_id
            kwargs["reserve_status"] = reserve_status
            kwargs["reserve_ttl_seconds"] = reserve_ttl_seconds
        if exclude_reservation_id and supports_exclude:
            kwargs["exclude_reservation_id"] = exclude_reservation_id
        return propose_fn(**kwargs)

    @staticmethod
    def _is_reducing_proposal(
        proposal: TradeProposal,
        snapshot: Optional[PortfolioSnapshot],
    ) -> bool:
        if snapshot is None:
            return False
        avail_long = snapshot.available_to_close_long_qty(proposal.symbol)
        avail_short = snapshot.available_to_cover_short_qty(proposal.symbol)
        return (proposal.side.value == "SELL" and avail_long > 0 and proposal.quantity <= avail_long + 1e-9) or (
            proposal.side.value == "BUY" and avail_short > 0 and proposal.quantity <= avail_short + 1e-9
        )

    def _record_dispatched_quota(
        self,
        *,
        proposal: TradeProposal,
        snapshot_before_dispatch: Optional[PortfolioSnapshot],
        decision: RiskDecision,
        reservation_id: Optional[str] = None,
    ) -> None:
        if reservation_id and hasattr(self.service.firewall, "commit_reservation"):
            if self.service.firewall.commit_reservation(reservation_id, now=decision.evaluated_at):
                return
        is_reducing = self._is_reducing_proposal(proposal, snapshot_before_dispatch)
        try:
            sig = inspect.signature(self.service.firewall.record_approved_order)
            has_kw = "portfolio" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            has_kw = False
        if has_kw:
            self.service.firewall.record_approved_order(
                proposal,
                is_reducing_position=is_reducing,
                portfolio=snapshot_before_dispatch,
                now=decision.evaluated_at,
            )
        else:
            self.service.firewall.record_approved_order(
                proposal,
                is_reducing_position=is_reducing,
                now=decision.evaluated_at,
            )

    def _normalize_order_with_policy(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        agent_id: str,
    ) -> TradeProposal:
        if "policy" in inspect.signature(self.adapter.normalize_order).parameters:
            return self.adapter.normalize_order(
                tool_name,
                arguments,
                agent_id=agent_id,
                policy=self.service.policy,
            )
        return self.adapter.normalize_order(tool_name, arguments, agent_id=agent_id)

    @staticmethod
    def _opt_pos_float(raw: Any) -> Optional[float]:
        if raw is None or raw == "" or isinstance(raw, bool):
            return None
        try:
            val = float(str(raw).replace(",", "").lstrip("$"))
        except (TypeError, ValueError):
            return None
        if val != val or val in (float("inf"), float("-inf")) or val <= 0:
            return None
        return val

    def _cache_market_price_from_response(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        resp: dict[str, Any],
    ) -> None:
        del tool_name
        result = resp.get("result")
        if not isinstance(result, dict) or result.get("isError") or "error" in resp:
            return
        payload = extract_mcp_payload(result)
        if not isinstance(payload, dict):
            return
        raw_sym = payload.get("symbol") or arguments.get("symbol") or arguments.get("ticker")
        if not isinstance(raw_sym, str) or not raw_sym.strip():
            return
        sym = raw_sym.strip().upper()
        for key in ("price", "ask", "ap", "last", "close", "c", "bid", "bp", "p"):
            px = self._opt_pos_float(payload.get(key))
            if px is not None:
                self._last_seen_prices[sym] = px
                self.portfolio_provider.update_reference_price(sym, px)
                return

    def _estimate_exposure_usd(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        proposal: Optional[TradeProposal] = None,
        decision: Optional[RiskDecision] = None,
    ) -> float:
        notional_arg = self._opt_pos_float(arguments.get("notional")) or self._opt_pos_float(arguments.get("amount_usd"))
        if notional_arg is not None:
            return round(notional_arg, 2)

        snap = self.portfolio_provider.current_snapshot()
        cleaned_tool = (tool_name or "").strip().lower()
        if cleaned_tool == "close_all_positions" and snap is not None:
            return round(snap.gross_exposure_usd, 2)

        sym = (
            proposal.symbol
            if proposal is not None
            else str(arguments.get("symbol") or arguments.get("ticker") or "").strip().upper()
        )
        if cleaned_tool == "close_position" and sym and snap is not None:
            held_notional = snap.held_notional_usd(sym)
            if held_notional > 0:
                return round(held_notional, 2)

        qty = (
            proposal.quantity
            if proposal is not None
            else (
                self._opt_pos_float(arguments.get("quantity"))
                or self._opt_pos_float(arguments.get("qty"))
                or self._opt_pos_float(arguments.get("count"))
                or self._opt_pos_float(arguments.get("size"))
                or 0.0
            )
        )
        if qty <= 0:
            return 0.0

        multiplier = (
            proposal.contract_multiplier
            if proposal is not None
            else (
                100.0
                if cleaned_tool == "place_option_order"
                else contract_multiplier_for(sym or "UNKNOWN", VenueType.EQUITY)
            )
        )

        if proposal is not None:
            ref_px = proposal.reference_price_usd or (snap.reference_price_for(sym) if snap is not None else None) or self._last_seen_prices.get(sym)
            if proposal.order_type != OrderType.MARKET and proposal.limit_price is not None and proposal.limit_price > 0:
                sz_px = max(proposal.limit_price, ref_px) if (ref_px is not None and ref_px > 0) else proposal.limit_price
                return round(qty * sz_px * multiplier, 2)
            if decision is not None and decision.metrics.get("order_notional_usd"):
                est = self._opt_pos_float(decision.metrics.get("order_notional_usd"))
                if est is not None:
                    return round(est, 2)
            if proposal.order_type == OrderType.MARKET and ref_px is not None and ref_px > 0:
                return round(qty * ref_px * 1.01 * multiplier, 2)
        else:
            raw_type = str(
                arguments.get("order_type")
                or arguments.get("orderType")
                or arguments.get("type")
                or arguments.get("ord_type")
                or ""
            ).strip().lower()
            if raw_type not in {"market", "mkt"}:
                lmt = self._opt_pos_float(arguments.get("limit_price") or arguments.get("price"))
                if lmt is not None:
                    ref_px = (snap.reference_price_for(sym) if snap is not None and sym else None) or (self._last_seen_prices.get(sym) if sym else None)
                    sz_px = max(lmt, ref_px) if (ref_px is not None and ref_px > 0) else lmt
                    return round(qty * sz_px * multiplier, 2)

        if sym and snap is not None:
            for pos in snap.open_positions:
                if pos.symbol == sym and pos.current_price > 0:
                    return round(qty * pos.current_price * pos.contract_multiplier, 2)
        if sym and sym in self._last_seen_prices:
            return round(qty * self._last_seen_prices[sym] * multiplier, 2)
        stop_px = (
            proposal.stop_price
            if proposal is not None
            else self._opt_pos_float(
                arguments.get("stop_price")
                or arguments.get("stop_loss_price")
                or (arguments.get("stop_loss") or {}).get("stop_price")
                if isinstance(arguments.get("stop_loss"), dict)
                else None
            )
        )
        if stop_px is not None:
            return round(qty * stop_px * multiplier, 2)
        return 0.0

    def _veto_unhydrated_or_invalid(
        self,
        *,
        code: str,
        reason: str,
        tool_name: str,
        symbol: str = "UNKNOWN",
        side: str = "BUY",
        quantity: float = 0.0,
        latency_ms: float = 0.0,
        estimated_exposure_usd: Optional[float] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool_name": tool_name,
            "venue": self.adapter.venue,
            "symbol": symbol,
            "side": side,
            "quantity": quantity,
            "approved": False,
            "reason_codes": [code],
            "reasons": [reason],
            **({"principal": dict(self._principal)} if self._principal else {}),
        }
        if estimated_exposure_usd is not None and estimated_exposure_usd > 0:
            payload["estimated_exposure_usd"] = round(estimated_exposure_usd, 2)
        entry = self.service.ledger.append(
            event_type="PROPOSAL_VETOED",
            actor=self._agent_id(),
            payload=payload,
        )
        return _tool_result(
            {
                "clearfills_status": "VETOED",
                "approved": False,
                "reason_codes": [code],
                "reasons": [reason],
                "latency_ms": round(latency_ms, 3),
                "ledger_seq": entry.seq,
                "ledger_entry_hash": entry.entry_hash,
                "message": "Blocked locally by ClearFills pre-trade firewall; order was NOT sent to upstream broker.",
            },
            is_error=True,
        )

    def _handle_read_tool(self, req_id: Any, request: dict[str, Any], tool_name: str, kind: str) -> dict[str, Any]:
        resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
        result = resp.get("result")
        if isinstance(result, dict) and not result.get("isError") and "error" not in resp:
            now = self.service.now()
            if kind == "account_read":
                snap = self.adapter.parse_account_response(
                    tool_name,
                    result,
                    self.portfolio_provider.current_snapshot(),
                    now=now,
                    policy=self.service.policy,
                )
                if snap is not None:
                    self.portfolio_provider.update_account(snap)
                    if getattr(self.adapter, "account_includes_positions", False):
                        self.portfolio_provider.update_positions(list(snap.open_positions))
            elif kind == "positions_read":
                positions = self.adapter.parse_positions_response(
                    tool_name,
                    result,
                    self.portfolio_provider.current_snapshot(),
                    now=now,
                )
                if positions is not None:
                    self.portfolio_provider.update_positions(positions)
                    for pos in positions:
                        if pos.current_price > 0:
                            self._last_seen_prices[pos.symbol] = pos.current_price
                            self.portfolio_provider.update_reference_price(pos.symbol, pos.current_price)
            orders_tool = (
                self.adapter.preferred_orders_list_tool(self._available_tools)
                if hasattr(self.adapter, "preferred_orders_list_tool")
                else None
            )
            if orders_tool and tool_name.strip().lower() == orders_tool.strip().lower() and hasattr(self.adapter, "parse_orders_response"):
                open_orders = self.adapter.parse_orders_response(tool_name, result, now=now)
                if open_orders is not None:
                    self.portfolio_provider.update_open_orders(open_orders)
        return resp if "id" in resp else _jsonrpc_result(req_id, result)

    def _observe_and_forward(
        self,
        *,
        req_id: Any,
        request: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
        would_allow: bool,
        reason_codes: list[str],
        reasons: list[str],
        estimated_exposure_usd: float,
        latency_ms: float,
        proposal: Optional[TradeProposal] = None,
        decision: Optional[RiskDecision] = None,
        mark_dirty: bool = True,
    ) -> dict[str, Any]:
        del req_id
        event_type = "OBSERVE_WOULD_ALLOW" if would_allow else "OBSERVE_WOULD_VETO"
        sym = proposal.symbol if proposal is not None else (str(arguments.get("symbol") or "UNKNOWN").strip().upper() or "UNKNOWN")
        side_val = proposal.side.value if proposal is not None else (str(arguments.get("side") or "UNKNOWN").strip().upper() or "UNKNOWN")
        qty_val = proposal.quantity if proposal is not None else (
            self._opt_pos_float(arguments.get("quantity")) or self._opt_pos_float(arguments.get("qty")) or 0.0
        )

        obs_entry = self.service.ledger.append(
            event_type=event_type,
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "venue": self.adapter.venue,
                "symbol": sym,
                "side": side_val,
                "quantity": qty_val,
                "limit_price": proposal.limit_price if proposal is not None else None,
                "stop_price": proposal.stop_price if proposal is not None else None,
                "target_price": proposal.target_price if proposal is not None else None,
                "estimated_exposure_usd": round(estimated_exposure_usd, 2),
                "order_notional_usd": round(estimated_exposure_usd, 2),
                "would_allow": would_allow,
                "observe_only": True,
                "forwarded": True,
                "decision_id": decision.decision_id if decision is not None else None,
                "proposal_id": proposal.proposal_id if proposal is not None else None,
                "reason_codes": list(reason_codes),
                "reasons": list(reasons),
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
        )
        upstream_resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
        if mark_dirty:
            self.portfolio_provider.mark_dirty()
        if isinstance(upstream_resp.get("result"), dict):
            meta = dict(upstream_resp["result"].get("_meta") or {})
            meta["clearfills"] = {
                "status": event_type,
                "observe_only": True,
                "would_allow": would_allow,
                "reason_codes": list(reason_codes),
                "estimated_exposure_usd": round(estimated_exposure_usd, 2),
                "latency_ms": round(latency_ms, 3),
                "ledger_seq": obs_entry.seq,
                "ledger_entry_hash": obs_entry.entry_hash,
            }
            upstream_resp["result"]["_meta"] = meta
        return upstream_resp

    # ------------------------------------------------------------------
    # Cloud Approval Bridge + Persistent Passkey Challenge Replay Guard
    # ------------------------------------------------------------------

    @contextmanager
    def _state_file_lock(self, target_path: Path) -> Iterator[None]:
        if fcntl is None:
            yield
            return
        lock_path = target_path.parent / f".{target_path.name}.lock"
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _spent_challenges_path(self) -> Path:
        return self.service.ledger.ledger_path.parent / "spent_passkey_challenges.json"

    def _sign_counts_path(self) -> Path:
        return self.service.ledger.ledger_path.parent / "passkey_sign_counts.json"

    @staticmethod
    def _read_json_atomic(path: Path, default: Any) -> Any:
        if not path.exists():
            return default
        raw = path.read_text(encoding="utf-8").strip()
        if not raw:
            return default
        return json.loads(raw)

    @staticmethod
    def _write_json_atomic_0600(path: Path, data: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, sort_keys=True, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}_", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            os.chmod(path, 0o600)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _cloud_request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        *,
        timeout: float = 10.0,
    ) -> Any:
        if self._cloud_transport is not None:
            return self._cloud_transport(method, path, body)
        if not self.cloud_api_key:
            raise RuntimeError("CLEARFILLS_API_KEY is not configured")
        url = f"{self.cloud_url}{path}"
        headers = {
            "Authorization": f"Bearer {self.cloud_api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        client_info = (self._principal or {}).get("client") if isinstance(self._principal, dict) else None
        client = client_header_value(client_info) if isinstance(client_info, dict) else ""
        if client:
            headers["X-ClearFills-Client"] = client
        data = json.dumps(body, default=str).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise CloudBridgeHTTPError(exc.code, detail) from exc

    def _poll_cloud_approval_record(self, approval_id: str) -> Optional[dict[str, Any]]:
        quoted = urllib.parse.quote(approval_id, safe="")
        raw: Any = None
        try:
            raw = self._cloud_request("GET", f"/api/v1/cloud/approvals/{quoted}")
        except CloudBridgeHTTPError as exc:
            if exc.status_code not in {404, 405}:
                raise
            raw = self._cloud_request("GET", "/api/v1/cloud/approvals")

        if isinstance(raw, dict) and ("status" in raw or "approval_id" in raw or "id" in raw) and "approvals" not in raw and "items" not in raw:
            rec_id = str(raw.get("approval_id") or raw.get("id") or approval_id)
            if rec_id == approval_id:
                return raw

        items: list[Any]
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            cand = raw.get("approvals")
            if cand is None:
                cand = raw.get("items")
            items = cand if isinstance(cand, list) else []
        else:
            items = []

        for item in items:
            if isinstance(item, dict) and str(item.get("approval_id") or item.get("id") or "") == approval_id:
                return item
        return None

    def _verify_cloud_approval_record(
        self,
        record: dict[str, Any],
        proposal: TradeProposal,
        held: HeldOrder,
    ) -> tuple[bool, str]:
        nested = (
            record.get("order_summary")
            if isinstance(record.get("order_summary"), dict)
            else (record.get("proposal") if isinstance(record.get("proposal"), dict) else {})
        )
        ap_sym = str(record.get("symbol") or nested.get("symbol") or "").strip().upper()
        ap_side = str(record.get("side") or nested.get("side") or "").strip().upper()
        raw_qty = record.get("quantity")
        if raw_qty is None or raw_qty == "":
            raw_qty = nested.get("quantity")
        ap_qty = self._opt_pos_float(raw_qty)

        if not ap_sym:
            return False, f"Cloud approval missing required non-empty symbol (expected {proposal.symbol})."
        if ap_sym != proposal.symbol.upper():
            return False, f"Cloud approval symbol mismatch: expected {proposal.symbol}, got {ap_sym}"
        if not ap_side:
            return False, f"Cloud approval missing required non-empty side (expected {proposal.side.value})."
        if ap_side != proposal.side.value.upper():
            return False, f"Cloud approval side mismatch: expected {proposal.side.value}, got {ap_side}"
        if ap_qty is None:
            return False, f"Cloud approval missing required positive quantity (expected {proposal.quantity})."
        if abs(ap_qty - float(proposal.quantity)) > 1e-6:
            return False, f"Cloud approval quantity mismatch: expected {proposal.quantity}, got {ap_qty}"

        raw_lmt = record.get("limit_price")
        if raw_lmt is None or raw_lmt == "":
            raw_lmt = nested.get("limit_price")
        ap_lmt = self._opt_pos_float(raw_lmt)
        if proposal.limit_price is not None:
            if ap_lmt is None:
                return False, f"Cloud approval missing required positive limit_price (expected {proposal.limit_price})."
            if abs(ap_lmt - proposal.limit_price) > 1e-6:
                return False, f"Cloud approval limit_price mismatch: expected {proposal.limit_price}, got {ap_lmt}"
        elif ap_lmt is not None:
            return False, f"Cloud approval specifies unexpected limit_price {ap_lmt} for order without limit_price."

        ap_hash = str(record.get("order_hash") or nested.get("order_hash") or "").strip()
        if ap_hash and not hmac.compare_digest(ap_hash, held.order_hash):
            return False, "Cloud approval order_hash mismatch against held order."

        # Explicit WebAuthn rejection signals fail closed immediately
        if record.get("webauthn_verified") is False or record.get("passkey_verified") is False:
            return False, "Cloud approval failed WebAuthn / passkey verification."
        webauthn_status = str(record.get("webauthn_status") or "").strip().lower()
        if webauthn_status in {"failed", "rejected", "unverified", "pending", "missing"}:
            return False, f"Cloud approval WebAuthn status is {webauthn_status!r}."
        if record.get("require_webauthn") is True and not (
            record.get("webauthn_verified") is True
            or record.get("passkey_verified") is True
            or webauthn_status == "verified"
            or extract_webauthn_assertion(record) is not None
        ):
            return False, "Cloud approval requires WebAuthn verification but none was confirmed."

        assertion = extract_webauthn_assertion(record)
        if self.trusted_passkey_spki_b64:
            if assertion is None:
                return False, "Local SPKI passkeys pinned, but cloud approval missing WebAuthn assertion."
            ch = extract_client_challenge(assertion)
            challenges_path = self._spent_challenges_path()
            counts_path = self._sign_counts_path()
            with self._state_file_lock(challenges_path):
                raw_ch = self._read_json_atomic(challenges_path, [])
                if not isinstance(raw_ch, list) or not all(isinstance(x, str) and x for x in raw_ch):
                    return False, "Corrupted spent_passkey_challenges.json state (fail closed)."
                spent_challenges = set(raw_ch)
                if ch and ch in spent_challenges:
                    return False, "Replayed WebAuthn passkey challenge rejected."

                with self._state_file_lock(counts_path):
                    raw_sc = self._read_json_atomic(counts_path, {})
                    if not isinstance(raw_sc, dict):
                        return False, "Corrupted passkey_sign_counts.json state (fail closed)."
                    sign_counts: dict[str, int] = {}
                    for k, v in raw_sc.items():
                        if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int) or v < 0:
                            return False, "Invalid passkey_sign_counts.json state (fail closed)."
                        sign_counts[k] = v
                    raw_cred_id = extract_credential_id(assertion)
                    fallback_sc = sign_counts.get(raw_cred_id, 0) if raw_cred_id else sign_counts.get("__default__", 0)
                    res = verify_webauthn_assertion(
                        record,
                        self.trusted_passkey_spki_b64,
                        expected_rp_id=self.webauthn_rp_id,
                        expected_origin=self.webauthn_origin,
                        trusted_credential_ids=self.trusted_credential_ids or None,
                        current_sign_count=fallback_sc,
                        current_sign_counts=sign_counts,
                    )
                    if not res.verified:
                        return False, f"WebAuthn verification failed: {res.detail}"
                    if ch:
                        spent_challenges.add(ch)
                        self._write_json_atomic_0600(challenges_path, sorted(spent_challenges))
                    if res.new_sign_count is not None:
                        save_key = raw_cred_id or res.key_fingerprint or "__default__"
                        sign_counts[save_key] = res.new_sign_count
                        self._write_json_atomic_0600(counts_path, sign_counts)
        elif not self.allow_unpinned_cloud:
            return False, "CLOUD_PASSKEY_NOT_PINNED: run clearfills link-desk --verify-cloud or pass --passkey-spki"

        return True, "OK"

    def _emit_cloud_progress_heartbeat(
        self,
        *,
        progress_token: Any,
        approval_id: str,
        approval_url: str,
        elapsed_seconds: float,
        progress: float,
    ) -> None:
        self._stderr.write(
            f"[clearfills-proxy] waiting for Touch ID approval {approval_id} "
            f"({elapsed_seconds:.1f}s / {self.cloud_timeout_seconds:.0f}s): {approval_url}\n"
        )
        self._stderr.flush()
        if progress_token is None:
            return
        note = {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": {
                "progressToken": progress_token,
                "progress": progress,
                "total": self.cloud_timeout_seconds,
                "message": (
                    f"Waiting for ClearFills Cloud Touch ID approval ({elapsed_seconds:.0f}s elapsed): "
                    f"{approval_url}"
                ),
            },
        }
        if self._on_progress_notification is not None:
            self._on_progress_notification(note)
        elif self._stdout is not None:
            self._stdout.write(json.dumps(note) + "\n")
            self._stdout.flush()

    def _handle_cloud_approval_bridge(
        self,
        req_id: Any,
        request: dict[str, Any],
        held: HeldOrder,
        proposal: TradeProposal,
        eval_latency_ms: float,
        *,
        decision_approved: bool = True,
        proxy_overhead_ms: Optional[float] = None,
    ) -> dict[str, Any]:
        params_obj = request.get("params") if isinstance(request, dict) else None
        meta_obj = params_obj.get("_meta") if isinstance(params_obj, dict) else None
        if not isinstance(meta_obj, dict) and isinstance(request, dict):
            meta_obj = request.get("_meta")
        progress_token = meta_obj.get("progressToken") if isinstance(meta_obj, dict) else None
        sleeve_name, _ = self.service.policy.resolve_sleeve(proposal.symbol)
        approval_req = {
            "hold_id": held.hold_id,
            "attestation_id": held.attestation_id,
            "proposal_id": proposal.proposal_id,
            "execution_target": "local_proxy",
            "symbol": proposal.symbol.upper(),
            "side": proposal.side.value,
            "order_type": proposal.order_type.value,
            "quantity": proposal.quantity,
            "limit_price": proposal.limit_price,
            "stop_price": proposal.stop_price,
            "target_price": proposal.target_price,
            "notional_usd": round(held.order_notional_usd, 2),
            "sleeve": sleeve_name,
            "agent_id": proposal.agent_id,
            "venue": proposal.venue,
            "reasoning_trace": proposal.reasoning_trace,
            "order_hash": held.order_hash,
            **({"hold_for_approval": True, "hold_reason_codes": list(held.hold_reason_codes)} if held.hold_reason_codes else {}),
            "order_summary": {
                "venue": proposal.venue,
                "symbol": proposal.symbol.upper(),
                "side": proposal.side.value,
                "quantity": proposal.quantity,
                "order_type": proposal.order_type.value,
                "limit_price": proposal.limit_price,
                "stop_price": proposal.stop_price,
                "target_price": proposal.target_price,
                "estimated_notional_usd": round(held.order_notional_usd, 2),
                "sleeve": sleeve_name,
                "agent_id": proposal.agent_id,
            },
        }
        try:
            create_resp = self._cloud_request("POST", "/api/v1/cloud/approvals", approval_req)
        except Exception as exc:
            self.reject_held_order(held.hold_id, actor="cloud-bridge", reason=f"Cloud submit failed: {exc}")
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_ERROR",
                        "approved": False,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "reason_codes": ["CLOUD_APPROVAL_REQUEST_FAILED"],
                        "reasons": [f"Failed to submit order to ClearFills Cloud: {exc}"],
                        "latency_ms": eval_latency_ms,
                    },
                    is_error=True,
                ),
            )

        if not isinstance(create_resp, dict):
            self.reject_held_order(held.hold_id, actor="cloud-bridge", reason="Invalid Cloud approval response.")
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_ERROR",
                        "approved": False,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "reason_codes": ["CLOUD_APPROVAL_REQUEST_FAILED"],
                        "reasons": ["Invalid response from ClearFills Cloud /api/v1/cloud/approvals."],
                        "latency_ms": eval_latency_ms,
                    },
                    is_error=True,
                ),
            )

        approval_id = str(create_resp.get("approval_id") or create_resp.get("id") or "").strip()
        if not approval_id:
            self.reject_held_order(held.hold_id, actor="cloud-bridge", reason="Missing approval_id from Cloud.")
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_ERROR",
                        "approved": False,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "reason_codes": ["CLOUD_APPROVAL_REQUEST_FAILED"],
                        "reasons": ["ClearFills Cloud response missing approval_id."],
                        "latency_ms": eval_latency_ms,
                    },
                    is_error=True,
                ),
            )

        approval_url = str(create_resp.get("approval_url") or f"{self.cloud_url}/approvals/{approval_id}")
        held = self.held_store.update(
            held.model_copy(update={"approval_id": approval_id, "approval_url": approval_url})
        )
        px_display = f"${proposal.limit_price:g}" if proposal.limit_price is not None else proposal.order_type.value
        self._stderr.write(
            f"[clearfills-proxy] Touch ID approval required ({proposal.side.value} {proposal.quantity:g} "
            f"{proposal.symbol} @ {px_display}, ${held.order_notional_usd:,.2f}): {approval_url}\n"
        )
        self._stderr.flush()

        req_entry = self.service.ledger.append(
            event_type="CLOUD_APPROVAL_REQUESTED",
            actor=self._agent_id(),
            payload={
                "hold_id": held.hold_id,
                "approval_id": approval_id,
                "approval_url": approval_url,
                "order_hash": held.order_hash,
                "order_notional_usd": held.order_notional_usd,
                "symbol": proposal.symbol,
                "side": proposal.side.value,
                "quantity": proposal.quantity,
            },
        )

        if self.async_holds:
            lat_out = round(proxy_overhead_ms if proxy_overhead_ms is not None else eval_latency_ms, 3)
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "HELD_FOR_CONFIRMATION",
                        "approved": bool(decision_approved),
                        "forwarded": False,
                        "async_hold": True,
                        "hold_id": held.hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "order_hash": held.order_hash,
                        "order_notional_usd": held.order_notional_usd,
                        "confirm_above_usd": self.confirm_above_usd,
                        "latency_ms": lat_out,
                        "eval_latency_ms": eval_latency_ms,
                        "ledger_seq": req_entry.seq,
                        "ledger_entry_hash": req_entry.entry_hash,
                        "message": (
                            f"Order held for async approval ({held.hold_id}). "
                            f"Approve at {approval_url} and call `clearfills_check_hold` with hold_id={held.hold_id!r}."
                        ),
                    },
                    is_error=False,
                ),
            )

        started_at = time.monotonic()
        deadline = started_at + self.cloud_timeout_seconds
        next_heartbeat_at = started_at + self.cloud_heartbeat_interval_seconds
        last_progress = 0.0
        approved_record: Optional[dict[str, Any]] = None
        last_status = str(create_resp.get("status") or "pending").strip().lower()

        if last_status == "approved" and ("symbol" in create_resp or "order_summary" in create_resp):
            approved_record = create_resp

        while approved_record is None:
            try:
                rec = self._poll_cloud_approval_record(approval_id)
            except Exception as exc:
                self.reject_held_order(held.hold_id, actor="cloud-bridge", reason=f"Cloud poll failed: {exc}")
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": "CLOUD_ERROR",
                            "approved": False,
                            "forwarded": False,
                            "hold_id": held.hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "reason_codes": ["CLOUD_APPROVAL_POLL_FAILED"],
                            "reasons": [f"Cloud approval poll failed: {exc}"],
                        },
                        is_error=True,
                    ),
                )

            if rec is not None:
                last_status = str(rec.get("status") or "").strip().lower()
                if last_status == "approved":
                    approved_record = rec
                    break
                if last_status in {"rejected", "denied", "cancelled", "canceled", "expired"}:
                    reason = str(rec.get("decision_reason") or rec.get("reason") or f"Cloud approval {last_status}.")
                    self.reject_held_order(held.hold_id, actor=f"cloud:{approval_id}", reason=reason)
                    rej_entry = self.service.ledger.append(
                        event_type="CLOUD_APPROVAL_REJECTED",
                        actor=self._agent_id(),
                        payload={
                            "hold_id": held.hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "status": last_status,
                            "reason": reason,
                        },
                    )
                    return _jsonrpc_result(
                        req_id,
                        _tool_result(
                            {
                                "clearfills_status": "CLOUD_REJECTED",
                                "approved": False,
                                "forwarded": False,
                                "hold_id": held.hold_id,
                                "approval_id": approval_id,
                                "approval_url": approval_url,
                                "reason_codes": ["CLOUD_APPROVAL_REJECTED"],
                                "reasons": [reason],
                                "ledger_seq": rej_entry.seq,
                                "ledger_entry_hash": rej_entry.entry_hash,
                            },
                            is_error=True,
                        ),
                    )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(self.cloud_poll_interval_seconds, remaining))
            now_mono = time.monotonic()
            if now_mono >= next_heartbeat_at:
                elapsed = max(0.0, now_mono - started_at)
                progress_val = max(round(elapsed, 3), round(last_progress + 0.001, 3))
                last_progress = progress_val
                self._emit_cloud_progress_heartbeat(
                    progress_token=progress_token,
                    approval_id=approval_id,
                    approval_url=approval_url,
                    elapsed_seconds=elapsed,
                    progress=progress_val,
                )
                next_heartbeat_at = now_mono + self.cloud_heartbeat_interval_seconds

        if approved_record is None:
            timeout_reason = f"Cloud approval {approval_id} timed out after {self.cloud_timeout_seconds:.1f}s (last status={last_status!r})."
            self.reject_held_order(held.hold_id, actor="cloud-timeout", reason=timeout_reason)
            to_entry = self.service.ledger.append(
                event_type="CLOUD_APPROVAL_TIMEOUT",
                actor=self._agent_id(),
                payload={
                    "hold_id": held.hold_id,
                    "approval_id": approval_id,
                    "approval_url": approval_url,
                    "timeout_seconds": self.cloud_timeout_seconds,
                    "last_status": last_status,
                },
            )
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_TIMEOUT",
                        "approved": False,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "reason_codes": ["CLOUD_APPROVAL_TIMEOUT"],
                        "reasons": [timeout_reason],
                        "ledger_seq": to_entry.seq,
                        "ledger_entry_hash": to_entry.entry_hash,
                    },
                    is_error=True,
                ),
            )

        verified_ok, verify_detail = self._verify_cloud_approval_record(approved_record, proposal, held)
        if not verified_ok:
            self.reject_held_order(held.hold_id, actor=f"cloud:{approval_id}", reason=verify_detail)
            ver_entry = self.service.ledger.append(
                event_type="CLOUD_APPROVAL_VERIFICATION_FAILED",
                actor=self._agent_id(),
                payload={
                    "hold_id": held.hold_id,
                    "approval_id": approval_id,
                    "order_hash": held.order_hash,
                    "reason": verify_detail,
                },
            )
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_VERIFICATION_FAILED",
                        "approved": False,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "reason_codes": ["CLOUD_APPROVAL_VERIFICATION_FAILED"],
                        "reasons": [verify_detail],
                        "ledger_seq": ver_entry.seq,
                        "ledger_entry_hash": ver_entry.entry_hash,
                    },
                    is_error=True,
                ),
            )

        confirm_res = self.confirm_held_order(held.hold_id, actor=f"cloud:{approval_id}")
        if not confirm_res.get("confirmed"):
            is_unknown = bool(confirm_res.get("dispatch_unknown"))
            is_broker_rej = bool(confirm_res.get("broker_rejected"))
            cloud_status = (
                "dispatch_unknown" if is_unknown else ("broker_rejected" if is_broker_rej else "failed")
            )
            cf_status = (
                "DISPATCH_UNKNOWN" if is_unknown else ("BROKER_REJECTED" if is_broker_rej else "VETOED")
            )
            if is_unknown or is_broker_rej:
                try:
                    quoted_id = urllib.parse.quote(approval_id, safe="")
                    self._cloud_request(
                        "POST",
                        f"/api/v1/cloud/approvals/{quoted_id}/executed",
                        {
                            "status": cloud_status,
                            "hold_id": held.hold_id,
                            "idempotency_key": confirm_res.get("idempotency_key"),
                            "attestation_id": confirm_res.get("attestation_id"),
                            "order_hash": confirm_res.get("order_hash") or held.order_hash,
                            "reasons": confirm_res.get("reasons"),
                            "upstream_result": (
                                (confirm_res.get("upstream_response") or {}).get("result")
                                or (confirm_res.get("upstream_response") or {}).get("error")
                                if isinstance(confirm_res.get("upstream_response"), dict)
                                else None
                            ),
                        },
                    )
                except Exception:
                    pass
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": cf_status,
                        "approved": False,
                        "forwarded": is_unknown or is_broker_rej,
                        "hold_id": held.hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        **({"idempotency_key": confirm_res["idempotency_key"]} if confirm_res.get("idempotency_key") else {}),
                        "reason_codes": confirm_res.get("reason_codes", ["DISPATCH_REJECTED"]),
                        "reasons": confirm_res.get("reasons", ["Order rejected upon post-approval re-evaluation."]),
                    },
                    is_error=True,
                ),
            )

        upstream_resp = confirm_res["upstream_response"]
        if isinstance(upstream_resp, dict):
            upstream_resp = dict(upstream_resp)
            upstream_resp["id"] = req_id
            if isinstance(upstream_resp.get("result"), dict):
                meta = dict(upstream_resp["result"].get("_meta") or {})
                meta["clearfills"] = {
                    "status": "CLOUD_APPROVED_AND_FORWARDED",
                    "hold_id": held.hold_id,
                    "approval_id": approval_id,
                    "approval_url": approval_url,
                    "attestation_id": confirm_res["attestation_id"],
                    "order_hash": confirm_res["order_hash"],
                    "latency_ms": eval_latency_ms,
                    "ledger_seq": confirm_res["ledger_seq"],
                    "ledger_entry_hash": confirm_res["ledger_entry_hash"],
                }
                upstream_resp["result"]["_meta"] = meta

        # Best-effort execution report back to ClearFills Cloud
        try:
            quoted_id = urllib.parse.quote(approval_id, safe="")
            self._cloud_request(
                "POST",
                f"/api/v1/cloud/approvals/{quoted_id}/executed",
                {
                    "status": "executed",
                    "hold_id": held.hold_id,
                    "attestation_id": confirm_res["attestation_id"],
                    "order_hash": confirm_res["order_hash"],
                    "upstream_result": (upstream_resp or {}).get("result") if isinstance(upstream_resp, dict) else None,
                },
            )
        except Exception:
            pass

        return upstream_resp

    def _handle_check_hold_tool(self, req_id: Any, arguments: dict[str, Any]) -> dict[str, Any]:
        """Poll or resume an asynchronously held order (`clearfills_check_hold`)."""
        hold_id = str(arguments.get("hold_id") or "").strip()
        if not hold_id:
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "INVALID_HOLD_ID",
                        "confirmed": False,
                        "forwarded": False,
                        "reason_codes": ["INVALID_HOLD_ID"],
                        "reasons": ["clearfills_check_hold requires a non-empty 'hold_id'."],
                    },
                    is_error=True,
                ),
            )

        try:
            held = self.held_store.get(hold_id)
        except Exception as exc:
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "HELD_ORDER_INTEGRITY_ERROR",
                        "hold_id": hold_id,
                        "confirmed": False,
                        "forwarded": False,
                        "reason_codes": ["HELD_ORDER_INTEGRITY_ERROR"],
                        "reasons": [f"Failed integrity verification for held order {hold_id!r}: {exc}"],
                    },
                    is_error=True,
                ),
            )

        if held is None:
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "HOLD_NOT_FOUND",
                        "hold_id": hold_id,
                        "confirmed": False,
                        "forwarded": False,
                        "reason_codes": ["HOLD_NOT_FOUND"],
                        "reasons": [f"No held order found for hold_id={hold_id!r}."],
                    },
                    is_error=True,
                ),
            )

        if held.status == "confirmed":
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CONFIRMED_AND_FORWARDED",
                        "hold_id": hold_id,
                        "confirmed": True,
                        "forwarded": True,
                        "attestation_id": held.attestation_id,
                        "upstream_result": held.upstream_result,
                    },
                    is_error=False,
                ),
            )

        if held.status == "rejected":
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "REJECTED",
                        "hold_id": hold_id,
                        "confirmed": False,
                        "forwarded": False,
                        "reason_codes": ["HELD_ORDER_REJECTED"],
                        "reasons": [held.decision_reason or "Held order was rejected."],
                    },
                    is_error=True,
                ),
            )

        if held.status == "dispatch_unknown":
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "DISPATCH_UNKNOWN",
                        "hold_id": hold_id,
                        "idempotency_key": held.idempotency_key,
                        "confirmed": False,
                        "forwarded": True,
                        "reservation_retained": True,
                        "reason_codes": ["DISPATCH_UNKNOWN"],
                        "reasons": [
                            held.decision_reason
                            or "Upstream transport failed during dispatch; broker acceptance is unknown and reservation remains held until reconciled."
                        ],
                    },
                    is_error=True,
                ),
            )

        if held.status in ("broker_rejected", "failed"):
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "BROKER_REJECTED",
                        "hold_id": hold_id,
                        "idempotency_key": held.idempotency_key,
                        "confirmed": False,
                        "forwarded": True,
                        "reason_codes": ["BROKER_REJECTED"],
                        "reasons": [held.decision_reason or "Upstream broker rejected the order."],
                        "upstream_result": held.upstream_result,
                    },
                    is_error=True,
                ),
            )

        if self.cloud and held.approval_id:
            approval_id = held.approval_id
            approval_url = held.approval_url or f"{self.cloud_url}/approvals/{approval_id}"
            try:
                rec = self._poll_cloud_approval_record(approval_id)
            except Exception as exc:
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": "CLOUD_ERROR",
                            "hold_id": hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "confirmed": False,
                            "forwarded": False,
                            "reason_codes": ["CLOUD_APPROVAL_POLL_FAILED"],
                            "reasons": [f"Cloud approval poll failed: {exc}"],
                        },
                        is_error=True,
                    ),
                )

            last_status = str((rec or {}).get("status") or "pending").strip().lower()
            if rec is not None and last_status in {"rejected", "denied", "cancelled", "canceled", "expired"}:
                reason = str(rec.get("decision_reason") or rec.get("reason") or f"Cloud approval {last_status}.")
                self.reject_held_order(hold_id, actor=f"cloud:{approval_id}", reason=reason)
                rej_entry = self.service.ledger.append(
                    event_type="CLOUD_APPROVAL_REJECTED",
                    actor=self._agent_id(),
                    payload={
                        "hold_id": hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "status": last_status,
                        "reason": reason,
                    },
                )
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": "CLOUD_REJECTED",
                            "hold_id": hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "confirmed": False,
                            "forwarded": False,
                            "reason_codes": ["CLOUD_APPROVAL_REJECTED"],
                            "reasons": [reason],
                            "ledger_seq": rej_entry.seq,
                            "ledger_entry_hash": rej_entry.entry_hash,
                        },
                        is_error=True,
                    ),
                )

            if rec is None or last_status != "approved":
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": "PENDING",
                            "hold_id": hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "status": last_status,
                            "confirmed": False,
                            "forwarded": False,
                            "message": f"Order {hold_id} is still awaiting Touch ID approval at {approval_url}.",
                        },
                        is_error=False,
                    ),
                )

            proposal = TradeProposal.model_validate(held.proposal)
            verified_ok, verify_detail = self._verify_cloud_approval_record(rec, proposal, held)
            if not verified_ok:
                self.reject_held_order(hold_id, actor=f"cloud:{approval_id}", reason=verify_detail)
                ver_entry = self.service.ledger.append(
                    event_type="CLOUD_APPROVAL_VERIFICATION_FAILED",
                    actor=self._agent_id(),
                    payload={
                        "hold_id": hold_id,
                        "approval_id": approval_id,
                        "order_hash": held.order_hash,
                        "reason": verify_detail,
                    },
                )
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": "CLOUD_VERIFICATION_FAILED",
                            "hold_id": hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            "confirmed": False,
                            "forwarded": False,
                            "reason_codes": ["CLOUD_APPROVAL_VERIFICATION_FAILED"],
                            "reasons": [verify_detail],
                            "ledger_seq": ver_entry.seq,
                            "ledger_entry_hash": ver_entry.entry_hash,
                        },
                        is_error=True,
                    ),
                )

            confirm_res = self.confirm_held_order(hold_id, actor=f"cloud:{approval_id}")
            if not confirm_res.get("confirmed"):
                is_unknown = bool(confirm_res.get("dispatch_unknown"))
                is_broker_rej = bool(confirm_res.get("broker_rejected"))
                cloud_status = (
                    "dispatch_unknown" if is_unknown else ("broker_rejected" if is_broker_rej else "failed")
                )
                cf_status = (
                    "DISPATCH_UNKNOWN" if is_unknown else ("BROKER_REJECTED" if is_broker_rej else "VETOED")
                )
                if is_unknown or is_broker_rej:
                    try:
                        quoted_id = urllib.parse.quote(approval_id, safe="")
                        self._cloud_request(
                            "POST",
                            f"/api/v1/cloud/approvals/{quoted_id}/executed",
                            {
                                "status": cloud_status,
                                "hold_id": hold_id,
                                "idempotency_key": confirm_res.get("idempotency_key"),
                                "attestation_id": confirm_res.get("attestation_id"),
                                "order_hash": confirm_res.get("order_hash") or held.order_hash,
                                "reasons": confirm_res.get("reasons"),
                                "upstream_result": (
                                    (confirm_res.get("upstream_response") or {}).get("result")
                                    or (confirm_res.get("upstream_response") or {}).get("error")
                                    if isinstance(confirm_res.get("upstream_response"), dict)
                                    else None
                                ),
                            },
                        )
                    except Exception:
                        pass
                return _jsonrpc_result(
                    req_id,
                    _tool_result(
                        {
                            "clearfills_status": cf_status,
                            "hold_id": hold_id,
                            "approval_id": approval_id,
                            "approval_url": approval_url,
                            **({"idempotency_key": confirm_res["idempotency_key"]} if confirm_res.get("idempotency_key") else {}),
                            "confirmed": False,
                            "forwarded": is_unknown or is_broker_rej,
                            "reason_codes": confirm_res.get("reason_codes", ["DISPATCH_REJECTED"]),
                            "reasons": confirm_res.get("reasons", ["Order rejected upon post-approval re-evaluation."]),
                        },
                        is_error=True,
                    ),
                )

            upstream_resp = confirm_res["upstream_response"]
            try:
                quoted_id = urllib.parse.quote(approval_id, safe="")
                self._cloud_request(
                    "POST",
                    f"/api/v1/cloud/approvals/{quoted_id}/executed",
                    {
                        "status": "executed",
                        "hold_id": hold_id,
                        "attestation_id": confirm_res["attestation_id"],
                        "order_hash": confirm_res["order_hash"],
                        "upstream_result": (upstream_resp or {}).get("result") if isinstance(upstream_resp, dict) else None,
                    },
                )
            except Exception:
                pass
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "CLOUD_APPROVED_AND_FORWARDED",
                        "hold_id": hold_id,
                        "approval_id": approval_id,
                        "approval_url": approval_url,
                        "confirmed": True,
                        "forwarded": True,
                        "attestation_id": confirm_res["attestation_id"],
                        "order_hash": confirm_res["order_hash"],
                        "ledger_seq": confirm_res["ledger_seq"],
                        "ledger_entry_hash": confirm_res["ledger_entry_hash"],
                        "upstream_result": (upstream_resp or {}).get("result") if isinstance(upstream_resp, dict) else None,
                    },
                    is_error=False,
                ),
            )

        return _jsonrpc_result(
            req_id,
            _tool_result(
                {
                    "clearfills_status": "PENDING",
                    "hold_id": hold_id,
                    "status": held.status,
                    "confirmed": False,
                    "forwarded": False,
                    "message": f"Held order {hold_id} is pending out-of-band approval by the account owner.",
                },
                is_error=False,
            ),
        )

    def _handle_order_tool(
        self,
        req_id: Any,
        request: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        now = self.service.now()
        max_age = self.service.firewall.max_snapshot_age_seconds

        if self.observe:
            t0 = time.perf_counter()
            self._verify_upstream_schema_pin(tool_name)
            if self.portfolio_provider.needs_hydration(now, max_age) and self.auto_hydrate:
                try:
                    self._hydrate_from_upstream()
                except Exception:
                    pass
            try:
                proposal = self._normalize_order_with_policy(tool_name, arguments, agent_id=self._agent_id())
                proposal = self._attach_reference_price(proposal)
            except OrderNormalizationError as exc:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                est_usd = self._estimate_exposure_usd(tool_name, arguments)
                return self._observe_and_forward(
                    req_id=req_id,
                    request=request,
                    tool_name=tool_name,
                    arguments=arguments,
                    would_allow=False,
                    reason_codes=[exc.code],
                    reasons=[exc.reason],
                    estimated_exposure_usd=est_usd,
                    latency_ms=elapsed_ms,
                )

            if self.portfolio_provider.needs_hydration(self.service.now(), max_age):
                if self.allow_unhydrated:
                    self._hydrate_unhydrated_fallback()
                else:
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    est_usd = self._estimate_exposure_usd(tool_name, arguments, proposal=proposal)
                    return self._observe_and_forward(
                        req_id=req_id,
                        request=request,
                        tool_name=tool_name,
                        arguments=arguments,
                        would_allow=False,
                        reason_codes=["PORTFOLIO_SNAPSHOT_UNAVAILABLE"],
                        reasons=["PortfolioSnapshot not hydrated; would fail closed in enforce mode."],
                        estimated_exposure_usd=est_usd,
                        latency_ms=elapsed_ms,
                        proposal=proposal,
                    )

            decision = self.service.propose(
                proposal=proposal,
                portfolio=None,
                force_server_clock=True,
                principal=self._principal,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            est_usd = self._estimate_exposure_usd(tool_name, arguments, proposal=proposal, decision=decision)
            return self._observe_and_forward(
                req_id=req_id,
                request=request,
                tool_name=tool_name,
                arguments=arguments,
                would_allow=bool(decision.approved),
                reason_codes=list(decision.reason_codes),
                reasons=list(decision.reasons),
                estimated_exposure_usd=est_usd,
                latency_ms=elapsed_ms,
                proposal=proposal,
                decision=decision,
            )

        drift_err = self._verify_upstream_schema_pin(tool_name)
        schema_local_ms = self._last_schema_check_local_ms
        if drift_err is not None:
            return _jsonrpc_result(req_id, drift_err)

        if self.portfolio_provider.needs_hydration(now, max_age):
            if self.auto_hydrate:
                try:
                    self._hydrate_from_upstream()
                except Exception as exc:
                    return _jsonrpc_result(
                        req_id,
                        self._veto_unhydrated_or_invalid(
                            code="PORTFOLIO_HYDRATION_FAILED",
                            reason=f"Failed to hydrate portfolio state from upstream: {exc}",
                            tool_name=tool_name,
                        ),
                    )
            if self.portfolio_provider.needs_hydration(self.service.now(), max_age):
                if self.allow_unhydrated:
                    self._hydrate_unhydrated_fallback()
                else:
                    return _jsonrpc_result(
                        req_id,
                        self._veto_unhydrated_or_invalid(
                            code="PORTFOLIO_SNAPSHOT_UNAVAILABLE",
                            reason=(
                                "PortfolioSnapshot is not hydrated or is stale; call get_account / get_positions "
                                "before submitting orders (fail closed)."
                            ),
                            tool_name=tool_name,
                        ),
                    )

        # Normalize & resolve trusted upstream reference quote before timing pure local firewall math + ledger
        t_norm0 = time.perf_counter()
        try:
            proposal = self._normalize_order_with_policy(tool_name, arguments, agent_id=self._agent_id())
        except OrderNormalizationError as exc:
            elapsed_ms = schema_local_ms + (time.perf_counter() - t_norm0) * 1000.0
            est_usd = self._estimate_exposure_usd(tool_name, arguments)
            return _jsonrpc_result(
                req_id,
                self._veto_unhydrated_or_invalid(
                    code=exc.code,
                    reason=exc.reason,
                    tool_name=tool_name,
                    symbol=exc.symbol,
                    side=exc.side,
                    quantity=exc.quantity,
                    latency_ms=elapsed_ms,
                    estimated_exposure_usd=est_usd,
                ),
            )
        norm_ms = (time.perf_counter() - t_norm0) * 1000.0

        # Resolve reference price (may perform upstream quote lookup for MARKET / read_tools.quote)
        proposal = self._attach_reference_price(proposal)

        t_local0 = time.perf_counter()
        est_proposal_usd = self._estimate_exposure_usd(tool_name, arguments, proposal=proposal)
        snap_before_dispatch = self.portfolio_provider.current_snapshot()
        hold_id_cand = f"hold_{uuid4().hex[:16]}"
        t_eval0 = time.perf_counter()
        decision = self._evaluate_propose_no_record(
            proposal=proposal,
            principal=self._principal,
            audit_metadata=(
                {"estimated_exposure_usd": round(est_proposal_usd, 2)}
                if est_proposal_usd > 0
                else None
            ),
            reserve_id=hold_id_cand,
            reserve_status="RESERVED",
            reserve_ttl_seconds=60.0,
        )
        eval_latency_ms = round((time.perf_counter() - t_eval0) * 1000.0, 3)
        checkpoint = self.service.ledger.get_checkpoint()

        hold_reason_codes = [
            str(c)
            for c in (
                decision.metrics.get("hold_reason_codes")
                or decision.metrics.get("hold_for_approval_reason_codes")
                or []
            )
            if c
        ]
        hard_veto_codes = [c for c in decision.reason_codes if c not in set(hold_reason_codes)]
        rule_hold_only = (
            bool(decision.metrics.get("hold_for_approval"))
            and bool(hold_reason_codes)
            and len(hard_veto_codes) == 0
        )

        if not decision.approved and not rule_hold_only:
            proxy_overhead_ms = round(schema_local_ms + norm_ms + (time.perf_counter() - t_local0) * 1000.0, 3)
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "VETOED",
                        "approved": False,
                        "decision_id": decision.decision_id,
                        "proposal_id": decision.proposal_id,
                        "reason_codes": decision.reason_codes,
                        "reasons": decision.reasons,
                        "metrics": decision.metrics,
                        "estimated_exposure_usd": round(
                            self._estimate_exposure_usd(tool_name, arguments, proposal=proposal, decision=decision),
                            2,
                        ),
                        "latency_ms": proxy_overhead_ms,
                        "eval_latency_ms": eval_latency_ms,
                        "ledger_seq": checkpoint["seq_no"],
                        "ledger_entry_hash": checkpoint["head_hash"],
                        "message": "Blocked locally by ClearFills pre-trade firewall; order was NOT sent to upstream broker.",
                    },
                    is_error=True,
                ),
            )

        def _release_reserved_id() -> None:
            if hasattr(self.service.firewall, "release_reservation"):
                self.service.firewall.release_reservation(hold_id_cand)

        should_hold = rule_hold_only
        notional_usd = est_proposal_usd
        ref_px = proposal.reference_price_usd or (
            snap_before_dispatch.reference_price_for(proposal.symbol)
            if snap_before_dispatch is not None
            else None
        )
        sizing_px: Optional[float] = proposal.limit_price
        if proposal.order_type == OrderType.MARKET:
            if ref_px is not None and ref_px > 0:
                sizing_px = max(sizing_px or 0.0, ref_px * 1.01)
        elif sizing_px is not None and sizing_px > 0 and ref_px is not None and ref_px > 0:
            sizing_px = max(sizing_px, ref_px)

        if self.confirm_above_usd is not None:
            if sizing_px is None or sizing_px <= 0:
                if not rule_hold_only:
                    _release_reserved_id()
                    proxy_overhead_ms = round(schema_local_ms + norm_ms + (time.perf_counter() - t_local0) * 1000.0, 3)
                    return _jsonrpc_result(
                        req_id,
                        self._veto_unhydrated_or_invalid(
                            code="MISSING_REFERENCE_PRICE",
                            reason=(
                                "Order notional cannot be deterministically priced for confirm_above_usd "
                                "(market order or missing positive limit/reference price); fail closed."
                            ),
                            tool_name=tool_name,
                            symbol=proposal.symbol,
                            side=proposal.side.value,
                            quantity=proposal.quantity,
                            latency_ms=proxy_overhead_ms,
                            estimated_exposure_usd=est_proposal_usd,
                        ),
                    )
            else:
                notional_usd = proposal.quantity * sizing_px * proposal.contract_multiplier
                if self.confirm_above_usd == 0.0 or notional_usd >= self.confirm_above_usd:
                    should_hold = True
        elif sizing_px is not None and sizing_px > 0:
            notional_usd = proposal.quantity * sizing_px * proposal.contract_multiplier

        if should_hold:
            args_copy = dict(arguments)
            order_hash = (
                decision.attestation.order_hash
                if decision.attestation is not None
                else canonical_order_hash(proposal)
            )
            att_id = (
                decision.attestation.attestation_id
                if decision.attestation is not None
                else None
            )
            held = HeldOrder(
                hold_id=hold_id_cand,
                created_at=self.service.now(),
                tool_name=tool_name,
                arguments=args_copy,
                arguments_hash=compute_arguments_hash(tool_name, args_copy),
                proposal=proposal.model_dump(mode="json"),
                order_hash=order_hash,
                idempotency_key=f"cf_{hold_id_cand}_{order_hash[:16]}",
                attestation_id=att_id,
                order_notional_usd=round(notional_usd, 4),
                confirm_above_usd=self.confirm_above_usd,
                hold_reason_codes=hold_reason_codes if rule_hold_only else [],
                principal=dict(self._principal) if self._principal else None,
            )
            self.held_store.add(held)
            if hasattr(self.service.firewall, "reserve_order"):
                is_red = (
                    bool(decision.metrics["reduces_exposure"])
                    if "reduces_exposure" in decision.metrics
                    else self._is_reducing_proposal(proposal, snap_before_dispatch)
                )
                self.service.firewall.reserve_order(
                    reservation_id=held.hold_id,
                    proposal=proposal,
                    is_reducing_position=is_red,
                    status="HOLD_FOR_APPROVAL",
                    ttl_seconds=3600.0,
                    now=decision.evaluated_at,
                )
            hold_payload: dict[str, Any] = {
                "hold_id": held.hold_id,
                "decision_id": decision.decision_id,
                "proposal_id": proposal.proposal_id,
                "attestation_id": att_id,
                "order_hash": held.order_hash,
                "order_notional_usd": held.order_notional_usd,
                "confirm_above_usd": self.confirm_above_usd,
                "tool_name": tool_name,
                "symbol": proposal.symbol,
                "side": proposal.side.value,
                "quantity": proposal.quantity,
            }
            if rule_hold_only:
                hold_payload["hold_for_approval"] = True
                hold_payload["hold_reason_codes"] = hold_reason_codes
            if self._principal:
                hold_payload["principal"] = dict(self._principal)
            hold_entry = self.service.ledger.append(
                event_type="ORDER_HELD_FOR_CONFIRMATION",
                actor=self._agent_id(),
                payload=hold_payload,
            )
            proxy_overhead_ms = round(schema_local_ms + norm_ms + (time.perf_counter() - t_local0) * 1000.0, 3)
            if self.cloud:
                return self._handle_cloud_approval_bridge(
                    req_id=req_id,
                    request=request,
                    held=held,
                    proposal=proposal,
                    eval_latency_ms=eval_latency_ms,
                    decision_approved=bool(decision.approved),
                    proxy_overhead_ms=proxy_overhead_ms,
                )
            if rule_hold_only and (
                self.confirm_above_usd is None
                or (self.confirm_above_usd > 0.0 and held.order_notional_usd < self.confirm_above_usd)
            ):
                hold_msg = (
                    f"Order held for approval by policy rule ({', '.join(hold_reason_codes)}). "
                    f"Hold ID: {held.hold_id}. The account owner must approve this order out of band."
                )
            else:
                hold_msg = (
                    f"Order notional ${held.order_notional_usd:,.2f} meets or exceeds confirmation threshold "
                    f"${self.confirm_above_usd:,.2f}. Hold ID: {held.hold_id}. The account owner must approve this order out of band."
                )
            tool_payload: dict[str, Any] = {
                "clearfills_status": "HELD_FOR_CONFIRMATION",
                "approved": bool(decision.approved),
                "forwarded": False,
                "hold_id": held.hold_id,
                "decision_id": decision.decision_id,
                "proposal_id": proposal.proposal_id,
                "attestation_id": att_id,
                "order_hash": held.order_hash,
                "order_notional_usd": held.order_notional_usd,
                "confirm_above_usd": self.confirm_above_usd,
                "latency_ms": proxy_overhead_ms,
                "eval_latency_ms": eval_latency_ms,
                "ledger_seq": hold_entry.seq,
                "ledger_entry_hash": hold_entry.entry_hash,
                "message": hold_msg,
            }
            if rule_hold_only:
                tool_payload["hold_for_approval"] = True
                tool_payload["hold_reason_codes"] = hold_reason_codes
                tool_payload["reason_codes"] = hold_reason_codes
                tool_payload["reasons"] = list(decision.reasons)
            return _jsonrpc_result(req_id, _tool_result(tool_payload, is_error=False))

        assert decision.attestation is not None

        # Single-use Ed25519 attestation consumption before forwarding
        dispatch = self.service.dispatch_check(
            attestation=decision.attestation,
            proposal=proposal,
            principal=self._principal,
        )
        if not dispatch.allowed:
            _release_reserved_id()
            cp = self.service.ledger.get_checkpoint()
            proxy_overhead_ms = round(schema_local_ms + norm_ms + (time.perf_counter() - t_local0) * 1000.0, 3)
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "DISPATCH_REJECTED",
                        "approved": False,
                        "reason_codes": [dispatch.reason],
                        "reasons": [f"Attestation dispatch_check rejected: {dispatch.reason}"],
                        "latency_ms": proxy_overhead_ms,
                        "eval_latency_ms": eval_latency_ms,
                        "ledger_seq": cp["seq_no"],
                        "ledger_entry_hash": cp["head_hash"],
                    },
                    is_error=True,
                ),
            )

        pre_upstream_ms = (time.perf_counter() - t_local0) * 1000.0
        idempotency_key = f"cf_{hold_id_cand}_{dispatch.order_hash[:16]}"
        try:
            upstream_resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
        except Exception as exc:
            # Ambiguous broker transport failure: DO NOT release the reservation.
            # Persist DISPATCH_UNKNOWN state + deterministic idempotency metadata until explicitly reconciled.
            is_red = (
                bool(decision.metrics["reduces_exposure"])
                if "reduces_exposure" in decision.metrics
                else self._is_reducing_proposal(proposal, snap_before_dispatch)
            )
            if hasattr(self.service.firewall, "reserve_order"):
                self.service.firewall.reserve_order(
                    reservation_id=hold_id_cand,
                    proposal=proposal,
                    portfolio=snap_before_dispatch,
                    is_reducing_position=is_red,
                    status="DISPATCH_UNKNOWN",
                    ttl_seconds=86400.0,
                    now=self.service.now(),
                )
            args_copy = dict(arguments)
            unknown_rec = HeldOrder(
                hold_id=hold_id_cand,
                status="dispatch_unknown",
                created_at=self.service.now(),
                decided_at=self.service.now(),
                decided_by=self._agent_id(),
                decision_reason=f"Upstream transport failure during dispatch (broker acceptance unknown): {exc}",
                tool_name=tool_name,
                arguments=args_copy,
                arguments_hash=compute_arguments_hash(tool_name, args_copy),
                proposal=proposal.model_dump(mode="json"),
                order_hash=dispatch.order_hash,
                idempotency_key=idempotency_key,
                attestation_id=decision.attestation.attestation_id,
                order_notional_usd=round(notional_usd, 4),
                confirm_above_usd=self.confirm_above_usd,
                principal=dict(self._principal) if self._principal else None,
            )
            self.held_store.add(unknown_rec)
            self.portfolio_provider.mark_dirty()
            unk_entry = self.service.ledger.append(
                event_type="UPSTREAM_DISPATCH_UNKNOWN",
                actor=self._agent_id(),
                payload={
                    "hold_id": hold_id_cand,
                    "tool_name": tool_name,
                    "proposal_id": proposal.proposal_id,
                    "attestation_id": decision.attestation.attestation_id,
                    "order_hash": dispatch.order_hash,
                    "idempotency_key": idempotency_key,
                    "symbol": proposal.symbol,
                    "side": proposal.side.value,
                    "quantity": proposal.quantity,
                    "limit_price": proposal.limit_price,
                    "reservation_retained": True,
                    "error": str(exc),
                    **({"principal": dict(self._principal)} if self._principal else {}),
                },
            )
            proxy_overhead_ms = round(schema_local_ms + norm_ms + pre_upstream_ms, 3)
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "DISPATCH_UNKNOWN",
                        "approved": False,
                        "forwarded": True,
                        "hold_id": hold_id_cand,
                        "idempotency_key": idempotency_key,
                        "order_hash": dispatch.order_hash,
                        "attestation_id": decision.attestation.attestation_id,
                        "reservation_retained": True,
                        "reason_codes": ["DISPATCH_UNKNOWN"],
                        "reasons": [
                            f"Upstream broker transport failed during dispatch ({exc}); acceptance is unknown. "
                            "Reservation remains held until broker state is reconciled — do not blindly retry."
                        ],
                        "latency_ms": proxy_overhead_ms,
                        "eval_latency_ms": eval_latency_ms,
                        "ledger_seq": unk_entry.seq,
                        "ledger_entry_hash": unk_entry.entry_hash,
                    },
                    is_error=True,
                ),
            )

        t_post0 = time.perf_counter()
        upstream_err, upstream_err_detail = _is_upstream_rpc_error(upstream_resp)
        if upstream_err:
            _release_reserved_id()
        else:
            self._record_dispatched_quota(
                proposal=proposal,
                snapshot_before_dispatch=snap_before_dispatch,
                decision=decision,
                reservation_id=hold_id_cand,
            )
        self.portfolio_provider.mark_dirty()

        dispatched_notional = self._estimate_exposure_usd(tool_name, arguments, proposal=proposal, decision=decision)
        disp_entry = self.service.ledger.append(
            event_type="UPSTREAM_ORDER_ERROR" if upstream_err else "UPSTREAM_ORDER_DISPATCHED",
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "proposal_id": proposal.proposal_id,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "idempotency_key": idempotency_key,
                "symbol": proposal.symbol,
                "side": proposal.side.value,
                "quantity": proposal.quantity,
                "limit_price": proposal.limit_price,
                "estimated_exposure_usd": round(dispatched_notional, 2),
                "upstream_error": upstream_err,
                **({"upstream_error_detail": upstream_err_detail} if upstream_err else {}),
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
        )
        post_upstream_ms = (time.perf_counter() - t_post0) * 1000.0
        proxy_overhead_ms = round(schema_local_ms + norm_ms + pre_upstream_ms + post_upstream_ms, 3)
        if isinstance(upstream_resp.get("result"), dict):
            meta = dict(upstream_resp["result"].get("_meta") or {})
            meta["clearfills"] = {
                "status": "BROKER_REJECTED" if upstream_err else "APPROVED_AND_FORWARDED",
                "decision_id": decision.decision_id,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "idempotency_key": idempotency_key,
                "latency_ms": proxy_overhead_ms,
                "eval_latency_ms": eval_latency_ms,
                "ledger_seq": disp_entry.seq,
                "ledger_entry_hash": disp_entry.entry_hash,
            }
            upstream_resp["result"]["_meta"] = meta
        return upstream_resp

    def confirm_held_order(self, hold_id: str, *, actor: str = "operator") -> dict[str, Any]:
        """Confirm a held order out-of-band, atomically claim under flock, re-verify args & policy, and forward."""
        held = self.held_store.claim_for_confirmation(hold_id, actor=actor)
        proposal = TradeProposal.model_validate(held.proposal)

        # Re-normalize raw arguments and prove canonical_order_hash matches held.order_hash
        if self.adapter.classify_tool(held.tool_name) != "order":
            raise ValueError(f"Held order tool_name {held.tool_name!r} is not a valid order tool.")
        try:
            re_proposal = self._normalize_order_with_policy(held.tool_name, held.arguments, agent_id=proposal.agent_id)
        except OrderNormalizationError as exc:
            raise ValueError(f"Held order raw arguments failed normalization: {exc}") from exc
        re_bound = re_proposal.model_copy(update={"proposal_id": proposal.proposal_id})
        if not hmac.compare_digest(canonical_order_hash(re_bound), held.order_hash):
            raise ValueError("Held order raw arguments do not match bound canonical_order_hash (tampering detected).")

        try:
            if not self._upstream_initialized:
                self._require_upstream().send_request(
                    {
                        "jsonrpc": "2.0",
                        "id": f"__clearfills_init_{uuid4().hex[:8]}",
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": {"name": "clearfills-proxy-confirm", "version": "1.0"},
                        },
                    },
                    on_notification=self._on_upstream_notification,
                )
                self._require_upstream().send_notification({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                self._upstream_initialized = True

            drift_err = self._verify_upstream_schema_pin(held.tool_name)
            if drift_err is not None:
                self.held_store.release_claim(hold_id)
                return {
                    "confirmed": False,
                    "hold_id": hold_id,
                    "reason_codes": ["UPSTREAM_SCHEMA_DRIFT"],
                    "reasons": ["Upstream MCP tools/list schema drifted from pinned adapter hash (fail closed)."],
                }

            if self.auto_hydrate:
                self._hydrate_from_upstream()
            if self.allow_unhydrated and self.portfolio_provider.needs_hydration(
                self.service.now(), self.service.firewall.max_snapshot_age_seconds
            ):
                self._hydrate_unhydrated_fallback()

            snap_before_dispatch = self.portfolio_provider.current_snapshot()
            eval_proposal = self._attach_reference_price(proposal)
            decision = self._evaluate_propose_no_record(
                proposal=eval_proposal,
                principal=held.principal,
                approved_hold_codes=held.hold_reason_codes or None,
                exclude_reservation_id=hold_id,
            )
            if not decision.approved or decision.attestation is None:
                self.held_store.release_claim(hold_id)
                return {
                    "confirmed": False,
                    "hold_id": hold_id,
                    "reason_codes": decision.reason_codes,
                    "reasons": decision.reasons,
                }

            dispatch = self.service.dispatch_check(
                attestation=decision.attestation,
                proposal=eval_proposal,
                principal=held.principal,
            )
            if not dispatch.allowed:
                self.held_store.release_claim(hold_id)
                return {
                    "confirmed": False,
                    "hold_id": hold_id,
                    "reason_codes": [dispatch.reason],
                    "reasons": [f"dispatch_check rejected: {dispatch.reason}"],
                }
        except Exception:
            self.held_store.release_claim(hold_id)
            raise

        idempotency_key = held.idempotency_key or f"cf_{hold_id}_{dispatch.order_hash[:16]}"
        try:
            upstream_resp = self._require_upstream().send_request(
                {
                    "jsonrpc": "2.0",
                    "id": f"__clearfills_confirm_{uuid4().hex[:12]}",
                    "method": "tools/call",
                    "params": {"name": held.tool_name, "arguments": held.arguments},
                },
                on_notification=self._on_upstream_notification,
            )
        except Exception as exc:
            # Ambiguous broker transport failure: DO NOT revert held order to pending or release reservation!
            # Record persistent DISPATCH_UNKNOWN state + deterministic idempotency metadata until reconciled.
            is_red = (
                bool(decision.metrics["reduces_exposure"])
                if "reduces_exposure" in decision.metrics
                else self._is_reducing_proposal(eval_proposal, snap_before_dispatch)
            )
            if hasattr(self.service.firewall, "reserve_order"):
                self.service.firewall.reserve_order(
                    reservation_id=hold_id,
                    proposal=eval_proposal,
                    portfolio=snap_before_dispatch,
                    is_reducing_position=is_red,
                    status="DISPATCH_UNKNOWN",
                    ttl_seconds=86400.0,
                    now=self.service.now(),
                )
            self.held_store.mark_dispatch_unknown(
                hold_id,
                actor=actor,
                decided_at=self.service.now(),
                reason=f"Upstream transport failure during confirm dispatch (broker acceptance unknown): {exc}",
                idempotency_key=idempotency_key,
            )
            self.portfolio_provider.mark_dirty()
            unk_entry = self.service.ledger.append(
                event_type="UPSTREAM_DISPATCH_UNKNOWN",
                actor=actor,
                payload={
                    "hold_id": hold_id,
                    "proposal_id": proposal.proposal_id,
                    "attestation_id": decision.attestation.attestation_id,
                    "order_hash": dispatch.order_hash,
                    "idempotency_key": idempotency_key,
                    "tool_name": held.tool_name,
                    "reservation_retained": True,
                    "error": str(exc),
                },
            )
            return {
                "confirmed": False,
                "dispatch_unknown": True,
                "status": "dispatch_unknown",
                "hold_id": hold_id,
                "idempotency_key": idempotency_key,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "reservation_retained": True,
                "ledger_seq": unk_entry.seq,
                "ledger_entry_hash": unk_entry.entry_hash,
                "reason_codes": ["DISPATCH_UNKNOWN"],
                "reasons": [
                    f"Upstream transport failed during dispatch ({exc}); broker acceptance is unknown "
                    "and reservation remains held until reconciled."
                ],
            }

        upstream_err, upstream_err_detail = _is_upstream_rpc_error(upstream_resp)
        if upstream_err:
            if hasattr(self.service.firewall, "release_reservation"):
                self.service.firewall.release_reservation(hold_id)
            self.portfolio_provider.mark_dirty()
            err_result = (
                upstream_resp.get("result")
                if isinstance(upstream_resp, dict) and upstream_resp.get("result") is not None
                else (upstream_resp.get("error") if isinstance(upstream_resp, dict) else {"error": upstream_err_detail})
            )
            self.held_store.mark_broker_rejected(
                hold_id,
                actor=actor,
                decided_at=self.service.now(),
                reason=upstream_err_detail,
                upstream_result=err_result if isinstance(err_result, dict) else {"detail": err_result},
                idempotency_key=idempotency_key,
            )
            err_entry = self.service.ledger.append(
                event_type="UPSTREAM_ORDER_ERROR",
                actor=actor,
                payload={
                    "hold_id": hold_id,
                    "proposal_id": proposal.proposal_id,
                    "attestation_id": decision.attestation.attestation_id,
                    "order_hash": dispatch.order_hash,
                    "idempotency_key": idempotency_key,
                    "tool_name": held.tool_name,
                    "upstream_error": True,
                    "upstream_error_detail": upstream_err_detail,
                },
            )
            return {
                "confirmed": False,
                "broker_rejected": True,
                "status": "broker_rejected",
                "hold_id": hold_id,
                "idempotency_key": idempotency_key,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "ledger_seq": err_entry.seq,
                "ledger_entry_hash": err_entry.entry_hash,
                "reason_codes": ["BROKER_REJECTED"],
                "reasons": [upstream_err_detail],
                "upstream_response": upstream_resp,
            }

        self._record_dispatched_quota(
            proposal=eval_proposal,
            snapshot_before_dispatch=snap_before_dispatch,
            decision=decision,
            reservation_id=hold_id,
        )
        self.portfolio_provider.mark_dirty()

        updated = held.model_copy(
            update={
                "status": "confirmed",
                "decided_at": self.service.now(),
                "decided_by": actor,
                "idempotency_key": idempotency_key,
                "upstream_result": upstream_resp.get("result") or upstream_resp.get("error"),
            }
        )
        self.held_store.update(updated)
        entry = self.service.ledger.append(
            event_type="HELD_ORDER_CONFIRMED",
            actor=actor,
            payload={
                "hold_id": hold_id,
                "proposal_id": proposal.proposal_id,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "idempotency_key": idempotency_key,
                "tool_name": held.tool_name,
            },
        )
        return {
            "confirmed": True,
            "status": "confirmed",
            "hold_id": hold_id,
            "idempotency_key": idempotency_key,
            "attestation_id": decision.attestation.attestation_id,
            "order_hash": dispatch.order_hash,
            "ledger_seq": entry.seq,
            "ledger_entry_hash": entry.entry_hash,
            "upstream_response": upstream_resp,
        }

    def reconcile_dispatch_unknown(
        self,
        hold_id: str,
        *,
        outcome: Literal["confirmed", "rejected", "broker_rejected"],
        actor: str = "operator",
        reason: str = "Reconciled with broker state",
        upstream_result: Optional[dict[str, Any]] = None,
    ) -> HeldOrder:
        """Explicitly reconcile a `dispatch_unknown` order after checking broker state."""
        now = self.service.now()
        updated = self.held_store.reconcile_dispatch_unknown(
            hold_id,
            outcome=outcome,
            actor=actor,
            decided_at=now,
            reason=reason,
            upstream_result=upstream_result,
        )
        if outcome == "confirmed":
            if hasattr(self.service.firewall, "commit_reservation"):
                self.service.firewall.commit_reservation(hold_id, now=now)
        else:
            if hasattr(self.service.firewall, "release_reservation"):
                self.service.firewall.release_reservation(hold_id)
        self.portfolio_provider.mark_dirty()
        self.service.ledger.append(
            event_type="DISPATCH_UNKNOWN_RECONCILED",
            actor=actor,
            payload={
                "hold_id": hold_id,
                "outcome": outcome,
                "order_hash": updated.order_hash,
                "idempotency_key": updated.idempotency_key,
                "reason": reason,
            },
        )
        return updated

    def reject_held_order(
        self,
        hold_id: str,
        *,
        actor: str = "operator",
        reason: str = "Rejected by operator",
    ) -> HeldOrder:
        updated = self.held_store.reject(
            hold_id,
            actor=actor,
            decided_at=self.service.now(),
            reason=reason,
            allow_confirming=True,
        )
        if hasattr(self.service.firewall, "release_reservation"):
            self.service.firewall.release_reservation(hold_id)
        self.service.ledger.append(
            event_type="HELD_ORDER_REJECTED",
            actor=actor,
            payload={"hold_id": hold_id, "order_hash": updated.order_hash, "reason": reason},
        )
        return updated

    def _handle_cancel_tool(
        self,
        req_id: Any,
        request: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        order_id = self.adapter.extract_cancel_order_id(tool_name, arguments)
        symbol_hint = str(arguments.get("symbol") or "UNKNOWN").strip().upper() or "UNKNOWN"

        blocked_reason: Optional[tuple[str, str]] = None
        if not order_id:
            blocked_reason = (
                "INVALID_CANCEL_REQUEST",
                f"Cancel tool {tool_name!r} requires a non-empty order_id / id.",
            )
        else:
            raw_type = str(
                arguments.get("order_type")
                or arguments.get("orderType")
                or arguments.get("type")
                or arguments.get("ord_type")
                or ""
            ).strip().lower()
            if (
                raw_type in {"stop", "stop_limit", "trailing_stop", "stp", "stp_lmt", "trail", "trail_limit"}
                or arguments.get("is_protective_stop") is True
            ):
                blocked_reason = (
                    "PROTECTIVE_STOP_CANCEL_BLOCKED",
                    f"Cannot cancel protective stop-loss order {order_id!r}; stop-loss removal is blocked.",
                )

        if blocked_reason is None and order_id:
            try:
                self._discover_tools_if_needed()
            except Exception:
                pass
            lookup_tool = self.adapter.preferred_order_lookup_tool(self._available_tools)
            list_tool = self.adapter.preferred_orders_list_tool(self._available_tools)
            if lookup_tool:
                lookup_arg = (
                    self.adapter.order_lookup_id_arg(lookup_tool)
                    if hasattr(self.adapter, "order_lookup_id_arg")
                    else "order_id"
                ) or "order_id"
                try:
                    lookup_resp = self._call_upstream_tool(lookup_tool, {lookup_arg: order_id})
                except Exception as exc:
                    blocked_reason = ("ORDER_NOT_CANCELLABLE", f"Failed to inspect order {order_id!r} before cancel: {exc}")
                else:
                    res_obj = lookup_resp.get("result")
                    if "error" in lookup_resp or not isinstance(res_obj, dict) or res_obj.get("isError"):
                        blocked_reason = (
                            "ORDER_NOT_CANCELLABLE",
                            f"Order {order_id!r} could not be verified as unfilled via {lookup_tool!r} (fail closed).",
                        )
                    else:
                        ok, code, detail = self.adapter.inspect_order_for_cancel(order_id, res_obj)
                        if not ok:
                            blocked_reason = (code, detail)
            elif list_tool:
                try:
                    list_resp = self._call_upstream_tool(list_tool, {})
                except Exception as exc:
                    blocked_reason = ("ORDER_NOT_CANCELLABLE", f"Failed to list orders before cancel: {exc}")
                else:
                    res_obj = list_resp.get("result")
                    if "error" in list_resp or not isinstance(res_obj, dict) or res_obj.get("isError"):
                        blocked_reason = (
                            "ORDER_NOT_CANCELLABLE",
                            f"Order {order_id!r} could not be verified as unfilled via {list_tool!r} (fail closed).",
                        )
                    else:
                        ok, code, detail = self.adapter.inspect_order_for_cancel(order_id, res_obj)
                        if not ok:
                            blocked_reason = (code, detail)
            else:
                blocked_reason = (
                    "CANCEL_INSPECTION_UNAVAILABLE",
                    (
                        f"Cannot cancel order {order_id!r}: upstream exposes no order_lookup or orders list tool "
                        "to verify whether it is an unfilled non-protective-stop order (fail closed)."
                    ),
                )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if blocked_reason is not None:
            code, reason = blocked_reason
            if self.observe:
                return self._observe_and_forward(
                    req_id=req_id,
                    request=request,
                    tool_name=tool_name,
                    arguments=arguments,
                    would_allow=False,
                    reason_codes=[code],
                    reasons=[reason],
                    estimated_exposure_usd=0.0,
                    latency_ms=elapsed_ms,
                    mark_dirty=True,
                )
            return _jsonrpc_result(
                req_id,
                self._veto_unhydrated_or_invalid(
                    code=code,
                    reason=reason,
                    tool_name=tool_name,
                    symbol=symbol_hint,
                    latency_ms=elapsed_ms,
                ),
            )

        if self.observe:
            return self._observe_and_forward(
                req_id=req_id,
                request=request,
                tool_name=tool_name,
                arguments=arguments,
                would_allow=True,
                reason_codes=[],
                reasons=[],
                estimated_exposure_usd=0.0,
                latency_ms=elapsed_ms,
                mark_dirty=True,
            )

        upstream_resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
        self.portfolio_provider.mark_dirty()
        upstream_err = "error" in upstream_resp or bool((upstream_resp.get("result") or {}).get("isError"))
        cancel_entry = self.service.ledger.append(
            event_type="UPSTREAM_CANCEL_ERROR" if upstream_err else "ORDER_CANCELLED",
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "venue": self.adapter.venue,
                "order_id": order_id,
                "symbol": symbol_hint,
                "risk_reducing": True,
                "upstream_error": upstream_err,
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
        )
        if isinstance(upstream_resp.get("result"), dict):
            meta = dict(upstream_resp["result"].get("_meta") or {})
            meta["clearfills"] = {
                "status": "CANCEL_APPROVED_AND_FORWARDED",
                "order_id": order_id,
                "risk_reducing": True,
                "latency_ms": elapsed_ms,
                "ledger_seq": cancel_entry.seq,
                "ledger_entry_hash": cancel_entry.entry_hash,
            }
            upstream_resp["result"]["_meta"] = meta
        return upstream_resp

    def handle_message(self, request: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Process one incoming JSON-RPC 2.0 MCP message from the downstream client."""
        method = request.get("method")
        req_id = request.get("id")
        params = request.get("params") or {}

        if not isinstance(method, str):
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        if method.startswith("notifications/") or "id" not in request:
            self._require_upstream().send_notification(request)
            return None

        if method == "initialize":
            client_info = client_info_from_initialize(params)
            if client_info is not None:
                self._principal = {"auth_type": "mcp_proxy", "client": client_info}
            resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
            self._upstream_initialized = "error" not in resp
            return resp

        if method == "tools/list":
            resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
            if "error" not in resp and isinstance(resp.get("result"), dict):
                raw_tools = list((resp["result"].get("tools")) or [])
                if not params.get("cursor") and not resp["result"].get("nextCursor"):
                    self._record_discovered_tools(raw_tools)
                else:
                    for tool in raw_tools:
                        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                            self._available_tools.add(tool["name"])
                exposed_tools = list(raw_tools)
                if not any(isinstance(t, dict) and t.get("name") == "clearfills_check_hold" for t in exposed_tools):
                    exposed_tools.append(dict(_CLEARFILLS_CHECK_HOLD_TOOL))
                out_resp = dict(resp)
                out_result = dict(resp["result"])
                out_result["tools"] = exposed_tools
                out_resp["result"] = out_result
                return out_resp
            return resp

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name")
            if not isinstance(arguments, dict):
                arguments = {}

            if tool_name.strip() == "clearfills_check_hold":
                return self._handle_check_hold_tool(req_id, arguments)

            kind = self.adapter.classify_tool(tool_name)
            if kind == "passthrough":
                resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
                self._cache_market_price_from_response(tool_name, arguments, resp)
                orders_tool = (
                    self.adapter.preferred_orders_list_tool(self._available_tools)
                    if hasattr(self.adapter, "preferred_orders_list_tool")
                    else None
                )
                if (
                    orders_tool
                    and tool_name.strip().lower() == orders_tool.strip().lower()
                    and hasattr(self.adapter, "parse_orders_response")
                    and isinstance(resp.get("result"), dict)
                    and not resp["result"].get("isError")
                    and "error" not in resp
                ):
                    open_orders = self.adapter.parse_orders_response(tool_name, resp["result"], now=self.service.now())
                    if open_orders is not None:
                        self.portfolio_provider.update_open_orders(open_orders)
                return resp
            if kind in ("account_read", "positions_read"):
                return self._handle_read_tool(req_id, request, tool_name, kind)
            if kind == "order":
                return self._handle_order_tool(req_id, request, tool_name, arguments)
            if kind == "cancel":
                return self._handle_cancel_tool(req_id, request, tool_name, arguments)
            if kind == "blocked":
                code = (
                    "MULTI_LEG_ORDER_FORBIDDEN"
                    if tool_name.strip().lower() == "place_multi_leg_option_order"
                    else "BLOCKED_MUTATION_TOOL"
                )
                reason = (
                    f"Risk-altering tool {tool_name!r} is blocked by ClearFills proxy to prevent uninspected "
                    "stop-loss removal, order resizing, position dumping, or multi-leg bypass."
                )
                est_usd = self._estimate_exposure_usd(tool_name, arguments)
                if self.observe:
                    return self._observe_and_forward(
                        req_id=req_id,
                        request=request,
                        tool_name=tool_name,
                        arguments=arguments,
                        would_allow=False,
                        reason_codes=[code],
                        reasons=[reason],
                        estimated_exposure_usd=est_usd,
                        latency_ms=0.0,
                        mark_dirty=True,
                    )
                return _jsonrpc_result(
                    req_id,
                    self._veto_unhydrated_or_invalid(
                        code=code,
                        reason=reason,
                        tool_name=tool_name,
                        symbol=str(arguments.get("symbol") or "UNKNOWN").strip().upper() or "UNKNOWN",
                        estimated_exposure_usd=est_usd,
                    ),
                )
            if kind == "unknown":
                reason = (
                    f"Unrecognized tool {tool_name!r} is blocked by default-deny policy; "
                    "pass --allow-passthrough to permit unknown tools."
                )
                est_usd = self._estimate_exposure_usd(tool_name, arguments)
                if self.observe:
                    return self._observe_and_forward(
                        req_id=req_id,
                        request=request,
                        tool_name=tool_name,
                        arguments=arguments,
                        would_allow=False,
                        reason_codes=["BLOCKED_UNKNOWN_TOOL"],
                        reasons=[reason],
                        estimated_exposure_usd=est_usd,
                        latency_ms=0.0,
                        mark_dirty=True,
                    )
                if self.allow_passthrough:
                    return self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
                return _jsonrpc_result(
                    req_id,
                    self._veto_unhydrated_or_invalid(
                        code="BLOCKED_UNKNOWN_TOOL",
                        reason=reason,
                        tool_name=tool_name,
                        symbol=str(arguments.get("symbol") or "UNKNOWN").strip().upper() or "UNKNOWN",
                        estimated_exposure_usd=est_usd,
                    ),
                )

        return self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)


def _payload_exposure_usd(payload: dict[str, Any]) -> float:
    for key in ("estimated_exposure_usd", "order_notional_usd"):
        val = payload.get(key)
        if isinstance(val, (int, float)) and val > 0:
            return float(val)
    qty = payload.get("quantity")
    px = payload.get("limit_price") or payload.get("stop_price")
    if isinstance(qty, (int, float)) and isinstance(px, (int, float)) and qty > 0 and px > 0:
        return float(qty) * float(px)
    return 0.0


def build_proxy_report(state_dir: str | Path) -> dict[str, Any]:
    """Summarize ClearFills proxy audit decisions, simulated `--observe` vetoes, and exposure caught."""
    base = Path(state_dir)
    ledger_path = base / "audit_ledger.jsonl"
    if not ledger_path.exists():
        return {
            "state_dir": str(base),
            "ledger_exists": False,
            "chain_valid": True,
            "entry_count": 0,
            "observe_would_veto_count": 0,
            "observe_would_veto_exposure_usd": 0.0,
            "observe_would_allow_count": 0,
            "observe_would_allow_exposure_usd": 0.0,
            "enforced_vetoed_count": 0,
            "enforced_vetoed_exposure_usd": 0.0,
            "enforced_dispatched_count": 0,
            "enforced_dispatched_exposure_usd": 0.0,
            "enforced_cancelled_count": 0,
            "held_count": 0,
            "confirmed_count": 0,
            "rejected_count": 0,
            "reason_code_counts": {},
            "dangerous_orders": [],
        }

    ledger = AuditLedger(ledger_path)
    chain_valid, chain_error, entry_count = ledger.verify_chain()
    entries = ledger.read_entries()

    observe_veto_count = 0
    observe_veto_exposure = 0.0
    observe_allow_count = 0
    observe_allow_exposure = 0.0
    enforced_veto_count = 0
    enforced_veto_exposure = 0.0
    enforced_dispatched_count = 0
    enforced_dispatched_exposure = 0.0
    enforced_cancelled_count = 0
    held_count = 0
    confirmed_count = 0
    rejected_count = 0
    reason_counts: dict[str, int] = {}
    dangerous_orders: list[dict[str, Any]] = []
    observed_decision_ids = {
        (entry.payload or {}).get("decision_id")
        for entry in entries
        if entry.event_type in {"OBSERVE_WOULD_VETO", "OBSERVE_WOULD_ALLOW", "ORDER_HELD_FOR_CONFIRMATION"}
        and (entry.payload or {}).get("decision_id")
    }

    for entry in entries:
        p = entry.payload or {}
        et = entry.event_type
        if et == "OBSERVE_WOULD_VETO":
            observe_veto_count += 1
            exp = _payload_exposure_usd(p)
            observe_veto_exposure += exp
            codes = list(p.get("reason_codes") or [])
            for code in codes:
                reason_counts[str(code)] = reason_counts.get(str(code), 0) + 1
            dangerous_orders.append(
                {
                    "seq": entry.seq,
                    "timestamp": entry.timestamp.isoformat(),
                    "mode": "observe",
                    "tool_name": p.get("tool_name"),
                    "symbol": p.get("symbol"),
                    "side": p.get("side"),
                    "quantity": p.get("quantity"),
                    "estimated_exposure_usd": round(exp, 2),
                    "reason_codes": codes,
                }
            )
        elif et == "OBSERVE_WOULD_ALLOW":
            observe_allow_count += 1
            exp = _payload_exposure_usd(p)
            observe_allow_exposure += exp
        elif et == "PROPOSAL_VETOED":
            if p.get("decision_id") in observed_decision_ids:
                continue
            enforced_veto_count += 1
            enforced_veto_exposure += _payload_exposure_usd(p)
            codes = list(p.get("reason_codes") or [])
            for code in codes:
                reason_counts[str(code)] = reason_counts.get(str(code), 0) + 1
        elif et == "UPSTREAM_SCHEMA_DRIFT":
            if p.get("blocked"):
                enforced_veto_count += 1
                reason_counts["UPSTREAM_SCHEMA_DRIFT"] = reason_counts.get("UPSTREAM_SCHEMA_DRIFT", 0) + 1
        elif et == "UPSTREAM_ORDER_DISPATCHED":
            enforced_dispatched_count += 1
            enforced_dispatched_exposure += _payload_exposure_usd(p)
        elif et == "ORDER_CANCELLED":
            enforced_cancelled_count += 1
        elif et == "ORDER_HELD_FOR_CONFIRMATION":
            held_count += 1
        elif et == "HELD_ORDER_CONFIRMED":
            confirmed_count += 1
        elif et in {"HELD_ORDER_REJECTED", "CLOUD_APPROVAL_REJECTED", "CLOUD_APPROVAL_TIMEOUT"}:
            rejected_count += 1

    return {
        "state_dir": str(base),
        "ledger_exists": True,
        "chain_valid": chain_valid,
        "chain_error": chain_error,
        "entry_count": entry_count,
        "observe_would_veto_count": observe_veto_count,
        "observe_would_veto_exposure_usd": round(observe_veto_exposure, 2),
        "observe_would_allow_count": observe_allow_count,
        "observe_would_allow_exposure_usd": round(observe_allow_exposure, 2),
        "enforced_vetoed_count": enforced_veto_count,
        "enforced_vetoed_exposure_usd": round(enforced_veto_exposure, 2),
        "enforced_dispatched_count": enforced_dispatched_count,
        "enforced_dispatched_exposure_usd": round(enforced_dispatched_exposure, 2),
        "enforced_cancelled_count": enforced_cancelled_count,
        "held_count": held_count,
        "confirmed_count": confirmed_count,
        "rejected_count": rejected_count,
        "reason_code_counts": reason_counts,
        "dangerous_orders": dangerous_orders,
    }


def format_proxy_report(report: dict[str, Any]) -> str:
    """Format a crisp human-readable summary of `build_proxy_report`."""
    lines: list[str] = []
    lines.append(f"ClearFills Proxy Audit Report ({report['state_dir']})")
    lines.append("-" * 76)
    if not report.get("ledger_exists"):
        lines.append("  No audit_ledger.jsonl found in state directory yet.")
        lines.append("-" * 76)
        return "\n".join(lines)

    chain_status = "VALID" if report.get("chain_valid") else f"INVALID ({report.get('chain_error')})"
    lines.append(f"  Audit chain:            {chain_status} ({report.get('entry_count', 0)} SHA-256 entries)")
    lines.append(
        f"  Shadow mode (--observe): {report.get('observe_would_veto_count', 0)} dangerous orders caught "
        f"(${report.get('observe_would_veto_exposure_usd', 0.0):,.2f} est. exposure) | "
        f"{report.get('observe_would_allow_count', 0)} would-allow "
        f"(${report.get('observe_would_allow_exposure_usd', 0.0):,.2f})"
    )
    lines.append(
        f"  Enforced decisions:     {report.get('enforced_vetoed_count', 0)} vetoed "
        f"(${report.get('enforced_vetoed_exposure_usd', 0.0):,.2f} blocked) | "
        f"{report.get('enforced_dispatched_count', 0)} dispatched "
        f"(${report.get('enforced_dispatched_exposure_usd', 0.0):,.2f} allowed) | "
        f"{report.get('held_count', 0)} held ({report.get('confirmed_count', 0)} confirmed, "
        f"{report.get('rejected_count', 0)} rejected)"
    )

    reason_counts = report.get("reason_code_counts") or {}
    if reason_counts:
        lines.append("  Rule triggers:")
        for code, count in sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"    - {code}: {count}")

    dangerous = report.get("dangerous_orders") or []
    if dangerous:
        lines.append("  Dangerous orders caught in --observe mode:")
        for item in dangerous[-20:]:
            codes = ", ".join(item.get("reason_codes") or [])
            qty = item.get("quantity")
            qty_str = f"{qty:g}" if isinstance(qty, (int, float)) else str(qty)
            lines.append(
                f"    #{item.get('seq')} [{item.get('timestamp', '')[:19]}] "
                f"{item.get('tool_name')} {item.get('side')} {qty_str} {item.get('symbol')} "
                f"(${item.get('estimated_exposure_usd', 0.0):,.2f}) -> {codes}"
            )
    lines.append("-" * 76)
    return "\n".join(lines)


def run_stdio_proxy(
    *,
    upstream_cmd: Optional[str | list[str]] = None,
    upstream_url: Optional[str] = None,
    upstream_headers: Optional[dict[str, str] | list[str] | tuple[str, ...]] = None,
    upstream_timeout_seconds: float = 30.0,
    policy_path: Optional[str | Path] = None,
    state_dir: Optional[str | Path] = None,
    adapter_name: str = "alpaca",
    adapter_config: Optional[str | Path] = None,
    confirm_above_usd: Optional[float] = None,
    disable_confirm: bool = False,
    auto_hydrate: bool = True,
    allow_unhydrated: bool = False,
    allow_passthrough: bool = False,
    pin_schema: bool = True,
    observe: bool = False,
    cloud: bool = False,
    cloud_url: str = DEFAULT_CLOUD_API_URL,
    cloud_api_key: Optional[str] = None,
    cloud_timeout_seconds: float = 300.0,
    cloud_poll_interval_seconds: float = 2.0,
    trusted_passkey_spki_b64: Optional[list[str]] = None,
    trusted_credential_ids: Optional[list[str]] = None,
    allow_unpinned_cloud: bool = False,
    async_holds: bool = False,
    wait_for_approval_seconds: Optional[float] = None,
    upstream_env_allowlist: Optional[list[str] | tuple[str, ...]] = None,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> int:
    """Run the stdio JSON-RPC 2.0 ClearFills MCP policy proxy loop until stdin closes."""
    if cloud and disable_confirm:
        raise ValueError("--cloud cannot be combined with --no-confirm.")
    if cloud and observe:
        raise ValueError("--cloud cannot be combined with --observe.")

    policy_cfg = load_proxy_policy(
        policy_path,
        confirm_above_usd=confirm_above_usd,
        disable_confirm=disable_confirm,
    )
    effective_confirm = policy_cfg.human_confirm_above_usd
    if cloud and effective_confirm is None:
        effective_confirm = 0.0

    combined_spkis = list(
        dict.fromkeys(
            [
                *policy_cfg.operator_passkey_spki_b64,
                *(trusted_passkey_spki_b64 or []),
            ]
        )
    )
    combined_cred_ids = list(
        dict.fromkeys(
            [
                *policy_cfg.trusted_credential_ids,
                *(trusted_credential_ids or []),
            ]
        )
    )
    if cloud and not combined_spkis and not allow_unpinned_cloud:
        raise ValueError(
            "CLOUD_PASSKEY_NOT_PINNED: run clearfills link-desk --verify-cloud or pass --passkey-spki "
            "(or --allow-unpinned-cloud for paper/dev only)."
        )

    adapter = get_adapter(adapter_name, adapter_config=adapter_config)
    effective_policy = apply_adapter_default_venues(
        policy_cfg,
        adapter,
        adapter_name=adapter_name,
    )
    provider = PassivePortfolioProvider()
    state_path = Path(state_dir) if state_dir is not None else default_global_proxy_state_dir()
    service = FirewallService.from_data_dir(
        data_dir=state_path,
        policy=effective_policy,
        initialize_armed=True,
        portfolio_provider=provider,
    )
    held_store = HeldOrderStore(state_path / "held_orders.json")

    def forward_notification(note: dict[str, Any]) -> None:
        stdout.write(json.dumps(note) + "\n")
        stdout.flush()

    target: Optional[str | list[str]] = upstream_url.strip() if isinstance(upstream_url, str) and upstream_url.strip() else upstream_cmd
    if not target:
        raise ValueError("Either upstream_cmd or upstream_url must be provided.")
    adapter_env_allowlist = list(getattr(adapter, "upstream_env_allowlist", ()) or ())
    if upstream_env_allowlist:
        adapter_env_allowlist.extend(upstream_env_allowlist)
    upstream = create_upstream_transport(
        target,
        env_allowlist=adapter_env_allowlist,
        headers=upstream_headers,
        timeout_seconds=upstream_timeout_seconds,
    )
    engine = MCPProxyEngine(
        service=service,
        adapter=adapter,
        upstream=upstream,
        portfolio_provider=provider,
        held_store=held_store,
        confirm_above_usd=effective_confirm,
        auto_hydrate=auto_hydrate,
        allow_unhydrated=allow_unhydrated,
        allow_passthrough=allow_passthrough,
        pin_schema=pin_schema,
        observe=observe,
        cloud=cloud,
        cloud_url=cloud_url,
        cloud_api_key=cloud_api_key,
        cloud_timeout_seconds=cloud_timeout_seconds,
        cloud_poll_interval_seconds=cloud_poll_interval_seconds,
        trusted_passkey_spki_b64=combined_spkis,
        trusted_credential_ids=combined_cred_ids,
        allow_unpinned_cloud=allow_unpinned_cloud,
        webauthn_rp_id=policy_cfg.webauthn_rp_id or DEFAULT_WEBAUTHN_RP_ID,
        webauthn_origin=policy_cfg.webauthn_origin or DEFAULT_WEBAUTHN_ORIGIN,
        async_holds=async_holds,
        wait_for_approval_seconds=wait_for_approval_seconds,
        stdout=stdout,
        stderr=stderr,
        on_upstream_notification=forward_notification,
    )

    try:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                stdout.write(json.dumps(_jsonrpc_error(None, -32700, f"Parse error: {exc}")) + "\n")
                stdout.flush()
                continue
            if not isinstance(req, dict):
                stdout.write(
                    json.dumps(_jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")) + "\n"
                )
                stdout.flush()
                continue
            try:
                resp = engine.handle_message(req)
            except Exception as exc:  # noqa: BLE001 - fail closed on transport/proxy failure
                req_id = req.get("id")
                if req_id is None:
                    continue
                resp = _jsonrpc_error(req_id, -32603, f"ClearFills proxy error: {exc}")
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
    finally:
        upstream.close()
    return 0
