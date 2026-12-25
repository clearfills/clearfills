"""End-to-end Broker Execution MCP server for ClearFills Desk OS (Paper & Live IBKR over Fly/Tailscale).

Tools exposed over JSON-RPC 2.0 stdio:
- `get_portfolio`: Live NAV, settled USD/CAD cash, buying power, positions, open orders (sanitized)
- `get_quote`: Live bid/ask/last/close/VWAP quote for a symbol
- `preview_order`: Runs `clearfills-firewall` `propose()` (including sleeve rules) + IBKR `whatIf`
  margin/commission preview, returning a single-use Ed25519 attestation ID & exact order summary
- `execute_attested_order`: Enforces `human_confirm_above_usd` threshold, verifies Ed25519 single-use
  attestation (`dispatch_check`), and routes limit/bracket order to the IBKR Gateway
- `list_open_orders`: Lists sanitized open orders (flagging protective stops)
- `cancel_order`: Cancels an open order while preserving protective-stop cancel guards
- `get_kill_switch_status` & `verify_audit_chain`: Direct firewall inspection
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, TextIO

try:
    import fcntl
except ImportError:  # pragma: no cover (Windows fallback)
    fcntl = None  # type: ignore[assignment]

from pydantic import ValidationError

from clearfills_firewall import (
    FirewallService,
    PortfolioSnapshot,
    SignedAttestation,
    TradeProposal,
    VenueType,
    evaluate_proposal,
)
from clearfills_firewall.mcp_server import client_header_value, client_info_from_initialize

from .ibkr import IBKRExecutionAdapter, LiveExecutionSafetyError
from .runtime import DeskConfig, DeskRuntime
from .webauthn_verifier import (
    DEFAULT_WEBAUTHN_ORIGIN,
    DEFAULT_WEBAUTHN_RP_ID,
    extract_client_challenge,
    extract_credential_id,
    extract_webauthn_assertion,
    verify_webauthn_assertion,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
_MAX_CACHED_ATTESTATIONS = 256
DEFAULT_CLOUD_API_URL = "https://clearfills-api.fly.dev"

BROKER_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "get_portfolio",
        "description": (
            "Return live NAV, settled USD/CAD cash, buying power, positions, and open orders "
            "from the connected IBKR Gateway (account ID masked for safety)."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_quote",
        "description": "Return live snapshot bid, ask, last, close, and VWAP for a symbol from IBKR.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string", "description": "Ticker symbol (e.g. SGOV, CBIL, RY.TO, VT, GOOG, NVDA)."},
                "exchange": {"type": "string", "default": "SMART"},
                "currency": {
                    "type": "string",
                    "description": "Optional quote currency (auto-resolves CAD for TSX/.TO symbols, otherwise USD).",
                },
            },
            "required": ["symbol"],
        },
    },
    {
        "name": "preview_order",
        "description": (
            "Evaluate a TradeProposal through clearfills-firewall (enforcing sleeve policies, risk caps, "
            "and kill-switch) plus IBKR whatIf margin/commission preview. When connected to a broker adapter, "
            "live portfolio state is always read from the broker (caller portfolio overrides are ignored). "
            "Returns a single-use Ed25519 attestation_id and exact order_summary without submitting an order."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "proposal": {
                    "type": "object",
                    "description": "TradeProposal object (agent_id, venue, symbol, side, order_type, quantity, limit_price, stop_price, target_price, confidence, reasoning_trace).",
                },
            },
            "required": ["proposal"],
        },
    },
    {
        "name": "execute_attested_order",
        "description": (
            "Verify the single-use Ed25519 attestation from preview_order and submit the limit/bracket "
            "order to the IBKR Gateway. Orders at or above human_confirm_above_usd require out-of-band "
            "human approval via Touch ID / ApprovalWorker (`execute_approved_order` or a verified passkey assertion)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "proposal": {"type": "object"},
                "attestation_id": {"type": "string"},
                "attestation": {
                    "type": "object",
                    "description": "Optional full SignedAttestation JSON (otherwise resolved from preview_order cache by attestation_id).",
                },
                "passkey_assertion": {
                    "type": "object",
                    "description": "Optional signed WebAuthn passkey assertion for out-of-band over-threshold approval.",
                },
            },
            "required": ["proposal", "attestation_id"],
        },
    },
    {
        "name": "execute_approved_order",
        "description": (
            "Verify with ClearFills Cloud that approval_id has status=='approved' and matches the cached "
            "attestation's symbol, side, and quantity. Fails closed with APPROVAL_NOT_GRANTED if not approved; "
            "otherwise executes the attested order and reports the broker fill receipt to ClearFills Cloud."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "approval_id": {"type": "string", "description": "ClearFills Cloud approval_id."},
                "attestation_id": {"type": "string", "description": "Single-use Ed25519 attestation_id from preview_order."},
            },
            "required": ["approval_id", "attestation_id"],
        },
    },
    {
        "name": "list_open_orders",
        "description": "List all open IBKR orders (sanitized of raw account IDs, flagging protective stops).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "cancel_order",
        "description": "Cancel an open IBKR order by order_id. Never cancels protective stop-loss orders.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {"type": "integer"},
            },
            "required": ["order_id"],
        },
    },
    {
        "name": "get_kill_switch_status",
        "description": "Return the current fail-closed ClearFills firewall kill-switch state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "verify_audit_chain",
        "description": "Verify the SHA-256 tamper-evident audit ledger across all firewall decisions.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2, default=str)}],
        "isError": is_error,
    }


class BrokerMCPServer:
    """Stateful MCP handler bridging ClearFills Firewall and IBKRExecutionAdapter."""

    def __init__(
        self,
        adapter: Optional[IBKRExecutionAdapter] = None,
        *,
        runtime: Optional[DeskRuntime] = None,
        cloud_api_key: Optional[str] = None,
        cloud_api_url: Optional[str] = None,
        cloud_transport: Optional[Callable[[str, str, Optional[dict[str, Any]]], Any]] = None,
    ) -> None:
        if adapter is None and runtime is None:
            raise ValueError("BrokerMCPServer requires either adapter or runtime.")
        self.adapter = adapter
        self.runtime = runtime if runtime is not None else adapter.runtime  # type: ignore[union-attr]
        self._cloud_api_key = cloud_api_key
        self._cloud_api_url = cloud_api_url
        self._cloud_transport = cloud_transport
        self.client_info: Optional[dict[str, str]] = None
        self._attestation_cache: OrderedDict[
            str, tuple[SignedAttestation, float, dict[str, Any], TradeProposal]
        ] = OrderedDict()

    def _get_cloud_config(self) -> tuple[str, str]:
        api_key = (
            self._cloud_api_key
            if self._cloud_api_key is not None
            else os.environ.get("CLEARFILLS_API_KEY", "")
        ).strip()
        api_url = (
            self._cloud_api_url
            if self._cloud_api_url is not None
            else os.environ.get("CLEARFILLS_API_URL", DEFAULT_CLOUD_API_URL)
        ).strip() or DEFAULT_CLOUD_API_URL
        return api_key, api_url.rstrip("/")

    def _cloud_request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        *,
        timeout: float = 5.0,
    ) -> Any:
        api_key, api_url = self._get_cloud_config()
        if self._cloud_transport is not None:
            return self._cloud_transport(method, path, body)
        if not api_key:
            raise RuntimeError("CLEARFILLS_API_KEY is not configured")
        url = f"{api_url}{path}"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        client = client_header_value(self.client_info)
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
            raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc

    def _cache_attestation(
        self,
        attestation: SignedAttestation,
        notional_usd: float,
        order_summary: dict[str, Any],
        proposal: TradeProposal,
    ) -> None:
        self._attestation_cache[attestation.attestation_id] = (
            attestation,
            notional_usd,
            order_summary,
            proposal,
        )
        self._attestation_cache.move_to_end(attestation.attestation_id)
        while len(self._attestation_cache) > _MAX_CACHED_ATTESTATIONS:
            self._attestation_cache.popitem(last=False)

    @property
    def _execution_mode(self) -> str:
        if self.adapter is not None:
            return self.adapter.execution_mode
        return str(self.runtime.config.execution_mode)

    def _require_adapter(self) -> IBKRExecutionAdapter:
        if self.adapter is None:
            raise RuntimeError("No broker adapter is connected.")
        return self.adapter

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

    def _verify_webauthn_record(self, record: dict[str, Any]) -> tuple[bool, str]:
        """Verify WebAuthn assertion against locally pinned SPKIs with persistent replay protection."""
        pinned_keys = list(getattr(self.runtime.config, "operator_passkey_spki_b64", []) or [])
        if not pinned_keys:
            return False, "No locally pinned operator_passkey_spki_b64 configured for passkey verification."
        assertion = extract_webauthn_assertion(record)
        if assertion is None:
            return False, "Missing WebAuthn passkey assertion."

        state_dir = self.runtime.state_dir / "firewall"
        challenges_path = state_dir / "spent_passkey_challenges.json"
        counts_path = state_dir / "passkey_sign_counts.json"
        ch = extract_client_challenge(assertion)
        rp_id = getattr(self.runtime.config, "webauthn_rp_id", DEFAULT_WEBAUTHN_RP_ID) or DEFAULT_WEBAUTHN_RP_ID
        origin = getattr(self.runtime.config, "webauthn_origin", DEFAULT_WEBAUTHN_ORIGIN) or DEFAULT_WEBAUTHN_ORIGIN
        trusted_creds = list(getattr(self.runtime.config, "trusted_credential_ids", []) or []) or None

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
                    pinned_keys,
                    expected_rp_id=rp_id,
                    expected_origin=origin,
                    trusted_credential_ids=trusted_creds,
                    current_sign_count=fallback_sc,
                    current_sign_counts=sign_counts,
                )
                if not res.verified:
                    return False, res.detail
                if ch:
                    spent_challenges.add(ch)
                    self._write_json_atomic_0600(challenges_path, sorted(spent_challenges))
                if res.new_sign_count is not None:
                    save_key = raw_cred_id or res.key_fingerprint or "__default__"
                    sign_counts[save_key] = res.new_sign_count
                    self._write_json_atomic_0600(counts_path, sign_counts)
        return True, "OK"

    def _execute_verified_order(self, proposal: TradeProposal, attestation: SignedAttestation) -> dict[str, Any]:
        receipt = self._require_adapter().submit_attested_order(proposal=proposal, attestation=attestation)
        self._attestation_cache.pop(attestation.attestation_id, None)
        return receipt.model_dump(mode="json")

    def _build_order_summary(
        self,
        proposal: TradeProposal,
        notional_usd: float,
        sleeve: str,
    ) -> dict[str, Any]:
        return {
            "execution_mode": self._execution_mode,
            "venue": proposal.venue,
            "symbol": proposal.symbol.upper(),
            "side": proposal.side.value,
            "quantity": proposal.quantity,
            "order_type": proposal.order_type.value,
            "limit_price": proposal.limit_price,
            "stop_price": proposal.stop_price,
            "target_price": proposal.target_price,
            "estimated_notional_usd": round(notional_usd, 2),
            "sleeve": sleeve,
            "agent_id": proposal.agent_id,
        }

    def handle_request(self, request: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = request.get("method")
        req_id = request.get("id")
        params = request.get("params") or {}

        if not isinstance(method, str):
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")
        if method.startswith("notifications/"):
            return None
        if method == "initialize":
            self.client_info = client_info_from_initialize(params)
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": f"clearfills-desk-broker-{self._execution_mode}",
                        "version": "0.9.15",
                    },
                },
            )
        if method == "ping":
            return _jsonrpc_result(req_id, {})
        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": BROKER_TOOL_DEFINITIONS})
        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str):
                return _jsonrpc_error(req_id, -32602, "Missing tool name")
            return _jsonrpc_result(req_id, self._dispatch_tool(tool_name, arguments))
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def _dispatch_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            if tool_name == "get_portfolio":
                return _tool_result(self._require_adapter().get_portfolio())

            if tool_name == "get_quote":
                symbol = str(arguments.get("symbol", "")).strip()
                if not symbol:
                    return _tool_result({"error": "VALIDATION_ERROR", "detail": "symbol is required"}, is_error=True)
                return _tool_result(
                    self._require_adapter().get_quote(
                        symbol,
                        exchange=str(arguments.get("exchange") or "SMART"),
                        currency=str(arguments["currency"]) if arguments.get("currency") else None,
                    )
                )

            if tool_name == "preview_order":
                try:
                    proposal = TradeProposal.model_validate(arguments.get("proposal"))
                except (ValidationError, TypeError) as exc:
                    return _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True)

                simulation_only = False
                portfolio: Optional[PortfolioSnapshot] = None
                if self.adapter is not None:
                    try:
                        # Always read authoritative live snapshot from connected broker adapter;
                        # never allow caller-supplied arguments["portfolio"] to override it.
                        portfolio = self.adapter.build_portfolio_snapshot()
                    except LiveExecutionSafetyError:
                        raise
                    except (ConnectionError, TimeoutError, OSError, RuntimeError) as exc:
                        if arguments.get("portfolio") is None:
                            raise
                        simulation_only = True
                        sim_reason = str(exc) or type(exc).__name__
                else:
                    simulation_only = True
                    sim_reason = "No broker adapter connected"

                if simulation_only:
                    if arguments.get("portfolio") is None:
                        return _tool_result(
                            {
                                "error": "BROKER_NOT_CONNECTED",
                                "simulation_only": True,
                                "attestation_minted": False,
                                "attestation_id": None,
                                "detail": "No broker adapter is connected and no simulation portfolio was provided.",
                            },
                            is_error=True,
                        )
                    try:
                        portfolio = PortfolioSnapshot.model_validate(arguments["portfolio"])
                    except (ValidationError, TypeError) as exc:
                        return _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True)

                    from clearfills_firewall import KillSwitch

                    fw_ks = getattr(self.runtime.firewall, "kill_switch", None)
                    ks = fw_ks if isinstance(fw_ks, KillSwitch) else KillSwitch(self.runtime.state_dir / "firewall" / "killswitch.json")
                    decision = evaluate_proposal(
                        proposal=proposal,
                        portfolio=portfolio,
                        policy=self.runtime.config.risk,
                        kill_switch=ks,
                    )
                    notional_usd = float(decision.metrics.get("order_notional_usd") or 0.0)
                    sleeve = str(decision.metrics.get("sleeve") or "active_trading")
                    summary = self._build_order_summary(proposal, notional_usd, sleeve)
                    return _tool_result(
                        {
                            "approved": bool(decision.approved),
                            "status": decision.status.value,
                            "simulation_only": True,
                            "attestation_minted": False,
                            "attestation_id": None,
                            "proposal_id": proposal.proposal_id,
                            "reason_codes": decision.reason_codes,
                            "reasons": decision.reasons,
                            "metrics": decision.metrics,
                            "what_if": {"available": False, "reason": f"simulation_only ({sim_reason})"},
                            "order_summary": summary,
                            "message": "Simulation-only preview (no broker adapter connected); live-dispatchable attestation was NOT minted.",
                        }
                    )

                assert portfolio is not None
                assert self.adapter is not None
                decision = self.runtime.evaluate_proposal(proposal=proposal, portfolio=portfolio)
                notional_usd = float(decision.metrics.get("order_notional_usd") or 0.0)
                sleeve = str(decision.metrics.get("sleeve") or "active_trading")
                summary = self._build_order_summary(proposal, notional_usd, sleeve)

                if not decision.approved or decision.attestation is None:
                    return _tool_result(
                        {
                            "approved": False,
                            "status": decision.status.value,
                            "simulation_only": False,
                            "reason_codes": decision.reason_codes,
                            "reasons": decision.reasons,
                            "metrics": decision.metrics,
                            "order_summary": summary,
                        }
                    )

                what_if = self.adapter.what_if_order(proposal)
                threshold = self.runtime.config.human_confirm_above_usd
                requires_confirm = notional_usd >= threshold
                self._cache_attestation(decision.attestation, notional_usd, summary, proposal)

                preview_payload: dict[str, Any] = {
                    "approved": True,
                    "status": decision.status.value,
                    "simulation_only": False,
                    "proposal_id": proposal.proposal_id,
                    "attestation_id": decision.attestation.attestation_id,
                    "expires_at": decision.attestation.expires_at.isoformat(),
                    "order_hash": decision.attestation.order_hash,
                    "metrics": decision.metrics,
                    "what_if": what_if,
                    "order_summary": summary,
                    "requires_human_confirmation": requires_confirm,
                    "human_confirm_above_usd": threshold,
                }

                api_key, api_url = self._get_cloud_config()
                if requires_confirm and api_key:
                    approval_req = {
                        "attestation_id": decision.attestation.attestation_id,
                        "proposal_id": proposal.proposal_id,
                        "symbol": proposal.symbol.upper(),
                        "side": proposal.side.value,
                        "order_type": proposal.order_type.value,
                        "quantity": proposal.quantity,
                        "limit_price": proposal.limit_price,
                        "stop_price": proposal.stop_price,
                        "target_price": proposal.target_price,
                        "notional_usd": round(notional_usd, 2),
                        "sleeve": sleeve,
                        "agent_id": proposal.agent_id,
                        "venue": proposal.venue,
                        "execution_mode": self._execution_mode,
                        "reasoning_trace": proposal.reasoning_trace,
                        "order_hash": decision.attestation.order_hash,
                        "expires_at": decision.attestation.expires_at.isoformat(),
                        "order_summary": summary,
                        "what_if": what_if,
                    }
                    try:
                        cloud_resp = self._cloud_request(
                            "POST",
                            "/api/v1/cloud/approvals",
                            approval_req,
                            timeout=5.0,
                        )
                        if isinstance(cloud_resp, dict):
                            approval_id = cloud_resp.get("approval_id") or cloud_resp.get("id")
                            if approval_id:
                                preview_payload["cloud_approval"] = {
                                    "approval_id": str(approval_id),
                                    "status": str(cloud_resp.get("status") or "pending"),
                                    "approval_url": str(
                                        cloud_resp.get("approval_url") or f"{api_url}/approvals/{approval_id}"
                                    ),
                                }
                    except Exception:
                        pass

                return _tool_result(preview_payload)

            if tool_name == "execute_attested_order":
                att_id = str(arguments.get("attestation_id", "")).strip()
                cached = self._attestation_cache.get(att_id)
                raw_proposal = arguments.get("proposal")
                if not isinstance(raw_proposal, dict):
                    return _tool_result({"error": "VALIDATION_ERROR", "detail": "proposal must be an object"}, is_error=True)

                if arguments.get("attestation") is not None:
                    try:
                        attestation = SignedAttestation.model_validate(arguments["attestation"])
                    except (ValidationError, TypeError) as exc:
                        return _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True)
                    prop_payload = dict(raw_proposal)
                    prop_payload.setdefault("proposal_id", attestation.proposal_id)
                    try:
                        proposal = TradeProposal.model_validate(prop_payload)
                    except (ValidationError, TypeError) as exc:
                        return _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True)
                    multiplier = 100.0 if proposal.venue_type == VenueType.OPTIONS else 1.0
                    notional_usd = (proposal.limit_price or 0.0) * proposal.quantity * multiplier
                    sleeve, _ = self.runtime.config.risk.resolve_sleeve(proposal.symbol)
                    summary = self._build_order_summary(proposal, notional_usd, sleeve)
                elif cached is not None:
                    attestation, notional_usd, summary, _cached_proposal = cached
                    prop_payload = dict(raw_proposal)
                    prop_payload.setdefault("proposal_id", attestation.proposal_id)
                    try:
                        proposal = TradeProposal.model_validate(prop_payload)
                    except (ValidationError, TypeError) as exc:
                        return _tool_result({"error": "VALIDATION_ERROR", "detail": str(exc)}, is_error=True)
                else:
                    return _tool_result(
                        {
                            "error": "UNKNOWN_ATTESTATION_ID",
                            "detail": f"Attestation {att_id!r} not found in preview cache. Call preview_order first.",
                        },
                        is_error=True,
                    )

                threshold = self.runtime.config.human_confirm_above_usd
                if proposal.limit_price is None or proposal.limit_price <= 0:
                    return _tool_result(
                        {
                            "error": "HOLD_FOR_HUMAN_APPROVAL",
                            "detail": "Order lacks deterministic limit_price and cannot bypass out-of-band confirmation.",
                            "attestation_id": attestation.attestation_id,
                            "order_summary": summary,
                        },
                        is_error=True,
                    )

                multiplier = 100.0 if proposal.venue_type == VenueType.OPTIONS else 1.0
                proposal_notional = proposal.limit_price * proposal.quantity * multiplier
                effective_notional = max(float(notional_usd), proposal_notional)
                if effective_notional >= threshold:
                    assertion = extract_webauthn_assertion(arguments)
                    if assertion is None:
                        return _tool_result(
                            {
                                "error": "HOLD_FOR_HUMAN_APPROVAL",
                                "detail": (
                                    f"Order notional ${effective_notional:,.2f} meets/exceeds human_confirm_above_usd "
                                    f"(${threshold:,.2f}). LLM-supplied human_confirmed booleans are rejected; "
                                    "complete out-of-band Touch ID approval via ApprovalWorker (`clearfills watch`) "
                                    "or `execute_approved_order` (or supply a verified passkey assertion)."
                                ),
                                "attestation_id": attestation.attestation_id,
                                "order_summary": summary,
                                "requires_out_of_band_approval": True,
                            },
                            is_error=True,
                        )
                    passkey_record = {
                        "symbol": proposal.symbol.upper(),
                        "side": proposal.side.value,
                        "quantity": proposal.quantity,
                        "order_type": proposal.order_type.value,
                        "limit_price": proposal.limit_price,
                        "stop_price": proposal.stop_price,
                        "target_price": proposal.target_price,
                        "venue": proposal.venue,
                        "order_hash": attestation.order_hash,
                        "passkey_assertion": assertion,
                    }
                    verified_ok, verify_detail = self._verify_webauthn_record(passkey_record)
                    if not verified_ok:
                        return _tool_result(
                            {
                                "error": "HOLD_FOR_HUMAN_APPROVAL",
                                "detail": f"Out-of-band passkey verification failed: {verify_detail}",
                                "attestation_id": attestation.attestation_id,
                                "order_summary": summary,
                            },
                            is_error=True,
                        )

                return _tool_result(self._execute_verified_order(proposal, attestation))

            if tool_name == "execute_approved_order":
                approval_id = str(arguments.get("approval_id", "")).strip()
                att_id = str(arguments.get("attestation_id", "")).strip()
                if not approval_id or not att_id:
                    return _tool_result(
                        {
                            "error": "VALIDATION_ERROR",
                            "detail": "Both approval_id and attestation_id are required.",
                        },
                        is_error=True,
                    )

                cached = self._attestation_cache.get(att_id)
                if cached is None:
                    return _tool_result(
                        {
                            "error": "UNKNOWN_ATTESTATION_ID",
                            "detail": f"Attestation {att_id!r} not found in preview cache. Call preview_order first.",
                        },
                        is_error=True,
                    )
                _attestation, _notional_usd, _summary, cached_proposal = cached

                api_key, _ = self._get_cloud_config()
                if not api_key and self._cloud_transport is None:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": "CLEARFILLS_API_KEY is required to verify cloud approval status.",
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )

                try:
                    approvals_resp = self._cloud_request("GET", "/api/v1/cloud/approvals", timeout=5.0)
                except Exception as exc:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": f"Failed to verify cloud approval {approval_id!r}: {exc}",
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )

                if isinstance(approvals_resp, list):
                    approval_items = approvals_resp
                elif isinstance(approvals_resp, dict):
                    raw_items = approvals_resp.get("approvals")
                    if raw_items is None:
                        raw_items = approvals_resp.get("items")
                    approval_items = raw_items if isinstance(raw_items, list) else []
                else:
                    approval_items = []

                approval_record: Optional[dict[str, Any]] = None
                for item in approval_items:
                    if isinstance(item, dict) and str(item.get("approval_id") or item.get("id") or "") == approval_id:
                        approval_record = item
                        break

                if approval_record is None:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": f"Approval {approval_id!r} was not found in ClearFills Cloud.",
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )

                approval_status = str(approval_record.get("status") or "").strip().lower()
                if approval_status != "approved":
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": f"Approval {approval_id!r} has status {approval_status!r}; expected 'approved'.",
                            "approval_id": approval_id,
                            "status": approval_status,
                        },
                        is_error=True,
                    )

                if approval_record.get("webauthn_verified") is False or approval_record.get("passkey_verified") is False:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": f"Approval {approval_id!r} failed WebAuthn / passkey verification.",
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )
                webauthn_status = str(approval_record.get("webauthn_status") or "").strip().lower()
                if webauthn_status in {"failed", "rejected", "unverified", "pending", "missing"}:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": f"Approval {approval_id!r} WebAuthn status is {webauthn_status!r}.",
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )

                nested = (
                    approval_record.get("order_summary")
                    if isinstance(approval_record.get("order_summary"), dict)
                    else (
                        approval_record.get("proposal")
                        if isinstance(approval_record.get("proposal"), dict)
                        else {}
                    )
                )
                ap_symbol = str(approval_record.get("symbol") or nested.get("symbol") or "").strip().upper()
                ap_side = str(approval_record.get("side") or nested.get("side") or "").strip().upper()
                ap_qty_raw = (
                    approval_record.get("quantity")
                    if approval_record.get("quantity") is not None
                    else nested.get("quantity")
                )
                try:
                    ap_qty: Optional[float] = float(ap_qty_raw) if ap_qty_raw is not None else None
                except (TypeError, ValueError):
                    ap_qty = None

                expected_symbol = cached_proposal.symbol.upper()
                expected_side = cached_proposal.side.value.upper()
                expected_qty = float(cached_proposal.quantity)
                if (
                    ap_symbol != expected_symbol
                    or ap_side != expected_side
                    or ap_qty is None
                    or abs(ap_qty - expected_qty) > 1e-6
                ):
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "detail": (
                                f"Approval {approval_id!r} parameters ({ap_side} {ap_qty} {ap_symbol}) "
                                f"do not match cached attestation ({expected_side} {expected_qty} {expected_symbol})."
                            ),
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )

                pinned_spkis = list(getattr(self.runtime.config, "operator_passkey_spki_b64", []) or [])
                is_live_mode = (
                    self._execution_mode == "live"
                    or str(getattr(self.runtime.config, "execution_mode", "")).strip().lower() == "live"
                )
                if is_live_mode and not pinned_spkis:
                    return _tool_result(
                        {
                            "error": "APPROVAL_NOT_GRANTED",
                            "reason_code": "LIVE_PASSKEY_PIN_REQUIRED",
                            "detail": (
                                "Live execution requires locally pinned operator_passkey_spki_b64; "
                                "run `clearfills link-desk --verify-cloud` to pin passkey public keys."
                            ),
                            "approval_id": approval_id,
                        },
                        is_error=True,
                    )
                if pinned_spkis:
                    verified_ok, verify_detail = self._verify_webauthn_record(approval_record)
                    if not verified_ok:
                        return _tool_result(
                            {
                                "error": "APPROVAL_NOT_GRANTED",
                                "detail": f"Passkey verification failed for {approval_id!r}: {verify_detail}",
                                "approval_id": approval_id,
                            },
                            is_error=True,
                        )

                receipt_payload = self._execute_verified_order(cached_proposal, _attestation)
                quoted_id = urllib.parse.quote(approval_id, safe="")
                report_body = {
                    "attestation_id": att_id,
                    "order_ids": receipt_payload.get("order_ids", []),
                    "execution_mode": receipt_payload.get("execution_mode"),
                    "submitted_at": receipt_payload.get("submitted_at"),
                    "execution_receipt": receipt_payload,
                }
                receipt_payload["cloud_approval_id"] = approval_id
                try:
                    cloud_exec_resp = self._cloud_request(
                        "POST",
                        f"/api/v1/cloud/approvals/{quoted_id}/executed",
                        report_body,
                        timeout=5.0,
                    )
                    receipt_payload["cloud_execution_reported"] = True
                    if isinstance(cloud_exec_resp, dict):
                        receipt_payload["cloud_execution_response"] = cloud_exec_resp
                except Exception as exc:
                    receipt_payload["cloud_execution_reported"] = False
                    receipt_payload["cloud_report_error"] = str(exc)

                return _tool_result(receipt_payload)

            if tool_name == "list_open_orders":
                return _tool_result({"open_orders": self._require_adapter().list_open_orders()})

            if tool_name == "cancel_order":
                order_id = arguments.get("order_id")
                if order_id is None:
                    return _tool_result({"error": "VALIDATION_ERROR", "detail": "order_id is required"}, is_error=True)
                return _tool_result(self._require_adapter().cancel_order(int(order_id)))

            if tool_name == "get_kill_switch_status":
                return _tool_result(self.runtime.firewall.kill_switch.status().model_dump(mode="json"))

            if tool_name == "verify_audit_chain":
                return _tool_result(self.runtime.firewall.verify_audit().model_dump(mode="json"))

            return _tool_result({"error": f"Unknown tool: {tool_name}"}, is_error=True)
        except LiveExecutionSafetyError as exc:
            return _tool_result({"error": "SAFETY_GUARD_BLOCKED", "detail": str(exc) or type(exc).__name__}, is_error=True)
        except Exception as exc:
            return _tool_result({"error": "BROKER_EXECUTION_ERROR", "detail": str(exc) or type(exc).__name__}, is_error=True)


def run_broker_stdio_server(
    server: BrokerMCPServer,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        if not isinstance(req, dict):
            resp = _jsonrpc_error(None, -32600, "Invalid Request: expected JSON object")
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        resp = server.handle_request(req)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()


def main() -> None:
    config_path = os.environ.get("CLEARFILLS_DESK_CONFIG", "").strip()
    if not config_path:
        sys.stderr.write("CLEARFILLS_DESK_CONFIG=/path/to/desk.yaml is required.\n")
        sys.exit(2)
    state_dir = os.environ.get("CLEARFILLS_DESK_STATE", "./.clearfills_desk")
    cfg = DeskConfig.from_yaml(Path(config_path))
    runtime = DeskRuntime(cfg, state_dir=state_dir)
    adapter = IBKRExecutionAdapter(runtime)
    server = BrokerMCPServer(adapter)
    run_broker_stdio_server(server)


if __name__ == "__main__":
    main()
