"""Stdio JSON-RPC 2.0 MCP policy proxy engine wrapping upstream broker MCP servers."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional, Protocol, TextIO
from uuid import uuid4

import yaml
from clearfills_firewall import (
    FirewallService,
    PortfolioSnapshot,
    RiskPolicy,
    TradeProposal,
    canonical_order_hash,
)
from clearfills_firewall.mcp_server import client_info_from_initialize
from pydantic import BaseModel

from .adapters import OrderNormalizationError, UpstreamMCPAdapter, get_adapter
from .store import HeldOrder, HeldOrderStore, PassivePortfolioProvider


@dataclass(frozen=True)
class ProxyPolicyConfig:
    """Loaded risk policy plus optional confirmation threshold for `clearfills proxy`."""

    policy: RiskPolicy
    human_confirm_above_usd: Optional[float] = None
    source_format: str = "default"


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
        return ProxyPolicyConfig(policy=RiskPolicy(), human_confirm_above_usd=threshold, source_format="default")

    if not resolved_path.exists():
        raise FileNotFoundError(f"Policy YAML file not found: {resolved_path}")

    raw = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
    if raw is None:
        threshold = None if disable_confirm else confirm_above_usd
        return ProxyPolicyConfig(policy=RiskPolicy(), human_confirm_above_usd=threshold, source_format="risk_policy")
    if not isinstance(raw, dict):
        raise ValueError(f"Policy YAML must be a mapping at top level: {resolved_path}")

    file_confirm: Optional[float] = None
    if raw.get("schema") == "clearfills.desk/v1":
        from clearfills_desk.spec import load_desk_spec

        compiled = load_desk_spec(resolved_path)
        policy = compiled.policy
        file_confirm = compiled.desk_config.human_confirm_above_usd
        source_fmt = "desk_spec_v1"
    elif "risk" in raw and isinstance(raw["risk"], dict):
        policy = RiskPolicy.model_validate(raw["risk"])
        if raw.get("human_confirm_above_usd") is not None:
            file_confirm = float(raw["human_confirm_above_usd"])
        source_fmt = "desk_config"
    else:
        policy = RiskPolicy.model_validate(raw)
        if raw.get("human_confirm_above_usd") is not None:
            file_confirm = float(raw["human_confirm_above_usd"])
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
    )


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

    def __init__(self, command: str | list[str], *, env: Optional[dict[str, str]] = None) -> None:
        if isinstance(command, str):
            argv = shlex.split(command)
        else:
            argv = list(command)
        if not argv:
            raise ValueError("Upstream MCP command must be non-empty.")

        self.argv = argv
        proc_env = os.environ.copy()
        if env:
            proc_env.update(env)
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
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
        confirm_above_usd: Optional[float] = None,
        auto_hydrate: bool = True,
        allow_unhydrated: bool = False,
        on_upstream_notification: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> None:
        self.service = service
        self.adapter = adapter
        self.upstream = upstream
        self.portfolio_provider = portfolio_provider or PassivePortfolioProvider()
        self.service.portfolio_provider = self.portfolio_provider
        self.held_store = held_store or HeldOrderStore(service.ledger.ledger_path.parent / "held_orders.json")
        self.confirm_above_usd = confirm_above_usd
        self.auto_hydrate = auto_hydrate
        self.allow_unhydrated = allow_unhydrated
        self._on_upstream_notification = on_upstream_notification
        self._available_tools: set[str] = set()
        self._principal: Optional[dict[str, Any]] = None
        self._upstream_initialized: bool = False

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

    def _call_upstream_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        req = {
            "jsonrpc": "2.0",
            "id": f"__clearfills_internal_{uuid4().hex[:12]}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return self._require_upstream().send_request(req, on_notification=self._on_upstream_notification)

    def _discover_tools_if_needed(self) -> None:
        if self._available_tools:
            return
        resp = self._require_upstream().send_request(
            {"jsonrpc": "2.0", "id": f"__clearfills_tools_{uuid4().hex[:8]}", "method": "tools/list", "params": {}},
            on_notification=self._on_upstream_notification,
        )
        tools = ((resp.get("result") or {}).get("tools")) or []
        for tool in tools:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                self._available_tools.add(tool["name"])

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
    ) -> dict[str, Any]:
        entry = self.service.ledger.append(
            event_type="PROPOSAL_VETOED",
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "venue": self.adapter.venue,
                "symbol": symbol,
                "side": side,
                "quantity": quantity,
                "approved": False,
                "reason_codes": [code],
                "reasons": [reason],
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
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
            elif kind == "positions_read":
                positions = self.adapter.parse_positions_response(
                    tool_name,
                    result,
                    self.portfolio_provider.current_snapshot(),
                    now=now,
                )
                if positions is not None:
                    self.portfolio_provider.update_positions(positions)
        return resp if "id" in resp else _jsonrpc_result(req_id, result)

    def _handle_order_tool(
        self,
        req_id: Any,
        request: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        now = self.service.now()
        max_age = self.service.firewall.max_snapshot_age_seconds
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
                    self.portfolio_provider.update_account(
                        PortfolioSnapshot(
                            account_id="UNHYDRATED-ALLOW-FLAG",
                            nav_usd=100_000.0,
                            cash_usd=100_000.0,
                            timestamp=self.service.now(),
                        )
                    )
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

        # Measure pure local firewall evaluation latency (< 1ms target)
        t0 = time.perf_counter()
        try:
            proposal = self.adapter.normalize_order(tool_name, arguments, agent_id=self._agent_id())
        except OrderNormalizationError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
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
                ),
            )

        decision = self.service.propose(
            proposal=proposal,
            portfolio=None,
            force_server_clock=True,
            principal=self._principal,
        )
        eval_latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        checkpoint = self.service.ledger.get_checkpoint()

        if not decision.approved:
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
                        "latency_ms": eval_latency_ms,
                        "ledger_seq": checkpoint["seq_no"],
                        "ledger_entry_hash": checkpoint["head_hash"],
                        "message": "Blocked locally by ClearFills pre-trade firewall; order was NOT sent to upstream broker.",
                    },
                    is_error=True,
                ),
            )

        assert decision.attestation is not None
        notional_usd = proposal.quantity * (proposal.limit_price or 0.0)
        if self.confirm_above_usd is not None and (
            self.confirm_above_usd == 0.0 or notional_usd > self.confirm_above_usd
        ):
            held = HeldOrder(
                created_at=self.service.now(),
                tool_name=tool_name,
                arguments=dict(arguments),
                proposal=proposal.model_dump(mode="json"),
                order_hash=decision.attestation.order_hash,
                attestation_id=decision.attestation.attestation_id,
                order_notional_usd=round(notional_usd, 4),
                confirm_above_usd=self.confirm_above_usd,
                principal=dict(self._principal) if self._principal else None,
            )
            self.held_store.add(held)
            hold_entry = self.service.ledger.append(
                event_type="ORDER_HELD_FOR_CONFIRMATION",
                actor=self._agent_id(),
                payload={
                    "hold_id": held.hold_id,
                    "proposal_id": proposal.proposal_id,
                    "attestation_id": decision.attestation.attestation_id,
                    "order_hash": held.order_hash,
                    "order_notional_usd": held.order_notional_usd,
                    "confirm_above_usd": self.confirm_above_usd,
                    "tool_name": tool_name,
                    "symbol": proposal.symbol,
                    "side": proposal.side.value,
                    "quantity": proposal.quantity,
                    **({"principal": dict(self._principal)} if self._principal else {}),
                },
            )
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "HELD_FOR_CONFIRMATION",
                        "approved": True,
                        "forwarded": False,
                        "hold_id": held.hold_id,
                        "decision_id": decision.decision_id,
                        "proposal_id": proposal.proposal_id,
                        "attestation_id": decision.attestation.attestation_id,
                        "order_hash": held.order_hash,
                        "order_notional_usd": held.order_notional_usd,
                        "confirm_above_usd": self.confirm_above_usd,
                        "latency_ms": eval_latency_ms,
                        "ledger_seq": hold_entry.seq,
                        "ledger_entry_hash": hold_entry.entry_hash,
                        "message": (
                            f"Order notional ${held.order_notional_usd:,.2f} exceeds confirmation threshold "
                            f"${self.confirm_above_usd:,.2f}. Held locally as {held.hold_id}; confirm out-of-band "
                            f"with `clearfills proxy --confirm {held.hold_id}`."
                        ),
                    },
                    is_error=False,
                ),
            )

        # Single-use Ed25519 attestation consumption before forwarding
        dispatch = self.service.dispatch_check(
            attestation=decision.attestation,
            proposal=proposal,
            principal=self._principal,
        )
        if not dispatch.allowed:
            cp = self.service.ledger.get_checkpoint()
            return _jsonrpc_result(
                req_id,
                _tool_result(
                    {
                        "clearfills_status": "DISPATCH_REJECTED",
                        "approved": False,
                        "reason_codes": [dispatch.reason],
                        "reasons": [f"Attestation dispatch_check rejected: {dispatch.reason}"],
                        "latency_ms": eval_latency_ms,
                        "ledger_seq": cp["seq_no"],
                        "ledger_entry_hash": cp["head_hash"],
                    },
                    is_error=True,
                ),
            )

        upstream_resp = self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
        self.portfolio_provider.mark_dirty()

        upstream_err = "error" in upstream_resp or bool((upstream_resp.get("result") or {}).get("isError"))
        disp_entry = self.service.ledger.append(
            event_type="UPSTREAM_ORDER_ERROR" if upstream_err else "UPSTREAM_ORDER_DISPATCHED",
            actor=self._agent_id(),
            payload={
                "tool_name": tool_name,
                "proposal_id": proposal.proposal_id,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "symbol": proposal.symbol,
                "side": proposal.side.value,
                "quantity": proposal.quantity,
                "upstream_error": upstream_err,
                **({"principal": dict(self._principal)} if self._principal else {}),
            },
        )
        if isinstance(upstream_resp.get("result"), dict):
            meta = dict(upstream_resp["result"].get("_meta") or {})
            meta["clearfills"] = {
                "status": "APPROVED_AND_FORWARDED",
                "decision_id": decision.decision_id,
                "attestation_id": decision.attestation.attestation_id,
                "order_hash": dispatch.order_hash,
                "latency_ms": eval_latency_ms,
                "ledger_seq": disp_entry.seq,
                "ledger_entry_hash": disp_entry.entry_hash,
            }
            upstream_resp["result"]["_meta"] = meta
        return upstream_resp

    def confirm_held_order(self, hold_id: str, *, actor: str = "operator") -> dict[str, Any]:
        """Confirm a held order out-of-band, re-check policy, consume nonce, and forward to upstream."""
        held = self.held_store.get(hold_id)
        if held is None:
            raise KeyError(f"Held order not found: {hold_id}")
        if held.status != "pending":
            raise ValueError(f"Held order {hold_id} is already {held.status}")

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

        if self.auto_hydrate:
            self._hydrate_from_upstream()
        elif self.allow_unhydrated and self.portfolio_provider.needs_hydration(
            self.service.now(), self.service.firewall.max_snapshot_age_seconds
        ):
            self.portfolio_provider.update_account(
                PortfolioSnapshot(
                    account_id="UNHYDRATED-ALLOW-FLAG",
                    nav_usd=100_000.0,
                    cash_usd=100_000.0,
                    timestamp=self.service.now(),
                )
            )

        proposal = TradeProposal.model_validate(held.proposal)
        if canonical_order_hash(proposal) != held.order_hash:
            raise ValueError("Held order hash mismatch (integrity check failed).")

        decision = self.service.propose(
            proposal=proposal,
            portfolio=None,
            force_server_clock=True,
            principal=held.principal,
        )
        if not decision.approved or decision.attestation is None:
            return {
                "confirmed": False,
                "hold_id": hold_id,
                "reason_codes": decision.reason_codes,
                "reasons": decision.reasons,
            }

        dispatch = self.service.dispatch_check(
            attestation=decision.attestation,
            proposal=proposal,
            principal=held.principal,
        )
        if not dispatch.allowed:
            return {
                "confirmed": False,
                "hold_id": hold_id,
                "reason_codes": [dispatch.reason],
                "reasons": [f"dispatch_check rejected: {dispatch.reason}"],
            }

        upstream_resp = self._require_upstream().send_request(
            {
                "jsonrpc": "2.0",
                "id": f"__clearfills_confirm_{uuid4().hex[:12]}",
                "method": "tools/call",
                "params": {"name": held.tool_name, "arguments": held.arguments},
            },
            on_notification=self._on_upstream_notification,
        )
        self.portfolio_provider.mark_dirty()

        updated = held.model_copy(
            update={
                "status": "confirmed",
                "decided_at": self.service.now(),
                "decided_by": actor,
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
                "tool_name": held.tool_name,
            },
        )
        return {
            "confirmed": True,
            "hold_id": hold_id,
            "attestation_id": decision.attestation.attestation_id,
            "order_hash": dispatch.order_hash,
            "ledger_seq": entry.seq,
            "ledger_entry_hash": entry.entry_hash,
            "upstream_response": upstream_resp,
        }

    def reject_held_order(self, hold_id: str, *, actor: str = "operator", reason: str = "Rejected by operator") -> HeldOrder:
        held = self.held_store.get(hold_id)
        if held is None:
            raise KeyError(f"Held order not found: {hold_id}")
        if held.status != "pending":
            raise ValueError(f"Held order {hold_id} is already {held.status}")
        updated = held.model_copy(
            update={
                "status": "rejected",
                "decided_at": self.service.now(),
                "decided_by": actor,
                "decision_reason": reason,
            }
        )
        self.held_store.update(updated)
        self.service.ledger.append(
            event_type="HELD_ORDER_REJECTED",
            actor=actor,
            payload={"hold_id": hold_id, "order_hash": held.order_hash, "reason": reason},
        )
        return updated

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
            tools = ((resp.get("result") or {}).get("tools")) or []
            for tool in tools:
                if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                    self._available_tools.add(tool["name"])
            return resp

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not tool_name.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing tool name")

            kind = self.adapter.classify_tool(tool_name)
            if kind == "passthrough":
                return self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)
            if kind in ("account_read", "positions_read"):
                return self._handle_read_tool(req_id, request, tool_name, kind)
            if kind == "order":
                return self._handle_order_tool(req_id, request, tool_name, arguments)

        return self._require_upstream().send_request(request, on_notification=self._on_upstream_notification)


def run_stdio_proxy(
    *,
    upstream_cmd: str | list[str],
    policy_path: Optional[str | Path] = None,
    state_dir: str | Path = ".clearfills_proxy_state",
    adapter_name: str = "alpaca",
    confirm_above_usd: Optional[float] = None,
    disable_confirm: bool = False,
    auto_hydrate: bool = True,
    allow_unhydrated: bool = False,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> int:
    """Run the stdio JSON-RPC 2.0 ClearFills MCP policy proxy loop until stdin closes."""
    policy_cfg = load_proxy_policy(
        policy_path,
        confirm_above_usd=confirm_above_usd,
        disable_confirm=disable_confirm,
    )
    adapter = get_adapter(adapter_name)
    provider = PassivePortfolioProvider()
    state_path = Path(state_dir)
    service = FirewallService.from_data_dir(
        data_dir=state_path,
        policy=policy_cfg.policy,
        initialize_armed=True,
        portfolio_provider=provider,
    )
    held_store = HeldOrderStore(state_path / "held_orders.json")

    def forward_notification(note: dict[str, Any]) -> None:
        stdout.write(json.dumps(note) + "\n")
        stdout.flush()

    upstream = SubprocessMCPClient(upstream_cmd)
    engine = MCPProxyEngine(
        service=service,
        adapter=adapter,
        upstream=upstream,
        portfolio_provider=provider,
        held_store=held_store,
        confirm_above_usd=policy_cfg.human_confirm_above_usd,
        auto_hydrate=auto_hydrate,
        allow_unhydrated=allow_unhydrated,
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
