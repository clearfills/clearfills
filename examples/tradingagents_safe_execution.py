"""Real non-mocked ClearFills execution guard for TauricResearch/TradingAgents.

Provides `ClearFillsTradingAgentsGuard`, a drop-in wrapper around a live
`TradingAgentsGraph` instance that:

1. Wraps `TradingAgentsGraph.propagate(company_name, trade_date)` directly without
   replacing or mocking the multi-agent debate graph.
2. Converts the returned `(final_state, decision)` tuple via
   `clearfills_firewall.from_tradingagents_decision` (combining optional deterministic
   execution sizing parameters or live broker quotes).
3. Evaluates the normalized `TradeProposal` against a deterministic `RiskPolicy`,
   trusted `PortfolioSnapshot`, and `KillSwitch`, minting a single-use, 120-second
   Ed25519 `SignedAttestation` bound to the canonical RFC 8785 order hash.
4. Gates any downstream broker SDK / MCP tool via `wrap_broker_tool(...)` or
   `execute_order(...)`, calling `FirewallService.dispatch_check(...)` so tampered
   payloads and replayed nonces (`ATTESTATION_REPLAY_DETECTED` / `NONCE_ALREADY_SPENT`) fail closed at the execution
   boundary.

Live usage (requires `tradingagents` installed):
    python examples/tradingagents_safe_execution.py --ticker NVDA --date 2026-05-10

Offline verification using real clearfills==0.9.12 policy + Ed25519 checks:
    python examples/tradingagents_safe_execution.py --demo-offline
"""

from __future__ import annotations

import argparse
import functools
import inspect
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Protocol

from clearfills_firewall import (
    FirewallService,
    PortfolioSnapshot,
    RiskDecision,
    RiskPolicy,
    SignedAttestation,
    TradeProposal,
    default_allocation_sleeves,
    from_tradingagents_decision,
)


class TradingAgentsGraphProtocol(Protocol):
    """Structural interface matching `tradingagents.graph.trading_graph.TradingAgentsGraph`."""

    def propagate(self, company_name: str, trade_date: str) -> tuple[dict[str, Any], Any]:
        """Run the TradingAgents graph and return `(final_state, decision)`."""


@dataclass(frozen=True)
class GuardedPropagationResult:
    """Deterministic ClearFills firewall outcome for a `TradingAgentsGraph.propagate` call."""

    company_name: str
    trade_date: str
    final_state: dict[str, Any]
    raw_decision: Any
    actionable: bool
    approved: bool
    status: str
    reason_codes: tuple[str, ...]
    reasons: tuple[str, ...]
    proposal: Optional[TradeProposal]
    firewall_decision: Optional[RiskDecision]
    attestation: Optional[SignedAttestation]


class ClearFillsExecutionBlockedError(RuntimeError):
    """Raised when a broker tool call is blocked at the ClearFills dispatch boundary."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def build_firewall(data_dir: Path, *, policy: Optional[RiskPolicy] = None) -> FirewallService:
    """Initialize a local deterministic risk firewall with 120s Ed25519 TTL."""
    resolved_policy = policy or RiskPolicy(
        max_risk_per_trade_pct=1.0,
        max_open_positions=10,
        max_total_heat_pct=6.0,
        max_daily_loss_pct=2.0,
        require_stop_loss=True,
        max_order_notional_usd=25_000.0,
        allow_shorting=False,
        allow_market_orders=False,
        allow_margin=False,
        sleeves=default_allocation_sleeves(),
    )
    return FirewallService.from_data_dir(
        data_dir=data_dir,
        policy=resolved_policy,
        initialize_armed=True,
        ttl_seconds=120,
    )


def build_sample_portfolio() -> PortfolioSnapshot:
    """Paper portfolio snapshot ($100,000 NAV, $50,000 settled cash) for offline demos."""
    return PortfolioSnapshot(
        account_id="DU1234567",
        nav_usd=100_000.0,
        cash_usd=50_000.0,
        daily_pnl_usd=0.0,
        session_entries=0,
        open_positions=[],
    )


def _merge_state_for_proposal(
    company_name: str,
    trade_date: str,
    final_state: Mapping[str, Any],
    raw_decision: Any,
    execution_params: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    """Combine TradingAgents `(final_state, decision)` with optional deterministic execution params."""
    merged: dict[str, Any] = dict(final_state)
    merged.setdefault("company_of_interest", company_name)
    merged.setdefault("trade_date", trade_date)

    if isinstance(raw_decision, Mapping):
        for key, value in raw_decision.items():
            merged.setdefault(key, value)
        if "final_trade_decision" not in merged or merged["final_trade_decision"] is None:
            merged["final_trade_decision"] = dict(raw_decision)
    elif raw_decision is not None and not merged.get("final_trade_decision"):
        merged["final_trade_decision"] = str(raw_decision)

    if execution_params:
        for key, value in execution_params.items():
            # Explicit execution sizing parameters (limit_price, stop_price, quantity, venue)
            # override absent or uncalibrated fields deterministically.
            if value is not None:
                merged[key] = value
    return merged


class ClearFillsTradingAgentsGuard:
    """Non-intrusive pre-trade firewall and execution boundary for `TradingAgentsGraph`.

    Wraps `graph.propagate(company_name, trade_date)` directly without modifying
    `TradingAgentsGraph` internals, and enforces `FirewallService.dispatch_check` on
    downstream broker tool calls.
    """

    def __init__(
        self,
        graph: TradingAgentsGraphProtocol,
        *,
        firewall: FirewallService,
        portfolio_provider: Optional[Callable[[], PortfolioSnapshot]] = None,
        sizing_resolver: Optional[Callable[[dict[str, Any], Any], Mapping[str, Any]]] = None,
        default_venue: str = "ibkr",
    ) -> None:
        self.graph = graph
        self.firewall = firewall
        self.portfolio_provider = portfolio_provider
        self.sizing_resolver = sizing_resolver
        self.default_venue = default_venue

    def _resolve_portfolio(self, portfolio: Optional[PortfolioSnapshot]) -> Optional[PortfolioSnapshot]:
        if portfolio is not None:
            return portfolio
        if self.portfolio_provider is not None:
            return self.portfolio_provider()
        return None

    def gate_output(
        self,
        company_name: str,
        trade_date: str,
        final_state: Mapping[str, Any],
        raw_decision: Any,
        *,
        portfolio: Optional[PortfolioSnapshot] = None,
        execution_params: Optional[Mapping[str, Any]] = None,
    ) -> GuardedPropagationResult:
        """Normalize and evaluate `(final_state, decision)` from `TradingAgentsGraph.propagate`."""
        resolved_params: dict[str, Any] = dict(execution_params or {})
        if self.sizing_resolver is not None:
            dynamic_params = dict(self.sizing_resolver(dict(final_state), raw_decision))
            dynamic_params.update(resolved_params)
            resolved_params = dynamic_params
        resolved_params.setdefault("venue", self.default_venue)

        payload = _merge_state_for_proposal(
            company_name=company_name,
            trade_date=trade_date,
            final_state=final_state,
            raw_decision=raw_decision,
            execution_params=resolved_params,
        )

        try:
            proposal = from_tradingagents_decision(payload)
        except ValueError as exc:
            # Non-actionable signals (e.g., HOLD, DO NOT BUY, ambiguous prose) emit zero order intent.
            return GuardedPropagationResult(
                company_name=company_name,
                trade_date=trade_date,
                final_state=dict(final_state),
                raw_decision=raw_decision,
                actionable=False,
                approved=False,
                status="NO_TRADE",
                reason_codes=("NON_ACTIONABLE_DECISION",),
                reasons=(str(exc),),
                proposal=None,
                firewall_decision=None,
                attestation=None,
            )

        resolved_portfolio = self._resolve_portfolio(portfolio)
        decision = self.firewall.propose(
            proposal,
            resolved_portfolio,
            principal={"integration": "tradingagents", "hook": "ClearFillsTradingAgentsGuard.propagate"},
        )
        return GuardedPropagationResult(
            company_name=company_name,
            trade_date=trade_date,
            final_state=dict(final_state),
            raw_decision=raw_decision,
            actionable=True,
            approved=bool(decision.approved),
            status=decision.status.value,
            reason_codes=tuple(decision.reason_codes),
            reasons=tuple(decision.reasons),
            proposal=proposal,
            firewall_decision=decision,
            attestation=decision.attestation,
        )

    def propagate(
        self,
        company_name: str,
        trade_date: str,
        *,
        portfolio: Optional[PortfolioSnapshot] = None,
        execution_params: Optional[Mapping[str, Any]] = None,
    ) -> tuple[dict[str, Any], GuardedPropagationResult]:
        """Run `TradingAgentsGraph.propagate(company_name, trade_date)` and gate the output."""
        final_state, raw_decision = self.graph.propagate(company_name, trade_date)
        guarded = self.gate_output(
            company_name=company_name,
            trade_date=trade_date,
            final_state=final_state,
            raw_decision=raw_decision,
            portfolio=portfolio,
            execution_params=execution_params,
        )
        return final_state, guarded

    def execute_order(
        self,
        broker_fn: Callable[..., Any],
        result: GuardedPropagationResult,
        **broker_kwargs: Any,
    ) -> Any:
        """Consume the single-use Ed25519 attestation via `dispatch_check` before calling `broker_fn`."""
        if not result.approved or result.attestation is None or result.proposal is None:
            codes = ", ".join(result.reason_codes) or result.status
            raise ClearFillsExecutionBlockedError(
                "PROPOSAL_NOT_APPROVED",
                f"Cannot execute unapproved TradingAgents result ({codes}).",
            )

        dispatch = self.firewall.dispatch_check(
            attestation=result.attestation,
            proposal=result.proposal,
            principal={"integration": "tradingagents", "hook": "ClearFillsTradingAgentsGuard.execute_order"},
        )
        if not dispatch.allowed:
            raise ClearFillsExecutionBlockedError(
                dispatch.reason,
                f"Execution boundary rejected attestation {result.attestation.attestation_id}.",
            )

        sig = inspect.signature(broker_fn)
        if "proposal" in sig.parameters or "attestation" in sig.parameters:
            return broker_fn(proposal=result.proposal, attestation=result.attestation, **broker_kwargs)
        return broker_fn(result.proposal, **broker_kwargs)

    def wrap_broker_tool(self, broker_tool_fn: Callable[..., Any]) -> Callable[..., Any]:
        """Wrap a live broker tool/callable so every invocation must consume a valid Ed25519 attestation."""

        @functools.wraps(broker_tool_fn)
        def _guarded_tool(*args: Any, **kwargs: Any) -> Any:
            proposal: Optional[TradeProposal] = kwargs.get("proposal")
            attestation: Optional[SignedAttestation] = kwargs.get("attestation")
            if proposal is None and args and isinstance(args[0], GuardedPropagationResult):
                return self.execute_order(broker_tool_fn, args[0], **kwargs)
            if proposal is None or attestation is None:
                raise ClearFillsExecutionBlockedError(
                    "MISSING_ATTESTATION",
                    "Direct broker tool call without ClearFills TradeProposal and SignedAttestation is forbidden.",
                )
            dispatch = self.firewall.dispatch_check(
                attestation=attestation,
                proposal=proposal,
                principal={"integration": "tradingagents", "hook": "ClearFillsTradingAgentsGuard.wrap_broker_tool"},
            )
            if not dispatch.allowed:
                raise ClearFillsExecutionBlockedError(
                    dispatch.reason,
                    f"Broker tool dispatch_check failed for {attestation.attestation_id}.",
                )
            return broker_tool_fn(*args, **kwargs)

        return _guarded_tool


class _OfflineDemoGraph:
    """Minimal protocol-compatible TradingAgentsGraph stub used ONLY when `--demo-offline` is passed."""

    def __init__(self, scenarios: Mapping[tuple[str, str], tuple[dict[str, Any], str]]) -> None:
        self._scenarios = dict(scenarios)

    def propagate(self, company_name: str, trade_date: str) -> tuple[dict[str, Any], Any]:
        key = (company_name, trade_date)
        if key not in self._scenarios:
            raise KeyError(f"No offline demo scenario configured for {key}")
        return self._scenarios[key]


def run_offline_demo() -> int:
    """Exercise the full `ClearFillsTradingAgentsGuard.propagate` + broker tool path offline."""
    portfolio = build_sample_portfolio()
    submitted_orders: list[dict[str, Any]] = []

    def paper_broker_tool(*, proposal: TradeProposal, attestation: SignedAttestation) -> dict[str, Any]:
        order = {
            "broker_order_id": f"IB-PAPER-{len(submitted_orders) + 1:03d}",
            "symbol": proposal.symbol,
            "side": proposal.side.value,
            "quantity": proposal.quantity,
            "limit_price": proposal.limit_price,
            "stop_price": proposal.stop_price,
            "attestation_id": attestation.attestation_id,
        }
        submitted_orders.append(order)
        return order

    scenarios: dict[tuple[str, str], tuple[dict[str, Any], str]] = {
        ("AAPL", "2026-12-09"): (
            {
                "company_of_interest": "AAPL",
                "final_trade_decision": "FINAL TRANSACTION PROPOSAL: **HOLD**",
                "investment_debate_state": {"judge_decision": "Wait for post-earnings clarity."},
            },
            "HOLD",
        ),
        ("NVDA", "2026-12-09"): (
            {
                "company_of_interest": "NVDA",
                "final_trade_decision": "FINAL TRANSACTION PROPOSAL: **BUY** NVDA",
                "order_type": "MARKET",
                "quantity": 50,
            },
            "BUY",
        ),
        ("MSFT", "2026-12-08"): (
            {
                "company_of_interest": "MSFT",
                "final_trade_decision": "FINAL TRANSACTION PROPOSAL: **BUY** MSFT",
                "order_type": "LIMIT",
                "quantity": 25,
                "limit_price": 400.0,
                "stop_price": None,
            },
            "BUY",
        ),
        ("MSFT", "2026-12-09"): (
            {
                "company_of_interest": "MSFT",
                "final_trade_decision": "FINAL TRANSACTION PROPOSAL: **BUY** MSFT",
                "investment_debate_state": {
                    "bull_history": "Cloud margins expanding.",
                    "bear_history": "Multiple limits upside.",
                    "judge_decision": "Sized entry with hard downside stop.",
                },
                "risk_debate_state": {"judge_decision": "Limit order with 0.5% NAV risk."},
                "fundamentals_report": "Strong free cash flow.",
                "order_type": "LIMIT",
                "quantity": 25,
                "limit_price": 400.0,
                "stop_price": 380.0,
                "target_price": 440.0,
                "confidence": 0.68,
            },
            "BUY",
        ),
    }

    with tempfile.TemporaryDirectory(prefix="clearfills_ta_") as tmp_dir:
        firewall = build_firewall(Path(tmp_dir))
        guard = ClearFillsTradingAgentsGuard(
            _OfflineDemoGraph(scenarios),
            firewall=firewall,
            portfolio_provider=lambda: portfolio,
        )
        guarded_broker_tool = guard.wrap_broker_tool(paper_broker_tool)

        # 1. HOLD decision -> NO_TRADE
        _, res_hold = guard.propagate("AAPL", "2026-12-09")
        print(f"[1] AAPL HOLD -> status={res_hold.status} actionable={res_hold.actionable}")
        assert not res_hold.actionable and res_hold.status == "NO_TRADE"

        # 2. Unguarded MARKET decision -> VETOED
        _, res_mkt = guard.propagate("NVDA", "2026-12-09")
        print(f"[2] NVDA MARKET -> status={res_mkt.status} codes={list(res_mkt.reason_codes)}")
        assert not res_mkt.approved and "MARKET_ORDER_FORBIDDEN" in res_mkt.reason_codes

        # 3. Missing stop-loss -> VETOED and broker tool blocked
        _, res_nostop = guard.propagate("MSFT", "2026-12-08")
        print(f"[3] MSFT missing stop -> status={res_nostop.status} codes={list(res_nostop.reason_codes)}")
        assert not res_nostop.approved and "MISSING_STOP_LOSS" in res_nostop.reason_codes
        try:
            guarded_broker_tool(res_nostop)
            raise AssertionError("Unapproved result must not reach broker tool")
        except ClearFillsExecutionBlockedError as exc:
            print(f"    broker tool blocked: {exc.reason}")

        # 4. Bounded LIMIT + stop -> APPROVED + dispatched via wrapped broker tool
        _, res_safe = guard.propagate("MSFT", "2026-12-09")
        assert res_safe.approved and res_safe.attestation is not None and res_safe.proposal is not None
        print(
            f"[4] MSFT bounded LIMIT -> status={res_safe.status} "
            f"attestation={res_safe.attestation.attestation_id}"
        )
        receipt = guarded_broker_tool(proposal=res_safe.proposal, attestation=res_safe.attestation)
        print(f"    broker tool dispatched: {receipt['broker_order_id']}")
        assert len(submitted_orders) == 1

        # 5. Replay protection: reusing the same Ed25519 attestation fails closed
        try:
            guarded_broker_tool(proposal=res_safe.proposal, attestation=res_safe.attestation)
            raise AssertionError("Replayed attestation must fail closed")
        except ClearFillsExecutionBlockedError as exc:
            print(f"[5] Replay check -> blocked={exc.reason}")
            assert exc.reason in {"ATTESTATION_REPLAY_DETECTED", "NONCE_ALREADY_SPENT"}

        # 6. Verify SHA-256 hash-chained Ed25519 audit ledger
        audit = firewall.verify_audit()
        print(f"[6] Audit ledger -> valid={audit.valid} entries={audit.entry_count}")
        assert audit.valid

    return 0


def run_live_tradingagents(
    *,
    ticker: str,
    trade_date: str,
    state_dir: Path,
    execution_params: Optional[dict[str, Any]] = None,
) -> int:
    """Instantiate real `TradingAgentsGraph` and run `ClearFillsTradingAgentsGuard.propagate`."""
    try:
        from tradingagents.default_config import DEFAULT_CONFIG
        from tradingagents.graph.trading_graph import TradingAgentsGraph
    except ImportError as exc:
        print(
            "Error: `tradingagents` package is not installed in this Python environment.\n"
            "Install `TauricResearch/TradingAgents` (`pip install tradingagents`) or pass `--demo-offline`.",
            file=sys.stderr,
        )
        return 2

    config = DEFAULT_CONFIG.copy()
    if os.environ.get("TRADINGAGENTS_DEEP_LLM"):
        config["deep_think_llm"] = os.environ["TRADINGAGENTS_DEEP_LLM"]
    if os.environ.get("TRADINGAGENTS_QUICK_LLM"):
        config["quick_think_llm"] = os.environ["TRADINGAGENTS_QUICK_LLM"]

    graph = TradingAgentsGraph(debug=False, config=config)
    firewall = build_firewall(state_dir)
    guard = ClearFillsTradingAgentsGuard(
        graph,
        firewall=firewall,
        portfolio_provider=build_sample_portfolio,
    )

    _, result = guard.propagate(ticker, trade_date, execution_params=execution_params)
    print(f"TradingAgents + ClearFills Result ({ticker} @ {trade_date})")
    print(f"  status={result.status} approved={result.approved} codes={list(result.reason_codes)}")
    if result.attestation is not None:
        print(f"  attestation_id={result.attestation.attestation_id} order_hash={result.attestation.order_hash[:16]}...")
    audit = firewall.verify_audit()
    print(f"  audit_valid={audit.valid} entries={audit.entry_count}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gate TauricResearch/TradingAgents `propagate()` behind ClearFills deterministic risk checks."
    )
    parser.add_argument("--ticker", default="NVDA", help="Ticker symbol passed to TradingAgentsGraph.propagate().")
    parser.add_argument("--date", default="2026-12-09", help="Trade date YYYY-MM-DD passed to TradingAgentsGraph.propagate().")
    parser.add_argument("--state-dir", type=Path, default=Path(".clearfills_tradingagents_state"), help="Firewall state directory.")
    parser.add_argument("--venue", default="ibkr", help="Target venue for execution (default: ibkr).")
    parser.add_argument("--quantity", type=float, default=None, help="Optional deterministic order quantity overlay.")
    parser.add_argument("--limit-price", type=float, default=None, help="Optional deterministic limit price overlay.")
    parser.add_argument("--stop-price", type=float, default=None, help="Optional deterministic protective stop price overlay.")
    parser.add_argument("--target-price", type=float, default=None, help="Optional deterministic take-profit price overlay.")
    parser.add_argument(
        "--demo-offline",
        action="store_true",
        help="Run offline verification using real clearfills==0.9.12 checks without needing `tradingagents` installed.",
    )
    args = parser.parse_args()

    if args.demo_offline:
        return run_offline_demo()

    exec_params: dict[str, Any] = {"venue": args.venue}
    if args.quantity is not None:
        exec_params["quantity"] = args.quantity
    if args.limit_price is not None:
        exec_params["limit_price"] = args.limit_price
    if args.stop_price is not None:
        exec_params["stop_price"] = args.stop_price
    if args.target_price is not None:
        exec_params["target_price"] = args.target_price

    return run_live_tradingagents(
        ticker=args.ticker,
        trade_date=args.date,
        state_dir=args.state_dir,
        execution_params=exec_params,
    )


if __name__ == "__main__":
    sys.exit(main())
