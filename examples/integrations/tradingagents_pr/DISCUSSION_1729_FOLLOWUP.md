# Follow-up Draft for `TauricResearch/TradingAgents` Discussion `#1729`

Following up on Discussion `#1729`: we replaced the earlier static-dict snippet with a direct non-mocked wrapper around `TradingAgentsGraph.propagate(company_name, trade_date)` and downstream broker tool calls in [`examples/tradingagents_safe_execution.py`](../../tradingagents_safe_execution.py).

## What Changed

Rather than passing a handcrafted dictionary into `from_tradingagents_decision()`, `ClearFillsTradingAgentsGuard` wraps a real `TradingAgentsGraph` instance directly:

1. **Intercepts `propagate(company_name, trade_date)`:** Calls `self.graph.propagate(company_name, trade_date)`, reads the returned `(final_state, decision)` tuple, cleanly skips non-actionable `HOLD` outputs (`NO_TRADE`), and normalizes `BUY`/`SELL` proposals against a deterministic `RiskPolicy` + `PortfolioSnapshot`.
2. **Fail-closed on uncalibrated LLM prose:** If `final_state` emits a `BUY` without deterministic `limit_price` and `stop_price` (either structured fields or an explicit execution sizing overlay), the firewall deterministically vetoes it (`MISSING_REFERENCE_PRICE` / `MISSING_STOP_LOSS`) instead of guessing prices or sending a `MARKET` order.
3. **Gates live broker tool calls (`wrap_broker_tool` / `execute_order`):** Every broker SDK or MCP tool invocation must verify and atomically consume the single-use 120s Ed25519 `SignedAttestation` (`dispatch_check`). Any tampered order (`ORDER_HASH_MISMATCH`) or replayed token fails closed (`ATTESTATION_REPLAY_DETECTED` locally / `NONCE_ALREADY_SPENT` on Cloud endpoints).

## Minimal Usage

```python
from pathlib import Path
from tradingagents.default_config import DEFAULT_CONFIG
from tradingagents.graph.trading_graph import TradingAgentsGraph
from examples.tradingagents_safe_execution import (
    ClearFillsTradingAgentsGuard,
    build_firewall,
    build_sample_portfolio,
)

ta = TradingAgentsGraph(debug=False, config=DEFAULT_CONFIG.copy())
guard = ClearFillsTradingAgentsGuard(
    ta,
    firewall=build_firewall(Path(".clearfills_state")),
    portfolio_provider=build_sample_portfolio,  # swap for IBKR/Alpaca PortfolioProvider
)

final_state, gated = guard.propagate(
    "NVDA",
    "2026-12-09",
    execution_params={"quantity": 25, "limit_price": 135.0, "stop_price": 128.0},
)
if gated.approved:
    guard.execute_order(submit_to_broker, gated)
```

For quick local verification without LLM API keys or `tradingagents` installed:

```bash
python examples/tradingagents_safe_execution.py --demo-offline
```
