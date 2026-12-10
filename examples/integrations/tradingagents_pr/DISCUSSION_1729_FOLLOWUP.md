# Follow-up Draft for `TauricResearch/TradingAgents` Discussion `#1729`

Following up on Discussion `#1729`: we replaced the earlier static-dict snippet with a direct wrapper around `TradingAgentsGraph.propagate(company_name, trade_date)` in [`examples/tradingagents_safe_execution.py`](https://github.com/clearfills/clearfills/blob/main/examples/tradingagents_safe_execution.py). `ClearFillsTradingAgentsGuard` reads the `(final_state, decision)` tuple returned by `propagate()`, skips `HOLD` outputs, evaluates `BUY`/`SELL` proposals against a deterministic `RiskPolicy` and `PortfolioSnapshot`, and rejects orders that lack an explicit limit price or protective stop instead of guessing prices or sending a market order. Approved orders receive a single-use 120s Ed25519 attestation that `execute_order` verifies and consumes before invoking the broker tool, so tampered payloads or replayed approvals fail closed.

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

To run the local verification without LLM API keys or `tradingagents` installed:

```bash
python examples/tradingagents_safe_execution.py --demo-offline
```
