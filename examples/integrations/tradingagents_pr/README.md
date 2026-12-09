# ClearFills Integration for `TauricResearch/TradingAgents`

This folder packages the non-mocked `TradingAgentsGraph.propagate()` guard and execution-boundary wrapper ready to reference in `TauricResearch/TradingAgents` PRs or Discussion `#1729`.

## Architecture

```text
TradingAgentsGraph.propagate(ticker, date)
   |
   v  (final_state, raw_decision)
ClearFillsTradingAgentsGuard.gate_output(...)
   |-- HOLD / negated text -----------------> NO_TRADE (no broker call)
   |-- MARKET or missing stop-loss ---------> VETOED + SHA-256 AuditLedger
   |-- Compliant LIMIT + stop-loss ---------> APPROVED + 120s Ed25519 SignedAttestation
                                                 |
                                                 v
                                       wrap_broker_tool / execute_order
                                         -> dispatch_check() consumes nonce once
                                         -> replay fails (ATTESTATION_REPLAY_DETECTED)
```

## Files

- [`../../tradingagents_safe_execution.py`](../../tradingagents_safe_execution.py): `ClearFillsTradingAgentsGuard`, `GuardedPropagationResult`, `ClearFillsExecutionBlockedError`, live `TradingAgentsGraph` runner, and `--demo-offline` verification harness.
- [`DISCUSSION_1729_FOLLOWUP.md`](DISCUSSION_1729_FOLLOWUP.md): Ready-to-post follow-up comment for `TauricResearch/TradingAgents` Discussion `#1729`.

## Run Verification

```bash
# Offline verification against clearfills==0.9.12 (HOLD, MARKET veto, missing stop veto,
# bounded LIMIT dispatch, ATTESTATION_REPLAY_DETECTED replay defense, SHA-256 ledger verify):
python examples/tradingagents_safe_execution.py --demo-offline

# Live TradingAgents run (when `tradingagents` is installed):
python examples/tradingagents_safe_execution.py --ticker NVDA --date 2026-12-09 \
  --quantity 25 --limit-price 135.0 --stop-price 128.0
```
