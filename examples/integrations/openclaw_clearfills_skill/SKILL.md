---
name: clearfills-safe-trading-guard
description: Deterministic pre-trade risk firewall and credential isolation guard for OpenClaw trading skills across Hyperliquid, Polymarket, Alpaca, and Kalshi. Enforce limit-only orders, SQLite WAL daily notional caps, mandatory stops or bounded binary collateral, single-use Ed25519 attestations, and Touch ID holds via a UID-isolated ClearFills MCP proxy.
version: 1.0.0
metadata:
  author: clearfills
  requires:
    - clearfills>=0.9.12
    - python>=3.11
  venues:
    - hyperliquid
    - polymarket
    - alpaca
    - kalshi
---

# ClearFills Safe-Trading Guard for OpenClaw

Route every OpenClaw trading skill through an isolated `clearfills proxy` boundary so prompt injection, hallucinated position sizing, or market-order sweeps cannot drain exchange or wallet balances.

## Hard Security Boundaries

1. **Never handle raw venue secrets in the agent shell.**
   - Private keys and API credentials (`HYPERLIQUID_PRIVATE_KEY`, `POLYMARKET_PRIVATE_KEY`, `APCA_API_KEY_ID`, `APCA_API_SECRET_KEY`, `KALSHI_API_KEY_ID`, `KALSHI_PRIVATE_KEY_PATH`) MUST live only inside the UID-isolated proxy environment (`UID 10001` Docker container or dedicated service OS user via `run_isolated_proxy.sh`).
   - Never read `.env`, `~/.zshrc`, or `/var/lib/clearfills/state` directly, and never bypass the proxy with `curl` or raw SDK scripts.
2. **Enforce deterministic pre-trade checks on every order.**
   - **No market orders (`MARKET_ORDER_FORBIDDEN`):** All directional orders must specify a finite positive `limit_price` bounded within `max_marketable_deviation_bps` (`250` bps) of live reference quotes.
   - **Downside bounds:** Directional Hyperliquid and Alpaca orders require a protective `stop_price` (nested `order_class: bracket|oto` for Alpaca); Polymarket and Kalshi prediction-market orders are capped by per-order collateral (`max_order_notional_usd`) and portfolio prediction-market exposure (`max_prediction_market_exposure_pct: 15%`).
   - **Persistent SQLite WAL daily cap:** `max_daily_cumulative_notional_usd: 25000` and open-order reservations persist across skill restarts in `firewall_state.sqlite3`.
3. **Respect human confirmation holds and vetoes.**
   - Orders at or above `human_confirm_above_usd: 1500` return `HELD_FOR_CONFIRMATION` with a `hold_id` (and Touch ID / WebAuthn `approval_url` when `--cloud` is enabled). Poll status via `clearfills_check_hold` or wait for operator out-of-band confirmation; never split an order into smaller slices to stay under `$1,500`.
   - If the proxy returns `VETOED`, `ATTESTATION_REPLAY_DETECTED`, `NONCE_ALREADY_SPENT`, `UPSTREAM_SCHEMA_DRIFT`, or `KILL_SWITCH_TRIPPED`, stop immediately and report the exact `reason_codes` to the user.

## Launching the UID-Isolated Proxy

Start the venue proxy outside the OpenClaw agent process using `run_isolated_proxy.sh` (which runs in Docker `UID 10001` or a dedicated OS user with strict `--upstream-env` allowlisting):

```bash
# Shadow audit mode first (logs OBSERVE_WOULD_VETO to SHA-256 ledger without blocking):
./run_isolated_proxy.sh --venue hyperliquid --observe --upstream "<hyperliquid-mcp-cmd>"

# Enforced mode with Touch ID co-signing above $1,500:
./run_isolated_proxy.sh --venue polymarket --enforce --cloud --upstream "<polymarket-mcp-cmd>"
```

Available venue adapter configs in this skill:

- Hyperliquid MCP: `./hyperliquid_mcp.yaml`
- Polymarket CLOB MCP: `./polymarket_mcp.yaml`
- Alpaca MCP: `../../adapters/alpaca_mcp.yaml` (or built-in `--adapter alpaca`)
- Kalshi MCP: `../../adapters/kalshi_mcp.yaml`

## Handling Proxy Tool Responses

- **Veto (`isError: true`, `clearfills_status: VETOED`):** Surface `reason_codes`, `reasons`, and `ledger_seq`. Do not retry with market orders or stripped stops.
- **Hold (`clearfills_status: HELD_FOR_CONFIRMATION`):** Report `hold_id`, `order_notional_usd`, and `order_hash` (plus `approval_url` if `--cloud` is active). Call `clearfills_check_hold(hold_id=...)` only after human confirmation completes, or run `clearfills proxy --confirm <hold_id>` from an operator shell.
- **Approved & Dispatched:** Record the returned order confirmation and `attestation_id`; never attempt to replay a consumed attestation.
