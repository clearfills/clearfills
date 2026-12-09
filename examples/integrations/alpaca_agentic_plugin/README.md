# ClearFills Pre-Trade Guard for `alpacahq/agentic` & `alpaca-mcp-server`

Drop-in pre-trade risk enforcement, 14-day `--observe` shadow auditing, and optional Touch ID / WebAuthn confirmation for Alpaca MCP agents (`alpacahq/agentic` and `alpacahq/alpaca-mcp-server`).

## What This Protects Against

Generic API rate limits or spend caps miss brokerage-specific failure modes at the MCP `tools/call` boundary:

| Control | How ClearFills Enforces It |
| :--- | :--- |
| **OCC `100x` option multiplier** | Detects 21-char OCC symbols (`AAPL261218C00220000`) and `place_option_order`, applying `100x` across notional, risk-per-trade, portfolio heat, and daily SQLite WAL caps. |
| **Bracket / OTO stop structure** | Enforces `order_class` in `{"bracket", "oto"}` with nested `stop_loss: {"stop_price": ...}` when `require_stop_loss: true`, rejecting bare `stop_price` payloads (`UNBRACKETED_STOP_LOSS`). |
| **Ambiguous sizing & marketable limits** | Rejects simultaneous `qty` + `notional` (`AMBIGUOUS_ORDER_SIZE`), non-finite floats (`RFC8785_NON_FINITE_REJECTED`), and aggressive limit crosses beyond `max_marketable_deviation_bps` (`MARKETABLE_LIMIT_PRICE_DEVIATION`). |
| **Split-key Ed25519 + replay block** | Binds every approved order to an RFC 8785 JCS `canonical_order_hash` with a single-use 120s nonce (`ATTESTATION_REPLAY_DETECTED` / `NONCE_ALREADY_SPENT`). |
| **Tighten-only Z3 SMT policy proof** | `clearfills prove clearfills_alpaca_policy.yaml --smt` verifies `SMT-01`..`SMT-06` over the 3-valued verdict lattice (`ALLOW < HOLD_FOR_APPROVAL < VETO`). |
| **Human hold above threshold** | Orders at or above `human_confirm_above_usd` hold out-of-band for CLI `--confirm` or `--cloud` WebAuthn Touch ID co-signing. |

## Files in This Bundle

- [`clearfills_alpaca_policy.yaml`](clearfills_alpaca_policy.yaml): Fail-closed `RiskPolicy` (`allow_market_orders: false`, `require_stop_loss: true`, `$25,000` per-order cap, `$100,000` daily SQLite WAL cap, `$10,000` confirmation hold).
- [`mcp_config.json`](mcp_config.json): Drop-in MCP client config (`alpaca-clearfills-observe` and `alpaca-clearfills-enforce`) passing credentials strictly via `--upstream-env`.
- [`verify_alpaca_guard.py`](verify_alpaca_guard.py): Offline verification script testing adapter spec validation, Z3 SMT policy proof, `--observe` shadow reporting, OCC `100x` catch, `oto`/`bracket` validation, and `qty`+`notional` rejection.
- [`ISSUE_133_135_DRAFT_COMMENT.md`](ISSUE_133_135_DRAFT_COMMENT.md): Ready-to-post technical note for `alpacahq/alpaca-mcp-server` issues `#133` and `#135`.

## Quickstart

### 1. Prove the Policy with Z3 SMT

```bash
clearfills prove examples/integrations/alpaca_agentic_plugin/clearfills_alpaca_policy.yaml --smt
clearfills validate-adapter examples/adapters/alpaca_mcp.yaml
```

### 2. Run the Offline Verification Suite

```bash
python examples/integrations/alpaca_agentic_plugin/verify_alpaca_guard.py
```

### 3. Start in 14-Day Shadow Audit Mode (`--observe`)

Shadow mode evaluates every `alpaca-mcp-server` order through `FirewallService` and writes `OBSERVE_WOULD_VETO` / `OBSERVE_WOULD_ALLOW` to `audit_ledger.jsonl` without blocking orders:

```bash
clearfills proxy \
  --observe \
  --adapter alpaca \
  --policy examples/integrations/alpaca_agentic_plugin/clearfills_alpaca_policy.yaml \
  --state-dir /var/lib/clearfills/alpaca-observe \
  --upstream-env APCA_API_KEY_ID \
  --upstream-env APCA_API_SECRET_KEY \
  --upstream-env APCA_API_BASE_URL \
  --upstream "uvx alpaca-mcp-server"

# Summarize caught exposure after running:
clearfills proxy --report --state-dir /var/lib/clearfills/alpaca-observe
```

### 4. Switch to Active Enforcement (Plus Optional Touch ID Hold)

Remove `--observe` and add `--cloud` (with pinned `--passkey-spki` from `clearfills link-desk --verify-cloud`) when ready to enforce limits and require WebAuthn co-signing above `$10,000`:

```bash
clearfills proxy \
  --adapter alpaca \
  --policy examples/integrations/alpaca_agentic_plugin/clearfills_alpaca_policy.yaml \
  --state-dir /var/lib/clearfills/alpaca-enforce \
  --confirm-above-usd 10000 \
  --upstream-env APCA_API_KEY_ID \
  --upstream-env APCA_API_SECRET_KEY \
  --upstream-env APCA_API_BASE_URL \
  --upstream "uvx alpaca-mcp-server"
```

Note on local key isolation: if a coding agent shares your desktop OS user account and shell environment, it can read `APCA_API_KEY_ID` / `APCA_API_SECRET_KEY` directly from `~/.zshrc` or `.env`. For live funds, run the proxy inside the hardened `UID 10001` container in [`../../../deploy/docker-mcp-catalog/`](../../../deploy/docker-mcp-catalog/).

Note on `alpacahq/agentic`: `alpacahq/agentic` ships hosted OAuth MCP plugins (`alpaca-trading`, `alpaca-broker`) alongside local MCP workflows. When running `alpaca-mcp-server` locally over stdio (or via `clearfills wrap`), copy an entry from [`mcp_config.json`](mcp_config.json) into `.mcp.json` or `.cursor/mcp.json`.
