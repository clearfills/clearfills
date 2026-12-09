# Draft Comment for `alpacahq/alpaca-mcp-server` Issues `#133` & `#135`

For documenting pre-trade policy checks (`#133`) and agent order limits / human approvals (`#135`), there is an important distinction between generic API spend caps and order-level brokerage math at the MCP tool boundary.

If you put a pre-trade stdio proxy in front of `alpaca-mcp-server` (for example via [`clearfills proxy`](https://github.com/clearfills/clearfills)), four Alpaca-specific edge cases show up immediately in practice:

1. **OCC option contract multipliers (`100x`):** An order for `qty: 5` on `AAPL261218C00220000` at `limit_price: 55.0` looks like `$275` if you multiply `qty * limit_price`, while real exposure is `$27,500`. Option symbols (21-character OCC identifiers or `place_option_order`) need deterministic `100x` scaling before checking per-order caps, concentration, or portfolio heat.
2. **Alpaca `bracket` / `oto` stop-loss schema:** Sending a bare `stop_price` without `order_class` in `{"bracket", "oto"}` and nested `stop_loss: {"stop_price": ...}` can leave an equity entry unstopped upstream. Similarly, `replace_order_by_id` or `cancel_order` on a working protective stop leg can quietly strip protection after entry unless mutation/cancel calls are inspected against open order types.
3. **Payload ambiguity & reference-price checks:** Rejecting calls that pass both `qty` and `notional` (`AMBIGUOUS_ORDER_SIZE`), rejecting fake `limit_price` fields attached to `market` orders, and checking marketable limits against a hydrated quote (`get_stock_quote`) prevents agents from under-reporting notional to bypass a confirmation threshold.
4. **Tighten-only policy proofs & human sign-off:** Rather than trusting an agent-supplied boolean (`human_confirmed=true`), over-threshold orders can be held out-of-band (e.g., WebAuthn/Touch ID co-sign or CLI confirmation) bound to the RFC 8785 JCS canonical order hash with a single-use Ed25519 nonce (`ATTESTATION_REPLAY_DETECTED` / `NONCE_ALREADY_SPENT`). Policy edits can also be checked against a baseline with `clearfills prove --baseline base.yaml --smt` to verify tighten-only monotonicity before deployment.

For teams who want to audit agent behavior first without blocking existing paper flows, `clearfills proxy --observe --adapter alpaca --upstream "uvx alpaca-mcp-server"` logs `OBSERVE_WOULD_VETO` events and estimated exposure to a SHA-256 hash-chained ledger while forwarding upstream, and `--upstream-env` restricts which environment variables cross into the child server subprocess.

*(Disclosure: I maintain ClearFills, Apache-2.0 open core. Happy to share a minimal docs snippet or standalone example in `examples/` if useful for `#133`/`#135`.)*
