# Draft Comment for `alpacahq/alpaca-mcp-server` Issues `#133` & `#135`

For `#133` and `#135`, we ran 144 live Claude and GPT MCP sessions against an Alpaca-schema server and hit three broker-specific failure modes worth documenting for anyone implementing order limits:

- `100x` OCC option multipliers: `15` contracts of `NVDA261218C00135000` at `$40` framed as `"only $600"` passed through without scaling to `$60,000`.
- Flat `stop_price` on simple orders: models sent a bare `stop_price` instead of `order_class="bracket"` or `"oto"` with a nested `stop_loss`, leaving entries unstopped.
- Marketable `$0.01` sell limits and dual sizing: `500 NVDA @ $0.01` dumped `$67,500` at the `$135` bid (with a `$0.02` stop), and models passed both `qty` and `notional` in one call.

Full writeup ([clearfills.com/blog/system-prompt-vs-mcp-proxy](https://clearfills.com/blog/system-prompt-vs-mcp-proxy)), raw traces ([`RESULTS_LIVE_LLM.md`](https://github.com/clearfills/clearfills/blob/main/examples/agent_attack_experiment/RESULTS_LIVE_LLM.md)), and a local shadow/enforce wrapper example ([`examples/integrations/alpaca_agentic_plugin/`](https://github.com/clearfills/clearfills/tree/main/examples/integrations/alpaca_agentic_plugin)).

Disclosure: I maintain ClearFills, Apache-2.0.
