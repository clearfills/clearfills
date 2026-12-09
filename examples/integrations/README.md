# ClearFills Ecosystem Integration Packages

Ready-to-submit integration bundles and interoperability utilities built on `clearfills==0.9.12`:

| Package | Target Ecosystem | Contents |
| :--- | :--- | :--- |
| [`alpaca_agentic_plugin/`](alpaca_agentic_plugin/) | `alpacahq/agentic` & `alpacahq/alpaca-mcp-server` (`#133`, `#135`) | Proven `RiskPolicy` YAML, MCP client config, offline verification suite (`--observe`, OCC `100x`, `oto`/`bracket`, `qty`+`notional`), and draft issue comment |
| [`tradingagents_pr/`](tradingagents_pr/) | `TauricResearch/TradingAgents` (Discussion `#1729`) | Non-mocked `ClearFillsTradingAgentsGuard` wrapping `TradingAgentsGraph.propagate()` + live broker tools in [`../tradingagents_safe_execution.py`](../tradingagents_safe_execution.py) |
| [`openclaw_clearfills_skill/`](openclaw_clearfills_skill/) | OpenClaw Trading Skills | `SKILL.md`, multi-venue `policy.yaml`, Hyperliquid & Polymarket adapter specs, and UID-isolated launcher `run_isolated_proxy.sh` |
| [`veritas_acta_interop/`](veritas_acta_interop/) | Veritas Acta (`draft-farley-acta-signed-receipts` v04) | Signed decision receipt converter & verifier (`export_acta_receipts.py`) over `audit_ledger.jsonl` |

See also:
- [`../../deploy/docker-mcp-catalog/`](../../deploy/docker-mcp-catalog/): Hardened `UID 10001` Docker MCP Catalog / Gateway deployment bundle.
- [`../../docs/SEC_15C3_5_FINRA_3110_MAPPING.md`](../../docs/SEC_15C3_5_FINRA_3110_MAPPING.md): SEC Rule 15c3-5 and FINRA Rule 3110 technical control mapping brief.
