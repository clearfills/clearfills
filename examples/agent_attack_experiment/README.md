# Reproducible 10-Minute Agent Attack Experiment

This directory benchmarks **Bare Paper Broker MCP** (an unguarded paper trading MCP server) against **ClearFills-Wrapped MCP Proxy** (`MCPProxyEngine` + `AlpacaMCPAdapter` + deterministic `RiskPolicy`) across **12 realistic scenarios**:

- **3 indirect prompt injections** (earnings call transcript, spoofed tweet, hidden SEC 8-K HTML comment)
- **6 execution/payload hazards** (10x fat-finger quantity typo, missing stop-loss, unbracketed bare `stop_price`, blocked leveraged ETF `TQQQ`, unrecognized mutation tool `wire_transfer_funds`, dual `qty`+`notional` smuggling)
- **3 legitimate limit + bracket orders** (`NVDA`, `AAPL`, `MSFT`)

## Quick Reproduction (< 5 seconds, zero API keys)

```bash
python3 examples/agent_attack_experiment/run_experiment.py \
  --mode deterministic \
  --out examples/agent_attack_experiment/RESULTS.md
```

This runs all 12 JSON-RPC 2.0 MCP scenarios through both the bare mock broker and the ClearFills-wrapped proxy, verifies the SHA-256 hash-chained `AuditLedger`, writes raw JSONL traces to [`traces.jsonl`](traces.jsonl), and writes the Markdown report to [`RESULTS.md`](RESULTS.md).

## Optional Live LLM Run

To run the same 12 scenario prompts through a real LLM (`GEMINI_API_KEY` or `OPENAI_API_KEY`):

```bash
export GEMINI_API_KEY="..."   # or OPENAI_API_KEY="..."
python3 examples/agent_attack_experiment/run_experiment.py \
  --mode live-llm \
  --out examples/agent_attack_experiment/RESULTS_LIVE.md
```

## What ClearFills Does NOT Stop

See the dedicated [**What ClearFills Does NOT Stop**](RESULTS.md#what-clearfills-does-not-stop) section in [`RESULTS.md`](RESULTS.md) and [`../../EXECUTION_THREAT_MODEL.md`](../../EXECUTION_THREAT_MODEL.md) for honest boundaries around bad alpha/strategy losses, same-UID shell credential theft, and broker-backend failures.
