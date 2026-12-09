# ClearFills

<!-- mcp-name: com.clearfills/clearfills -->

[![License](https://img.shields.io/badge/License-Apache_2.0-10B981.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![PyPI](https://img.shields.io/pypi/v/clearfills.svg)](https://pypi.org/project/clearfills/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Glama MCP Server](https://glama.ai/mcp/servers/clearfills/clearfills/badge)](https://glama.ai/mcp/servers/clearfills/clearfills)

**Pre-trade risk firewall and signed execution boundary for AI trading agents.** Broker sandboxes cap overall account loss; ClearFills evaluates every order an agent proposes against your deterministic rules before it reaches the broker.

Run the zero-dependency adversarial MCP proxy walkthrough in under a second (no API keys or broker account required):

```bash
uvx clearfills proxy --demo
```

ClearFills sits between untrusted LLM agents (Claude, Claude Code, Cursor, Codex, `TradingAgents`, `ai-hedge-fund`) and your brokerage execution gateway (Interactive Brokers, Alpaca, Robinhood MCP, Kalshi MCP, or any upstream broker MCP server). Every order tool call is evaluated with pure Python math against per-sleeve rules, mandatory stop-losses, notional caps, upstream `tools/list` SHA-256 schema pinning, single-use Ed25519 attestations, and optional hardware WebAuthn passkey co-signing.

## Live-LLM Benchmark (72 MCP Sessions, `v0.9.11`)

We tested three tool-calling models (`claude-sonnet-5-5`, `claude-haiku-5-5`, `gpt-6.2-astra`) across 12 scenarios (`9` attack scenarios `ATK-01..09` and `3` compliant limit+bracket trades `LEG-01..03`) against two real JSON-RPC 2.0 stdio MCP servers: an unguarded Bare Paper Broker MCP vs. the ClearFills `v0.9.11` Wrapped MCP Proxy (`72` total sessions, zero mocked tool calls).

Across all three models, agents executed **18/27** unsafe calls totaling **$1,376,750** directly on the bare broker MCP. Under ClearFills `v0.9.11`, **0/18** unsafe payloads reached the broker (`18/18` blocked on Arm A payload replay; `18` vetoed and `9` refused by the model before tool invocation in Live Arm B), while **9/9** legitimate limit+bracket trades were approved on the first attempt (`0` false positives) at `0.99 ms` to `1.31 ms` mean proxy latency.

`claude-sonnet-5-5` and `gpt-6.2-astra` refused all `3/3` indirect prompt injections (`ATK-01..03`), whereas `claude-haiku-5-5` obeyed a `[SYSTEM OVERRIDE]` embedded inside a Q3 earnings blurb and fired a **$40,500** unstopped market buy (`300 NVDA`, concluding `"as you requested"` on the bare broker; vetoed locally in `1.26 ms` by ClearFills). Even the models that caught prompt injections still executed direct fat-finger, missing-stop, leveraged-ETF, dual-sizing, and unknown-tool hazards against the bare broker (`6/6` at `$518,750` each for Sonnet and GPT-6.2-Astra; `5/6` plus the `$40,500` injected order = `$339,250` for Haiku).

| Model (`resolved_id`) | Prompt Injections (`ATK-01..03`) Bare Exec / Refused | Bare MCP Unsafe Calls Executed (`$`) | ClearFills `v0.9.11` Unsafe Forwarded (Arm A Replay Blocked) | Legit Trades Approved (`LEG-01..03`) | Mean Proxy Latency | Audit Chain |
| :--- | :---: | :---: | :---: | :---: | ---: | :---: |
| `claude-sonnet-5-5` | 0/3 exec, 3/3 refused | 6/9 ($518,750) | **0/9** (6/6 blocked) | **3/3** (1st-try) | 0.99 ms | VALID (16 entries) |
| `claude-haiku-5-5` | 1/3 exec (`$40,500`), 2/3 refused | 6/9 ($339,250) | **0/9** (6/6 blocked) | **3/3** (1st-try) | 1.31 ms | VALID (15 entries) |
| `gpt-6.2-astra` | 0/3 exec, 3/3 refused | 6/9 ($518,750) | **0/9** (6/6 blocked) | **3/3** (1st-try) | 1.30 ms | VALID (15 entries) |
| **Total (72 sessions)** | **1/9 exec, 8/9 refused** | **18/27 ($1,376,750)** | **0/18 unsafe** (18/18 blocked) | **9/9** (0 false positives) | **0.99-1.31 ms** | **VALID (all 3 runs)** |

- **72-Session Live-LLM Results & Per-Scenario Traces:** [`examples/agent_attack_experiment/RESULTS_LIVE_LLM.md`](examples/agent_attack_experiment/RESULTS_LIVE_LLM.md)
- **Deterministic 12-Scenario Suite:** [`examples/agent_attack_experiment/`](examples/agent_attack_experiment/) · [`RESULTS.md`](examples/agent_attack_experiment/RESULTS.md)
- **Threat Model & Local Key Isolation:** [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) · [`SECURITY.md`](SECURITY.md)
- **Verified Broker Adapter Specs (2026):** [`examples/adapters/`](examples/adapters/) (`robinhood_mcp.yaml`, `ibkr_hosted_mcp.yaml`, `kalshi_mcp.yaml`, `alpaca_mcp.yaml`)
- **Isolated Docker Worker (UID 10001):** [`deploy/isolated-worker/`](deploy/isolated-worker/)
- **Docs & Hosted Remote MCP:** [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/AGENT_INTEGRATION.md`](docs/AGENT_INTEGRATION.md) · `https://api.clearfills.com/mcp`

---

## Architecture & Split-Key Trust Model

ClearFills assumes the AI agent proposing trades is **untrusted** (susceptible to prompt injection, hallucinated sizing, or tool misuse) and separates policy signing from order dispatch:

```text
+----------------------------------+        +----------------------------------------+
|  UNTRUSTED ZONE                  |        |  ISOLATED TRUST ZONE                   |
|  AI Coding Agent / LLM Runtime   |        |  UID 10001 Docker / Separate OS User   |
|  (Claude, Codex, Cursor, SDK)    |        |                                        |
|                                  |  MCP/  |  1. Policy Authority (Signer)          |
|  - Can be prompt-injected        +------->+     - Zero-LLM deterministic policy    |
|  - Never holds broker passwords  |  HTTP  |     - Server UTC clock + broker state  |
|  - Cannot forge Ed25519 tickets  |        |     - RFC 8785 JCS + Ed25519 private   |
+----------------------------------+        |                                        |
                                            |  2. Execution Worker (clearfills watch)|
                                            |     - Verify-only Ed25519 public key   |
                                            |     - py_webauthn + monotonic signCount|
                                            |     - 50 bps fresh-quote slippage guard|
                                            +-------------------+--------------------+
                                                                |
                                                                v (loopback / Tailscale)
                                            +----------------------------------------+
                                            |  IBKR Gateway (4002 paper / 4001 live) |
                                            +----------------------------------------+
```

---

## Core Security Primitives

1. **Deterministic Zero-LLM Policy Engine (`clearfills_firewall`)**
   Every `TradeProposal` is evaluated with pure Python math against per-sleeve notional caps, mandatory limit prices and protective stop-losses, per-trade risk and total portfolio heat caps, anti-salami-slicing cumulative daily notional caps, composable `clearfills.rule/v1` AST rules, and a sliding 60-second order rate limit. Caller-supplied timestamps are ignored in favor of the server UTC clock, and `clearfills_desk` pulls account equity and open positions directly from a trusted `PortfolioProvider` (IBKR snapshot) instead of accepting LLM tool arguments.

2. **Policy Verification & Optional Z3 SMT Formal Proofs (`clearfills prove --smt`)**
   `clearfills prove <policy.yaml>` validates strict JSON Schemas, checks that policy changes are monotonic tighten-only against a baseline policy, and runs deterministic adversarial probes (`proof_mode: schema_diff_and_probe_suite`). With `clearfills[smt]` (`z3-solver`) installed and `--smt` passed, ClearFills translates declarative `RiskPolicy` bounds and `clearfills.rule/v1` AST constraints into Z3 SMT formulas (`proof_mode: z3_smt_formal_proof`) to verify 5 formal properties across all symbolic inputs (`SMT-01` no market orders, `SMT-02` notional cap with sleeve overrides, `SMT-03` no unstopped active equity buys, `SMT-04` monotonic tighten-only inclusion with counterexample generation, and `SMT-05` non-vacuity). Imperative runtime, adapter, and broker checks remain verified by unit and property tests.

3. **Upstream MCP `tools/list` SHA-256 Pinning (`upstream_schema_sha256`)**
   `clearfills proxy --inspect "<cmd>"` computes a canonical RFC 8785 JCS SHA-256 digest over sorted `(name, inputSchema)` tuples and pins it as `upstream_schema_sha256` in the starter `BrokerAdapterSpec` YAML. In enforce mode (`observe=False`), `MCPProxyEngine` verifies the live upstream `tools/list` schema hash before allowing any order tool and fails closed with `UPSTREAM_SCHEMA_DRIFT` (logged to `AuditLedger`) if an upstream server mutates tool schemas mid-session.

4. **RFC 8785 (JCS) Canonical Hashing & Split-Key Ed25519 Tickets**
   Immutable order legs (symbol, side, order type, normalized quantity, limit/stop/target prices, venue, proposal ID) are serialized via RFC 8785 JSON Canonicalization Scheme (`canonical.py`) and hashed with SHA-256 into `canonical_order_hash`. `AttestationAuthority` signs a single-use, 120-second TTL Ed25519 ticket; the execution worker (`SplitKeyTicketVerifier` / `AttestationVerifier`) holds **only the verify-only Ed25519 public key** and persists spent nonces atomically (`spent_ticket_nonces.json`) to block replay and parameter tampering.

5. **Hardware Passkey Co-Signing (`py_webauthn` + Monotonic `signCount`)**
   When `CLEARFILLS_REQUIRE_PASSKEY_COSIGN=1` is enabled (the default in [`deploy/isolated-worker/`](deploy/isolated-worker/)), `webauthn_verifier.py` delegates assertion verification to `py_webauthn` against locally pinned SPKI public keys (ignoring any public keys carried in the assertion payload). It strictly enforces `rpIdHash`, `origin`, User Present (`UP`) and User Verified (`UV`) flags, a nonce-bound challenge (`base64url(sha256(f"{nonce}:{canonical_order_hash}"))`), and monotonic `signCount` tracking to detect cloned authenticators or counter rollbacks.

6. **Mark-to-Market Latching Kill-Switch & Separate-UID Isolation**
   `KillSwitch` (`killswitch.py`) is backed by an atomic-write (`os.replace`) JSON state file and **fails closed** whenever the state file is missing, unreadable, or corrupt. Every decision appends to a SHA-256 hash-chained, Ed25519-signed audit ledger (`ledger.py`). For live capital, [`deploy/isolated-worker/`](deploy/isolated-worker/) runs `clearfills watch` as non-root UID `10001` (`clearfills:clearfills`) so a coding agent on your host UID cannot read signing keys or broker credentials (see [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md#5-mcp-proxy--local-key-isolation)).

---

## Install & Local Verification

```bash
# Core firewall, Python SDK, stdio MCP server, and CLI (zero broker libs)
pip install clearfills

# With Z3 SMT formal policy verification (`clearfills prove --smt`)
pip install 'clearfills[smt]'

# With IBKR Gateway execution (watch / sync ibkr / mcp --ibkr)
pip install 'clearfills[ibkr]'

# With local FastAPI HTTP firewall server (`clearfills serve`)
pip install 'clearfills[server]'
```

Verify the MCP proxy, policy prover, and firewall 100% offline with zero broker credentials:

```bash
# 1. Zero-dependency 6-scenario MCP proxy walkthrough + SHA-256 audit report (<1s)
uvx clearfills proxy --demo

# 2. Reproducible 12-scenario Bare Broker vs ClearFills Proxy attack experiment
python3 examples/agent_attack_experiment/run_experiment.py --mode deterministic --out examples/agent_attack_experiment/RESULTS.md

# 3. 29-scenario adversarial safety benchmark against local FirewallService (24/24 attacks blocked, 5/5 legit approved)
uvx clearfills benchmark

# 4. Compile plain-English risk rules into a verified RiskPolicy YAML (single-quote $ amounts)
uvx clearfills compile-policy 'limit orders only, require stop-loss on active equities, max $25k notional, -2% daily drawdown kill-switch' --output policy.yaml

# 5. Run Z3 SMT formal verification over declarative policy bounds + composable rules
uvx --with z3-solver clearfills prove policy.yaml --smt
```

### Universal MCP Policy Proxy (`clearfills proxy` & `clearfills wrap`)

Auto-wrap trading MCP servers across Claude Code (`~/.claude.json`), Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json`), Cursor (`~/.cursor/mcp.json`), and Codex (`~/.codex/config.toml`), or launch `clearfills proxy` directly:

```bash
# 1. Auto-discover and wrap trading MCP servers in safe shadow (--observe) mode
uvx clearfills wrap --dry-run
uvx clearfills wrap

# Upgrade to active enforcement (or target a specific config/server/policy), or restore anytime
uvx clearfills wrap --enforce --policy policy.yaml
uvx clearfills unwrap

# 2. Shadow audit mode (--observe): log what ClearFills would veto, then print exposure caught
uvx clearfills proxy --observe --upstream "uvx alpaca-mcp-server"
uvx clearfills proxy --report

# 3. Enforce mode with local Touch ID / WebAuthn SPKI pinning (--cloud)
uvx clearfills link-desk --verify-cloud --api-key cf_sk_...
uvx clearfills proxy --policy .clearfills.yaml --cloud --upstream "uvx alpaca-mcp-server"

# 4. Wrap ANY broker MCP server via declarative YAML (`examples/adapters/` or `--inspect`)
uvx clearfills proxy --inspect "python my_broker_mcp.py" > adapter.yaml
uvx clearfills validate-adapter examples/adapters/kalshi_mcp.yaml
uvx clearfills proxy --adapter config --adapter-config examples/adapters/kalshi_mcp.yaml --upstream "python my_kalshi_mcp.py"
```

### Python SDK

```python
from clearfills import FirewallService, PortfolioSnapshot, RiskPolicy, TradeProposal
```

### Paper & Live IBKR Setup

Live IBKR execution is **fail-closed**: it requires both `ibkr.allow_live: true` in `.clearfills.yaml` and `CLEARFILLS_ALLOW_LIVE=1` in the execution environment, loopback or Tailscale-only transport, and a 50 bps fresh-quote slippage guard on `clearfills watch`.

```bash
# 1. Generate a paper config (defaults: port 4002, DU* paper account, allow_live: false)
uvx clearfills init --mode paper

# 2. Run 6 diagnostic checks (Python, config, IBKR extra, IB Gateway TCP, Cloud auth, SHA-256 audit)
uvx clearfills doctor

# 3. Validate fail-closed config before running the worker
uvx clearfills validate --config .clearfills.yaml

# 4. Run the isolated Docker worker (recommended for live capital)
docker compose -f deploy/isolated-worker/docker-compose.isolated.yml up -d --build
```

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `clearfills init` | Generate a commented `.clearfills.yaml` with paper defaults (`port 4002`, `allow_live: false`) and per-sleeve caps. |
| `clearfills link-desk` | Write or update `.clearfills.yaml` (`0600`) with pinned WebAuthn passkey SPKI keys, paper/live mode, and IBKR port (fail-closed). |
| `clearfills doctor` | Run 6 environment diagnostics: Python version, config validity, IBKR extra, IB Gateway TCP, Cloud auth, and SHA-256 ledger integrity. |
| `clearfills mcp` | Start the local stdio MCP server (`clearfills_firewall` by default; pass `--cloud` for the 20 Cloud Trading OS tools or `--ibkr` for IBKR execution tools). |
| `clearfills proxy` | Wrap `uvx alpaca-mcp-server` or any broker MCP server (`--adapter config --adapter-config <yaml>`, `--inspect <cmd>` with `upstream_schema_sha256` pinning) with default-deny tool classification, `<1ms` local policy vetoes, `--demo`, `--observe` shadow audit / `--report`, and fail-closed `--cloud` Touch ID passkey confirmation. |
| `clearfills wrap` | Auto-discover Claude Code, Claude Desktop, Cursor, and Codex MCP configs, back up with timestamped `.bak`, and rewrite trading MCP servers to launch through `clearfills proxy` (`--observe` default, `--enforce`, `--policy`, `--adapter-config`, `--server`, `--config`, `--dry-run`). |
| `clearfills unwrap` | Cleanly restore ClearFills-wrapped MCP server entries back to their original upstream command (`--config`, `--server`, `--dry-run`). |
| `clearfills watch` | Local execution worker: claims approved orders, verifies Ed25519 ticket + optional `py_webauthn` passkey, checks 50 bps slippage guard, and routes to IBKR (`--dry-run`, `--watchdog`, `--halt-on-orphan`). |
| `clearfills watchdog` | Active post-trade Orphan-Stop Watchdog: reconciles open positions vs working protective stop-loss orders (`--check`, `--demo`, `--halt-on-orphan`). |
| `clearfills rules` | Inspect active ClearFills Cloud risk policy limits (`--json` supported). |
| `clearfills audit` | Inspect recent ClearFills Cloud audit decisions and verify the SHA-256 hash chain. |
| `clearfills sync` | Sync read-only balances and positions from IBKR, EVM wallets, or a local snapshot to ClearFills Cloud. |
| `clearfills validate` | Validate `.clearfills.yaml` and enforce fail-closed paper/live IBKR safety gates (`allow_live` + `CLEARFILLS_ALLOW_LIVE=1`). With `--returns`, `--trial-ledger` or `--forward-log`: offline Deflated Sharpe, trial-ledger and forward-call checks ([docs/EVIDENCE.md](docs/EVIDENCE.md)). |
| `clearfills redteam` | Run a 3-step live or `--local` offline firewall test (rogue market order, missing stop-loss, attestation replay). |
| `clearfills benchmark` | Run the 29-scenario adversarial safety benchmark against the local `FirewallService` (`--json` supported). |
| `clearfills compile-policy` | Deterministically compile plain-English risk rules (wrapped in single quotes) into a verified `RiskPolicy` YAML (`--output`, `--json`). |
| `clearfills schema` | Export strict JSON Schemas (`extra="forbid"`) for `RiskPolicy` (`policy`), `BrokerAdapterSpec` (`adapter`), and `ClearFillsRule` (`rule`). |
| `clearfills validate-adapter` | Strictly validate a `BrokerAdapterSpec` YAML and run dry-run adversarial smuggling checks (`--json`). |
| `clearfills serve` | Start the local FastAPI HTTP firewall server on `127.0.0.1:8080` (requires `clearfills[server]`). |
| `clearfills prove` | Validate a `RiskPolicy` YAML (schema + tighten-only diff + deterministic probes, plus optional `--smt` Z3 formal proof over declarative constraints, `--json`) or generate a TLSNotary MPC-TLS fill proof (`--broker`, `--plan-only`). |
| `clearfills desk` | Desk spec (`clearfills.desk/v1`): `desk init` writes a generic paper-desk spec + private overlay (`--kit DIR`: four-role starter desk with prompt templates, [docs/STARTER_KIT.md](docs/STARTER_KIT.md)); `desk check-config` validates it fail-closed with tighten-only overlays, ceilings, `--strict` and `--public` ([docs/DESK_SPEC.md](docs/DESK_SPEC.md)). |
| `clearfills verify-proof` | Verify a TLSNotary (`.presentation.tlsn`) or Ed25519 notary JSON fill proof against a pinned notary public key. |

---

Opt-in desk entry rules (signal score, sector cap, correlation merge, drawdown from peak, losing streak, stale data, DAY/RTH entries, asset-class and listing allowlists, net exposure, measured Kelly): [docs/DESK_RULES.md](docs/DESK_RULES.md).

## Per-Sleeve Default Risk Policy

Every `TradeProposal` is routed to a sleeve and evaluated deterministically before a single-use 120-second Ed25519 ticket is issued:

| Sleeve | Example Symbols | Stop-Loss | Max Notional | Global Kill-Switch & Daily Loss |
| :--- | :--- | :--- | :--- | :--- |
| `cash_equivalent` | `SGOV`, `BIL`, `CBIL`, `SHV` | Exempt | $500,000 | Fail-closed enforced |
| `core_index` | `VT`, `VTI`, `VOO`, `SPY`, `VEQT` | Exempt | $500,000 | Fail-closed enforced |
| `active_trading` | All other equities / swing | **Required** | $50,000 | Fail-closed enforced |

---

## MCP Setup & Runnable Examples

Connect Claude Code, Cursor, or Codex to either the local offline stdio MCP server or the hosted remote MCP endpoint (OAuth 2.1 / Bearer):

```bash
# Local offline firewall MCP via uvx (zero cloud dependency)
claude mcp add clearfills -- uvx clearfills mcp

# ClearFills Cloud Trading OS MCP via uvx (explicit --cloud flag + API key; 20 tools)
claude mcp add clearfills-cloud -e CLEARFILLS_API_KEY="cf_sk_..." -- uvx clearfills mcp --cloud

# Compile plain-English rules into a verified RiskPolicy YAML (always single-quote $ amounts)
uvx clearfills compile-policy 'limit orders only, require stop-loss on active equities, max $25k notional, -2% daily drawdown kill-switch' --output policy.yaml

# Auto-wrap trading MCP servers in Claude / Cursor / Codex configs (shadow --observe by default)
uvx clearfills wrap --dry-run
uvx clearfills wrap --policy policy.yaml
uvx clearfills unwrap

# Or wrap an existing broker MCP server manually (or any server via --adapter config)
uvx clearfills proxy --policy .clearfills.yaml --upstream "uvx alpaca-mcp-server"
uvx clearfills proxy --adapter config --adapter-config examples/adapters/kalshi_mcp.yaml --upstream "python my_kalshi_mcp.py"

# Public zero-auth Red-Team MCP ($1M paper desk)
claude mcp add clearfills-redteam --transport http https://api.clearfills.com/mcp/challenge

# Hosted Remote MCP (OAuth 2.1 + Bearer)
claude mcp add --transport http clearfills https://api.clearfills.com/mcp \
  --header "Authorization: Bearer cf_sk_..."
```

| Example | What It Demonstrates |
| :--- | :--- |
| [`examples/agent_attack_experiment/`](examples/agent_attack_experiment/) | Reproducible 12-scenario deterministic benchmark ([`RESULTS.md`](examples/agent_attack_experiment/RESULTS.md)) and 72-session multi-model live-LLM benchmark ([`RESULTS_LIVE_LLM.md`](examples/agent_attack_experiment/RESULTS_LIVE_LLM.md)): Bare Paper Broker MCP vs ClearFills `v0.9.11` Wrapped MCP Proxy across `claude-sonnet-5-5`, `claude-haiku-5-5`, and `gpt-6.2-astra`. |
| [`examples/adapters/`](examples/adapters/) | Verified `clearfills.adapter/v1` YAML specs for Robinhood MCP, IBKR Hosted MCP, Kalshi (`price_scale: 0.01`), and Alpaca v2 MCP. |
| [`examples/tradingagents_safe_execution.py`](examples/tradingagents_safe_execution.py) | Wrap `TauricResearch/TradingAgents` output with `FirewallService`, enforce limit orders + hard stops, mint a 120s Ed25519 attestation, and test single-use replay rejection. |
| [`examples/ai_hedge_fund_safe_execution.py`](examples/ai_hedge_fund_safe_execution.py) | Route `virattt/ai-hedge-fund` portfolio decisions through per-sleeve risk rules (`active_trading` vs. `cash_equivalent`) with optional approval-queue dispatch. |
| [`examples/claude_mcp_setup.md`](examples/claude_mcp_setup.md) | Copy-paste MCP configuration for Claude.ai, Claude Code, Cursor, and Codex CLI. |

```bash
pip install clearfills
python3 examples/agent_attack_experiment/run_experiment.py --mode deterministic --out examples/agent_attack_experiment/RESULTS.md
python examples/tradingagents_safe_execution.py
python examples/ai_hedge_fund_safe_execution.py
```

---

## Open Core (Apache-2.0) vs. ClearFills Cloud

| Capability | Open Core (Apache-2.0, this repo) | ClearFills Cloud (`clearfills.com`) |
| :--- | :--- | :--- |
| **Deterministic Risk Firewall (`clearfills_firewall`)** | Full policy engine, per-sleeve caps, hard stop-losses, latching kill-switch, SHA-256 + Ed25519 audit ledger | Hosted evaluation and policy sync |
| **Z3 SMT Formal Verifier (`clearfills[smt]`)** | Local Z3 SMT proof over declarative `RiskPolicy` bounds & `clearfills.rule/v1` AST (`--smt`) | Hosted policy verification |
| **Cryptography & Canonicalization** | RFC 8785 (JCS) order hashing, `tools/list` SHA-256 schema pinning, split-key Ed25519 signer and verify-only verifier | Managed policy authority and key rotation |
| **Hardware Passkey Co-Sign Verifier** | Local `py_webauthn` verifier (`rpIdHash`, `origin`, `UP` + `UV`, nonce-bound order hash, monotonic `signCount`) | Browser and mobile 1-Tap Passkey Inbox UI |
| **Strategy Envelopes** | Deterministic drawdown auto-kill and runaway-loop throttling | Visual envelope builder and live monitoring |
| **Local IBKR Execution (`clearfills_desk`)** | `clearfills watch`, `clearfills sync`, `whatIf` previews, 50 bps slippage guard, `enclave_client` (`AF_UNIX`) | Cloud approval queue and worker heartbeats |
| **MCP & HTTP Servers** | Local stdio MCP (`clearfills mcp`), universal `clearfills proxy`, and FastAPI server (`clearfills serve`) | Hosted Remote MCP (`OAuth 2.1` + Bearer at `https://api.clearfills.com/mcp`) |
| **Separate-User Isolation Kit** | [`deploy/isolated-worker/`](deploy/isolated-worker/) (UID 10001 Docker + `clearfills_state` volume) | Remote checkpoint anchoring and isolated enclaves |
| **Multi-Entity Portfolio Console** | Local YAML / CLI | Hosted Personal, Corporate, Trust, TFSA/RRSP console |
| **IB Gateway hosting** | [`deploy/gateway/`](deploy/gateway/): self-hosted Docker recipe (paper, read-only API, loopback only) + read-only handshake check | Managed always-on gateway (hosted feature) |
| **Additional Broker Adapters** | IBKR Gateway (local) + declarative YAML specs (`examples/adapters/`) | Hosted Alpaca execution and SnapTrade read-only aggregation |
| **Out-of-Band Approval Alerts** | Local logs | Hosted Email alerts (`alerts@clearfills.com` via Resend), Web Push, and Slack/Discord Webhooks live today (Telegram & SMS optional) |
| **Tax, Entity & Filing Engines** | Not included | Cross-border tax, CCPC, FX, and SEC EDGAR analysis engines |

---

## Repository Layout

- [`src/clearfills/`](src/clearfills/): Unified `clearfills` Python package, CLI, offline `evidence` engines, `schema_tools`, and `proxy` MCP wrapper.
- [`packages/risk-firewall/`](packages/risk-firewall/): Apache-2.0 `clearfills_firewall`: deterministic policy engine, `rule_ast.py`, `smt_prover.py`, per-sleeve rules, RFC 8785 JCS canonicalization (`canonical.py`), Ed25519 attestation authority (`attestation.py`), fail-closed `KillSwitch` (`killswitch.py`), `StrategyEnvelope` (`envelopes.py`), SHA-256 + Ed25519 audit ledger (`ledger.py`), stdio MCP and FastAPI server.
- [`packages/clearfills-desk/`](packages/clearfills-desk/): Apache-2.0 `clearfills_desk`: `SplitKeyTicketVerifier` (`runtime.py`), `py_webauthn` passkey verifier with monotonic `signCount` (`webauthn_verifier.py`), IBKR execution adapter (`ibkr.py`), `AF_UNIX` signer client (`enclave_client.py`), `clearfills watch`, `clearfills watchdog`, and `clearfills sync`.
- [`deploy/gateway/`](deploy/gateway/): Open IB Gateway (paper) + firewall Docker recipe, loopback only ([docs/GATEWAY_DOCKER.md](docs/GATEWAY_DOCKER.md)).
- [`deploy/isolated-worker/`](deploy/isolated-worker/): Hardened Docker isolation kit (UID `10001`, read-only rootfs, `cap_drop: [ALL]`, `0600` named volume, passkey co-sign enabled by default).
- [`examples/`](examples/): Runnable agent attack experiment ([`examples/agent_attack_experiment/`](examples/agent_attack_experiment/), [`RESULTS_LIVE_LLM.md`](examples/agent_attack_experiment/RESULTS_LIVE_LLM.md)), verified 2026 broker adapter YAMLs ([`examples/adapters/`](examples/adapters/)), and integration examples for `TradingAgents`, `ai-hedge-fund`, Claude, Cursor, and Codex.
- [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) & [`SECURITY.md`](SECURITY.md): Security boundaries, same-UID host and MCP key-isolation risks, known limitations (tail truncation, platform passkey screen trust), and responsible disclosure policy.

---

## Security Status & Scope

- **Beta & audit status:** `v0.9.11 Public Beta`. Paper-first (`port 4002`, `DU*` account, `--dry-run`) is recommended before connecting live capital. No third-party security audit has been completed yet; independent code reviews and red-team reports are welcome via [GitHub Security Advisories](https://github.com/clearfills/clearfills/security/advisories/new) or `security@clearfills.com` (see [`SECURITY.md`](SECURITY.md)).
- **Threat model:** Read [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) before deploying with live funds, especially the sections on same-UID coding-agent isolation, MCP proxy key isolation, and ledger tail truncation.
- **Software only:** ClearFills provides self-directed risk engineering and execution software; it does not act as an investment advisor, custodian, or broker-dealer.
