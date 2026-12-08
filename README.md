# ClearFills

<!-- mcp-name: com.clearfills/clearfills -->

[![License](https://img.shields.io/badge/License-Apache_2.0-10B981.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![PyPI](https://img.shields.io/pypi/v/clearfills.svg)](https://pypi.org/project/clearfills/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Glama MCP Server](https://glama.ai/mcp/servers/clearfills/clearfills/badge)](https://glama.ai/mcp/servers/clearfills/clearfills)

**The deterministic risk firewall and passkey clearing layer for AI trading agents.**

ClearFills sits between untrusted LLM trading agents (Claude, Claude Code, Cursor, Codex, `TradingAgents`, `ai-hedge-fund`) and your brokerage execution gateway (Interactive Brokers Gateway or upstream broker MCP servers such as `alpaca-mcp-server`). Agents never receive broker credentials and cannot execute orders without passing deterministic math checks, single-use split-key Ed25519 ticket verification, and optional hardware WebAuthn passkey co-signing.

- **Threat Model & Disclosure:** [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) · [`SECURITY.md`](SECURITY.md)
- **Isolated Docker Worker (UID 10001):** [`deploy/isolated-worker/`](deploy/isolated-worker/)
- **Install:** `pip install clearfills` (add `pip install 'clearfills[ibkr]'` for IBKR Gateway execution)
- **Docs:** [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/AGENT_INTEGRATION.md`](docs/AGENT_INTEGRATION.md) · [clearfills.com/docs](https://clearfills.com/docs)
- **Hosted Sandbox ($0) & Remote MCP:** [clearfills.com/console](https://clearfills.com/console) · `https://clearfills-api.fly.dev/mcp`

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
   Every `TradeProposal` is evaluated with pure Python math against per-sleeve notional caps, mandatory limit prices and protective stop-losses, per-trade risk and total portfolio heat caps, anti-salami-slicing cumulative daily notional caps, and a sliding 60-second order rate limit. Caller-supplied timestamps are ignored in favor of the server UTC clock, and `clearfills_desk` pulls account equity and open positions directly from a trusted `PortfolioProvider` (IBKR snapshot) rather than trusting LLM tool arguments.

2. **RFC 8785 (JCS) Canonical Hashing & Split-Key Ed25519 Tickets**
   Immutable order legs (symbol, side, order type, normalized quantity, limit/stop/target prices, venue, proposal ID) are serialized via RFC 8785 JSON Canonicalization Scheme (`canonical.py`) and hashed with SHA-256 into `canonical_order_hash`. `AttestationAuthority` signs a single-use, 120-second TTL Ed25519 ticket; the execution worker (`SplitKeyTicketVerifier` / `AttestationVerifier`) holds **only the verify-only Ed25519 public key** and persists spent nonces atomically (`spent_ticket_nonces.json`) to block replay and parameter tampering.

3. **Hardware Passkey Co-Signing (`py_webauthn` + Monotonic `signCount`)**
   When `CLEARFILLS_REQUIRE_PASSKEY_COSIGN=1` is enabled (the default in [`deploy/isolated-worker/`](deploy/isolated-worker/)), `webauthn_verifier.py` delegates assertion verification to `py_webauthn` against locally pinned SPKI public keys (never trusting public keys carried in the assertion payload). It strictly enforces `rpIdHash`, `origin`, User Present (`UP`) and User Verified (`UV`) flags, a nonce-bound challenge (`base64url(sha256(f"{nonce}:{canonical_order_hash}"))`), and monotonic `signCount` tracking to detect cloned authenticators or counter rollbacks.

4. **Mark-to-Market Latching Kill-Switch & Hash-Chained Audit Ledger**
   `KillSwitch` (`killswitch.py`) is backed by an atomic-write (`os.replace`) JSON state file and **fails closed** whenever the state file is missing, unreadable, or corrupt. Breaching the daily mark-to-market loss limit (`max_daily_loss_pct`) or a strategy envelope's peak-to-trough rolling drawdown (`max_drawdown_pct`) latches trading halted until an explicit operator reset with actor and reason. Every decision (`PROPOSAL_APPROVED`, `PROPOSAL_VETOED`, `DISPATCH_ALLOWED`, `DISPATCH_REJECTED`, `KILL_SWITCH_TRIPPED`) appends to a SHA-256 hash-chained, Ed25519-signed audit ledger (`ledger.py`).

5. **Separate-UID Docker Isolation (`deploy/isolated-worker/`)**
   Running an AI coding agent with shell access under the same OS user as `~/.clearfills/` gives that agent read/write access to signing keys and `killswitch.json` (documented in [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md)). [`deploy/isolated-worker/`](deploy/isolated-worker/) runs `clearfills watch` as non-root UID `10001` (`clearfills:clearfills`) with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, a named Docker volume (`clearfills_state`, `0700` dir / `0600` files), passkey co-signing ON by default, and live execution OFF by default. For non-Docker deployments, `enclave_client.py` supports separating the signer over a permissioned `AF_UNIX` socket.

---

## Install & 30-Second Local Verification

```bash
# Core firewall, Python SDK, stdio MCP server, and CLI (zero broker libs)
pip install clearfills

# With IBKR Gateway execution (watch / sync ibkr / mcp --ibkr)
pip install 'clearfills[ibkr]'

# With local FastAPI HTTP firewall server (`clearfills serve`)
pip install 'clearfills[server]'
```

Verify the firewall, MCP proxy, policy vetoes, and single-use replay protection 100% offline with zero broker credentials:

```bash
# Zero-dependency 6-scenario MCP proxy walkthrough + SHA-256 audit report (<1s)
uvx clearfills proxy --demo

# 3-step adversarial check (rogue market order, missing stop-loss, attestation replay)
uvx clearfills redteam --local

# 29-scenario adversarial safety benchmark against local FirewallService (24/24 attacks blocked, 5/5 legit approved)
uvx clearfills benchmark

# Compile plain-English risk rules into a verified RiskPolicy YAML (single-quote $ amounts)
uvx clearfills compile-policy 'limit orders only, require stop-loss on active equities, max $25k notional, -2% daily drawdown kill-switch' --output policy.yaml

# Or red-team the public zero-auth $1M paper MCP server
claude mcp add clearfills-redteam --transport http https://clearfills-api.fly.dev/mcp/challenge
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

# 2. Zero-dependency adversarial demo + SHA-256 report
uvx clearfills proxy --demo

# 3. Shadow audit mode (--observe): log what ClearFills would veto, then print exposure caught
uvx clearfills proxy --observe --upstream "uvx alpaca-mcp-server"
uvx clearfills proxy --report

# 4. Enforce mode with local Touch ID / WebAuthn SPKI pinning (--cloud)
uvx clearfills link-desk --verify-cloud --api-key cf_sk_...
uvx clearfills proxy --policy .clearfills.yaml --cloud --upstream "uvx alpaca-mcp-server"

# 5. Wrap ANY broker MCP server via declarative YAML (--adapter config)
uvx clearfills proxy --inspect "python my_broker_mcp.py" > adapter.yaml
uvx clearfills proxy --adapter config --adapter-config adapter.yaml --upstream "python my_broker_mcp.py"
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
| `clearfills proxy` | Wrap `uvx alpaca-mcp-server` or any broker MCP server (`--adapter config --adapter-config <yaml>`, `--inspect <cmd>`) with default-deny tool classification, `<1ms` local policy vetoes, `--demo`, `--observe` shadow audit / `--report`, and fail-closed `--cloud` Touch ID passkey confirmation. |
| `clearfills wrap` | Auto-discover Claude Code, Claude Desktop, Cursor, and Codex MCP configs, back up with timestamped `.bak`, and rewrite trading MCP servers to launch through `clearfills proxy` (`--observe` default, `--enforce`, `--policy`, `--server`, `--config`, `--dry-run`). |
| `clearfills unwrap` | Cleanly restore ClearFills-wrapped MCP server entries back to their original upstream command (`--config`, `--server`, `--dry-run`). |
| `clearfills watch` | Local execution worker: claims approved orders, verifies Ed25519 ticket + optional `py_webauthn` passkey, checks 50 bps slippage guard, and routes to IBKR (`--dry-run` supported). |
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
| `clearfills prove` | Deterministically prove a `RiskPolicy` YAML (`--baseline` tighten-only diff + adversarial checks, `--json`) or generate a TLSNotary MPC-TLS fill proof (`--broker`, `--plan-only`). |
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
uvx clearfills proxy --adapter config --adapter-config adapter.yaml --upstream "python my_broker_mcp.py"

# Public zero-auth Red-Team MCP ($1M paper desk)
claude mcp add clearfills-redteam --transport http https://clearfills-api.fly.dev/mcp/challenge

# Hosted Remote MCP (OAuth 2.1 + Bearer)
claude mcp add --transport http clearfills https://clearfills-api.fly.dev/mcp \
  --header "Authorization: Bearer cf_sk_..."
```

| Example | What It Demonstrates |
| :--- | :--- |
| [`examples/tradingagents_safe_execution.py`](examples/tradingagents_safe_execution.py) | Wrap `TauricResearch/TradingAgents` output with `FirewallService`, enforce limit orders + hard stops, mint a 120s Ed25519 attestation, and test single-use replay rejection. |
| [`examples/ai_hedge_fund_safe_execution.py`](examples/ai_hedge_fund_safe_execution.py) | Route `virattt/ai-hedge-fund` portfolio decisions through per-sleeve risk rules (`active_trading` vs. `cash_equivalent`) with optional approval-queue dispatch. |
| [`examples/claude_mcp_setup.md`](examples/claude_mcp_setup.md) | Copy-paste MCP configuration for Claude.ai, Claude Code, Cursor, and Codex CLI. |

```bash
pip install clearfills
python examples/tradingagents_safe_execution.py
python examples/ai_hedge_fund_safe_execution.py
```

---

## Open Core (Apache-2.0) vs. ClearFills Cloud

| Capability | Open Core (Apache-2.0, this repo) | ClearFills Cloud (`clearfills.com`) |
| :--- | :--- | :--- |
| **Deterministic Risk Firewall (`clearfills_firewall`)** | Full policy engine, per-sleeve caps, hard stop-losses, latching kill-switch, SHA-256 + Ed25519 audit ledger | Hosted evaluation and policy sync |
| **Cryptography & Canonicalization** | RFC 8785 (JCS) order hashing, split-key Ed25519 signer (`AttestationAuthority`) and verify-only verifier (`SplitKeyTicketVerifier`) | Managed policy authority and key rotation |
| **Hardware Passkey Co-Sign Verifier** | Local `py_webauthn` verifier (`rpIdHash`, `origin`, `UP` + `UV`, nonce-bound order hash, monotonic `signCount`) | Browser and mobile 1-Tap Passkey Inbox UI |
| **Strategy Envelopes** | Deterministic drawdown auto-kill and runaway-loop throttling | Visual envelope builder and live monitoring |
| **Local IBKR Execution (`clearfills_desk`)** | `clearfills watch`, `clearfills sync`, `whatIf` previews, 50 bps slippage guard, `enclave_client` (`AF_UNIX`) | Cloud approval queue and worker heartbeats |
| **MCP & HTTP Servers** | Local stdio MCP (`clearfills mcp`) and FastAPI server (`clearfills serve`) | Hosted Remote MCP (`OAuth 2.1` + Bearer) |
| **Separate-User Isolation Kit** | [`deploy/isolated-worker/`](deploy/isolated-worker/) (UID 10001 Docker + `clearfills_state` volume) | Remote checkpoint anchoring and isolated enclaves |
| **Multi-Entity Portfolio Console** | Local YAML / CLI | Hosted Personal, Corporate, Trust, TFSA/RRSP console |
| **IB Gateway hosting** | [`deploy/gateway/`](deploy/gateway/): self-hosted Docker recipe (paper, read-only API, loopback only) + read-only handshake check | Managed always-on gateway (hosted feature) |
| **Additional Broker Adapters** | IBKR Gateway (local) | Hosted Alpaca execution and SnapTrade read-only aggregation |
| **Out-of-Band Approval Alerts** | Local logs | Hosted Web Push and webhook alerts today; email, Telegram and SMS echoes with a short order hash are built but not yet enabled on the hosted service |
| **Tax, Entity & Filing Engines** | Not included | Cross-border tax, CCPC, FX, and SEC EDGAR analysis engines |

---

## Repository Layout

- [`src/clearfills/`](src/clearfills/): Unified `clearfills` Python package, CLI, offline `evidence` engines, and `proxy` MCP wrapper.
- [`packages/risk-firewall/`](packages/risk-firewall/): Apache-2.0 `clearfills_firewall`: deterministic policy engine, per-sleeve rules, RFC 8785 JCS canonicalization (`canonical.py`), Ed25519 attestation authority (`attestation.py`), fail-closed `KillSwitch` (`killswitch.py`), `StrategyEnvelope` (`envelopes.py`), SHA-256 + Ed25519 audit ledger (`ledger.py`), stdio MCP and FastAPI server.
- [`packages/clearfills-desk/`](packages/clearfills-desk/): Apache-2.0 `clearfills_desk`: `SplitKeyTicketVerifier` (`runtime.py`), `py_webauthn` passkey verifier with monotonic `signCount` (`webauthn_verifier.py`), IBKR execution adapter (`ibkr.py`), `AF_UNIX` signer client (`enclave_client.py`), `clearfills watch`, and `clearfills sync`.
- [`deploy/gateway/`](deploy/gateway/): Open IB Gateway (paper) + firewall Docker recipe, loopback only ([docs/GATEWAY_DOCKER.md](docs/GATEWAY_DOCKER.md)).
- [`deploy/isolated-worker/`](deploy/isolated-worker/): Hardened Docker isolation kit (UID `10001`, read-only rootfs, `cap_drop: [ALL]`, `0600` named volume, passkey co-sign enabled by default).
- [`examples/`](examples/): Runnable integration examples for `TradingAgents`, `ai-hedge-fund`, Claude, Cursor, and Codex.
- [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) & [`SECURITY.md`](SECURITY.md): Security boundaries, same-UID host risks, known limitations (tail truncation, platform passkey screen trust), and responsible disclosure policy.

---

## Security Status & Scope

- **Beta & audit status:** `v0.9.8 Public Beta`. Paper-first (`port 4002`, `DU*` account, `--dry-run`) is recommended before connecting live capital. No third-party security audit has been completed yet; independent code reviews and red-team reports are welcome via [GitHub Security Advisories](https://github.com/clearfills/clearfills/security/advisories/new) or `security@clearfills.com` (see [`SECURITY.md`](SECURITY.md)).
- **Threat model:** Read [`EXECUTION_THREAT_MODEL.md`](EXECUTION_THREAT_MODEL.md) before deploying with live funds, especially the sections on same-UID coding-agent isolation and ledger tail truncation.
- **Software only:** ClearFills is self-directed risk engineering and execution software, not an investment advisor, custodian, or broker-dealer.
