# SEC Rule 15c3-5 (Market Access Rule) & FINRA Rule 3110 Technical Control Mapping

This document provides a factual engineering mapping between ClearFills (`v0.9.12`) deterministic pre-trade firewall mechanisms and the technical control requirements of **SEC Rule 15c3-5** (17 CFR 240.15c3-5) and **FINRA Rule 3110** (supervisory systems and generative/agentic AI oversight).

It describes software architecture, enforcement primitives, and verifiable audit artifacts implemented in `clearfills`, `clearfills_firewall`, and `clearfills_desk`.

---

## Executive Control Matrix

| Regulatory Requirement | Control Objective | ClearFills `v0.9.12` Mechanism | Evidence Artifact / Check |
| :--- | :--- | :--- | :--- |
| **15c3-5(c)(1)(i)** Credit & Capital Thresholds | Prevent orders exceeding preset aggregate credit, capital, and exposure limits | `max_order_notional_usd`, `max_daily_cumulative_notional_usd` (SQLite WAL), `max_gross_exposure_pct`, `allow_margin: false`, open-order reservation hydration | `firewall_state.sqlite3` (`BEGIN IMMEDIATE` quota records), `PROPOSAL_VETOED` (`MAX_ORDER_NOTIONAL_EXCEEDED`, `MAX_DAILY_NOTIONAL_EXCEEDED`, `MAX_GROSS_EXPOSURE_EXCEEDED`) |
| **15c3-5(c)(1)(ii)** Erroneous & Duplicate Order Controls | Prevent erroneous price/size orders, uncalibrated market sweeps, and duplicate submission | `MARKET_ORDER_FORBIDDEN`, `MARKETABLE_LIMIT_PRICE_DEVIATION`, `AMBIGUOUS_ORDER_SIZE`, OCC `100x` & futures multipliers, single-use Ed25519 (`ATTESTATION_REPLAY_DETECTED` / `NONCE_ALREADY_SPENT`) | `audit_ledger.jsonl` rejection codes, `spent_nonces.json`, `canonical_order_hash` (RFC 8785 JCS) |
| **15c3-5(b)** Direct & Exclusive Control | Broker-dealer retains direct, exclusive control over risk thresholds and execution gate | Self-hosted / VPC sidecar, UID `10001` container / Unix socket enclave, split-key Ed25519 separation, tighten-only baseline diffs (`policy_bounds.py`) | Local `authority_ed25519.pem` / `.pub`, `clearfills desk check-config` tighten-only check |
| **15c3-5(e) & FINRA 3110** Supervisory Review & Annual Certification | Demonstrate ongoing supervisory testing, immutable logs, and change control | `clearfills prove --smt` (Z3 3-valued lattice proofs), RFC 8785 + SHA-256 + Ed25519 WORM ledger, 14-day `--observe` shadow audit, Veritas Acta receipt export | `SMTProofReport` (`SMT-01`..`SMT-06`), `AuditLedger.verify_chain()`, `--report`, Acta JSONL receipts |

---

## 1. SEC Rule 15c3-5(c)(1)(i): Credit and Capital Thresholds

Rule 15c3-5(c)(1)(i) requires financial risk management controls reasonably designed to systematically limit financial exposure and prevent entry of orders that exceed appropriate pre-set credit or capital thresholds.

### Implemented Controls

1. **Per-Order Notional Cap (`RiskPolicy.max_order_notional_usd`):**
   - Evaluates `order_notional_usd = quantity * sizing_price * contract_multiplier` deterministically prior to dispatch (`clearfills_firewall.policy.evaluate_proposal`).
   - Uses conservative valuation (`max(limit_price, ref_price)` for limit orders and `ref_price * 1.01` when `allow_market_orders=True`) so lowball limit hints cannot understate exposure.
2. **Cumulative Daily Notional Tracking (`RiskPolicy.max_daily_cumulative_notional_usd`):**
   - Persisted across process restarts in `SQLiteFirewallStateStore` (`firewall_state.sqlite3`, `PRAGMA journal_mode=WAL`).
   - All quota reads, order evaluations, and reservation writes execute inside `RLock` + SQLite `BEGIN IMMEDIATE` transactions (`clearfills_firewall.state_store`) so concurrent processes cannot race past the daily cap (`MAX_DAILY_NOTIONAL_EXCEEDED`).
3. **Gross Exposure, Concentration, and Cash Thresholds:**
   - `max_gross_exposure_pct` caps projected portfolio gross exposure `(existing_gross + order_notional + pending_gross) / nav_usd * 100` (`MAX_GROSS_EXPOSURE_EXCEEDED`).
   - `max_position_concentration_pct` caps single-symbol concentration (`MAX_CONCENTRATION_EXCEEDED`), `max_total_heat_pct` bounds open stop-distance risk, and `allow_margin: false` requires settled cash coverage (`INSUFFICIENT_CASH`, explicitly excluding margin `buying_power` fallbacks).
4. **Open-Order Reservation Hydration:**
   - `MCPProxyEngine` and `PassivePortfolioProvider` hydrate working upstream orders (`read_tools.orders`) alongside active SQLite `pending_reservations` (`HOLD_FOR_APPROVAL` and in-flight `RESERVED` orders) into `PortfolioSnapshot.pending_buy_notional_usd`, `pending_open_notional_by_symbol`, and `pending_gross_exposure_usd`.
   - Orders still awaiting confirmation or upstream fill reserve quota immediately, preventing parallel or split submissions from bypassing capital limits.

---

## 2. SEC Rule 15c3-5(c)(1)(ii): Erroneous Order & Duplicate Order Controls

Rule 15c3-5(c)(1)(ii) requires controls preventing entry of erroneous orders (price/size mismatches or unintended parameters) and duplicative orders.

### Implemented Controls

1. **Unbounded Market Order Prohibition (`MARKET_ORDER_FORBIDDEN`):**
   - `allow_market_orders: false` (default) blocks `MARKET` orders and rejects `MARKET` / `STOP` payloads carrying fake `limit_price` fields intended to spoof notional checks.
2. **Marketable Limit Collar (`MARKETABLE_LIMIT_PRICE_DEVIATION`):**
   - `RiskPolicy.max_marketable_deviation_bps` compares `limit_price` against trusted live reference quotes (`PortfolioSnapshot.reference_prices` populated via `read_tools.quote` or broker snapshot).
   - Rejects `BUY` limits priced above `ref_price * (1 + bps / 10000)` and `SELL` limits priced below `ref_price * (1 - bps / 10000)`.
3. **Ambiguous Size & Non-Finite Input Rejection (`AMBIGUOUS_ORDER_SIZE`, `RFC8785_NON_FINITE_REJECTED`):**
   - `AlpacaMCPAdapter` and `ConfigMCPAdapter` fail closed when both `qty`/`quantity` and `notional` appear in a single tool payload (`AMBIGUOUS_ORDER_SIZE`).
   - Pydantic field validators (`allow_inf_nan=False`) and `_parse_finite_float` reject `NaN`, `Inf`, booleans, and non-numeric strings before evaluation (`RFC8785_NON_FINITE_REJECTED`).
4. **Contract Multipliers (OCC `100x` Options & Futures):**
   - `is_occ_option_symbol()` and `contract_multiplier_for()` detect 21-character OCC option tickers and `VenueType.OPTIONS`, enforcing a `100x` multiplier across order notional, risk-per-trade, portfolio heat, concentration, and daily cumulative tracking (preventing 100x under-sizing when an agent routes an option contract through an equity order tool).
   - `FUTURES_MULTIPLIERS` applies standard CME/ICE contract multipliers (`ES=50`, `NQ=20`, `MES=5`, `MNQ=2`, `CL=1000`, `GC=100`, etc.) when `VenueType.FUTURES` is used.
5. **Single-Use Replay & Duplicate Guard (`ATTESTATION_REPLAY_DETECTED` / `NONCE_ALREADY_SPENT`):**
   - Every approved `TradeProposal` receives a 120-second `SignedAttestation` signed by `AttestationAuthority` (Ed25519) over an RFC 8785 JCS SHA-256 `canonical_order_hash` covering exact venue, symbol, side, order type, quantity, limit price, stop price, and target price.
   - At dispatch (`FirewallService.dispatch_check`), `AttestationAuthority.verify_and_consume()` verifies signature, TTL, and order hash, then atomically burns the unique `nonce` in `spent_nonces.json`. Any duplicate submission or parameter tampering fails closed with `ATTESTATION_REPLAY_DETECTED` (`NONCE_ALREADY_SPENT` on Cloud endpoints) or `ORDER_HASH_MISMATCH`.

---

## 3. SEC Rule 15c3-5(b): Direct and Exclusive Broker-Dealer Control

Rule 15c3-5(b) prohibits a broker-dealer from outsourcing exclusive control over risk thresholds or system parameters to an algorithm vendor, customer, or AI model provider.

### Self-Hosted / VPC Architecture (No Multi-Tenant SaaS Requirement)

ClearFills is engineered so broker-dealers keep complete physical, cryptographic, and operational control inside their own VPC or host boundary:

1. **VPC Sidecar / UID `10001` Container / Unix Enclave:**
   - The policy engine (`clearfills serve`, `clearfills proxy`, `clearfills watch`) executes locally inside the firm's VPC or hardened `UID 10001` Docker container (`deploy/docker-mcp-catalog/`, `deploy/isolated-worker/`), never requiring external SaaS execution.
   - Policy signing (`AttestationAuthority` with `authority_ed25519.pem`) can run inside a separate OS-user Unix domain socket enclave (`clearfills_desk.enclave_client`), while the execution worker holds only the verify-only public key (`AttestationVerifier`).
2. **Untrusted Agent Separation:**
   - AI agent runtimes (MCP clients, LangGraph/TradingAgents, trading bots) never hold broker credentials (`--upstream-env` allowlist isolates subprocess secrets inside the proxy container) and cannot modify `.clearfills.yaml` or `killswitch.json` across the UID boundary.
   - Server-side UTC clocks (`datetime.now(timezone.utc)`) and trusted broker `PortfolioProvider` snapshots replace caller-supplied NAV, positions, or timestamps.
3. **Tighten-Only Overlay Inheritance:**
   - Firm-wide `clearfills.desk/v1` base policies support desk/strategy overlays (`clearfills desk check-config`) enforced via `clearfills_firewall.policy_bounds`: overlays may tighten risk limits, never loosen caps, disable stops, or switch `gate.mode` from `enforce` to `shadow`.

---

## 4. SEC Rule 15c3-5(e) & FINRA Rule 3110: Supervisory Evidence & Certification

SEC Rule 15c3-5(e) requires an annual written review and CEO certification of risk control effectiveness, while FINRA Rule 3110 requires written supervisory procedures (WSPs), change-management verification, and auditable decision records when firms deploy generative AI or autonomous agent tooling.

### Supervisory & Audit Capabilities

1. **Formal Policy Verification (`clearfills prove --smt`):**
   - `clearfills_firewall.smt_prover` translates declarative `RiskPolicy` bounds and `clearfills.rule/v1` AST rules into Z3 SMT formulas over the 3-valued verdict lattice (`ALLOW < HOLD_FOR_APPROVAL < VETO`), proving six theorems (`SMTProofReport`):
     - `SMT-01` (`NO_MARKET_ORDER_APPROVED`): Market orders cannot reach `ALLOW` or `HOLD_FOR_APPROVAL`.
     - `SMT-02` (`NOTIONAL_BOUNDED_BY_CAP`): Effective notional never exceeds active policy/sleeve caps.
     - `SMT-03` (`NO_UNSTOPPED_ACTIVE_BUY`): Active new/expanding equity buys without `stop_price` are vetoed.
     - `SMT-04` (`MONOTONE_TIGHTEN_ONLY`): Candidate policy never relaxes a baseline across any symbolic input, catching even `VETO -> HOLD_FOR_APPROVAL` downgrades with concrete Z3 counterexamples.
     - `SMT-05` (`NON_VACUOUS_POLICY`): At least one valid order exists that reaches `ALLOW` or `HOLD_FOR_APPROVAL`.
     - `SMT-06` (`WORST_CASE_TRADE_RISK_BOUND`): Worst-case risk to stop fits `max_risk_per_trade_pct`.
   - Reports explicit proof boundary scope (`SMT_PROOF_SCOPE`), clarifying that imperative runtime/broker checks are covered by deterministic and Hypothesis property test suites.
2. **RFC 8785 + SHA-256 + Ed25519 WORM Audit Chain:**
   - Every `PROPOSAL_APPROVED`, `PROPOSAL_VETOED`, `DISPATCH_ALLOWED`, `DISPATCH_REJECTED`, `KILL_SWITCH_TRIPPED`, `UPSTREAM_SCHEMA_DRIFT`, and `OBSERVE_WOULD_VETO` event is written to `audit_ledger.jsonl` with:
     - Monotonic sequence number `seq` and authoritative UTC timestamp.
     - RFC 8785 JCS SHA-256 hash chaining (`prev_hash` starting at `GENESIS_HASH` -> `entry_hash`).
     - Per-entry Ed25519 signature (`entry_signature`, `signer_key_id`).
   - Out-of-band `checkpoint_callback` and `checkpoint_webhook_url` (`CLEARFILLS_LEDGER_CHECKPOINT_URL`) emit `(seq_no, head_hash, head_sig)` checkpoints to external WORM storage (e.g., S3 Object Lock or syslog) to detect local tail truncation.
   - `AuditLedger.verify_chain()` validates hash continuity, canonical serialization, and Ed25519 signatures over the entire ledger.
3. **Portable Decision Receipt Interop (`Veritas Acta`):**
   - [`examples/integrations/veritas_acta_interop/export_acta_receipts.py`](../examples/integrations/veritas_acta_interop/export_acta_receipts.py) verifies a ClearFills `audit_ledger.jsonl` chain and converts entries into signed decision receipts aligned with `draft-farley-acta-signed-receipts` (rev `-04`, RFC 8785 JCS + Ed25519 + `sha256:` `predecessor_hash` chain) for cross-organizational audit verification.
4. **14-Day `--observe` Shadow Exposure Audit Onboarding:**
   - Firms introduce ClearFills without disrupting production routing by running `clearfills proxy --observe` for a 14-day baseline window.
   - Every agent order is evaluated through the same `FirewallService` engine and logged (`OBSERVE_WOULD_VETO` / `OBSERVE_WOULD_ALLOW` with estimated dollar exposure), generating quantitative supervisory exception reports via `clearfills proxy --report` before enabling `--enforce`.
