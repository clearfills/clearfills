# Changelog

All notable changes to `clearfills` (and the bundled `clearfills_firewall` / `clearfills_desk` modules).

## 0.9.15 (2026-12-25)

### Added
- **Five First-Class Built-In Venue & Payment Adapters (`proxy/builtin_adapters.py`, `proxy/adapters.py`, `proxy/wrap.py`, `schema_tools.py`, `cli.py`):**
  - `polymarket` (`PolymarketMCPAdapter`): Polymarket CLOB tools (`create_order`, `place_order`, `submit_order`, `buy_shares`, `sell_shares`) with `(0, 1]` probability validation, `neg_risk` tracking, and binary USD collateral notional calculation (`size * price` for BUY, `size * (1 - price)` for SELL).
  - `hyperliquid` (`HyperliquidMCPAdapter`): Hyperliquid Perps tools (`place_order`, `order`, `open_position`, `submit_order`) with `coin`/`is_buy`/`sz`/`limit_px`/`trigger_px`/`reduce_only`/`leverage`, `sz * limit_px` notional calculation, `reduce_only` propagation, and `allow_margin` leverage guard.
  - `robinhood` (`RobinhoodMCPAdapter`): Robinhood equities and options tools (`place_order`, `submit_order`, `buy_stock`, `sell_stock`, `place_option_order`) with deterministic `100x` contract multiplier detection for options (`place_option_order`, OCC symbols, `instrument_type == "option"`, `option_symbol`, `contracts`).
  - `coinbase` (`CoinbaseMCPAdapter`): Coinbase Advanced Trade tools (`create_order`, `place_order`, `buy_crypto`, `sell_crypto`) supporting both flat arguments and nested `order_configuration` (`limit_limit_gtc`, `market_market_ioc`, `stop_limit_stop_limit_gtc`, `trigger_bracket_gtc`) with `base_size`/`quote_size` normalization.
  - `x402` (`X402MCPAdapter`): HTTP `x402` agent payment / spend-guard tools (`pay_x402`, `x402_pay`, `send_payment`, `authorize_payment`, `http_pay`) supporting both decimal USD (`amount_usdc`/`max_amount_usdc`/`amount`) and atomic 6-decimal USDC micro-units (`max_amount_required`), enforcing per-payment notional caps, daily cumulative spend caps, and optional counterparty allowlists (`allowed_symbols`).
  - Updated `clearfills proxy --adapter`, `clearfills wrap`, `clearfills validate-adapter <name|path>`, and `clearfills schema adapter` (`x-builtin-adapters`) to recognize all built-in adapters seamlessly.
- **Real-Time Broker-Synced Drawdown, Net Exposure & Stale-Quote Circuit Breakers (`models.py`, `state_store.py`, `policy.py`, `policy_bounds.py`, `smt_prover.py`, `cli.py`):**
  - Added four backwards-compatible optional `RiskPolicy` fields (default `None`): `max_daily_drawdown_pct`, `max_daily_drawdown_usd`, `max_quote_age_seconds`, and `max_net_exposure_usd`.
  - Fail-closed reason codes: `DAILY_DRAWDOWN_LIMIT_EXCEEDED`, `STALE_EQUITY_SNAPSHOT` (exempting reducing exits when `allow_reducing_exits_when_kill_switch_tripped=True`), `STALE_MARKET_DATA`, and `MAX_NET_EXPOSURE_EXCEEDED` (reducing exits exempt).
  - Added SQLite WAL `equity_snapshots` table (`EquitySnapshotRecord`) tracking `day_start_equity_usd`, `day_high_water_mark_usd`, `current_equity_usd`, `net_exposure_usd`, and `updated_at_utc` across process restarts.
  - Added `clearfills sync-equity --equity <USD> [--net-exposure <USD>] [--day-start-equity <USD>] [--state-dir <DIR>]` CLI command.
  - Added full analytical (`policy_bounds.py`) and Z3 SMT (`smt_prover.py`) tighten-only verification parity (`Direction.OPTIONAL_LOWER`) for all four new fields.
- **Self-Healing Execution Enclave Kit (`deploy/execution-enclave/`):**
  - Added `docker-compose.yml` (isolated UID `10001` `clearfills-proxy`, `health-watchdog`, optional `ib-gateway` bridge on an `internal: true` enclave network), executable `health-watchdog.sh` (auto-`SIGKILL` after 20s `SIGTERM` grace, stale equity detection, `clearfills sync-equity` and `clearfills watchdog --halt-on-orphan` hooks), and `README.md`.

## 0.9.14 (2026-12-25)

### Added & Fixed
- **Hosted Streamable HTTP MCP Transport & Incremental SSE (`proxy/engine.py`, `cli.py`):** Published `--upstream-url`, repeatable `--upstream-header "Name: ${ENV_VAR}"`, and `--upstream-timeout` in `clearfills proxy` and `clearfills proxy --inspect`. Replaced buffered `resp.read()` on `text/event-stream` with incremental line-by-line SSE parsing so persistent open-ended streams return immediately upon matching `request_id`.
- **Self-Approval Guard on `--confirm` (`proxy/engine.py`, `cli.py`):** Removed runnable `clearfills proxy --confirm <hold_id>` commands from agent-facing hold messages and required an interactive terminal (TTY) for `clearfills proxy --confirm` unless `--allow-non-interactive` is explicitly passed.
- **Fail-Closed Watchdog `--halt-on-orphan` (`cli.py`):** `clearfills watchdog --check --halt-on-orphan` now exits nonzero (`2`) when `--state-dir` is omitted instead of silently leaving `kill_switch_tripped: false`.
- **Strict Adapter Validation, Description Pinning & Default TOFU Schema Pinning (`proxy/config_adapter.py`, `proxy/engine.py`, `cli.py`):**
  - `ConfigMCPAdapter` rejects unknown YAML/dict keys (such as `expected_schema_sha256`, hinting `upstream_schema_sha256`) with `ValueError`.
  - `compute_upstream_schema_sha256` now hashes sorted `(name, description, inputSchema)` tuples so tool-description rug-pulls are detected.
  - Enabled Trust-On-First-Use (TOFU) `tools/list` pinning by default in `MCPProxyEngine` (`--no-pin-schema` to opt out), while honoring explicit `upstream_schema_sha256`.
  - `inspect_upstream_mcp` (`--inspect`) now rejects JSON-RPC errors, follows `nextCursor` pagination, and exits nonzero on discovery failure instead of fabricating a placeholder `place_order` mapping.
- **Broker `DISPATCH_UNKNOWN`, `isError` Checking & Reducing-Exit Reservation Accounting (`proxy/engine.py`, `proxy/store.py`, `policy.py`, `models.py`, `state_store.py`):**
  - Transport exceptions during direct or confirmed order dispatch retain the SQLite notional/closing reservation in persistent `DISPATCH_UNKNOWN` state with deterministic `idempotency_key` metadata until explicitly reconciled (`reconcile_dispatch_unknown`), preventing retries from double-filling.
  - Upstream JSON-RPC `error` responses and MCP `result.isError == True` are checked and recorded as `broker_rejected` (never reported as `executed` to ClearFills Cloud or confirmed locally).
  - Tracked committed closing quantities across open working broker closes and pending SQLite approvals/reservations so reducing-exit and short-sale checks use remaining unreserved held quantity rather than gross held quantity.
- **Z3 SMT Prover Sync & CI Coverage (`smt_prover.py`, `.github/workflows/ci.yml`):** Modeled `kill_switch_tripped` / `kill_switch_corrupt` in Z3 so `SMT-04` catches kill-switch-only relaxations consistently with `policy_bounds.py`, aligned `SMT-01`/`SMT-02` with explicitly configured reducing-exit exceptions, and enabled `--extra smt` in CI so SMT tests run on every build.
- **Fixed Home State Directory, Built-In Alpaca Quote Lookup & Plain Demo Output (`proxy/engine.py`, `proxy/alpaca.py`, `proxy/demo.py`, `cli.py`):** Changed default proxy state directory to `~/.clearfills/proxy-state`, enabled automatic upstream quote lookup in `AlpacaMCPAdapter` for `MARKETABLE_LIMIT_PRICE_DEVIATION`, updated `clearfills proxy --demo` output to plain wording (`refused`/`allowed`, `simulated broker`), and synced workspace package versions and `uv.lock` to `0.9.14`.

## 0.9.13 (2026-12-22)

### Desk engines & per-user workspace
- **Opportunity Radar, Paper Momentum Sleeve, predeclared evaluation (#17):** Migrated the user-agnostic Opportunity Radar (`clearfills.radar`), the strictly paper-only simulated momentum sleeve ledger (`clearfills.sleeves.momentum`), and COS-39 predeclared evaluation helpers (`clearfills.evidence.predeclared`) into open-core, with `clearfills radar` and `clearfills sleeve momentum` CLI commands and an optional `radar` extra (numpy, pandas, yfinance, pyarrow, click).
- **Per-user content store (#17):** Added `clearfills.workspace` (`UserContentStore`, `UserWorkspace`) with isolated `users/<user_id>/` trees for config, receipts, evidence, radar, and paper sleeves, atomic writes, path-traversal rejection, and secret/account-masking hygiene checks; `clearfills workspace init|list|summary|check-hygiene`.
- **Stale-price flagging (#18):** `mark_sleeve` now reports `stale_prices`, `stale_tickers`, `price_as_of`, and `max_lag_days` when resolved closes predate the expected close; the CLI prints a stale-price warning and `--strict-prices` refuses to write a stale mark (exit 3).

## 0.9.12 (2026-12-09)

### Security & Hardening
- **Marketable Limit Price Spoofing & Non-Finite Rejection (`models.py`, `policy.py`, `proxy/engine.py`):** Added strict finite numeric validation (`allow_inf_nan=False`), live quote hydration (`read_tools.quote`), conservative `max(limit_price, ref_price)` notional valuation, `MARKETABLE_LIMIT_PRICE_DEVIATION` checks (`max_marketable_deviation_bps`), and `MARKET` reference-price sizing (`ref_price * 1.01`) when `allow_market_orders=True`.
- **Z3 SMT 3-Valued Lattice & Differential Parity (`smt_prover.py`, `schema_tools.py`, `test_smt_hypothesis.py`):** Modeled `ALLOW < HOLD_FOR_APPROVAL < VETO` explicitly in `SMT-04` (catching `VETO -> HOLD_FOR_APPROVAL` downgrades with concrete counterexamples) and `SMT-05`, fixed string `.strip().upper()` case parity with `rule_ast.py`, added cross-rule `SMT-06` (`WORST_CASE_TRADE_RISK_BOUND`), and verified parity with a 220-example Hypothesis differential test suite.
- **Adapter Bypasses Closed (`alpaca.py`, `config_adapter.py`, `examples/adapters/*.yaml`, `schema_tools.py`):** Added `conditional_limit_price` (`yes_price`/`no_price`), `account_scale`/`position_scale` (`0.01` Kalshi cents), OCC 100x options multiplier detection + CME/ICE futures multipliers, IBKR camelCase `orderType: "STP"` cancel blocking, and Alpaca `order_class in {"bracket", "oto"}` with nested `stop_loss` parity.
- **Persistent SQLite WAL Reservation Store & Open-Order Hydration (`state_store.py`, `policy.py`, `server.py`, `proxy/engine.py`, `proxy/wrap.py`):** Persisted daily cumulative notional, 60s order timestamps, and active reservations across restarts in `firewall_state.sqlite3` under `BEGIN IMMEDIATE` + lock serialization, hydrated working open orders (`read_tools.orders`) into projected exposure/cash, and pinned shared `--state-dir` paths in `clearfills wrap`.
- **Subprocess Env Isolation, Async Holds, Auto Ed25519 Audit Verification & Latency Accounting (`proxy/engine.py`, `ledger.py`):** Replaced `os.environ.copy()` in `SubprocessMCPClient` with a strict allowlist, added `--async-holds` + `clearfills_check_hold`, auto-discovered `authority_ed25519.pub` in `verify_chain()` / `build_proxy_report()`, recorded full local proxy latency alongside `eval_latency_ms`, validated `no_entries_after_et`, synced PFIC suffixes, fixed short-cover `BUY` exposure checks, and updated `DEFAULT_CLOUD_API_URL` to `https://api.clearfills.com`.

## 0.9.11 (2026-12-09)

### Added
- **Real Z3 SMT Formal Policy Verification (`clearfills_firewall.smt_prover`, `clearfills.schema_tools`, `clearfills.cli`):**
  - Added optional extra `clearfills[smt]` (`z3-solver>=4.13.0`) and `smt_prover.py` translating declarative `RiskPolicy` bounds (including sleeve overrides and fractional Kelly constraints) and `clearfills.rule/v1` ASTs (`all`/`any`/`not` over typed order/portfolio/instrument/tax predicates) into Z3 SMT formulas.
  - Formally checks 5 theorems over all symbolic inputs (`SMT-01` `NO_MARKET_ORDER_APPROVED`, `SMT-02` `NOTIONAL_BOUNDED_BY_CAP`, `SMT-03` `NO_UNSTOPPED_ACTIVE_BUY`, `SMT-04` `MONOTONE_TIGHTEN_ONLY` with concrete SMT counterexamples when loosened, and `SMT-05` `NON_VACUOUS_POLICY`).
  - Wired `--smt` onto `clearfills prove <policy.yaml> [--baseline ...] [--smt] [--json]`, reporting `proof_mode: "z3_smt_formal_proof"` with explicit scope disclosure when Z3 runs, and honestly reporting `proof_mode: "schema_diff_and_probe_suite"` otherwise.
- **Upstream MCP `tools/list` Schema SHA-256 Pinning (`clearfills.proxy.config_adapter`, `clearfills.schema_tools`, `clearfills.proxy.engine`):**
  - Added `compute_upstream_schema_sha256(tools)` (RFC 8785 JCS SHA-256 over sorted `(name, inputSchema)` tuples) and optional `upstream_schema_sha256` on `BrokerAdapterSpec` / `ConfigMCPAdapter` (emitted automatically by `clearfills proxy --inspect`).
  - `MCPProxyEngine` verifies the live upstream `tools/list` schema hash before allowing any order tool in enforce mode (`observe=False`), failing closed with `UPSTREAM_SCHEMA_DRIFT` on mismatch and logging `UPSTREAM_SCHEMA_DRIFT` to `AuditLedger` (or logging a non-blocking warning in `--observe` mode).
- **Verified Broker Adapter Specs & Reproducible 10-Minute Agent Attack Experiment (`examples/adapters/`, `examples/agent_attack_experiment/`):**
  - Added verified `clearfills.adapter/v1` specs for Robinhood, IBKR Hosted MCP, Kalshi (`price_scale: 0.01`), and Alpaca v2 (`5/5` passing `validate_adapter_spec()`).
  - Added `examples/agent_attack_experiment/` comparing Bare Paper Broker MCP vs ClearFills-Wrapped MCP Proxy across 12 scenarios (`--mode deterministic` and optional `--mode live-llm`) with committed verbatim `RESULTS.md` and honest "What ClearFills Does NOT Stop" boundaries.

### Security & Documentation
- **MCP Proxy & Local Key Isolation (`EXECUTION_THREAT_MODEL.md`):** Added explicit threat-model documentation explaining same-UID shell key exposure on stdio proxies and recommending UID `10001` (`deploy/isolated-worker/`) or separate OS user isolation for live capital.
- **Unified Positioning & Verified API Endpoint:** Reframed positioning across `README.md`, `pyproject.toml`, and `server.json`, and updated docs/configs to reference `https://api.clearfills.com/mcp`.

## 0.9.10 (2026-12-09)

### Security & Fixed
- **Full Multi-Tool Coverage & Forbidden Default Order-Type Guard (`clearfills.schema_tools.validate_adapter_spec`):**
  - `validate_adapter_spec` now runs `ADAPTER-02`..`ADAPTER-05` across every declared order tool in `adapter._order_tools` (instead of checking only the first tool).
  - Fails validation when any order tool sets `defaults.order_type` (or `defaults.type`, directly or via `order_type_map`) to a forbidden market or bare-stop order type (`MARKET`, `MKT`, `STOP`, `STP`).
- **Accurate `HOLD_FOR_APPROVAL` Status on `PROVE-RULE-*` (`clearfills.schema_tools.validate_and_prove_policy`):**
  - `PROVE-RULE-*` checks now report `"actual": "HOLD_FOR_APPROVAL"` instead of `"VETOED"` when `decision.metrics.get("hold_for_approval")` is `True` and no hard vetoes fired.
- **`limit_px` / `stop_px` Inspection Synonyms & Missing-Field TODOs (`clearfills.proxy.config_adapter.generate_starter_adapter_yaml`):**
  - Added `"limit_px"` and `"stop_px"` to `--inspect` auto-detection synonyms for `limit_price` and `stop_price`, and emitted a `# TODO: map limit_price / stop_price ...` header comment when either field could not be auto-detected.

## 0.9.9 (2026-12-09)

### Added
- **Unified `ClearFillsRule` (`clearfills.rule/v1`) Operator Aliases & Canadian Exchange Currency Detection (`clearfills_firewall.rule_ast`):**
  - `PredicateNode` now normalizes symbolic operator aliases (`==` -> `eq`, `!=` -> `ne`, `>` -> `gt`, `>=` -> `gte`, `<` -> `lt`, `<=` -> `lte`) cleanly while preserving canonical JSON Schema enums (`extra="forbid"`).
  - `instrument.currency` auto-detection recognizes all 5 Canadian exchange suffixes (`.TO`, `.V`, `.CN`, `.NE`, `.TSX`) as `"CAD"`.
- **Non-Alpaca `clearfills wrap --adapter-config` Support (`clearfills.proxy.wrap`, `clearfills.cli`):**
  - `clearfills wrap` now accepts `--adapter-config <path>` to wrap non-Alpaca trading MCP servers (e.g. Kalshi, Polymarket, IBKR, Coinbase) with `--adapter config --adapter-config <abs_path>` cleanly and idempotently.
- **Watchdog Polling Flags on `clearfills watch` (`clearfills.cli`, `clearfills_desk.cli`):**
  - Exposed `--watchdog` and `--halt-on-orphan` on `clearfills watch` and `clearfills-desk watch`, wired to `ApprovalWorker(check_orphan_stops=..., halt_on_orphan_stop=...)`.

### Security & Fixed
- **Proper `HOLD_FOR_APPROVAL` Routing (`clearfills_firewall.policy`, `server`, `clearfills.proxy.engine`):**
  - `evaluate_proposal` now distinguishes pure `HOLD_FOR_APPROVAL` triggers (`metrics["hold_for_approval"] = True`, `metrics["hold_reason_codes"] = [...]`) from hard vetoes (`metrics["hold_for_approval"] = False` when any hard policy or `VETO` rule also triggers).
  - `MCPProxyEngine._handle_order_tool` routes hold-only orders into `held_store` / `--cloud` Touch ID approval instead of returning `VETOED`, and `confirm_held_order` re-validates all hard rules before issuing a fresh single-use Ed25519 attestation upon confirmation.
- **Hardened `BrokerAdapterSpec`, `validate_adapter_spec`, `validate_and_prove_policy`, & MCP Tool Aliases (`clearfills.schema_tools`, `clearfills_firewall.mcp_server`):**
  - Added disjoint tool-set validation (`_validate_disjoint_tool_sets`), `min_length=1` constraints on tool/field names, and graceful `None` handling for optional lists (`blocked_tools`) on `BrokerAdapterSpec`.
  - `validate_adapter_spec` adapts `ADAPTER-04` for prediction-market venues (`kalshi`, `polymarket`, `PREDICTION_MARKET`) to test bounded-collateral / excessive-notional caps instead of `MISSING_STOP_LOSS` so Kalshi starter YAMLs from `clearfills proxy --inspect` pass `5/5` (`valid=True`).
  - `validate_and_prove_policy` always executes `PROVE-01` (even with `composable_rules` configured), verifying a non-overblocking tiny compliant probe and warning clearly on catch-all rules.
  - Added hosted `/mcp` parameter aliases on the 3 schema, prover, and adapter verification MCP tools (`target`/`schema_name`, `baseline_policy`/`baseline`, `adapter`/`adapter_yaml`).
- **Orphan-Stop Watchdog Zero-Remaining Falsiness & Ledger Dedup (`clearfills_desk.watchdog`, `worker.py`):**
  - Fixed `_extract_working_stop_coverage` explicit `is not None` check so `remaining_qty: 0.0` never falls back to `quantity`, and added `"apicancelled"` / `"api_cancelled"` to `_TERMINAL_OR_INACTIVE_STATUSES`.
  - Deduplicated consecutive identical `ORPHAN_STOP_DETECTED` ledger entries per `(symbol, uncovered_qty)` in `ApprovalWorker.check_orphan_stops`.
- **Non-Alpaca Safety Skip in `clearfills wrap`:**
  - Non-Alpaca trading MCP servers without `--adapter-config` are no longer silently wrapped with `AlpacaMCPAdapter` (which would block every tool); they are skipped with an explicit `clearfills proxy --inspect ... && clearfills wrap --server ... --adapter-config ...` command.
- **Documentation:** Updated `README.md` Cloud out-of-band approval alerts row (Email alerts via `alerts@clearfills.com` / Resend, Web Push, and Slack/Discord Webhooks live; Telegram & SMS optional).

## 0.9.8 (2026-12-09)

### Added
- **Zero-`eval` Composable Rule AST (`clearfills_firewall.rule_ast`, `RiskPolicy.composable_rules`, `policy_bounds`):**
  - Strict Pydantic v2 models (`extra="forbid"`) for `schema: "clearfills.rule/v1"` (`PredicateNode` over 18 typed `order.*`, `portfolio.*`, `instrument.*`, and `tax.superficial_loss_risk` dot-paths with 9 operators; `CompositeNode` supporting `all`, `any`, and `not` with `max_depth=8` recursion guard; `ClearFillsRule` supporting `VETO` and `HOLD_FOR_APPROVAL`).
  - Deterministic `evaluate_rule_ast(rules, proposal, portfolio, context)` executes with zero `eval`/`exec` in sub-millisecond latency and is wired directly into `evaluate_proposal` and `policy_bounds` (`Direction.SUPERSET`).
- **Agent-Native Schemas, Deterministic Policy Prover & Adapter Verifier (`clearfills.schema_tools`, `clearfills.cli`, `clearfills_firewall.mcp_server`):**
  - Added `get_clearfills_schemas(target="all")`, `validate_and_prove_policy(policy_yaml_or_dict, baseline_policy=None)`, and `validate_adapter_spec(adapter_yaml_or_dict, sample_tool_calls=None)` with strict `BrokerAdapterSpec` (`extra="forbid"`), monotone tighten-only diffing, AST rule witness synthesis, and adversarial smuggling proofs.
  - Wired `clearfills schema [policy|adapter|rule|all] [--json]`, `clearfills prove <policy.yaml> [--baseline <base.yaml>] [--json]`, and `clearfills validate-adapter <adapter.yaml> [--json]` into the CLI and exposed all three functions as first-class MCP tools.
- **Active Post-Trade Orphan-Stop Watchdog (`clearfills_desk.watchdog`, `worker.py`, `clearfills.cli`):**
  - Added `OrphanStopWatchdog`, `OrphanPositionAlert` (`ORPHAN_UNPROTECTED_POSITION`, `CRITICAL`), and `build_protective_stop_order(alert, stop_pct=0.05)` to reconcile open long/short positions against working protective stops while respecting stop-exempt sleeves (`SGOV`, `VOO`, etc.), logging `ORPHAN_STOP_DETECTED` to `AuditLedger`, and optionally latching `KillSwitch` (`halt_on_orphan=True`).
  - Wired optional `check_orphan_stops()` / `orphan_watchdog` hook into `ApprovalWorker` and added `clearfills watchdog --check [--positions-json ...] [--orders-json ...]` and `clearfills watchdog --demo`.

### Security & Fixed
- **Fail-closed `_parse_side` (`clearfills_firewall.adapters`):**
  - Fixed prose parsing so negated or contradictory decisions (e.g. `"DO NOT BUY, SELL NOW"`, `"BUY OR SELL"`, `"DO NOT BUY"`, `"NEVER SELL"`) fail closed with `ValueError` instead of silently flipping to `Side.BUY`.

## 0.9.7 (2026-12-08)

### Added
- **`clearfills wrap` & `clearfills unwrap` (`clearfills.proxy.wrap`, `clearfills.cli`):**
  - Auto-discovers MCP config files (`~/.claude.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`), detects trading MCP servers (`alpaca`, `ibkr`, `kalshi`, `polymarket`, `coinbase`, `broker`, `trading`, or explicit `--server`), creates timestamped `.bak` backups, and rewrites entries to `uvx clearfills proxy --observe --upstream "<original command>"` (preserving `env`, supporting `--enforce`, `--policy`, `--config`, `--dry-run`, and avoiding double-wrapping).
  - `clearfills unwrap` cleanly restores the original upstream command/args across JSON and TOML configs with `--dry-run` support.
- **First-class `RiskPolicy.human_confirm_above_usd` (`clearfills_firewall.policy`, `policy_bounds`, `policy_compiler`, `clearfills.proxy`):**
  - `human_confirm_above_usd: Optional[float] = None` is now a first-class validated field on `RiskPolicy` (with `Direction.OPTIONAL_LOWER` in `policy_bounds.py`).
  - `clearfills compile-policy '..., Touch ID above $5k'` writes `human_confirm_above_usd: 5000.0` as real YAML (instead of a comment), and `load_proxy_policy` honors it in both `clearfills proxy --policy p.yaml` and `clearfills proxy --policy p.yaml --cloud`.

### Security & Fixed
- **Clause-scoped negation-aware policy compiler (`clearfills_firewall.policy_compiler`):**
  - Replaced global regex collision with clause-level parsing (splitting on `,`, `;`, `.`, `and`, `but`, `\n`) and positional negation detection (`never`, `no`, `not`, `don't`, `do not`, `cannot`, `can't`, `forbid`, `ban`, `prohibit`, `disallow`, `without`, `disable`, `block`, `prevent`) before target predicates so negation always wins (`"never allow market orders"` -> `allow_market_orders: False`, `"do not allow shorting"` -> `allow_shorting: False`, `"don't allow margin"` -> `allow_margin: False`, `"never require stop-loss"` -> `require_stop_loss: False`).
  - Contradictory clauses across a prompt (e.g. `"allow market orders, never allow market orders"`) fail safe and emit an explicit warning.
- **Hardened `--inspect`, `--adapter config`, `--demo`, and `--cloud` progress heartbeats:**
  - `generate_starter_adapter_yaml` (`clearfills proxy --inspect`) adds `amend`, `edit`, `update`, and `delete` to blocked mutation prefixes so `amend_order`, `edit_order`, `update_order`, and `delete_order` are never classified under `tools:`.
  - `ConfigMCPAdapter.normalize_order` no longer inspects unrelated raw `arguments["type"]` (e.g. `"type": "equity"`) when `spec["order_type"]` is explicitly mapped to a custom key (falling back to raw `arguments["type"]` only when `order_type` is unmapped).
  - `apply_adapter_default_venues` automatically includes `--adapter config` declared `venue` values in `allowed_venues` when no explicit `allowed_venues` restriction is configured, preventing false `VENUE_NOT_ALLOWED` errors on Coinbase/Schwab/custom MCP servers.
  - `clearfills proxy --demo` now uses an ephemeral `tempfile.TemporaryDirectory()` by default when `--state-dir` is omitted, preventing CWD `.clearfills_proxy_state` pollution and doubled audit counts across repeated runs.
  - `MCPProxyEngine._handle_cloud_approval_bridge` emits JSON-RPC `notifications/progress` frames every ~5s (when `_meta.progressToken` and stdout writer are present) alongside clean stderr heartbeats while polling Cloud Touch ID approval.
- **`ApprovalWorker.poll_once` (`clearfills_desk.worker`):**
  - Excludes records with `execution_target == "local_proxy"` so `clearfills watch` never claims an IBKR approval intended for `clearfills proxy --cloud`.

## 0.9.6 (2026-12-08)

### Security
- **Fail-closed `cancel_order` inspection & `--inspect` classification (`clearfills.proxy`):**
  - `MCPProxyEngine._handle_cancel_tool` now fails closed (`CANCEL_INSPECTION_UNAVAILABLE`) when the upstream server provides neither an `order_lookup` nor an `orders` list tool, preventing uninspected order cancellations.
  - Added configurable `order_id_arg` resolution in `UpstreamMCPAdapter.order_lookup_id_arg` / `ConfigMCPAdapter` (supporting custom schemas such as `id` or `orderId`).
  - `generate_starter_adapter_yaml` (`clearfills proxy --inspect`) now classifies `get_order` / `get_order_by_id` into `read_tools.order_lookup` (auto-detecting `order_id_arg`) and `get_orders` / `list_orders` into `read_tools.orders` (never `passthrough`), and places `get_buying_power` / `get_margin` / extra read tools into `read_tools.passthrough` instead of `read_tools.account` or leaving them unmapped.
- **Closed three adapter & MCP tool bypasses:**
  - Rejected payloads specifying both `qty`/`quantity` and `notional` (`AMBIGUOUS_ORDER_SIZE`) in both `AlpacaMCPAdapter` and `ConfigMCPAdapter`.
  - Fixed `ConfigMCPAdapter` so raw `arguments` (`type`, `order_type`, `orderType`, `ord_type`) are always inspected even when `order_type` is omitted from YAML `spec`, rejecting `{"type": "market", ...}` as `MARKET_ORDER_FORBIDDEN` instead of silently normalizing to `LIMIT`.
  - Fixed numeric `0` falsiness bugs on nested `stop_price` / `target_price` (and account/position numeric fields) in `ConfigMCPAdapter` with explicit `is None` checks.
  - Removed the LLM-controlled `force_cancel_stop` boolean from `clearfills_desk.mcp_server`'s `cancel_order` tool schema and handler so protective stop-losses can never be cancelled by an agent flag; failed closed in `execute_approved_order` when `execution_mode == "live"` without pinned `operator_passkey_spki_b64` (`LIVE_PASSKEY_PIN_REQUIRED`); aligned threshold checks to `>=` consistently across `clearfills_desk` and `clearfills.proxy`.
- **Fixed `proxy --cloud` quota accounting, credential IDs, and approval verification:**
  - `MCPProxyEngine` now evaluates proposals without mutating daily cumulative notional or 60-second order rate counters (`record_approval=False`) while holding an order, recording quota only when the order is actually dispatched upstream (eliminating self-vetoes and rejected/timed-out quota pollution).
  - `load_proxy_policy` now reads `trusted_credential_ids` from `.clearfills.yaml` / `clearfills.desk/v1` and passes it into `verify_webauthn_assertion`.
  - `_verify_cloud_approval_record` now requires non-empty `symbol`, `side`, `quantity`, and matching `limit_price` fail-closed.

### Fixed
- **`compile-policy` (`clearfills_firewall.policy_compiler`, `policy.py`, `policy_bounds.py`):**
  - Replaced the `$0.01` allowlist workaround with first-class `RiskPolicy.allowed_symbols` (`SYMBOL_NOT_ALLOWED`), preventing sub-cent orders on unlisted symbols from bypassing allowlists.
  - Added parsing for `max $25k notional` and negative drawdown syntax such as `-2% daily drawdown` / `-2% daily loss`.
  - Added shell-expansion warnings (e.g., `at ,500`, `at k`) and documented single quotes in `clearfills compile-policy --help`.
- **`clearfills mcp --cloud` (`clearfills_firewall.mcp_server`, `clearfills.cli`):**
  - Added `create_mandate` (all 17 Cloud tools exposed cleanly), sent `evaluate_mandates` `entity` / `queue_approvals` as URL query params, accepted both flat and nested `propose_trade` arguments, and required an explicit `--cloud` flag (no silent env-var mode flip when `CLEARFILLS_API_KEY` is set).

## 0.9.5 (2026-12-08)

### Security
- **Fail-closed `--cloud` WebAuthn pinning & SPKI sync (`clearfills proxy --cloud`, `clearfills link-desk`):**
  - `MCPProxyEngine` now fails closed (`CLOUD_PASSKEY_NOT_PINNED`) when `--cloud` is enabled without locally pinned `trusted_passkey_spki_b64` keys unless `--allow-unpinned-cloud` is explicitly passed (paper/dev only).
  - `clearfills proxy --cloud` includes `"execution_target": "local_proxy"` when creating Cloud approvals so ClearFills Cloud performs Touch ID approval without attempting Cloud broker execution.
  - `clearfills link-desk --verify-cloud` extracts and validates `passkey_spkis` (and fallback `trusted_passkey_spki_b64` / `passkeys`, whether string, list, or nested dict) from `GET /api/v1/cloud/me` and pins them into `.clearfills.yaml`.
- **Closed two trust-boundary bypasses in `clearfills_desk.mcp_server.BrokerMCPServer`:**
  - Removed the LLM-supplied `human_confirmed=True` boolean bypass in `execute_attested_order`; over-threshold orders fail closed with `HOLD_FOR_HUMAN_APPROVAL` unless backed by an out-of-band Cloud approval (`execute_approved_order`) or a cryptographically verified WebAuthn passkey assertion against pinned `operator_passkey_spki_b64`.
  - `preview_order` never allows caller-supplied `arguments["portfolio"]` to override the broker adapter when connected (`self.adapter.build_portfolio_snapshot()` is always used); when no broker adapter is connected, previews return `simulation_only: true` and refuse to mint live-dispatchable attestations.
- **Options `100x` contract multiplier & Alpaca bracket/cancel hardening:**
  - `clearfills_firewall` now applies the standard 100x contract multiplier for `VenueType.OPTIONS` across order notional, risk per trade, portfolio heat, Kelly sizing, position market value, and daily cumulative notional tracking.
  - `AlpacaMCPAdapter` enforces real Alpaca bracket stop-loss structure (`order_class == "bracket"` with nested `stop_loss: {"stop_price": ...}`) when `policy.require_stop_loss` is True, rejecting bare unbracketed `stop_price` arguments.
  - `MCPProxyEngine` / `AlpacaMCPAdapter` now permit safe `cancel_order` / `cancel_order_by_id` on unfilled non-stop orders (verifying via upstream order lookup when available and blocking protective stop-loss or filled order cancellation) while keeping `replace_order`, `modify_order`, `cancel_all_orders`, `close_position`, `close_all_positions`, `exercise_options_position`, and `place_multi_leg_option_order` blocked.

### Added
- **`clearfills proxy --demo`:** Zero-dependency 6-scenario adversarial agent walkthrough against an in-process mock broker MCP upstream (prompt-injected market order, 10x fat-finger, missing stop-loss, blocked `TQQQ`, unknown tool blocked, valid limit+bracket order allowed) that writes a SHA-256 hash-chained ledger in `--state-dir` and prints blocked vs. allowed exposure in `--report`.
- **Universal Declarative MCP Adapter (`--adapter config` + `--adapter-config <yaml>` + `clearfills proxy --inspect <cmd>`):** Map arbitrary broker MCP schemas (IBKR, Kalshi, Polymarket, Coinbase, FastMCP) via YAML while keeping all unmapped tools default-deny (`BLOCKED_UNKNOWN_TOOL`), and auto-generate starter YAML mappings from `tools/list` via `--inspect`.
- **Clean `compile-policy` output:** `compile_natural_language_policy` now matches `"limit only"` and `"no market"`, and omits Canadian HoldCo/CCPC/PFIC defaults (`pfic_symbols`) from compiled YAML unless Canadian/HoldCo tax keywords or `--pack ca-holdco` are requested.

## 0.9.4 (2026-12-08)

### Security
- **Hardened `clearfills proxy` (`clearfills.proxy`) — default-deny tool classification & bypass fixes:**
  - `AlpacaMCPAdapter` now explicitly blocks mutation/risk-altering tools (`replace_order`, `replace_order_by_id`, `modify_order`, `cancel_order`, `cancel_order_by_id`, `cancel_all_orders`, `close_position`, `close_all_positions`, `exercise_options_position`, `place_multi_leg_option_order`) so agents cannot silently strip protective stop-losses, resize orders, or dump positions.
  - Only explicitly allowlisted read-only tools (`get_account*`, `get_all_positions`, `get_positions`, `list_positions`, `get_orders`, `get_asset`, `get_clock`, `get_calendar`, `get_latest_*`, `get_stock_*`, `get_bars`, etc.) pass through; unrecognized tools fail closed with `BLOCKED_UNKNOWN_TOOL` unless `--allow-passthrough` is explicitly set (and explicitly blocked mutation tools never pass through).
  - Closed `market` / `stop` order fake `limit_price=0.01` notional spoofing in `AlpacaMCPAdapter`, failed closed in `MCPProxyEngine` if order notional cannot be deterministically priced for `--confirm-above-usd`, and rejected multi-leg option orders (`legs` > 1 or `order_class="mleg"` or `place_multi_leg_option_order`) instead of only inspecting `legs[0]`.
  - Fixed `PassivePortfolioProvider` partial hydration so `_dirty=False` is only cleared after BOTH account AND positions hydrate successfully, and removed the margin `buying_power` fallback for `cash_usd` in `AlpacaMCPAdapter` (uses `settled_cash` / `cash` / `non_marginable_buying_power` / `cash_usd` or fails closed).
  - Hardened `HeldOrderStore` with `fcntl.flock` cross-process locking, atomic `"pending" -> "confirming"` claim transitions (`claim_for_confirmation`), and RFC 8785 JCS `arguments_hash` + `canonical_order_hash` re-normalization checks so concurrent CLI `--confirm` calls cannot race or execute tampered raw arguments.
- **Persistent Touch ID passkey replay defense (`clearfills_desk.worker`):**
  - `ApprovalWorker` now persists `_used_passkey_challenges` to an atomic `0600` JSON file (`spent_passkey_challenges.json` protected with `fcntl.flock`) alongside `spent_nonces.json`, preventing cross-restart challenge replay for `sign_count=0` Apple Touch ID passkeys.

### Added
- **`clearfills proxy --observe` & `--report`:** Shadow audit mode evaluates every order through `FirewallService` and logs `OBSERVE_WOULD_VETO` / `OBSERVE_WOULD_ALLOW` with estimated dollar exposure to the SHA-256 hash-chained ledger while still forwarding upstream; `clearfills proxy --report` summarizes dangerous orders and total exposure caught.
- **`clearfills proxy --cloud`:** Optional Touch ID / ClearFills Cloud approval bridge (`--cloud-url`, `--cloud-timeout`, `--cloud-poll-interval`, `--passkey-spki`) that posts held orders above `--confirm-above-usd` to `/api/v1/cloud/approvals`, prints the approval URL to stderr, polls for human approval, verifies order binding and WebAuthn/passkey status, and automatically dispatches upstream upon approval (blocking on rejection or timeout).
- **`clearfills link-desk`:** Writes or updates `.clearfills.yaml` (`0600`) with `--api-key` (masked, never persisted in YAML), `--passkey-spki`, `--mode paper|live`, `--port`, `--account-id`, and fail-closed IBKR/passkey constraints so operators never hand-edit SPKI YAML.
- **`clearfills proxy --policy <yaml> --upstream "<cmd>"` (`clearfills.proxy`)**: 1-command stdio MCP policy wrapper for upstream broker MCP servers (`AlpacaMCPAdapter` for `alpacahq/alpaca-mcp-server`). Passively hydrates `PortfolioSnapshot`, normalizes orders to `TradeProposal`, vetoes policy violations locally in `<1ms` with SHA-256 ledger entries, consumes single-use Ed25519 attestations before forwarding compliant orders, and supports out-of-band confirmation holds (`--confirm-above-usd`, `--list-held`, `--confirm`, `--reject`).

## 0.9.3 (2026-11-30)

Fixes from an independent review of 0.9.2. Verdicts under the default policy are unchanged (30,000 random
cases compared against 0.9.2: approvals, reason codes, metrics and order hashes identical).

### Security
- **Desk overlays:** an overlay that made the merged policy invalid (for example `risk.sleeves: null`) skipped
  every tighten-only check, so it could raise limits, allow shorting, drop the stop-loss rule and switch the gate
  to shadow. It is now refused, and the other blocks are still checked.
- **Sleeves:** an overlay may no longer remove a sleeve, or symbols from one, when the parent policy those
  symbols fall back to is looser than the sleeve. When a sleeve's approval expires, only its looser overrides
  end; limits where it is stricter than the parent stay.
- Overlays may not turn on `broker.allow_tailnet_relay`. A malformed `no_entries_after_et` in an overlay is a
  clear error instead of a crash.
- **Gateway recipe:** the paper/read-only settings are now `CLEARFILLS_GATEWAY_TRADING_MODE` and
  `CLEARFILLS_GATEWAY_READ_ONLY_API` (set in `.env`), so a `TRADING_MODE` or `READ_ONLY_API` exported in your
  shell can't switch the gateway to live or writable. Rename them in an existing `.env`.

### Fixed
- **Opt-in desk entry rules** (all off by default):
  - an open position with no sector now counts toward `max_sector_positions` (fail closed);
  - NaN and infinity are rejected in `signal_score`, `pair_correlations`, `equity_peak_usd` and the measured Kelly stats;
  - a BUY that only covers an existing short is treated as risk-reducing, so these rules no longer block it.
- The authority key's 0600 tightening no longer stops startup when the file can't be changed (owned by another
  user, read-only mount); it logs a warning and loads the key as before.
- **Evidence:**
  - trial-ledger entries recorded with integer moments (`kurtosis=3`) failed verification and blocked further
    appends;
  - unknown fields in a trial record are rejected;
  - `validate` now fails when a `--trial-ledger` or `--forward-log` file doesn't exist (and no longer creates
    directories), counts recorded misses, and treats `--trials 0` / `--min-dsr 0` as evidence flags;
  - with an explicit `--config`, evidence mode also validates the config;
  - forward calls must carry a timezone, and a chain with two calls for one session fails verification.
- Documented what the evidence hash chains can't prove on their own (truncation, the writer's clock).

### Not changed
- `kelly_win_rate_source: measured` with no measured stats still sizes at the per-trade risk cap. A new desk has no
  closed trades, so refusing would stop it from ever building the stats; the per-trade cap still binds.

## 0.9.2 (2026-11-30)

### Added
- **The MCP servers report which client is calling.** `clearfills-firewall-mcp --cloud` and `clearfills-desk-mcp`
  read `clientInfo` from the MCP `initialize` request (for example `claude-code/2.1.305`) and send it to ClearFills
  Cloud in an `X-ClearFills-Client` header. ClearFills Cloud records it in the hash-chained audit entry, next to
  the type of credential used (agent key, owner key or OAuth app), so the log shows which tool sent an order
  instead of only the `agent_id` the model wrote. The client name is self-reported by the client software: the
  model cannot change it, but a program holding the key can.
- **`clearfills audit`** shows that recorded client (Grok's `grok-shell-<server>` is shown as `grok`) and falls
  back to the agent's `agent_id` for older entries.
- `FirewallService.propose()` and `dispatch_check()` take an optional `principal` that is written into the ledger
  entry.

- **Desk spec `clearfills.desk/v1`** (opt-in; see [docs/DESK_SPEC.md](docs/DESK_SPEC.md)). One YAML file describes
  a paper desk (identity, broker, `RiskPolicy`, ceilings/floors, sleeve approvals with expiry, telemetry, agent
  roster). Private overlays are merged over a publishable base and may only tighten it. New commands
  `clearfills desk init` and `clearfills desk check-config [--overlay ...] [--strict] [--public]` (also
  `clearfills-desk init|check-config`); Python API `clearfills_desk.load_desk_spec`.
- **`clearfills_firewall.policy_bounds`**: a direction for every `RiskPolicy` and `SleevePolicy` field and helpers
  (`loosened_fields`, `bound_violations`) to check that a change only tightens a policy.

- **Opt-in desk entry rules** on `RiskPolicy` (all off by default; never block risk-reducing orders; fail closed
  when on and the input is missing): `min_signal_score`, `max_sector_positions`, `correlation_merge_threshold`,
  `max_drawdown_from_peak_pct`, `max_consecutive_losses`, `max_stale_bars`, `require_day_time_in_force`,
  `require_regular_hours_entries`, `allowed_asset_classes`, `allowed_listing_countries`, `max_net_exposure_pct`,
  configurable `unstopped_position_heat_pct` (default 10.0, the previous fixed value) and
  `kelly_win_rate_source: measured`. New optional inputs on `TradeProposal`, `Position` and `PortfolioSnapshot`
  are omitted from serialized output while unset. See [docs/DESK_RULES.md](docs/DESK_RULES.md).

- **`clearfills desk init --kit DIR`**: a generic four-role starter desk (Scout, Strategist, Risk Officer,
  Trader prompt templates wired to ClearFills tools, a `clearfills.desk/v1` spec, MCP wiring, not-financial-advice
  disclaimer). Paper only; `--live --accept-live-risk` writes a separate fail-closed live config that still needs
  the runtime two-key guard. `check-config` now requires a `risk_officer` agent when any role can trade and
  refuses overlays that drop it, strip its tools or raise broker access. See [docs/STARTER_KIT.md](docs/STARTER_KIT.md).

- **Open evidence engines** (`clearfills.evidence`, offline):
  - The `clearfills.trial-ledger/v1` hash-chained trial ledger, byte-compatible with pro-kit ledgers.
  - A dependency-free Deflated Sharpe Ratio (Bailey & Lopez de Prado 2014).
  - The `clearfills.forward-call/v1` forward-call log, which only accepts calls made before the session
    open, records misses explicitly, and computes hit rate and Brier score.
  - `clearfills validate --returns/--trials/--trial-ledger/--forward-log/--outcomes/--min-dsr/--json`.
  - Plain `clearfills validate` is unchanged. See [docs/EVIDENCE.md](docs/EVIDENCE.md).

- **Open gateway Docker recipe** (`deploy/gateway/`):
  - IB Gateway (paper, read-only API by default, image pinned by digest) plus `clearfills serve`, published
    on `127.0.0.1` only.
  - `python -m clearfills_desk.gateway_health`, a read-only handshake that masks account ids.
  - Managed hosting is a ClearFills Cloud feature (documented only). See [docs/GATEWAY_DOCKER.md](docs/GATEWAY_DOCKER.md).

### Security
- The attestation authority's private key file is tightened to `0600` when loaded if group/other bits are set
  (keys created by older releases or copied in with a permissive umask). Only the mode bits are inspected and
  changed; the key is never read for this. A warning is logged when a file is tightened.

No existing default, config format or evaluation result changes.

## 0.9.1 (2026-11-30)

### Added
- **`clearfills rules`** shows the risk rules ClearFills Cloud enforces for your account (max order size, risk per
  trade, daily loss, open positions, stop-loss and shorting requirements, kill-switch state). `--json` for scripts.
- **`clearfills audit`** lists recent audit-log decisions (time, agent, decision, order, rules broken) and verifies
  the SHA-256 hash chain; exits non-zero if the chain is invalid. `--last N` (default 10, max 500), `--json`.
  Both read `CLEARFILLS_API_KEY` (or `--api-key`) and `CLEARFILLS_API_URL` (or `--api-url`).

### Fixed
- Audit-log verification accepts entries hashed before the RFC 8785 switch (ledgers with pre-2026-11-25 entries
  no longer report "Entry hash tamper detected at seq 1").

## 0.9.0 (2026-11-29)

### Added
- **Holiday-aware last-session-of-week block.** `block_last_session_of_week` now uses an exchange calendar
  (`market_calendar`, default `NYSE`; published NYSE full-day closures and early closes for 2025-2028). With
  Thanksgiving Thursday closed, Wednesday is no longer treated as last (the Friday half-day is); with Good Friday
  closed, Thursday is blocked. An order entered on a non-session day is judged by the session it would trade in.
  Unscheduled closures can be added with `extra_market_holidays`. New veto `MARKET_CALENDAR_UNKNOWN` fails closed
  for dates outside the covered years. New module `clearfills_firewall.market_calendar`.
- **Early-close (half-day) entry cutoff.** `early_close_entry_cutoff_minutes` (default off) blocks new entries
  N minutes before the exchange's early close (e.g. 60 -> nothing at/after 12:00 ET on a 13:00 half-day).
  New veto `EARLY_CLOSE_CUTOFF_EXCEEDED`; unscheduled early closes via `extra_early_closes`. Honors sleeve
  `exempt_session_cutoff`; risk-reducing exits are never blocked.
- **Monitor heartbeat guard.** `require_monitor_heartbeat` (default off) blocks new entries unless an
  out-of-process broker-connection / risk monitor has written a fresh `OK` heartbeat within
  `max_monitor_heartbeat_age_seconds` (default 180 s, capped at 600 s). Missing, unreadable, future-dated,
  stale or non-OK heartbeats fail closed (`MONITOR_HEARTBEAT_MISSING`, `MONITOR_HEARTBEAT_STALE`,
  `MONITOR_NOT_OK`). Exits are never blocked. Heartbeats come from `monitor_heartbeat_path` or an injected
  `heartbeat_source` (`RiskFirewall` / `FirewallService`). New module `clearfills_firewall.heartbeat` with
  `read_heartbeat_file` / `write_heartbeat_file` for monitor processes.
- **Day-start equity requirement.** `PortfolioSnapshot.day_start_equity_usd` + `day_start_session` carry the
  previous-session close equity. When present, the daily-loss breaker uses the worse of reported `daily_pnl_usd`
  and the drawdown vs that baseline (also in the `clearfills-desk` worker's mark-to-market kill-switch latch).
  `require_day_start_equity` (default off) fails closed on new entries with `BLOCKED_PREV_SESSION_MISSING` when the
  baseline is missing, unlabeled, or from an older session than the immediately previous exchange session
  (holiday-aware). Exits are never blocked by this rule.

### Changed (behavior)
- **Default limits now match clearfills.com:** `RiskPolicy.max_risk_per_trade_pct` 1.5 -> **1.0** and
  `max_daily_loss_pct` 3.0 -> **2.0** (the console's Rules editor and `clearfills init` already used 1% / 2%).
  Who is affected: only code that builds `RiskPolicy()` without setting these fields, e.g. `FirewallService`
  started without a policy file, and `clearfills redteam --local`. It gets *tighter* limits. In-repo, nothing
  relied on the old values except the test that pinned them. The `active_swing` risk profile sets 1.5% / 3.0%
  explicitly and is unchanged. To keep the old behavior, set both fields explicitly.
- Policies with `block_last_session_of_week: true` now follow the NYSE calendar instead of "Friday ET". Set
  `market_calendar: WEEKDAYS` to keep the old holiday-unaware behaviour (and to evaluate dates after 2028).
