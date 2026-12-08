# Changelog

All notable changes to `clearfills` (and the bundled `clearfills_firewall` / `clearfills_desk` modules).

## [Unreleased]

### Added
- **`clearfills proxy --policy <yaml> --upstream "<cmd>"` (`clearfills.proxy`)**: 1-command stdio MCP policy wrapper for upstream broker MCP servers (starting with `AlpacaMCPAdapter` for `alpacahq/alpaca-mcp-server`). Passively hydrates `PortfolioSnapshot` from `get_account_info` / `get_account` and `get_all_positions` / `get_positions` (with optional auto-hydration and fail-closed checks when unhydrated), normalizes `place_stock_order` / `place_order` / `place_crypto_order` / `place_option_order` / `submit_order` to `TradeProposal`, vetoes policy violations locally in `<1ms` with exact reason codes and SHA-256 ledger entries without hitting upstream, consumes single-use Ed25519 attestations before forwarding compliant orders, and supports out-of-band confirmation holds (`--confirm-above-usd`, `--list-held`, `--confirm`, `--reject`).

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
