# ClearFills Self-Healing Execution Enclave

One-command, self-hosted isolated execution kit separating untrusted AI agent processes from broker credentials, firewall keys, and live risk state.

## Architecture

| Component | Identity & Hardening | Network Access | Responsibility |
| --- | --- | --- | --- |
| `clearfills-proxy` | UID `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges` | `127.0.0.1:8080` + `enclave-internal` | Runs ClearFills deterministic firewall, Ed25519 signing keys, SQLite WAL state (`firewall_state.sqlite3`), and hash-chained audit ledger. |
| `health-watchdog` | UID `10001:10001`, `read_only: true`, `cap_drop: [ALL]` | `enclave-internal` | Executes `health-watchdog.sh`: SIGTERM -> 20s -> SIGKILL recovery on hung gateways, `clearfills sync-equity`, stale-snapshot detection, and `clearfills watchdog --halt-on-orphan`. |
| `ib-gateway` (optional `--profile ibkr`) | Pinned multi-arch digest, paper + read-only by default | `enclave-internal` + `broker-egress` | Holds broker login credentials inside the enclave. AI agent containers never mount broker secrets or attach to `broker-egress`. |

## Quick Start

Start the isolated ClearFills firewall proxy and self-healing watchdog:

```bash
docker compose -f deploy/execution-enclave/docker-compose.yml up -d --build
```

Include the optional IB Gateway bridge (paper trading, read-only API by default):

```bash
TWS_USERID=your_paper_user TWS_PASSWORD=your_paper_password \
  docker compose -f deploy/execution-enclave/docker-compose.yml --profile ibkr up -d --build
```

Verify proxy health on host loopback:

```bash
curl -fsS http://127.0.0.1:8080/health
```

## Pushing Live Broker Equity Snapshots

When `max_daily_drawdown_pct`, `max_daily_drawdown_usd`, or `max_net_exposure_usd` is configured in your `RiskPolicy`, push fresh broker equity snapshots via cron or `EQUITY_FEED_CMD`:

```bash
clearfills sync-equity \
  --equity 98500.00 \
  --net-exposure 12000.00 \
  --day-start-equity 100000.00 \
  --state-dir /var/lib/clearfills/state
```

Snapshots persist in SQLite WAL (`equity_snapshots` table) and survive container restarts, preserving the intraday high-water mark (`day_high_water_mark_usd`). If snapshots stop arriving or exceed the freshness limit, the firewall fails closed with `STALE_EQUITY_SNAPSHOT`.

## Self-Healing Watchdog Configuration

`health-watchdog.sh` supports single-shot (`--once`) and daemon modes via environment variables:

- `CLEARFILLS_STATE_DIR`: Shared UID 10001 state volume path (default `/var/lib/clearfills/state`).
- `SIGTERM_GRACE_SECONDS`: Grace period before escalating a hung gateway process to `SIGKILL` (default `20`).
- `MAX_EQUITY_AGE_SECONDS`: Maximum permitted age for the latest `equity_snapshots` row (default `60`).
- `EQUITY_FEED_CMD`: Shell command emitting JSON `{"equity": ..., "net_exposure": ..., "day_start_equity": ...}` fed into `clearfills sync-equity`.
- `POSITIONS_JSON` / `ORDERS_JSON`: Optional broker snapshot paths reconciled by `clearfills watchdog --check --halt-on-orphan`.
- `GATEWAY_HOST` / `GATEWAY_PORT` / `GATEWAY_PID_FILE` / `GATEWAY_RESTART_CMD`: Optional broker bridge liveness probe and recovery hook.

## Security Notes

- Never commit `.env` files or broker credentials.
- Keep `CLEARFILLS_GATEWAY_TRADING_MODE=paper` and `CLEARFILLS_GATEWAY_READ_ONLY_API=yes` until policy, watchdog, and passkey approvals are verified end-to-end.
- Run AI agents in a separate user/container with zero read access to the `clearfills_enclave_state` volume or broker credentials.
