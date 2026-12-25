#!/usr/bin/env bash
# ClearFills Self-Healing Execution Enclave Watchdog
#
# Features:
#   1. Auto-SIGKILL recovery if a hung broker gateway process ignores SIGTERM after 20s.
#   2. Broker equity sync hook calling `clearfills sync-equity` into SQLite WAL state.
#   3. Stale equity snapshot detection against `equity_snapshots` in `firewall_state.sqlite3`.
#   4. Post-trade orphan-stop reconciliation via `clearfills watchdog --check --halt-on-orphan`.
#
# Usage:
#   ./health-watchdog.sh          # continuous daemon loop
#   ./health-watchdog.sh --once   # run a single health/sync/watchdog pass and exit

set -euo pipefail

CLEARFILLS_BIN="${CLEARFILLS_BIN:-clearfills}"
CLEARFILLS_STATE_DIR="${CLEARFILLS_STATE_DIR:-/var/lib/clearfills/state}"
GATEWAY_HOST="${GATEWAY_HOST:-}"
GATEWAY_PORT="${GATEWAY_PORT:-4004}"
GATEWAY_PID_FILE="${GATEWAY_PID_FILE:-}"
GATEWAY_RESTART_CMD="${GATEWAY_RESTART_CMD:-}"
SIGTERM_GRACE_SECONDS="${SIGTERM_GRACE_SECONDS:-20}"
MAX_EQUITY_AGE_SECONDS="${MAX_EQUITY_AGE_SECONDS:-60}"
POLL_INTERVAL_SECONDS="${POLL_INTERVAL_SECONDS:-15}"
EQUITY_FEED_CMD="${EQUITY_FEED_CMD:-}"
POSITIONS_JSON="${POSITIONS_JSON:-}"
ORDERS_JSON="${ORDERS_JSON:-}"
POLICY_PATH="${POLICY_PATH:-}"
RUN_ONCE=0

for arg in "$@"; do
  case "$arg" in
    --once) RUN_ONCE=1 ;;
    -h|--help)
      echo "Usage: $0 [--once]"
      exit 0
      ;;
  esac
done

log() {
  printf '[clearfills-enclave-watchdog] %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

# Terminate a hung broker gateway process: SIGTERM -> wait SIGTERM_GRACE_SECONDS (default 20s) -> SIGKILL
terminate_hung_gateway() {
  local pid="$1"
  local grace="${2:-$SIGTERM_GRACE_SECONDS}"

  if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
    return 0
  fi

  log "Sending SIGTERM to hung broker gateway pid=${pid} (grace=${grace}s)"
  kill -TERM "$pid" 2>/dev/null || true

  local waited=0
  while (( waited < grace )); do
    if ! kill -0 "$pid" 2>/dev/null; then
      log "Broker gateway pid=${pid} exited cleanly after ${waited}s"
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done

  if kill -0 "$pid" 2>/dev/null; then
    log "Broker gateway pid=${pid} ignored SIGTERM after ${grace}s; escalating to SIGKILL"
    kill -KILL "$pid" 2>/dev/null || true
    sleep 1
  fi
}

check_gateway_connectivity() {
  if [[ -z "$GATEWAY_HOST" ]]; then
    return 0
  fi

  if python3 - "$GATEWAY_HOST" "$GATEWAY_PORT" <<'PY'
import socket, sys
host = sys.argv[1]
port = int(sys.argv[2])
try:
    with socket.create_connection((host, port), timeout=5.0):
        sys.exit(0)
except OSError:
    sys.exit(1)
PY
  then
    return 0
  fi

  log "WARNING: Broker gateway unreachable at ${GATEWAY_HOST}:${GATEWAY_PORT}"
  if [[ -n "$GATEWAY_PID_FILE" && -f "$GATEWAY_PID_FILE" ]]; then
    local gw_pid
    gw_pid="$(tr -dc '0-9' < "$GATEWAY_PID_FILE" || true)"
    if [[ -n "$gw_pid" ]]; then
      terminate_hung_gateway "$gw_pid" "$SIGTERM_GRACE_SECONDS"
    fi
  fi

  if [[ -n "$GATEWAY_RESTART_CMD" ]]; then
    log "Executing broker gateway recovery command"
    bash -c "$GATEWAY_RESTART_CMD" || log "WARNING: gateway recovery command failed"
  fi
  return 1
}

# Optional broker equity sync hook:
# EQUITY_FEED_CMD should emit JSON: {"equity": 100000.0, "net_exposure": 15000.0, "day_start_equity": 100500.0}
sync_broker_equity() {
  if [[ -z "$EQUITY_FEED_CMD" ]]; then
    return 0
  fi

  local raw_json
  if ! raw_json="$(bash -c "$EQUITY_FEED_CMD")"; then
    log "WARNING: EQUITY_FEED_CMD failed; skipping equity sync"
    return 1
  fi

  local parsed
  if ! parsed="$(python3 - "$raw_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
eq = data.get("equity") or data.get("current_equity_usd")
if eq is None:
    raise SystemExit(1)
net_exp = data.get("net_exposure")
if net_exp is None:
    net_exp = data.get("net_exposure_usd")
day_start = data.get("day_start_equity")
if day_start is None:
    day_start = data.get("day_start_equity_usd")
print(f"{float(eq)}|{'' if net_exp is None else float(net_exp)}|{'' if day_start is None else float(day_start)}")
PY
  )"; then
    log "WARNING: Failed to parse JSON from EQUITY_FEED_CMD"
    return 1
  fi

  IFS='|' read -r eq_val net_val start_val <<< "$parsed"
  local cmd=("$CLEARFILLS_BIN" sync-equity --equity "$eq_val" --state-dir "$CLEARFILLS_STATE_DIR" --json)
  if [[ -n "$net_val" ]]; then
    cmd+=(--net-exposure "$net_val")
  fi
  if [[ -n "$start_val" ]]; then
    cmd+=(--day-start-equity "$start_val")
  fi

  if "${cmd[@]}" >/dev/null; then
    log "Synced broker equity=${eq_val} net_exposure=${net_val:-unchanged} into ${CLEARFILLS_STATE_DIR}"
    return 0
  fi
  log "WARNING: clearfills sync-equity failed"
  return 1
}

check_stale_equity_snapshot() {
  local db_path="${CLEARFILLS_STATE_DIR}/firewall_state.sqlite3"
  if [[ ! -f "$db_path" ]]; then
    log "INFO: SQLite state store not yet initialized at ${db_path}"
    return 0
  fi

  python3 - "$db_path" "$MAX_EQUITY_AGE_SECONDS" <<'PY'
import sqlite3, sys
from datetime import datetime, timezone

db_path = sys.argv[1]
max_age = float(sys.argv[2])
today = datetime.now(timezone.utc).date().isoformat()
conn = sqlite3.connect(db_path, timeout=5.0)
try:
    cur = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='equity_snapshots'"
    )
    if cur.fetchone() is None:
        sys.exit(0)
    row = conn.execute(
        "SELECT current_equity_usd, day_high_water_mark_usd, net_exposure_usd, updated_at_utc "
        "FROM equity_snapshots WHERE trading_date = ? ORDER BY updated_at_utc DESC LIMIT 1",
        (today,),
    ).fetchone()
    if row is None:
        print(f"STALE_EQUITY_SNAPSHOT: no snapshot recorded for {today}", file=sys.stderr)
        sys.exit(2)
    ts = datetime.fromisoformat(row[3])
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - ts.astimezone(timezone.utc)).total_seconds()
    if age > max_age:
        print(
            f"STALE_EQUITY_SNAPSHOT: snapshot age {age:.1f}s > {max_age:.1f}s "
            f"(equity=${row[0]:,.2f}, hwm=${row[1]:,.2f}, net=${row[2]:,.2f})",
            file=sys.stderr,
        )
        sys.exit(2)
finally:
    conn.close()
PY
}

run_orphan_watchdog() {
  if [[ -z "$POSITIONS_JSON" || ! -f "$POSITIONS_JSON" ]]; then
    return 0
  fi

  local cmd=("$CLEARFILLS_BIN" watchdog --check --halt-on-orphan --positions-json "$POSITIONS_JSON" --state-dir "$CLEARFILLS_STATE_DIR")
  if [[ -n "$ORDERS_JSON" && -f "$ORDERS_JSON" ]]; then
    cmd+=(--orders-json "$ORDERS_JSON")
  fi
  if [[ -n "$POLICY_PATH" && -f "$POLICY_PATH" ]]; then
    cmd+=(--policy "$POLICY_PATH")
  fi

  if ! "${cmd[@]}"; then
    log "ALERT: Orphan-stop watchdog tripped kill-switch or reported uncovered positions"
    return 1
  fi
  return 0
}

run_cycle() {
  local rc=0
  check_gateway_connectivity || rc=$?
  sync_broker_equity || rc=$?
  check_stale_equity_snapshot || rc=$?
  run_orphan_watchdog || rc=$?
  return "$rc"
}

if (( RUN_ONCE == 1 )); then
  run_cycle
  exit $?
fi

log "Starting self-healing enclave watchdog (state_dir=${CLEARFILLS_STATE_DIR}, poll=${POLL_INTERVAL_SECONDS}s, sigterm_grace=${SIGTERM_GRACE_SECONDS}s)"
while true; do
  run_cycle || true
  sleep "$POLL_INTERVAL_SECONDS"
done
