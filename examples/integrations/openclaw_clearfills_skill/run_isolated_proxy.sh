#!/usr/bin/env bash
set -euo pipefail

# Hardened launcher for ClearFills MCP Proxy inside an OpenClaw trading workflow.
# Enforces umask 0077, strict --upstream-env allowlisting, persistent SQLite WAL
# state directory, and optional UID isolation (Docker UID 10001 or dedicated OS user).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

VENUE="alpaca"
MODE="observe"
UPSTREAM=""
STATE_DIR="${CLEARFILLS_STATE_DIR:-/var/lib/clearfills/openclaw}"
POLICY_FILE="${SCRIPT_DIR}/policy.yaml"
CONFIRM_ABOVE_USD="1500"
USE_CLOUD=0
USE_DOCKER=0
OS_USER=""
PASSKEY_SPKIS=()

usage() {
  cat <<'EOF'
Usage: run_isolated_proxy.sh --venue <alpaca|kalshi|polymarket|hyperliquid> --upstream "<cmd>" [options]

Options:
  --venue <name>              Target venue: alpaca, kalshi, polymarket, hyperliquid (default: alpaca)
  --upstream "<cmd>"          Upstream broker MCP server command (required unless --report)
  --observe                   Shadow audit mode (default: logs OBSERVE_WOULD_VETO without blocking)
  --enforce                   Active pre-trade enforcement mode
  --policy <path>             Policy YAML path (default: ./policy.yaml)
  --state-dir <dir>           Persistent state dir for SQLite WAL & SHA-256 ledger
  --confirm-above-usd <usd>   Out-of-band human confirmation threshold (default: 1500)
  --cloud                     Enable ClearFills Cloud Touch ID / WebAuthn approval bridge
  --passkey-spki <b64>        Pinned WebAuthn SPKI public key (repeatable)
  --docker                    Run inside read-only UID 10001 Docker MCP container
  --os-user <user>            Run via `sudo -n -u <user>` for separate-UID OS isolation
  --report                    Print `--report` summary for --state-dir and exit
EOF
}

REPORT_ONLY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --venue) VENUE="${2:?}"; shift 2 ;;
    --upstream) UPSTREAM="${2:?}"; shift 2 ;;
    --observe) MODE="observe"; shift ;;
    --enforce) MODE="enforce"; shift ;;
    --policy) POLICY_FILE="${2:?}"; shift 2 ;;
    --state-dir) STATE_DIR="${2:?}"; shift 2 ;;
    --confirm-above-usd) CONFIRM_ABOVE_USD="${2:?}"; shift 2 ;;
    --cloud) USE_CLOUD=1; shift ;;
    --passkey-spki) PASSKEY_SPKIS+=("${2:?}"); shift 2 ;;
    --docker) USE_DOCKER=1; shift ;;
    --os-user) OS_USER="${2:?}"; shift 2 ;;
    --report) REPORT_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

CLEARFILLS_BIN="${CLEARFILLS_BIN:-clearfills}"
if ! command -v "${CLEARFILLS_BIN}" >/dev/null 2>&1; then
  if [[ -x "${REPO_ROOT}/.venv/bin/clearfills" ]]; then
    CLEARFILLS_BIN="${REPO_ROOT}/.venv/bin/clearfills"
  fi
fi

if [[ "${REPORT_ONLY}" -eq 1 ]]; then
  exec "${CLEARFILLS_BIN}" proxy --report --state-dir "${STATE_DIR}"
fi

if [[ -z "${UPSTREAM}" ]]; then
  echo "Error: --upstream \"<cmd>\" is required." >&2
  usage >&2
  exit 2
fi

ADAPTER_ARGS=()
ENV_ARGS=()
case "${VENUE}" in
  alpaca)
    ADAPTER_ARGS=(--adapter alpaca)
    ENV_ARGS=(
      --upstream-env APCA_API_KEY_ID
      --upstream-env APCA_API_SECRET_KEY
      --upstream-env APCA_API_BASE_URL
    )
    ;;
  kalshi)
    ADAPTER_ARGS=(--adapter config --adapter-config "${REPO_ROOT}/examples/adapters/kalshi_mcp.yaml")
    ENV_ARGS=(
      --upstream-env KALSHI_API_KEY_ID
      --upstream-env KALSHI_PRIVATE_KEY_PATH
      --upstream-env KALSHI_ENV
    )
    ;;
  polymarket)
    ADAPTER_ARGS=(--adapter config --adapter-config "${SCRIPT_DIR}/polymarket_mcp.yaml")
    ENV_ARGS=(
      --upstream-env POLYMARKET_PRIVATE_KEY
      --upstream-env POLYMARKET_API_KEY
      --upstream-env POLYMARKET_API_SECRET
      --upstream-env POLYMARKET_API_PASSPHRASE
      --upstream-env POLYMARKET_FUNDER_ADDRESS
    )
    ;;
  hyperliquid)
    ADAPTER_ARGS=(--adapter config --adapter-config "${SCRIPT_DIR}/hyperliquid_mcp.yaml")
    ENV_ARGS=(
      --upstream-env HYPERLIQUID_PRIVATE_KEY
      --upstream-env HYPERLIQUID_ACCOUNT_ADDRESS
      --upstream-env HYPERLIQUID_VAULT_ADDRESS
      --upstream-env HYPERLIQUID_TESTNET
    )
    ;;
  *)
    echo "Error: unsupported --venue '${VENUE}' (expected alpaca|kalshi|polymarket|hyperliquid)" >&2
    exit 2
    ;;
esac

PROXY_ARGS=(
  proxy
  "${ADAPTER_ARGS[@]}"
  --policy "${POLICY_FILE}"
  --state-dir "${STATE_DIR}"
  --confirm-above-usd "${CONFIRM_ABOVE_USD}"
  "${ENV_ARGS[@]}"
  --upstream "${UPSTREAM}"
)

if [[ "${MODE}" == "observe" ]]; then
  PROXY_ARGS+=(--observe)
fi

if [[ "${USE_CLOUD}" -eq 1 ]]; then
  PROXY_ARGS+=(--cloud)
  for spki in "${PASSKEY_SPKIS[@]}"; do
    PROXY_ARGS+=(--passkey-spki "${spki}")
  done
fi

if [[ "${USE_DOCKER}" -eq 1 ]]; then
  COMPOSE_FILE="${REPO_ROOT}/deploy/docker-mcp-catalog/docker-compose.catalog.yml"
  exec docker compose -f "${COMPOSE_FILE}" run -i --rm clearfills-mcp-proxy \
    "${PROXY_ARGS[@]}"
fi

umask 0077
mkdir -p "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"

if [[ -n "${OS_USER}" ]]; then
  exec sudo -n -u "${OS_USER}" "${CLEARFILLS_BIN}" "${PROXY_ARGS[@]}"
fi

echo "[clearfills-openclaw] WARNING: running on current OS UID ($(id -u)); use --docker or --os-user for live capital key isolation." >&2
exec "${CLEARFILLS_BIN}" "${PROXY_ARGS[@]}"
