# ClearFills Docker MCP Catalog & Hardened Stdio Proxy

Runs `clearfills proxy` (and `clearfills mcp`) inside a read-only, non-root `UID 10001` Docker container with a private named state volume (`clearfills_mcp_state`) and strict `--upstream-env` environment allowlisting.

## Why Container Isolation Matters (Same-UID Key Theft Defense)

When an AI coding agent with shell execution privileges (Claude Code, Codex, Cursor terminal, OpenClaw) runs `clearfills proxy` under the **same host OS UID** as the developer, the OS provides no boundary between the agent and local broker secrets:

1. A prompt-injected agent sharing your UID can read `APCA_API_KEY_ID`, `APCA_API_SECRET_KEY`, `KALSHI_API_KEY_ID`, or wallet keys directly from `~/.zshrc`, `.env`, or `~/.claude.json` and call the broker REST API directly, bypassing the MCP proxy.
2. The same-UID process can also read `authority_ed25519.pem`, clear `spent_nonces.json`, or overwrite `killswitch.json` inside `~/.clearfills/`.

Moving `clearfills proxy` into this `UID 10001` Docker MCP Catalog container closes both gaps:

```text
Host OS UID (501 / 1000)                     UID 10001 Container (read_only: true, cap_drop: ALL)
+-------------------------------+            +---------------------------------------------------+
| Coding Agent / MCP Client     |  JSON-RPC  | clearfills proxy                                  |
| - Zero broker env vars        +----------->+ - Owns /var/lib/clearfills/state (0700 / 0600)    |
| - Cannot read named volume    |   stdio    | - Holds authority_ed25519.pem & SQLite WAL quotas |
| - Cannot read container env   |            | - Spawns upstream MCP via --upstream-env allowlist|
+-------------------------------+            +---------------------------------------------------+
```

| Hardening Control | Setting | Security Effect |
| :--- | :--- | :--- |
| Non-root user | `user: "10001:10001"` | Isolates proxy and child upstream MCP from host user UID |
| Immutable rootfs | `read_only: true`, `tmpfs: /tmp` | Prevents runtime tampering with installed Python packages or entrypoint |
| Privilege drop | `cap_drop: [ALL]`, `no-new-privileges:true` | Blocks Linux capabilities and setuid escalation |
| State isolation | Named volume `clearfills_mcp_state` (`0700`/`0600`) | Protects `authority_ed25519.pem`, `killswitch.json`, `firewall_state.sqlite3`, and `audit_ledger.jsonl` |
| Child env allowlist | `SubprocessMCPClient` + `--upstream-env` | Strips ambient environment variables before spawning the upstream broker MCP process |

## Files in This Bundle

- [`Dockerfile`](Dockerfile): Multi-extra image (`clearfills[smt]` + `uv`), `UID 10001`, `umask 0077` entrypoint, pre-bundled `examples/adapters/` specs under `/etc/clearfills/adapters/`.
- [`docker-compose.catalog.yml`](docker-compose.catalog.yml): Hardened Compose template for running `clearfills proxy` over interactive stdio (`stdin_open: true`, `read_only: true`, `cap_drop: [ALL]`).
- [`server.yaml`](server.yaml): Docker MCP Catalog (`docker/mcp-registry`) server metadata with typed configuration parameters and Docker secrets injection.

## Local Build & Usage

### 1. Build the Catalog Image

From the `open-core/` repository root:

```bash
docker compose -f deploy/docker-mcp-catalog/docker-compose.catalog.yml build
```

### 2. Verify Your Policy Offline with Z3 SMT Before Running

```bash
docker run --rm --read-only --user 10001:10001 \
  -v "$(pwd)/examples/integrations/alpaca_agentic_plugin/clearfills_alpaca_policy.yaml:/etc/clearfills/policy.yaml:ro" \
  mcp/clearfills:0.9.12 \
  clearfills prove /etc/clearfills/policy.yaml --smt
```

### 3. Launch Stdio Proxy in `--observe` or Enforced Mode

Pass broker credentials via an operator shell or Docker MCP secret store, never via files inside the coding agent's workspace:

```bash
docker compose -f deploy/docker-mcp-catalog/docker-compose.catalog.yml run -i --rm clearfills-mcp-proxy
```

To start with a 14-day non-blocking shadow audit first, append `--observe` to the command list in `docker-compose.catalog.yml` and inspect caught exposure with:

```bash
docker compose -f deploy/docker-mcp-catalog/docker-compose.catalog.yml run --rm \
  clearfills-mcp-proxy clearfills proxy --report --state-dir /var/lib/clearfills/state
```
