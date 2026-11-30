# Desk spec (`clearfills.desk/v1`)

One YAML file describes a whole **paper** desk: identity, broker connection, the risk policy, hard ceilings and
floors, sleeve approvals, telemetry and the agent roster. You keep a **base** file that is safe to publish and put
anything private (your account id, your own tighter limits, local paths) in one or more **overlays** that may only
tighten the base.

This is opt-in. Existing `.clearfills.yaml` / `DeskConfig` files and every `RiskPolicy` default are unchanged.

```bash
clearfills desk init --output desk.yaml --overlay desk.private.yaml   # generic example + private overlay (0600)
clearfills desk check-config desk.yaml --strict --public              # the base: complete, nothing secret
clearfills desk check-config desk.yaml --overlay desk.private.yaml    # base + overlay, tighten-only
```

`clearfills desk ...` is the same as `clearfills-desk ...`. `check-config` prints a JSON summary (exit 0) or the
full list of problems (exit 2). It never prints the account id.

## File layout

```yaml
schema: clearfills.desk/v1
desk: {id: my-paper-desk, name: My Paper Desk, mode: paper}   # v1 is paper-only
broker: {venue: ibkr, host: 127.0.0.1, port: 4002, client_id: 17, account: "${DESK_ACCOUNT}"}
gate: {mode: enforce, second_checks: []}     # enforce | shadow; extra checks your executor must also pass
risk: { ...every RiskPolicy field... }       # compiles to clearfills_firewall.RiskPolicy
ceilings: {max_risk_per_trade_pct: 1.0, max_daily_loss_pct: 2.0}    # hard upper bounds (lower-is-stricter fields)
floors: {}                                   # hard lower bounds (higher-is-stricter fields)
sleeve_approvals:                            # optional: who approved a sleeve's overrides, and until when
  swing: {approved_by: Operator, approved_on: 2026-01-05, expires_on: 2026-04-05}
telemetry: {arena_heartbeat: false, trace_delay_hours: 24}
agents:
  - {role: risk_officer, prompt: prompts/risk_officer.md, schedule: "on_order", broker_access: account_read}
```

A complete generic example is in [`packages/clearfills-desk/config/desk.v1.example.yaml`](../packages/clearfills-desk/config/desk.v1.example.yaml).
Unknown keys are refused at every level.

## Rules `check-config` enforces (fail closed)

- **Schema and types**: every block is validated; `risk` must be a valid `RiskPolicy`.
- **Paper only**: `desk.mode` must be `paper`; the broker must pass the existing paper guards (loopback or opted-in
  tailnet host, paper port, `DU*` account if one is set). Live execution keeps its own two-key path.
- **Ceilings and floors** apply to the merged result, base included. A ceiling on an optional rule (for example
  `max_gross_exposure_pct`) also forbids turning that rule off.
- **Tighten-only overlays.** After merging overlays over the base, the result is refused if it is looser than the
  base anywhere:
  - every `RiskPolicy` field has a direction (`clearfills_firewall.policy_bounds.RISK_POLICY_DIRECTIONS`): caps may
    only go down, `require_*`/`block_*` may only turn on, `allow_*` may only turn off, allowlists may only shrink,
    blocklists may only grow, time cutoffs may only move earlier, optional rules may not be turned off;
  - calendar fields (`market_calendar`, `extra_market_holidays`, `extra_early_closes`) are fixed: only the base sets them;
  - sleeves may be tightened, never added or loosened. A sleeve (or a symbol in it) may be removed only if the
    parent policy its symbols fall back to is at least as strict as the sleeve on every field;
  - ceilings may only go down and floors only up, and neither may be removed;
  - a sleeve approval may be shortened, not extended, added or removed;
  - `gate.mode` may not go from `enforce` to `shadow`, and `second_checks` may only be added;
  - `telemetry.trace_delay_hours` may not be shortened;
  - `schema`, `desk.id` and `broker.venue` belong to the base, and `broker.allow_tailnet_relay` may not be turned on;
  - an overlay that makes the merged `risk` block invalid is refused (it can't be checked as tighten-only).
  A test asserts that every `RiskPolicy` field is classified, so a new field cannot become loosenable by accident;
  unclassified fields are treated as fixed.
- **Expired sleeves** (`sleeve_approvals.<name>.expires_on` before today) lose the overrides the approval covered:
  every field where the sleeve was looser than the parent goes back to the parent's value, and exemptions end.
  Fields where the sleeve is stricter than the parent stay in force; a sleeve with nothing stricter left is dropped.
  The summary lists them under `expired_sleeves`, not `active_sleeves`.
- `--strict`: every `RiskPolicy` field must be set explicitly, so no ClearFills default applies silently.
- `--public`: the base may not contain account ids, masked account suffixes, API keys, GitHub/Slack/Tailscale
  tokens, private keys, tailnet hostnames or bearer tokens, and `broker.account` must be an env reference such as
  `${DESK_ACCOUNT}`.

The summary includes `policy_sha256`, the SHA-256 of the compiled policy in RFC 8785 canonical JSON. Pin it in a
review or a log to prove which exact limits were in force.

The opt-in desk entry rules (signal score, sector cap, correlation merge, drawdown, losing streak, stale data, ...)
are ordinary `RiskPolicy` fields, so they go in `risk:` like any other; see [DESK_RULES.md](DESK_RULES.md).

Agents: if any role has `broker_access: trade`, the spec must include a `risk_officer` agent. Overlays may not
remove the risk officer, take tools away from it, or raise any role's `broker_access`. To scaffold a full
four-role desk, run `clearfills desk init --kit DIR` ([STARTER_KIT.md](STARTER_KIT.md)).

## Python API

```python
from clearfills_desk import load_desk_spec, DeskSpecError

compiled = load_desk_spec("desk.yaml", ["desk.private.yaml"], strict=True)
compiled.policy        # clearfills_firewall.RiskPolicy
compiled.desk_config   # clearfills_desk.DeskConfig (works with DeskRuntime, the MCP server and `watch`)
compiled.summary()     # what check-config prints
```

## What stays private

Account ids (via env), broker logins, API and ingest tokens, signing keys, your own limit values if you consider
them private, local paths, strategy files and agent prompt text. The spec only *references* prompt files.
