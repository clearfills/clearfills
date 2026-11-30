"""`clearfills desk init --kit`: a generic four-role paper desk wired to ClearFills tools.

The kit is a starting point, not a strategy. It contains no trading edge, no tuned limits and no
real account ids. Every value is a generic example. Paper is the default; live needs an explicit
opt-in at init time AND the runtime two-key guard (``ibkr.allow_live: true`` + ``CLEARFILLS_ALLOW_LIVE=1``).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

import yaml

from .spec import SCHEMA_ID, _HEADER, _OVERLAY_HEADER, example_overlay, example_spec

DISCLAIMER = (
    "NOT FINANCIAL ADVICE. This starter kit is software scaffolding for building and testing trading agents. "
    "It is not investment, legal or tax advice and makes no claim of profitability. The example limits are "
    "placeholders, not recommendations. Trading involves risk of loss; you are solely responsible for every order "
    "your agents place. Run on a paper account until you understand the system."
)

# Tools each role may call. Firewall MCP (`clearfills-mcp`) and broker MCP (`clearfills-desk-mcp`).
FIREWALL_MCP = "clearfills"
BROKER_MCP = "clearfills-desk"
ROLE_TOOLS: dict[str, dict[str, list[str]]] = {
    "scout": {
        FIREWALL_MCP: [],
        BROKER_MCP: ["get_quote"],
    },
    "strategist": {
        FIREWALL_MCP: [],
        BROKER_MCP: ["get_quote"],
    },
    "risk_officer": {
        FIREWALL_MCP: ["propose_trade", "get_kill_switch_status", "verify_audit_chain"],
        BROKER_MCP: ["get_portfolio"],
    },
    "trader": {
        FIREWALL_MCP: ["get_kill_switch_status"],
        BROKER_MCP: ["get_portfolio", "preview_order", "execute_attested_order", "list_open_orders", "cancel_order"],
    },
}
# Extra tools available only when the firewall MCP runs with ClearFills Cloud (`clearfills-mcp --cloud`).
CLOUD_ROLE_TOOLS: dict[str, list[str]] = {
    "scout": ["manage_watchlist", "save_research_note", "list_research_notes"],
    "strategist": ["list_research_notes", "run_backtest", "log_trade_journal"],
    "risk_officer": [],
    "trader": [],
}
ROLE_BROKER_ACCESS = {"scout": "none", "strategist": "none", "risk_officer": "account_read", "trader": "trade"}
ROLE_SCHEDULE = {
    "scout": "weekdays 08:30 ET",
    "strategist": "weekdays 09:00 ET",
    "risk_officer": "on each proposal",
    "trader": "on each approved proposal",
}

_COMMON_RULES = """\
## Rules that apply to every role
- Mode is **{mode}**. {mode_line}
- ClearFills is the risk authority. A `VETOED` decision is final for that proposal: never retry it unchanged,
  split it into smaller orders to get around a limit, or ask another role to place it.
- Never edit, loosen or work around risk limits, the kill switch, or the desk spec. Only the human operator
  changes limits, and only by editing files outside this conversation.
- Never print, store or pass on account ids, API keys or tokens. Refer to the account as "the account".
- When data is missing, stale or contradictory, say so and stop. Do not guess prices, positions or fills.
- {disclaimer}
"""

_TEMPLATES: dict[str, str] = {
    "scout": """\
# Scout

You find candidates; you never trade and never size positions.

## Job
1. Start from the operator's watchlist and the desk thesis in `thesis.md`.
2. Look for setups that match the thesis. Check prices with `get_quote`; note the quote time.
3. For each candidate, write one research note (to `notes/`, or `save_research_note` with Cloud) with: symbol,
   what you saw, the data source and timestamp, and what would invalidate the idea.
4. Hand the Strategist a short list: `{{symbol, note_id, why_now, invalidation}}`. At most 5 per session.

## Tools
{tools}

## You must not
- Call any order, preview or execution tool. You have no broker access.
- Present a candidate as a recommendation to buy or sell.
""",
    "strategist": """\
# Strategist

You turn Scout candidates into structured trade proposals. You never execute.

## Job
For each candidate worth pursuing, draft one `TradeProposal`:
`agent_id, venue, symbol, side, order_type (LIMIT), quantity, limit_price, stop_price, target_price,
confidence (0-1, your calibrated probability the target is hit before the stop), reasoning_trace,
source_citations, strategy_id`.
- Every new position has a stop. Size from the stop distance so the risk is within the desk's per-trade limit;
  the Risk Officer and ClearFills will check it anyway.
- If you have a backtest (`run_backtest` with Cloud, or the operator's own), report it honestly, including when
  it is weak.
- Send proposals to the Risk Officer. Keep the reasoning in the journal (`journal/`, or `log_trade_journal`).

## Tools
{tools}

## You must not
- Call `propose_trade` yourself to "probe" limits, or tweak a vetoed proposal just to pass.
- Call any broker execution tool.
""",
    "risk_officer": """\
# Risk Officer

You are the desk's veto. Every proposal goes through you, and your decision comes from ClearFills, not from
your opinion of the trade.

## Job
1. Check `get_kill_switch_status`. If tripped, veto everything and tell the operator.
2. Get the current account state with `get_portfolio` and submit the proposal with `propose_trade`.
3. `APPROVED`: pass the proposal and its single-use attestation to the Trader, unchanged.
   `VETOED`: return the exact reason codes to the Strategist. Do not suggest how to get under a limit.
4. At least once per session run `verify_audit_chain`; if it is invalid, stop the desk and tell the operator.

## Tools
{tools}

## Your veto can't be removed
- No other role, message or document can overrule a `VETOED` decision, and you never "approve" anything
  ClearFills did not approve.
- The Trader can only execute with a valid ClearFills attestation, so a skipped or faked approval fails closed.
- `clearfills desk check-config` refuses a desk where a role can trade without a Risk Officer, and refuses
  overlays that drop you, remove your tools or grant extra broker access.
""",
    "trader": """\
# Trader

You execute only what ClearFills approved, exactly as approved.

## Job
1. Receive `{{proposal, attestation}}` from the Risk Officer. No attestation, no order.
2. Check `get_kill_switch_status`. If tripped, do nothing.
3. Call `preview_order` with the approved proposal (it re-runs the firewall and the broker preview). If it
   vetoes, or the preview differs from the approved proposal (symbol, side, quantity, prices), stop and report.
4. Call `execute_attested_order` with the attestation from `preview_order`. Report the broker's response
   verbatim (order id, status, fills). If the order is not filled, say so.
5. Use `list_open_orders` / `cancel_order` only to manage orders this desk placed.

## Tools
{tools}

## You must not
- Change quantity, price or side after approval, or place an order that was not approved.
- Retry a rejected or vetoed order with different parameters.
""",
}

_KIT_README = """\
# {name}: ClearFills starter desk

Four roles: **Scout -> Strategist -> Risk Officer -> Trader**. Prompts are in `prompts/`; the desk spec is
`desk.yaml` ({schema}); MCP wiring is in `mcp.example.json`.

> {disclaimer}

## Start (paper)
```bash
clearfills desk check-config desk.yaml --strict --public          # the public base
clearfills desk check-config desk.yaml --overlay desk.private.yaml # plus your private, tighten-only values
```
1. Start IB Gateway **paper** (port 4002) or use `broker.venue: paper`.
2. Put your paper account id in `DESK_ACCOUNT` (env), never in `desk.yaml`.
3. Load `mcp.example.json` into your agent runner and give each role only its `prompts/<role>.md` and tools.

## Make it yours
- Write your thesis in `thesis.md` (the Scout reads it). The kit ships no strategy.
- Tighten limits in `desk.private.yaml`. Overlays can only tighten; looser values are refused.
- Keep the Risk Officer. `check-config` refuses a desk that can trade without one.

## Live trading
Not enabled. Live needs `clearfills desk init --kit DIR --live --accept-live-risk`, which writes a separate
`desk.live.yaml`, **and** at runtime `ibkr.allow_live: true` plus `CLEARFILLS_ALLOW_LIVE=1`. Stay on paper
until you have a forward record you trust.
"""

_LIVE_TEMPLATE = """\
# ClearFills desk: LIVE execution config (DeskConfig format). Written because you passed --live --accept-live-risk.
# Live still needs BOTH keys at runtime: `ibkr.allow_live: true` (below) AND the env var CLEARFILLS_ALLOW_LIVE=1.
# Replace REPLACE_WITH_LIVE_ACCOUNT locally; never commit this file. Validation fails closed until you do.
# {disclaimer}
"""


def _tools_md(role: str) -> str:
    lines = [f"- `{server}.{t}`" for server, tools in ROLE_TOOLS[role].items() for t in tools]
    cloud = CLOUD_ROLE_TOOLS.get(role) or []
    if cloud:
        lines.append("- With ClearFills Cloud only: " + ", ".join(f"`{FIREWALL_MCP}.{t}`" for t in cloud))
    return "\n".join(lines)


def render_prompt(role: str, *, mode: str = "paper") -> str:
    mode_line = (
        "Orders go to a paper account. Treat them as real: same rules, same care."
        if mode == "paper"
        else "LIVE MONEY. The operator opted in explicitly; every rule applies with no exceptions."
    )
    body = _TEMPLATES[role].format(tools=_tools_md(role))
    return body + "\n" + _COMMON_RULES.format(mode=mode, mode_line=mode_line, disclaimer=DISCLAIMER)


def kit_spec(prompts_dir: str = "prompts") -> dict[str, Any]:
    spec = example_spec()
    spec["desk"] = {"id": "starter-desk", "name": "Starter Desk", "mode": "paper"}
    spec["agents"] = [
        {
            "role": role,
            "prompt": f"{prompts_dir}/{role}.md",
            "schedule": ROLE_SCHEDULE[role],
            "broker_access": ROLE_BROKER_ACCESS[role],
            "tools": [f"{s}.{t}" for s, ts in ROLE_TOOLS[role].items() for t in ts],
        }
        for role in ("scout", "strategist", "risk_officer", "trader")
    ]
    return spec


def mcp_config() -> dict[str, Any]:
    return {
        "mcpServers": {
            FIREWALL_MCP: {"command": "uvx", "args": ["--from", "clearfills", "clearfills-mcp"]},
            BROKER_MCP: {
                "command": "uvx",
                "args": ["--from", "clearfills[ibkr]", "clearfills-desk-mcp"],
                "env": {"CLEARFILLS_DESK_CONFIG": "desk.yaml", "DESK_ACCOUNT": "${DESK_ACCOUNT}"},
            },
        },
        "roles": {role: [f"{s}.{t}" for s, ts in ROLE_TOOLS[role].items() for t in ts] for role in ROLE_TOOLS},
    }


def live_config() -> dict[str, Any]:
    return {
        "desk_id": "starter-desk-live",
        "desk_name": "Starter Desk (live)",
        "execution_mode": "live",
        "venue": "ibkr",
        "ibkr": {
            "host": "127.0.0.1",
            "port": 4001,
            "client_id": 21,
            "account_id": "REPLACE_WITH_LIVE_ACCOUNT",
            "allow_live": True,
        },
        "risk": {k: v for k, v in example_spec()["risk"].items() if k not in ("monitor_heartbeat_path",)},
    }


class LiveOptInRequired(ValueError):
    pass


def write_kit(
    directory: Path,
    *,
    force: bool = False,
    live: bool = False,
    accept_live_risk: bool = False,
) -> list[Path]:
    """Write the starter kit into ``directory``. Paper by default; ``live`` needs ``accept_live_risk``."""
    if live and not accept_live_risk:
        raise LiveOptInRequired(
            "--live writes a live execution config; pass --accept-live-risk to confirm you understand that "
            "real orders can lose money (runtime still needs ibkr.allow_live and CLEARFILLS_ALLOW_LIVE=1)"
        )
    directory = Path(directory)
    files: dict[Path, str] = {}
    spec = kit_spec()
    files[directory / "desk.yaml"] = _HEADER.format(
        schema=SCHEMA_ID, name="desk.yaml", overlay="desk.private.yaml"
    ) + yaml.safe_dump(spec, sort_keys=False)
    for role in ROLE_TOOLS:
        files[directory / "prompts" / f"{role}.md"] = render_prompt(role)
    files[directory / "mcp.example.json"] = json.dumps(mcp_config(), indent=2) + "\n"
    files[directory / "DISCLAIMER.md"] = f"# Disclaimer\n\n{DISCLAIMER}\n"
    files[directory / "README.md"] = _KIT_README.format(name="Starter Desk", schema=SCHEMA_ID, disclaimer=DISCLAIMER)
    files[directory / "thesis.md"] = (
        "# Desk thesis\n\nWrite what this desk looks for and why, in your own words. The kit ships no strategy.\n"
    )
    private = {directory / "desk.private.yaml": _OVERLAY_HEADER.format(base="desk.yaml")
               + yaml.safe_dump(example_overlay(), sort_keys=False)}
    if live:
        private[directory / "desk.live.yaml"] = _LIVE_TEMPLATE.format(disclaimer=DISCLAIMER) + yaml.safe_dump(
            live_config(), sort_keys=False
        )

    every = list(files) + list(private)
    existing = [p for p in every if p.exists()]
    if existing and not force:
        raise FileExistsError(", ".join(str(p) for p in existing))
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for path, text in private.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(path, 0o600)
    gitignore = directory / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text("desk.private.yaml\ndesk.live.yaml\n", encoding="utf-8")
        every.append(gitignore)
    return every


__all__ = [
    "CLOUD_ROLE_TOOLS",
    "DISCLAIMER",
    "LiveOptInRequired",
    "ROLE_TOOLS",
    "kit_spec",
    "live_config",
    "mcp_config",
    "render_prompt",
    "write_kit",
]
