# Starter desk: `clearfills desk init --kit`

```bash
clearfills desk init --kit my-desk
clearfills desk check-config my-desk/desk.yaml --strict --public
```

This scaffolds a generic four-role **paper** desk that is wired to ClearFills tools:

| Role | Broker access | Tools (local) | Job |
| :--- | :--- | :--- | :--- |
| Scout | none | `clearfills-desk.get_quote` | finds candidates from your thesis and writes notes |
| Strategist | none | `clearfills-desk.get_quote` | drafts `TradeProposal`s with a stop, a target and calibrated confidence |
| Risk Officer | account_read | `clearfills.propose_trade`, `get_kill_switch_status`, `verify_audit_chain`, `clearfills-desk.get_portfolio` | runs every proposal through ClearFills; a veto is final |
| Trader | trade | `clearfills-desk.preview_order`, `execute_attested_order`, `list_open_orders`, `cancel_order`, `get_portfolio` | executes only attested orders, exactly as approved |

With ClearFills Cloud (`clearfills-mcp --cloud`), the Scout and Strategist can also use the watchlist, research
note, backtest and journal tools. The prompts list these tools separately.

Files written:
- `desk.yaml`: a `clearfills.desk/v1` spec that is safe to publish.
- `desk.private.yaml`: a tighten-only overlay, mode 0600 and git-ignored.
- `prompts/{scout,strategist,risk_officer,trader}.md`
- `mcp.example.json`
- `thesis.md`: left empty, because the kit ships no strategy.
- `README.md`, `DISCLAIMER.md` and `.gitignore`.

## Guarantees
- **Paper by default.** The spec compiles to `execution_mode: paper` with `allow_live: false`.
- **Live is an explicit opt-in.** `--live` refuses unless you also pass `--accept-live-risk`. Even then, it only
  writes a separate `desk.live.yaml` in DeskConfig format. That file has a placeholder account, so it fails
  closed until you fill it in, and it still needs the runtime two-key guard (`ibkr.allow_live: true` plus
  `CLEARFILLS_ALLOW_LIVE=1`).
- **The Risk Officer veto can't be removed:**
  - `check-config` refuses any spec in which a role has `broker_access: trade` but there is no
    `risk_officer` agent.
  - It refuses overlays that drop the Risk Officer, take tools away from it, or raise any role's broker access.
  - At runtime, `execute_attested_order` needs a single-use Ed25519 attestation that only the firewall issues.
    A skipped or faked approval therefore fails closed, whatever a prompt says.
- **Disclaimer.** Every prompt, the kit README and the CLI output include a not-financial-advice notice.

The prompts are templates: edit them freely. Keep the rules sections, the Risk Officer and the attestation flow.
