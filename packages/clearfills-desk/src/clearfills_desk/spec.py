"""`clearfills.desk/v1`: one YAML file that describes a whole paper desk, plus tighten-only private overlays.

A desk is described by a *base* file that is safe to publish (generic structure and limits) and zero or
more *overlays* that stay private (account id via env, the operator's own tighter limits, local paths).
Overlays are deep-merged over the base, and the result is refused if any risk value is looser than in the
base, breaks an explicit ceiling/floor, or adds a sleeve. The merged risk block compiles to a
`clearfills_firewall.RiskPolicy`, and the whole spec compiles to the existing `DeskConfig`.

Nothing here runs at order time unless a caller loads a spec; existing `DeskConfig` YAML keeps working.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from datetime import date
from pathlib import Path
from typing import Any, Literal, Mapping, Optional, Sequence

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from clearfills_firewall import RiskPolicy
from clearfills_firewall.canonical import canonical_json_bytes
from clearfills_firewall.policy_bounds import (
    RISK_POLICY_DIRECTIONS,
    Direction,
    bound_violations,
    is_looser,
    loosened_fields,
    strip_sleeve_overrides,
)

from .ibkr import LiveExecutionSafetyError, validate_ibkr_connection
from .runtime import DESK_ROLES, DeskConfig, IBKRConnectionConfig

SCHEMA_ID = "clearfills.desk/v1"

_ENV_REF = re.compile(r"^\$\{([A-Z_][A-Z0-9_]*)\}$")

# Patterns that must never appear in a file meant to be published (check-config --public).
_PUBLIC_LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("IBKR account id", re.compile(r"\b(?:DU|DF|U|F)\d{5,}\b")),
    ("masked account suffix", re.compile(r"\*{3}\d{3,}")),
    ("ClearFills API key", re.compile(r"\bcf_(?:sk|agk|oat|sess)_[A-Za-z0-9]{6,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Tailscale key", re.compile(r"\btskey-[A-Za-z0-9-]{10,}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("tailnet hostname", re.compile(r"\b[a-z0-9-]+\.[a-z0-9-]+\.ts\.net\b", re.IGNORECASE)),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}")),
]


# Roles used by `clearfills desk init --kit` in addition to the built-in DESK_ROLES.
STARTER_KIT_ROLES = ("scout", "strategist", "risk_officer", "trader")


class DeskSpecError(ValueError):
    """Raised when a desk spec (base + overlays) is invalid. `errors` lists every problem found."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors) if self.errors else "invalid desk spec")


class DeskIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(..., min_length=1, max_length=120)
    # v1 describes paper desks only. Live execution keeps its own two-key path (DeskConfig + CLEARFILLS_ALLOW_LIVE).
    mode: Literal["paper"] = "paper"


class BrokerSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    venue: Literal["ibkr", "paper"] = "ibkr"
    host: str = "127.0.0.1"
    port: int = 4002
    client_id: int = 17
    # Literal ids belong in a private overlay or an env var: use "${DESK_ACCOUNT}".
    account: Optional[str] = None
    allow_tailnet_relay: bool = False


class GateSpec(BaseModel):
    """How ClearFills' decision is used. Consumed by executors; `enforce` is stricter than `shadow`."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["enforce", "shadow"] = "enforce"
    # Extra operator checks that must ALSO pass before dispatch (e.g. a desk's own risk gate). Informational in v1.
    second_checks: list[str] = Field(default_factory=list)


class SleeveApproval(BaseModel):
    """Who approved a sleeve's overrides and until when. When it expires the looser overrides end; stricter ones stay."""

    model_config = ConfigDict(extra="forbid")

    approved_by: str = Field(..., min_length=1, max_length=120)
    approved_on: date
    expires_on: Optional[date] = None


class TelemetrySpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    arena_heartbeat: bool = False
    trace_delay_hours: int = Field(default=24, ge=0, le=24 * 30)


class AgentSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(..., min_length=1, max_length=64)
    # Path to the prompt file. Prompts can stay private; the spec only references them.
    prompt: Optional[str] = None
    schedule: Optional[str] = None
    broker_access: Literal["none", "account_read", "trade"] = "none"
    tools: list[str] = Field(default_factory=list)


class DeskSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_id: Literal["clearfills.desk/v1"] = Field(alias="schema")
    desk: DeskIdentity
    broker: BrokerSpec = Field(default_factory=BrokerSpec)
    gate: GateSpec = Field(default_factory=GateSpec)
    risk: dict[str, Any] = Field(default_factory=dict)
    ceilings: dict[str, float] = Field(default_factory=dict)
    floors: dict[str, float] = Field(default_factory=dict)
    sleeve_approvals: dict[str, SleeveApproval] = Field(default_factory=dict)
    telemetry: TelemetrySpec = Field(default_factory=TelemetrySpec)
    agents: list[AgentSpec] = Field(default_factory=list)

    @field_validator("agents")
    @classmethod
    def _unique_roles(cls, v: list[AgentSpec]) -> list[AgentSpec]:
        roles = [a.role for a in v]
        dupes = sorted({r for r in roles if roles.count(r) > 1})
        if dupes:
            raise ValueError(f"duplicate agent roles: {dupes}")
        return v


class CompiledDesk(BaseModel):
    """Result of loading a spec: the validated spec, the compiled policy and DeskConfig, and a report."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    spec: DeskSpec
    policy: RiskPolicy
    desk_config: DeskConfig
    policy_sha256: str
    sources: list[str]
    active_sleeves: list[str]
    expired_sleeves: list[str]
    defaulted_risk_fields: list[str]
    warnings: list[str]

    def summary(self) -> dict[str, Any]:
        return {
            "valid": True,
            "schema": SCHEMA_ID,
            "desk_id": self.spec.desk.id,
            "mode": self.spec.desk.mode,
            "venue": self.spec.broker.venue,
            "gate_mode": self.spec.gate.mode,
            "sources": self.sources,
            "account_configured": bool(self.desk_config.ibkr.account_id),
            "policy_sha256": self.policy_sha256,
            "active_sleeves": self.active_sleeves,
            "expired_sleeves": self.expired_sleeves,
            "defaulted_risk_fields": self.defaulted_risk_fields,
            "agents": [a.role for a in self.spec.agents],
            "warnings": self.warnings,
        }


def deep_merge(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> dict[str, Any]:
    """Recursive dict merge; overlay values win; lists and scalars are replaced, not concatenated."""
    out = copy.deepcopy(dict(base))
    for k, v in overlay.items():
        if isinstance(v, Mapping) and isinstance(out.get(k), Mapping):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _read_yaml(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise DeskSpecError([f"{path.name}: top level must be a mapping"])
    return raw


def public_leaks(text: str) -> list[str]:
    """Find secrets/identifiers that must not be published. Returns 'kind (line N)' entries, never the value."""
    found: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for kind, pat in _PUBLIC_LEAK_PATTERNS:
            if pat.search(line):
                found.append(f"{kind} (line {lineno})")
    return found


def _resolve_env(value: Optional[str], env: Mapping[str, str], field: str, warnings: list[str]) -> Optional[str]:
    if value is None:
        return None
    m = _ENV_REF.match(value.strip())
    if not m:
        return value
    resolved = (env.get(m.group(1)) or "").strip()
    if not resolved:
        warnings.append(f"{field}: ${{{m.group(1)}}} is not set in the environment")
        return None
    return resolved


def _tighten_only(base: dict[str, Any], merged: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    b_spec, m_spec = base, merged

    # risk: compare full effective policies so an overlay can't loosen by deleting a base value either.
    # If either side isn't a valid policy the comparison can't be made, so refuse the overlay (fail closed)
    # and keep checking the other blocks. Returning early here once let `risk.sleeves: null` skip every check.
    try:
        b_pol = RiskPolicy.model_validate(b_spec.get("risk") or {}).model_dump(mode="json")
        m_pol = RiskPolicy.model_validate(m_spec.get("risk") or {}).model_dump(mode="json")
    except ValidationError as exc:
        first = exc.errors()[0]
        problems.append(
            "risk: the overlaid policy is not a valid RiskPolicy, so it can't be checked as tighten-only "
            f"({'.'.join(str(p) for p in first['loc'])}: {first['msg']})"
        )
    else:
        problems.extend(loosened_fields(b_pol, m_pol))

    # ceilings may only go down, floors only up, and neither may be removed.
    for name, cap in (b_spec.get("ceilings") or {}).items():
        new = (m_spec.get("ceilings") or {}).get(name)
        if new is None:
            problems.append(f"ceilings.{name}: may not be removed by an overlay")
        elif float(new) > float(cap):
            problems.append(f"ceilings.{name}: raised {cap} -> {new}")
    for name, flo in (b_spec.get("floors") or {}).items():
        new = (m_spec.get("floors") or {}).get(name)
        if new is None:
            problems.append(f"floors.{name}: may not be removed by an overlay")
        elif float(new) < float(flo):
            problems.append(f"floors.{name}: lowered {flo} -> {new}")

    # sleeve approvals: an overlay may shorten an expiry, never extend, add or drop one.
    b_app = b_spec.get("sleeve_approvals") or {}
    m_app = m_spec.get("sleeve_approvals") or {}
    for name in set(b_app) | set(m_app):
        if name not in b_app:
            problems.append(f"sleeve_approvals.{name}: may not be added by an overlay")
            continue
        if name not in m_app:
            problems.append(f"sleeve_approvals.{name}: may not be removed by an overlay")
            continue
        be, me = b_app[name].get("expires_on"), m_app[name].get("expires_on")
        if be is not None and (me is None or str(me) > str(be)):
            problems.append(f"sleeve_approvals.{name}.expires_on: extended {be} -> {me}")
        for fld in ("approved_by", "approved_on"):
            if str(b_app[name].get(fld)) != str(m_app[name].get(fld)):
                problems.append(f"sleeve_approvals.{name}.{fld}: may not be changed by an overlay")

    # gate: enforce is stricter than shadow; second checks may be added, not removed.
    bg, mg = b_spec.get("gate") or {}, m_spec.get("gate") or {}
    if bg.get("mode", "enforce") == "enforce" and mg.get("mode", "enforce") != "enforce":
        problems.append("gate.mode: enforce -> shadow is looser")
    why = is_looser(Direction.SUPERSET, bg.get("second_checks") or [], mg.get("second_checks") or [])
    if why:
        problems.append(f"gate.second_checks: {why}")

    # telemetry: publishing sooner is looser.
    bt, mt = b_spec.get("telemetry") or {}, m_spec.get("telemetry") or {}
    if int(mt.get("trace_delay_hours", 24)) < int(bt.get("trace_delay_hours", 24)):
        problems.append("telemetry.trace_delay_hours: may not be shortened by an overlay")

    # agents: an overlay may not drop the risk officer, take tools away from it, or grant more broker access.
    rank = {"none": 0, "account_read": 1, "trade": 2}
    b_agents = {a.get("role"): a for a in (b_spec.get("agents") or []) if isinstance(a, dict)}
    m_agents = {a.get("role"): a for a in (m_spec.get("agents") or []) if isinstance(a, dict)}
    if "risk_officer" in b_agents:
        ro = m_agents.get("risk_officer")
        if ro is None:
            problems.append("agents.risk_officer: may not be removed by an overlay")
        else:
            missing = sorted(set(b_agents["risk_officer"].get("tools") or []) - set(ro.get("tools") or []))
            if missing:
                problems.append(f"agents.risk_officer.tools: may not be removed by an overlay: {missing}")
    for role, agent in m_agents.items():
        before = rank.get(str((b_agents.get(role) or {}).get("broker_access", "none")), 0)
        after = rank.get(str(agent.get("broker_access", "none")), 0)
        if after > before:
            problems.append(f"agents.{role}.broker_access: may not be raised by an overlay")

    # identity and venue are the base's.
    for key in ("schema",):
        if b_spec.get(key) != m_spec.get(key):
            problems.append(f"{key}: may not be changed by an overlay")
    if (b_spec.get("desk") or {}).get("id") != (m_spec.get("desk") or {}).get("id"):
        problems.append("desk.id: may not be changed by an overlay")
    if (b_spec.get("broker") or {}).get("venue", "ibkr") != (m_spec.get("broker") or {}).get("venue", "ibkr"):
        problems.append("broker.venue: may not be changed by an overlay")
    if not (b_spec.get("broker") or {}).get("allow_tailnet_relay") and (m_spec.get("broker") or {}).get(
        "allow_tailnet_relay"
    ):
        problems.append("broker.allow_tailnet_relay: may not be turned on by an overlay")
    return problems


def load_desk_spec(
    path: str | Path,
    overlays: Sequence[str | Path] = (),
    *,
    env: Optional[Mapping[str, str]] = None,
    today: Optional[date] = None,
    strict: bool = False,
    public: bool = False,
) -> CompiledDesk:
    """Load, merge, check and compile a desk spec. Raises DeskSpecError listing every problem.

    strict: refuse any RiskPolicy field that is not set explicitly (no ClearFills default applies silently).
    public: refuse secrets/identifiers in the base file (it is meant to be published).
    """
    env_map = os.environ if env is None else env
    today = today or date.today()
    base_path = Path(path)
    errors: list[str] = []
    warnings: list[str] = []

    base = _read_yaml(base_path)
    if public:
        leaks = public_leaks(base_path.read_text(encoding="utf-8"))
        errors.extend(f"{base_path.name}: {leak} must not be in a public file" for leak in leaks)
        acct = (base.get("broker") or {}).get("account")
        if acct is not None and not _ENV_REF.match(str(acct).strip()):
            errors.append(f"{base_path.name}: broker.account must be an env reference like ${{DESK_ACCOUNT}} in a public file")

    merged = base
    sources = [base_path.name]
    for ov in overlays:
        ov_path = Path(ov)
        ov_raw = _read_yaml(ov_path)
        merged = deep_merge(merged, ov_raw)
        sources.append(ov_path.name)
    if len(sources) > 1:
        errors.extend(_tighten_only(base, merged))

    try:
        spec = DeskSpec.model_validate(merged)
    except ValidationError as exc:
        errors.extend(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise DeskSpecError(errors) from None

    unknown_bounds = [n for n in [*spec.ceilings, *spec.floors] if n not in RISK_POLICY_DIRECTIONS]
    errors.extend(f"ceilings/floors.{n}: unknown RiskPolicy field" for n in unknown_bounds)

    risk_raw = dict(spec.risk)
    # Expired approvals end a sleeve's looser overrides (its symbols get the parent limits there), but
    # limits where the sleeve is stricter than the parent stay: dropping the whole sleeve could loosen them.
    expired: list[str] = []
    sleeves_raw = dict(risk_raw.get("sleeves") or {})
    try:
        parent_eff = RiskPolicy.model_validate(
            {k: v for k, v in risk_raw.items() if k != "sleeves"}
        ).model_dump(mode="json")
    except ValidationError:
        parent_eff = {}
    for name, appr in spec.sleeve_approvals.items():
        if name not in sleeves_raw:
            errors.append(f"sleeve_approvals.{name}: no such sleeve in risk.sleeves")
        elif appr.expires_on is not None and appr.expires_on < today:
            expired.append(name)
            kept = strip_sleeve_overrides(dict(sleeves_raw[name] or {}), parent_eff)
            if any(v not in (None, False) for k, v in kept.items() if k != "symbols"):
                sleeves_raw[name] = kept  # stricter-than-parent limits survive the expiry
            else:
                sleeves_raw.pop(name)  # nothing stricter left: the parent policy applies
    if "sleeves" in risk_raw:
        risk_raw["sleeves"] = sleeves_raw

    try:
        policy = RiskPolicy.model_validate(risk_raw)
    except ValidationError as exc:
        errors.extend(f"risk.{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise DeskSpecError(errors) from None

    pol_json = policy.model_dump(mode="json")
    errors.extend(bound_violations(pol_json, spec.ceilings, spec.floors))

    defaulted = sorted(n for n in RiskPolicy.model_fields if n not in spec.risk)
    if strict and defaulted:
        errors.append(f"risk: --strict requires every RiskPolicy field to be set; defaulted: {defaulted}")

    unknown_roles = [a.role for a in spec.agents if a.role not in DESK_ROLES and a.role not in STARTER_KIT_ROLES]
    if unknown_roles:
        warnings.append(f"agents: roles not in the built-in templates (allowed, just unchecked): {unknown_roles}")
    traders = [a.role for a in spec.agents if a.broker_access == "trade"]
    if traders and not any(a.role == "risk_officer" for a in spec.agents):
        errors.append(
            f"agents: {traders} can trade, so a risk_officer agent is required (its veto can't be removed)"
        )
    if len(traders) > 1:
        warnings.append(f"agents: more than one role has broker_access=trade: {traders}")

    account = _resolve_env(spec.broker.account, env_map, "broker.account", warnings)
    ibkr = IBKRConnectionConfig(
        host=spec.broker.host,
        port=spec.broker.port,
        client_id=spec.broker.client_id,
        account_id=account,
        allow_live=False,
        allow_tailnet_relay=spec.broker.allow_tailnet_relay,
    )
    if spec.broker.venue == "ibkr":
        try:
            validate_ibkr_connection(ibkr, "paper", env={})
        except LiveExecutionSafetyError as exc:
            # Never echo the account id itself.
            msg = str(exc)
            if account:
                msg = msg.replace(account, "***")
            errors.append(f"broker: {msg}")

    if errors:
        raise DeskSpecError(errors)

    desk_config = DeskConfig(
        desk_id=spec.desk.id,
        desk_name=spec.desk.name,
        execution_mode="paper",
        venue=spec.broker.venue,
        ibkr=ibkr,
        risk=policy,
    )
    return CompiledDesk(
        spec=spec,
        policy=policy,
        desk_config=desk_config,
        policy_sha256=hashlib.sha256(canonical_json_bytes(pol_json)).hexdigest(),
        sources=sources,
        # A sleeve whose approval expired is listed only as expired, even if its stricter limits stay in force.
        active_sleeves=sorted(n for n in sleeves_raw if n not in expired),
        expired_sleeves=sorted(expired),
        defaulted_risk_fields=defaulted,
        warnings=warnings,
    )


def example_spec() -> dict[str, Any]:
    """A complete, generic paper-desk spec (every RiskPolicy field explicit). Values are examples, not advice."""
    risk = RiskPolicy(
        policy_version="example-1",
        max_risk_per_trade_pct=1.0,
        max_open_positions=5,
        max_total_heat_pct=5.0,
        max_daily_loss_pct=2.0,
        max_order_notional_usd=25_000.0,
        max_position_concentration_pct=20.0,
        max_daily_cumulative_notional_usd=100_000.0,
        max_orders_per_minute=5,
        max_gross_exposure_pct=100.0,
        max_entries_per_session=4,
        no_entries_after_et="15:30",
        block_last_session_of_week=True,
        early_close_entry_cutoff_minutes=60,
        require_day_start_equity=True,
        require_monitor_heartbeat=True,
        monitor_heartbeat_path="state/kill_monitor.json",
        enforce_kelly_sizing=False,
        allowed_venues=["ibkr"],
    ).model_dump(mode="json")
    return {
        "schema": SCHEMA_ID,
        "desk": {"id": "my-paper-desk", "name": "My Paper Desk", "mode": "paper"},
        "broker": {"venue": "ibkr", "host": "127.0.0.1", "port": 4002, "client_id": 17, "account": "${DESK_ACCOUNT}"},
        "gate": {"mode": "enforce", "second_checks": []},
        "risk": risk,
        "ceilings": {"max_risk_per_trade_pct": 1.0, "max_daily_loss_pct": 2.0, "max_total_heat_pct": 8.0},
        "floors": {},
        "sleeve_approvals": {},
        "telemetry": {"arena_heartbeat": False, "trace_delay_hours": 24},
        "agents": [
            {"role": "researcher", "broker_access": "none"},
            {"role": "strategist", "broker_access": "none"},
            {"role": "risk_officer", "broker_access": "account_read"},
            {"role": "trader", "broker_access": "trade"},
            {"role": "chief_of_staff", "broker_access": "account_read"},
            {"role": "auditor", "broker_access": "account_read"},
        ],
    }


def example_overlay() -> dict[str, Any]:
    """A private overlay example: account from env, a tighter limit, a local path."""
    return {
        "broker": {"account": "${DESK_ACCOUNT}"},
        "risk": {"max_open_positions": 4, "monitor_heartbeat_path": "/srv/desk/state/kill_monitor.json"},
    }


_HEADER = """# ClearFills desk spec ({schema}). Safe to publish: no account ids, tokens or hostnames.
# Check it:   clearfills desk check-config {name} --strict --public
# Private values (your account, tighter limits, local paths) go in an overlay that only tightens:
#             clearfills desk check-config {name} --overlay {overlay}
# Every value below is a generic example, not a recommendation.
"""

_OVERLAY_HEADER = """# PRIVATE overlay for {base}. Do not commit. It may only TIGHTEN the base (lower caps, more blocks,
# earlier cutoffs); anything looser is refused by `clearfills desk check-config`.
"""


def write_example(output: Path, overlay: Optional[Path] = None, *, force: bool = False) -> list[Path]:
    targets = [output] + ([overlay] if overlay else [])
    for t in targets:
        if t.exists() and not force:
            raise FileExistsError(str(t))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        _HEADER.format(schema=SCHEMA_ID, name=output.name, overlay=(overlay.name if overlay else "desk.private.yaml"))
        + yaml.safe_dump(example_spec(), sort_keys=False),
        encoding="utf-8",
    )
    if overlay:
        overlay.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(overlay), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_OVERLAY_HEADER.format(base=output.name) + yaml.safe_dump(example_overlay(), sort_keys=False))
        os.chmod(overlay, 0o600)
    return targets


__all__ = [
    "AgentSpec",
    "BrokerSpec",
    "CompiledDesk",
    "DeskIdentity",
    "DeskSpec",
    "DeskSpecError",
    "GateSpec",
    "SCHEMA_ID",
    "SleeveApproval",
    "TelemetrySpec",
    "deep_merge",
    "example_overlay",
    "example_spec",
    "load_desk_spec",
    "public_leaks",
    "write_example",
]
