"""Tighten-only comparison of RiskPolicy values.

Every RiskPolicy field has a *direction*: which way a change makes the policy stricter. This lets a
public base config be combined with a private overlay (or a reviewed change be checked) so that the
overlay can only tighten limits, never loosen them. Fields without a safe direction are FIXED: an
overlay may not change them at all. A test asserts every RiskPolicy field is classified, so a new
field cannot silently become overlay-loosenable.
"""

from __future__ import annotations

import json
from datetime import date
from enum import Enum
from typing import Any, Mapping, Optional


class Direction(str, Enum):
    LOWER = "lower"                    # numeric; lower is stricter
    HIGHER = "higher"                  # numeric; higher is stricter
    OPTIONAL_LOWER = "optional_lower"  # None = rule off (loosest); otherwise lower is stricter
    OPTIONAL_HIGHER = "optional_higher"  # None = rule off (loosest); otherwise higher is stricter
    TRUE = "true"                      # bool; True is stricter
    FALSE = "false"                    # bool; False is stricter
    SUBSET = "subset"                  # list allowlist; removing items is stricter
    SUPERSET = "superset"              # list blocklist; adding items is stricter
    OPTIONAL_SUBSET = "optional_subset"  # list allowlist; None = everything allowed (loosest); shrinking is stricter
    ALLOWLIST_SUBSET = "allowlist_subset"  # list allowlist; empty = everything allowed (loosest); shrinking is stricter
    OPTIONAL_EARLIER_HHMM = "optional_earlier_hhmm"  # "HH:MM" cutoff; None = off; earlier is stricter
    NEUTRAL = "neutral"                # no risk meaning (labels, paths); any change allowed
    FIXED = "fixed"                    # no safe direction; may not be changed by an overlay


RISK_POLICY_DIRECTIONS: dict[str, Direction] = {
    "policy_version": Direction.NEUTRAL,
    "max_risk_per_trade_pct": Direction.LOWER,
    "max_open_positions": Direction.LOWER,
    "max_total_heat_pct": Direction.LOWER,
    "max_daily_loss_pct": Direction.LOWER,
    "max_daily_drawdown_pct": Direction.OPTIONAL_LOWER,
    "max_daily_drawdown_usd": Direction.OPTIONAL_LOWER,
    "max_quote_age_seconds": Direction.OPTIONAL_LOWER,
    "max_net_exposure_usd": Direction.OPTIONAL_LOWER,
    "require_stop_loss": Direction.TRUE,
    "max_order_notional_usd": Direction.LOWER,
    "max_marketable_deviation_bps": Direction.LOWER,
    "human_confirm_above_usd": Direction.OPTIONAL_LOWER,
    "max_position_concentration_pct": Direction.LOWER,
    "max_daily_cumulative_notional_usd": Direction.LOWER,
    "max_orders_per_minute": Direction.LOWER,
    "max_snapshot_age_seconds": Direction.LOWER,
    "allowed_venues": Direction.SUBSET,
    "allowed_symbols": Direction.ALLOWLIST_SUBSET,
    "blocked_symbols": Direction.SUPERSET,
    "allow_shorting": Direction.FALSE,
    "allow_market_orders": Direction.FALSE,
    "allow_margin": Direction.FALSE,
    "allow_reducing_exits_when_kill_switch_tripped": Direction.FALSE,
    "allow_market_orders_for_reducing_exits": Direction.FALSE,
    "exempt_reducing_exits_from_notional_cap": Direction.FALSE,
    "max_prediction_market_exposure_pct": Direction.LOWER,
    "fractional_kelly_multiplier": Direction.LOWER,
    "max_kelly_confidence": Direction.LOWER,
    "enforce_kelly_sizing": Direction.TRUE,
    "enforce_trusted_kelly": Direction.TRUE,
    "max_entries_per_session": Direction.OPTIONAL_LOWER,
    "block_last_session_of_week": Direction.TRUE,
    # Calendar corrections change which day is "previous"/"last" session: not monotone, so fixed.
    "market_calendar": Direction.FIXED,
    "extra_market_holidays": Direction.FIXED,
    "extra_early_closes": Direction.FIXED,
    "early_close_entry_cutoff_minutes": Direction.OPTIONAL_HIGHER,
    "no_entries_after_et": Direction.OPTIONAL_EARLIER_HHMM,
    "require_day_start_equity": Direction.TRUE,
    "require_monitor_heartbeat": Direction.TRUE,
    "max_monitor_heartbeat_age_seconds": Direction.LOWER,
    # Where the heartbeat file lives is deployment-specific (usually private); not a limit.
    "monitor_heartbeat_path": Direction.NEUTRAL,
    "max_gross_exposure_pct": Direction.OPTIONAL_LOWER,
    # Opt-in desk entry rules
    "min_signal_score": Direction.OPTIONAL_HIGHER,
    "max_sector_positions": Direction.OPTIONAL_LOWER,
    # More pairs merge into one bet as the threshold falls, so lower is stricter.
    "correlation_merge_threshold": Direction.OPTIONAL_LOWER,
    "max_drawdown_from_peak_pct": Direction.OPTIONAL_LOWER,
    "max_consecutive_losses": Direction.OPTIONAL_LOWER,
    "max_stale_bars": Direction.OPTIONAL_LOWER,
    "require_day_time_in_force": Direction.TRUE,
    "require_regular_hours_entries": Direction.TRUE,
    "allowed_asset_classes": Direction.OPTIONAL_SUBSET,
    "allowed_listing_countries": Direction.OPTIONAL_SUBSET,
    "max_net_exposure_pct": Direction.OPTIONAL_LOWER,
    "unstopped_position_heat_pct": Direction.HIGHER,
    # Switching Kelly inputs is not monotone (either can be larger), so only the base sets it.
    "kelly_win_rate_source": Direction.FIXED,
    # Sleeves override parent limits (possibly looser); compared field by field via SLEEVE_DIRECTIONS.
    "sleeves": Direction.FIXED,
    "is_us_tax_person": Direction.TRUE,
    "pfic_symbols": Direction.SUPERSET,
    "recent_loss_sale_symbols": Direction.SUPERSET,
    "wash_sale_restricted_symbols": Direction.SUPERSET,
    "insider_blackout_windows": Direction.SUPERSET,
    "composable_rules": Direction.SUPERSET,
}

SLEEVE_DIRECTIONS: dict[str, Direction] = {
    "symbols": Direction.SUBSET,
    "require_stop_loss": Direction.TRUE,
    "max_order_notional_usd": Direction.OPTIONAL_LOWER,
    "max_risk_per_trade_pct": Direction.OPTIONAL_LOWER,
    "max_total_heat_pct": Direction.OPTIONAL_LOWER,
    "max_gross_exposure_pct": Direction.OPTIONAL_LOWER,
    "max_position_concentration_pct": Direction.OPTIONAL_LOWER,
    "max_daily_cumulative_notional_usd": Direction.OPTIONAL_LOWER,
    "exempt_session_entry_cap": Direction.FALSE,
    "exempt_last_session_of_week": Direction.FALSE,
    "exempt_session_cutoff": Direction.FALSE,
    "allow_shorting": Direction.FALSE,
    "allow_market_orders": Direction.FALSE,
    "allow_margin": Direction.FALSE,
}

# Sleeve fields where None means "inherit the parent policy" rather than "rule off".
_SLEEVE_INHERIT_NONE = {
    "require_stop_loss",
    "max_order_notional_usd",
    "max_risk_per_trade_pct",
    "max_total_heat_pct",
    "max_gross_exposure_pct",
    "max_position_concentration_pct",
    "max_daily_cumulative_notional_usd",
    "allow_shorting",
    "allow_market_orders",
    "allow_margin",
}


def _hhmm(v: Any) -> tuple[int, int]:
    h, m = (int(x) for x in str(v).strip().split(":", 1))
    return h, m


def _key(item: Any) -> str:
    if isinstance(item, (dict, list)):
        return json.dumps(item, sort_keys=True, default=str)
    if isinstance(item, date):
        return item.isoformat()
    return str(item).strip().upper()


def is_looser(direction: Direction, base: Any, new: Any) -> Optional[str]:
    """Return a human reason if `new` is looser than `base` under `direction`, else None."""
    if direction == Direction.NEUTRAL:
        return None
    if base == new:
        return None
    if direction == Direction.FIXED:
        return "may not be changed by an overlay"
    if direction in (Direction.LOWER, Direction.HIGHER):
        if new is None:
            return "may not be unset"
        if base is None:
            return None
        if direction == Direction.LOWER and float(new) > float(base):
            return f"raised {base} -> {new} (lower is stricter)"
        if direction == Direction.HIGHER and float(new) < float(base):
            return f"lowered {base} -> {new} (higher is stricter)"
        return None
    if direction in (Direction.OPTIONAL_LOWER, Direction.OPTIONAL_HIGHER):
        if new is None:
            return f"turned off (was {base})"
        if base is None:
            return None
        if direction == Direction.OPTIONAL_LOWER and float(new) > float(base):
            return f"raised {base} -> {new} (lower is stricter)"
        if direction == Direction.OPTIONAL_HIGHER and float(new) < float(base):
            return f"lowered {base} -> {new} (higher is stricter)"
        return None
    if direction == Direction.TRUE:
        return f"changed {base} -> {new} (true is stricter)" if (bool(base) and not bool(new)) else None
    if direction == Direction.FALSE:
        return f"changed {base} -> {new} (false is stricter)" if (not bool(base) and bool(new)) else None
    if direction == Direction.SUBSET:
        added = {_key(x) for x in (new or [])} - {_key(x) for x in (base or [])}
        return f"adds {sorted(added)} to an allowlist" if added else None
    if direction == Direction.OPTIONAL_SUBSET:
        if new is None:
            return f"allowlist removed (was {base}): everything allowed"
        if base is None:
            return None
        added = {_key(x) for x in new} - {_key(x) for x in base}
        return f"adds {sorted(added)} to an allowlist" if added else None
    if direction == Direction.ALLOWLIST_SUBSET:
        base_set = {_key(x) for x in (base or [])}
        new_set = {_key(x) for x in (new or [])}
        if not base_set:
            return None
        if not new_set:
            return f"allowlist cleared (was {base}): everything allowed"
        added = new_set - base_set
        return f"adds {sorted(added)} to an allowlist" if added else None
    if direction == Direction.SUPERSET:
        removed = {_key(x) for x in (base or [])} - {_key(x) for x in (new or [])}
        return f"removes {sorted(removed)} from a blocklist" if removed else None
    if direction == Direction.OPTIONAL_EARLIER_HHMM:
        if new is None:
            return f"turned off (was {base})"
        if base is None:
            return None
        try:
            later = _hhmm(new) > _hhmm(base)
        except (TypeError, ValueError):
            return f"not an HH:MM time: {new!r} (was {base})"  # fail closed
        if later:
            return f"moved later {base} -> {new} (earlier is stricter)"
        return None
    return "unknown direction"  # pragma: no cover - fail closed


def loosened_fields(
    base: Mapping[str, Any],
    new: Mapping[str, Any],
    directions: Mapping[str, Direction] = RISK_POLICY_DIRECTIONS,
    *,
    prefix: str = "risk",
) -> list[str]:
    """Compare two policy dicts (model_dump(mode="json") form). Returns one message per loosened field.

    Unclassified fields are treated as FIXED (fail closed).
    """
    problems: list[str] = []
    for name in sorted(set(base) | set(new)):
        b, n = base.get(name), new.get(name)
        if name == "sleeves" and prefix == "risk":
            problems.extend(loosened_sleeves(b or {}, n or {}, parent=new))
            continue
        direction = directions.get(name, Direction.FIXED)
        why = is_looser(direction, b, n)
        if why:
            problems.append(f"{prefix}.{name}: {why}")
    return problems


def sleeve_fields_stricter_than_parent(sleeve: Mapping[str, Any], parent: Mapping[str, Any]) -> list[str]:
    """Sleeve fields that are stricter than the parent policy.

    These limits would be lost if the sleeve's symbols fell back to the parent (sleeve removed, symbol
    dropped from the sleeve, or sleeve approval expired).
    """
    out: list[str] = []
    for field in sorted(_SLEEVE_INHERIT_NONE):
        sv = sleeve.get(field)
        if sv is None:
            continue  # already inherits the parent
        pv = parent.get(field)
        direction = SLEEVE_DIRECTIONS[field]
        if direction == Direction.OPTIONAL_LOWER and pv is not None:
            direction = Direction.LOWER
        why = is_looser(direction, sv, pv)  # is the parent looser than the sleeve?
        if why:
            out.append(f"{field} ({sv} in the sleeve; parent {why})")
    return out


def strip_sleeve_overrides(sleeve: Mapping[str, Any], parent: Mapping[str, Any]) -> dict[str, Any]:
    """Drop the overrides that make a sleeve looser than its parent; keep the ones that make it stricter.

    Used when a sleeve's approval expires: the approval covered the looser overrides only, so stricter
    sleeve limits stay in force.
    """
    out = dict(sleeve)
    for field, direction in SLEEVE_DIRECTIONS.items():
        if field == "symbols" or field not in out:
            continue
        sv = out[field]
        if field in _SLEEVE_INHERIT_NONE:
            if sv is None:
                continue
            pv = parent.get(field)
            d = Direction.LOWER if (direction == Direction.OPTIONAL_LOWER and pv is not None) else direction
            if is_looser(d, pv, sv):  # sleeve looser than parent -> inherit the parent instead
                out[field] = None
        elif direction == Direction.FALSE and bool(sv):  # exemptions only ever loosen
            out[field] = False
    return out


def loosened_sleeves(
    base: Mapping[str, Mapping[str, Any]],
    new: Mapping[str, Mapping[str, Any]],
    *,
    parent: Optional[Mapping[str, Any]] = None,
) -> list[str]:
    """Sleeves may be tightened, never added. A sleeve may be removed (or symbols dropped from it) only if
    the parent policy its symbols fall back to is at least as strict as the sleeve on every field."""
    problems: list[str] = []
    parent = parent or {}
    for name, b in base.items():
        n = new.get(name)
        dropped = list((b or {}).get("symbols") or []) if n is None else sorted(
            {_key(x) for x in (b.get("symbols") or [])} - {_key(x) for x in (n.get("symbols") or [])}
        )
        if not dropped:
            continue
        stricter = sleeve_fields_stricter_than_parent(b, parent)
        if stricter:
            what = "removed" if n is None else f"drops {dropped}"
            problems.append(
                f"risk.sleeves.{name}: {what}, so those symbols fall back to a looser parent policy: "
                + "; ".join(stricter)
            )
    for name, n in new.items():
        b = base.get(name)
        if b is None:
            problems.append(f"risk.sleeves.{name}: new sleeve (sleeves can override parent limits) may not be added")
            continue
        for field in sorted(set(b) | set(n)):
            bv, nv = b.get(field), n.get(field)
            if field in _SLEEVE_INHERIT_NONE:
                # None inherits the parent; compare effective values.
                if bv is None:
                    bv = parent.get(field)
                if nv is None:
                    nv = parent.get(field)
            direction = SLEEVE_DIRECTIONS.get(field, Direction.FIXED)
            if field in _SLEEVE_INHERIT_NONE and direction == Direction.OPTIONAL_LOWER:
                direction = Direction.LOWER if (bv is not None and nv is not None) else direction
            why = is_looser(direction, bv, nv)
            if why:
                problems.append(f"risk.sleeves.{name}.{field}: {why}")
    return problems


def bound_violations(
    values: Mapping[str, Any],
    ceilings: Mapping[str, Any],
    floors: Mapping[str, Any],
    directions: Mapping[str, Direction] = RISK_POLICY_DIRECTIONS,
) -> list[str]:
    """Check values against explicit ceilings (for lower-is-stricter fields) and floors (higher-is-stricter)."""
    problems: list[str] = []
    for name, cap in ceilings.items():
        d = directions.get(name)
        if d not in (Direction.LOWER, Direction.OPTIONAL_LOWER):
            problems.append(f"ceilings.{name}: not a lower-is-stricter numeric field")
            continue
        v = values.get(name)
        if v is None:
            problems.append(f"risk.{name}: unset (rule off) but ceilings.{name} = {cap}")
        elif float(v) > float(cap):
            problems.append(f"risk.{name}: {v} exceeds ceiling {cap}")
    for name, flo in floors.items():
        d = directions.get(name)
        if d not in (Direction.HIGHER, Direction.OPTIONAL_HIGHER):
            problems.append(f"floors.{name}: not a higher-is-stricter numeric field")
            continue
        v = values.get(name)
        if v is None:
            problems.append(f"risk.{name}: unset (rule off) but floors.{name} = {flo}")
        elif float(v) < float(flo):
            problems.append(f"risk.{name}: {v} is below floor {flo}")
    return problems


__all__ = [
    "Direction",
    "RISK_POLICY_DIRECTIONS",
    "SLEEVE_DIRECTIONS",
    "bound_violations",
    "is_looser",
    "loosened_fields",
    "loosened_sleeves",
    "sleeve_fields_stricter_than_parent",
    "strip_sleeve_overrides",
]
