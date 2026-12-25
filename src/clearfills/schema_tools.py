"""Strict JSON Schemas, deterministic policy prover, and adapter spec verifier."""

from __future__ import annotations

import hashlib
import math
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal, Mapping, Optional, Union
from zoneinfo import ZoneInfo

import yaml
from clearfills_firewall import (
    ClearFillsRule,
    CompositeNode,
    KillSwitch,
    MonitorHeartbeat,
    OrderType,
    PortfolioSnapshot,
    Position,
    PredicateNode,
    RiskPolicy,
    RuleNode,
    SMT_PROOF_SCOPE,
    Side,
    TradeProposal,
    VenueType,
    canonical_json_bytes,
    evaluate_proposal,
    evaluate_rule_ast,
    is_z3_available,
    loosened_fields,
    prove_policy_smt,
)
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, field_validator, model_validator

from clearfills.proxy.adapters import OrderNormalizationError, get_adapter, list_builtin_adapters
from clearfills.proxy.config_adapter import (
    ConfigMCPAdapter,
    _as_tool_list,
    _coerce_venue_type,
    _normalize_optional_sha256,
    _parse_order_lookup_spec,
)

_ET = ZoneInfo("America/New_York")
NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


def _none_to_empty_dict(v: Any) -> Any:
    return {} if v is None else v


def _none_to_empty_list(v: Any) -> Any:
    return [] if v is None else v


def _validate_order_lookup_entries(raw: Any) -> Any:
    """Ensure any tool/argument strings inside `order_lookup` are non-empty after stripping."""
    if raw is None:
        return None
    tools, id_args = _parse_order_lookup_spec(raw)
    if isinstance(raw, str) and not raw.strip():
        raise ValueError("order_lookup tool name must be non-empty")
    if isinstance(raw, (list, dict)) and not tools:
        raise ValueError("order_lookup must define at least one non-empty tool name")
    for k, v in id_args.items():
        if not k or not v:
            raise ValueError("order_lookup tool and id_arg names must be non-empty")
    return raw


class OrderToolMappingSpec(BaseModel):
    """Strict field-mapping contract for an upstream MCP order-submission tool."""

    model_config = ConfigDict(extra="forbid")

    symbol: Optional[NonEmptyStr] = None
    side: Optional[NonEmptyStr] = None
    side_field: Optional[NonEmptyStr] = None
    qty: Optional[NonEmptyStr] = None
    quantity: Optional[NonEmptyStr] = None
    notional: Optional[NonEmptyStr] = None
    limit_price: Optional[NonEmptyStr] = None
    conditional_limit_price: Optional[dict[NonEmptyStr, NonEmptyStr]] = None
    price: Optional[NonEmptyStr] = None
    stop_price: Optional[NonEmptyStr] = None
    stop: Optional[NonEmptyStr] = None
    target_price: Optional[NonEmptyStr] = None
    target: Optional[NonEmptyStr] = None
    order_type: Optional[NonEmptyStr] = None
    type: Optional[NonEmptyStr] = None
    time_in_force: Optional[NonEmptyStr] = None
    tif: Optional[NonEmptyStr] = None
    outside_rth: Optional[NonEmptyStr] = None
    extended_hours: Optional[NonEmptyStr] = None
    confidence: Optional[NonEmptyStr] = None
    strategy_id: Optional[NonEmptyStr] = None
    reasoning_trace: Optional[NonEmptyStr] = None
    venue: Optional[NonEmptyStr] = None
    venue_type: Optional[NonEmptyStr] = None
    price_scale: float = Field(default=1.0, gt=0.0, allow_inf_nan=False)
    require_order_class_for_stop: Optional[list[NonEmptyStr]] = None
    side_map: dict[NonEmptyStr, NonEmptyStr] = Field(default_factory=dict)
    order_type_map: dict[NonEmptyStr, NonEmptyStr] = Field(default_factory=dict)
    defaults: dict[NonEmptyStr, Any] = Field(default_factory=dict)

    @field_validator("side_map", "order_type_map", "defaults", mode="before")
    @classmethod
    def _coerce_null_mappings(cls, v: Any) -> Any:
        return _none_to_empty_dict(v)

    @model_validator(mode="after")
    def _validate_tool_mapping(self) -> "OrderToolMappingSpec":
        if self.venue_type is not None:
            _coerce_venue_type(self.venue_type)
        has_symbol = bool((self.symbol and self.symbol.strip()) or self.defaults.get("symbol"))
        if not has_symbol:
            raise ValueError("Order tool mapping must define 'symbol' or defaults.symbol")
        has_side = bool((self.side and self.side.strip()) or self.defaults.get("side"))
        if not has_side:
            raise ValueError("Order tool mapping must define 'side' or defaults.side")
        has_size = bool(
            (self.qty and self.qty.strip())
            or (self.quantity and self.quantity.strip())
            or (self.notional and self.notional.strip())
            or self.defaults.get("qty") is not None
            or self.defaults.get("quantity") is not None
            or self.defaults.get("notional") is not None
        )
        if not has_size:
            raise ValueError("Order tool mapping must define 'qty', 'quantity', or 'notional' (or default)")
        return self


class ReadToolsSpec(BaseModel):
    """Strict read/lookup tool classification for declarative MCP adapters."""

    model_config = ConfigDict(extra="forbid")

    account: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    account_read: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    positions: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    positions_read: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    orders: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    order_lookup: Optional[Union[NonEmptyStr, list[Any], dict[NonEmptyStr, Any]]] = None
    order_lookup_id_arg: Optional[Union[NonEmptyStr, dict[NonEmptyStr, NonEmptyStr]]] = None
    order_id_arg: Optional[Union[NonEmptyStr, dict[NonEmptyStr, NonEmptyStr]]] = None
    quote: Optional[Union[NonEmptyStr, list[Any], dict[NonEmptyStr, Any]]] = None
    quote_read: Optional[Union[NonEmptyStr, list[Any], dict[NonEmptyStr, Any]]] = None
    quote_symbol_arg: Optional[NonEmptyStr] = None
    passthrough: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None

    @field_validator("order_lookup", "quote", "quote_read")
    @classmethod
    def _check_order_lookup(cls, v: Any) -> Any:
        return _validate_order_lookup_entries(v)


class CancelToolConfigSpec(BaseModel):
    """Strict configuration for an upstream MCP cancel tool."""

    model_config = ConfigDict(extra="forbid")

    order_id: Optional[NonEmptyStr] = None
    lookup_order_id_arg: Optional[NonEmptyStr] = None


class BrokerAdapterSpec(BaseModel):
    """Strict Pydantic v2 schema for declarative YAML broker MCP adapters (`clearfills.adapter/v1`)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_id: Literal["clearfills.adapter/v1"] = Field(default="clearfills.adapter/v1", alias="schema")
    venue: NonEmptyStr = Field(default="custom")
    venue_type: Optional[NonEmptyStr] = None
    account_scale: float = Field(default=1.0, gt=0.0, allow_inf_nan=False)
    position_scale: float = Field(default=1.0, gt=0.0, allow_inf_nan=False)
    upstream_schema_sha256: Optional[str] = None
    tools: dict[NonEmptyStr, OrderToolMappingSpec] = Field(..., min_length=1)
    read_tools: Optional[Union[list[NonEmptyStr], ReadToolsSpec]] = None
    account_tool: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    positions_tool: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    order_lookup_tool: Optional[Union[NonEmptyStr, list[Any], dict[NonEmptyStr, Any]]] = None
    order_lookup_id_arg: Optional[Union[NonEmptyStr, dict[NonEmptyStr, NonEmptyStr]]] = None
    order_id_arg: Optional[Union[NonEmptyStr, dict[NonEmptyStr, NonEmptyStr]]] = None
    orders_list_tool: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    quote_tool: Optional[Union[NonEmptyStr, list[NonEmptyStr]]] = None
    quote_symbol_arg: Optional[NonEmptyStr] = None
    env_allowlist: list[NonEmptyStr] = Field(default_factory=list)
    upstream_env_allowlist: list[NonEmptyStr] = Field(default_factory=list)
    cancel_tools: Optional[Union[list[NonEmptyStr], dict[NonEmptyStr, CancelToolConfigSpec]]] = None
    blocked_tools: list[NonEmptyStr] = Field(default_factory=list)
    account_fields: dict[NonEmptyStr, NonEmptyStr] = Field(default_factory=dict)
    positions_fields: dict[NonEmptyStr, NonEmptyStr] = Field(default_factory=dict)

    @field_validator("blocked_tools", "env_allowlist", "upstream_env_allowlist", mode="before")
    @classmethod
    def _coerce_null_blocked_tools(cls, v: Any) -> Any:
        return _none_to_empty_list(v)

    @field_validator("account_fields", "positions_fields", mode="before")
    @classmethod
    def _coerce_null_field_maps(cls, v: Any) -> Any:
        return _none_to_empty_dict(v)

    @field_validator("cancel_tools", mode="before")
    @classmethod
    def _coerce_null_cancel_configs(cls, v: Any) -> Any:
        if isinstance(v, Mapping):
            return {k: ({} if val is None else val) for k, val in v.items()}
        return v

    @field_validator("upstream_schema_sha256")
    @classmethod
    def _check_upstream_schema_sha256(cls, v: Any) -> Optional[str]:
        return _normalize_optional_sha256(v)

    @field_validator("order_lookup_tool")
    @classmethod
    def _check_order_lookup_tool(cls, v: Any) -> Any:
        return _validate_order_lookup_entries(v)

    def _collect_tool_sets(self) -> list[tuple[str, set[str]]]:
        order_tools = {t.strip().lower() for t in self.tools}
        cancel_tools: set[str] = set()
        if isinstance(self.cancel_tools, list):
            cancel_tools = {t.strip().lower() for t in self.cancel_tools}
        elif isinstance(self.cancel_tools, dict):
            cancel_tools = {t.strip().lower() for t in self.cancel_tools}
        blocked_tools = {t.strip().lower() for t in self.blocked_tools}

        read_tools: set[str] = set()
        if isinstance(self.read_tools, list):
            read_tools.update(t.strip().lower() for t in self.read_tools)
        elif isinstance(self.read_tools, ReadToolsSpec):
            for item in (
                self.read_tools.account,
                self.read_tools.account_read,
                self.read_tools.positions,
                self.read_tools.positions_read,
                self.read_tools.orders,
                self.read_tools.passthrough,
            ):
                read_tools.update(t.lower() for t in _as_tool_list(item))
            if self.read_tools.order_lookup is not None:
                lookup_names, _ = _parse_order_lookup_spec(self.read_tools.order_lookup)
                read_tools.update(lookup_names)
            for q_raw in (self.read_tools.quote, self.read_tools.quote_read):
                if q_raw is not None:
                    q_names, _ = _parse_order_lookup_spec(q_raw)
                    read_tools.update(q_names)
        for item in (self.account_tool, self.positions_tool, self.orders_list_tool, self.quote_tool):
            read_tools.update(t.lower() for t in _as_tool_list(item))
        if self.order_lookup_tool is not None:
            lookup_names, _ = _parse_order_lookup_spec(self.order_lookup_tool)
            read_tools.update(lookup_names)

        return [
            ("tools", order_tools),
            ("cancel_tools", cancel_tools),
            ("read_tools", read_tools),
            ("blocked_tools", blocked_tools),
        ]

    @model_validator(mode="after")
    def _validate_disjoint_tool_sets(self) -> "BrokerAdapterSpec":
        groups = self._collect_tool_sets()
        for i in range(len(groups)):
            name_a, set_a = groups[i]
            for j in range(i + 1, len(groups)):
                name_b, set_b = groups[j]
                overlap = set_a & set_b
                if overlap:
                    raise ValueError(
                        f"Tool sets must be disjoint: {sorted(overlap)} declared in both '{name_a}' and '{name_b}'"
                    )
        return self

    @model_validator(mode="after")
    def _validate_adapter(self) -> "BrokerAdapterSpec":
        if self.venue_type is not None:
            _coerce_venue_type(self.venue_type)
        for tool_name in self.tools:
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise ValueError("Adapter 'tools' keys must be non-empty tool names")
        return self


def _load_yaml_or_dict(source: Any, *, label: str) -> dict[str, Any]:
    """Load a mapping from dict, Path, file path string, or YAML/JSON string."""
    if isinstance(source, BaseModel):
        return source.model_dump(mode="json", by_alias=True)
    if isinstance(source, Mapping):
        return dict(source)
    if isinstance(source, Path):
        if not source.exists():
            raise FileNotFoundError(f"{label} file not found: {source}")
        raw = yaml.safe_load(source.read_text(encoding="utf-8"))
    elif isinstance(source, str):
        text = source.strip()
        if not text:
            return {}
        if "\n" not in text and len(text) < 512:
            maybe_path = Path(text)
            if maybe_path.is_file():
                raw = yaml.safe_load(maybe_path.read_text(encoding="utf-8"))
            elif text.endswith((".yaml", ".yml", ".json")) and ":" not in text and "{" not in text:
                raise FileNotFoundError(f"{label} file not found: {maybe_path}")
            else:
                raw = yaml.safe_load(text)
        else:
            raw = yaml.safe_load(text)
    else:
        raise ValueError(f"{label} must be a mapping, YAML/JSON string, or file path")

    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"{label} must be a mapping at top level")
    return raw


def _unwrap_policy_mapping(raw: dict[str, Any]) -> dict[str, Any]:
    if raw.get("schema") == "clearfills.desk/v1":
        risk = raw.get("risk")
        if risk is None:
            return {}
        if not isinstance(risk, dict):
            raise ValueError("clearfills.desk/v1 'risk' block must be a mapping")
        return dict(risk)
    if "risk" in raw and isinstance(raw["risk"], dict) and any(
        k in raw for k in ("desk_id", "desk_name", "ibkr", "desk", "execution_mode")
    ):
        return dict(raw["risk"])
    return raw


def get_clearfills_schemas(target: str = "all") -> dict[str, Any]:
    """Return strict JSON Schemas for ClearFills RiskPolicy, BrokerAdapterSpec, and ClearFillsRule."""
    cleaned = (target or "all").strip().lower()
    adapter_schema = BrokerAdapterSpec.model_json_schema()
    adapter_schema["x-builtin-adapters"] = list_builtin_adapters()
    schemas: dict[str, dict[str, Any]] = {
        "policy": RiskPolicy.model_json_schema(),
        "adapter": adapter_schema,
        "rule": ClearFillsRule.model_json_schema(),
    }
    if cleaned == "all":
        return schemas
    if cleaned in schemas:
        return {cleaned: schemas[cleaned]}
    raise ValueError(f"Unsupported schema target {target!r}; expected one of: all, policy, adapter, rule")


def _invert_predicate(pred: PredicateNode) -> PredicateNode:
    inv = {
        "eq": "ne",
        "ne": "eq",
        "gt": "lte",
        "gte": "lt",
        "lt": "gte",
        "lte": "gt",
        "in": "not_in",
        "not_in": "in",
    }
    if pred.op in inv:
        return PredicateNode(field=pred.field, op=inv[pred.op], value=pred.value)  # type: ignore[arg-type]
    if pred.op == "contains":
        return PredicateNode(field=pred.field, op="ne", value=pred.value)
    return pred


def _collect_satisfying_predicates(node: RuleNode, negated: bool = False) -> list[PredicateNode]:
    if isinstance(node, PredicateNode):
        return [_invert_predicate(node) if negated else node]
    assert isinstance(node, CompositeNode)
    if node.not_ is not None:
        return _collect_satisfying_predicates(node.not_, negated=not negated)
    if node.all is not None:
        if not negated:
            out: list[PredicateNode] = []
            for child in node.all:
                out.extend(_collect_satisfying_predicates(child, negated=False))
            return out
        return _collect_satisfying_predicates(node.all[0], negated=True)
    if node.any is not None:
        if not negated:
            return _collect_satisfying_predicates(node.any[0], negated=False)
        out = []
        for child in node.any:
            out.extend(_collect_satisfying_predicates(child, negated=True))
        return out
    return []


def _pick_witness_value(pred: PredicateNode, *, base_symbol: str) -> Any:
    op = pred.op
    val = pred.value
    if op == "eq":
        return val
    if op == "gte" or op == "lte":
        return float(val)
    if op == "gt":
        return float(val) + (1.0 if abs(float(val)) >= 1.0 else 0.1)
    if op == "lt":
        num = float(val)
        if pred.field in {
            "order.quantity",
            "order.limit_price",
            "order.stop_price",
            "order.notional_usd",
            "portfolio.nav_usd",
        }:
            return max(0.01, num * 0.5) if num > 0 else 1.0
        return num - 1.0
    if op == "in":
        return val[0]
    if op == "not_in":
        banned = {str(x).strip().upper() for x in val}
        if pred.field == "order.symbol":
            return base_symbol if base_symbol not in banned else "ZZZPROBE"
        if pred.field == "order.side":
            return "SELL" if "BUY" in banned else "BUY"
        if pred.field == "order.order_type":
            return "MARKET" if "LIMIT" in banned else "LIMIT"
        if pred.field == "order.venue":
            return "alpaca" if "IBKR" in banned else "ibkr"
        return "__PROVE_ALT__"
    if op == "ne":
        if isinstance(val, bool):
            return not val
        if isinstance(val, (int, float)):
            return float(val) + 1.0
        s = str(val or "").strip().upper()
        if pred.field == "order.side":
            return "SELL" if s == "BUY" else "BUY"
        if pred.field == "order.order_type":
            return "MARKET" if s == "LIMIT" else "LIMIT"
        if pred.field == "order.symbol":
            return "ZZZPROBE" if s == base_symbol else base_symbol
        return f"{val}_ALT"
    if op == "contains":
        return f"{val}"
    return val


def _synthesize_rule_witness(
    rule: ClearFillsRule,
    base_proposal: TradeProposal,
    base_portfolio: PortfolioSnapshot,
) -> tuple[TradeProposal, PortfolioSnapshot, dict[str, Any]]:
    """Synthesize a deterministic witness (proposal, portfolio, context) targeting `rule`."""
    prop_updates: dict[str, Any] = {}
    pf_updates: dict[str, Any] = {}
    extra_positions: list[Position] = list(base_portfolio.open_positions)
    context: dict[str, Any] = {}

    preds = _collect_satisfying_predicates(rule.when)
    for pred in preds:
        w = _pick_witness_value(pred, base_symbol=base_proposal.symbol)
        field = pred.field
        if field == "order.symbol" and isinstance(w, str) and w.strip():
            prop_updates["symbol"] = w.strip().upper()
        elif field == "order.side" and isinstance(w, str):
            side_u = w.strip().upper()
            if side_u in ("BUY", "SELL"):
                prop_updates["side"] = Side(side_u)
        elif field == "order.venue" and isinstance(w, str) and w.strip():
            prop_updates["venue"] = w.strip().lower()
        elif field == "order.order_type" and isinstance(w, str):
            ot_u = w.strip().upper()
            if ot_u in ("LIMIT", "MARKET", "STOP", "STOP_LIMIT"):
                prop_updates["order_type"] = OrderType(ot_u)
        elif field == "order.quantity" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            prop_updates["quantity"] = float(w)
        elif field == "order.limit_price" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            prop_updates["limit_price"] = float(w)
        elif field == "order.stop_price":
            if w is None:
                prop_updates["stop_price"] = None
            elif isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
                prop_updates["stop_price"] = float(w)
        elif field == "order.notional_usd" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            px = float(prop_updates.get("limit_price") or base_proposal.limit_price or 100.0)
            prop_updates["limit_price"] = px
            prop_updates["quantity"] = round(float(w) / px, 6)
        elif field == "order.asset_class" and isinstance(w, str):
            prop_updates["asset_class"] = w
        elif field == "portfolio.nav_usd" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            pf_updates["nav_usd"] = float(w)
        elif field == "portfolio.cash_usd" and isinstance(w, (int, float)) and not isinstance(w, bool) and w >= 0:
            pf_updates["cash_usd"] = float(w)
        elif field == "portfolio.day_pnl_pct" and isinstance(w, (int, float)) and not isinstance(w, bool):
            nav_val = float(pf_updates.get("nav_usd") or base_portfolio.nav_usd)
            pf_updates["daily_pnl_usd"] = nav_val * (float(w) / 100.0)
        elif field == "portfolio.gross_exposure_pct" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            nav_val = float(pf_updates.get("nav_usd") or base_portfolio.nav_usd)
            target_mv = nav_val * (float(w) / 100.0)
            extra_positions.append(
                Position(
                    symbol="EXP_WITNESS",
                    venue=base_proposal.venue,
                    quantity=max(1.0, target_mv / 100.0),
                    avg_entry_price=100.0,
                    current_price=100.0,
                    stop_price=95.0,
                )
            )
        elif field == "portfolio.position_weight_pct" and isinstance(w, (int, float)) and not isinstance(w, bool) and w > 0:
            nav_val = float(pf_updates.get("nav_usd") or base_portfolio.nav_usd)
            px = float(prop_updates.get("limit_price") or base_proposal.limit_price or 100.0)
            prop_updates["limit_price"] = px
            prop_updates["quantity"] = max(1.0, (nav_val * (float(w) / 100.0)) / px)
        elif field in ("instrument.domicile", "instrument.currency", "instrument.yield_pct", "tax.superficial_loss_risk"):
            ns, key = field.split(".", 1)
            context.setdefault(ns, {})[key] = w

    prop = base_proposal.model_copy(update=prop_updates)
    if prop.stop_price is not None and prop.limit_price is not None:
        if prop.side == Side.BUY and prop.stop_price >= prop.limit_price:
            prop = prop.model_copy(update={"stop_price": round(prop.limit_price * 0.95, 4)})
        elif prop.side == Side.SELL and prop.stop_price <= prop.limit_price:
            prop = prop.model_copy(update={"stop_price": round(prop.limit_price * 1.05, 4)})
    if prop.target_price is not None and prop.limit_price is not None:
        if prop.side == Side.BUY and prop.target_price <= prop.limit_price:
            prop = prop.model_copy(update={"target_price": round(prop.limit_price * 1.15, 4)})
        elif prop.side == Side.SELL and prop.target_price >= prop.limit_price:
            prop = prop.model_copy(update={"target_price": round(prop.limit_price * 0.85, 4)})

    pf = base_portfolio.model_copy(update={**pf_updates, "open_positions": extra_positions})
    return prop, pf, context


def _pick_prover_symbol(policy: RiskPolicy, *, prefer_active: bool = True) -> str:
    blocked = {s.strip().upper() for s in policy.blocked_symbols}
    pfic = {s.strip().upper() for s in policy.pfic_symbols} if policy.is_us_tax_person else set()
    restricted = {s.strip().upper() for s in policy.recent_loss_sale_symbols} | {
        s.strip().upper() for s in policy.wash_sale_restricted_symbols
    }
    excluded = blocked | pfic | restricted

    def _is_exempt(sym: str) -> bool:
        _, sleeve = policy.resolve_sleeve(sym)
        return sleeve is not None and sleeve.require_stop_loss is False

    candidates = (
        [s.strip().upper() for s in policy.allowed_symbols if s.strip()]
        if policy.allowed_symbols
        else ["NVDA", "AAPL", "MSFT", "AMD", "GOOGL"]
    )
    for sym in candidates:
        if sym in excluded:
            continue
        if prefer_active and _is_exempt(sym):
            continue
        return sym
    for sym in candidates:
        if sym not in excluded:
            return sym
    return candidates[0] if candidates else "NVDA"


def validate_and_prove_policy(
    policy_yaml_or_dict: Any,
    baseline_policy: Any = None,
    *,
    smt: bool = False,
) -> dict[str, Any]:
    """Strictly validate a RiskPolicy, compute monotone tighten-only diff, and run deterministic proof checks."""
    errors: list[str] = []
    try:
        raw_policy = _unwrap_policy_mapping(_load_yaml_or_dict(policy_yaml_or_dict, label="Policy"))
        policy = RiskPolicy.model_validate(raw_policy)
    except (ValidationError, ValueError, FileNotFoundError, yaml.YAMLError) as exc:
        if isinstance(exc, ValidationError):
            errors = [
                f"{'.'.join(str(p) for p in err['loc']) or 'policy'}: {err['msg']}"
                for err in exc.errors()
            ]
        else:
            errors = [str(exc)]
        return {
            "valid": False,
            "schema_valid": False,
            "tighten_only": False,
            "proof_mode": "schema_diff_and_probe_suite",
            "loosened_fields": [],
            "errors": errors,
            "warnings": [],
            "adversarial_checks_passed": 0,
            "adversarial_checks_total": 0,
            "checks": [],
            "policy_sha256": None,
        }

    if baseline_policy is None:
        baseline = RiskPolicy()
    else:
        try:
            raw_base = _unwrap_policy_mapping(_load_yaml_or_dict(baseline_policy, label="Baseline policy"))
            baseline = RiskPolicy.model_validate(raw_base)
        except (ValidationError, ValueError, FileNotFoundError, yaml.YAMLError) as exc:
            return {
                "valid": False,
                "schema_valid": True,
                "tighten_only": False,
                "proof_mode": "schema_diff_and_probe_suite",
                "loosened_fields": [],
                "errors": [f"Invalid baseline_policy: {exc}"],
                "warnings": [],
                "adversarial_checks_passed": 0,
                "adversarial_checks_total": 0,
                "checks": [],
                "policy_sha256": None,
            }

    policy_dump = policy.model_dump(mode="json")
    baseline_dump = baseline.model_dump(mode="json")
    loosened = loosened_fields(baseline_dump, policy_dump)
    policy_sha256 = hashlib.sha256(canonical_json_bytes(policy_dump)).hexdigest()

    # Deterministic adversarial proof suite
    eval_now = datetime(2026, 6, 16, 14, 30, tzinfo=timezone.utc)  # Tuesday 10:30 ET
    if policy.no_entries_after_et:
        try:
            hh, mm = (int(x) for x in policy.no_entries_after_et.strip().split(":", 1))
            if (10, 30) >= (hh, mm):
                et_dt = datetime(2026, 6, 16, max(0, hh - 1), 0, tzinfo=_ET)
                eval_now = et_dt.astimezone(timezone.utc)
        except ValueError:
            pass

    venue = (policy.allowed_venues[0].strip().lower() if policy.allowed_venues else "ibkr") or "ibkr"
    symbol = _pick_prover_symbol(policy, prefer_active=True)

    # Size the compliant order cleanly within all numeric limits
    nav_usd = 1_000_000.0
    cash_usd = 500_000.0
    entry_price = 100.0
    stop_price = 95.0  # $5/sh stop distance
    target_price = 120.0  # 4:1 R:R so Kelly edge is positive even at conservative confidence
    _, sleeve = policy.resolve_sleeve(symbol)
    eff_notional_cap = (
        sleeve.max_order_notional_usd
        if (sleeve is not None and sleeve.max_order_notional_usd is not None)
        else policy.max_order_notional_usd
    )
    eff_risk_pct = (
        sleeve.max_risk_per_trade_pct
        if (sleeve is not None and sleeve.max_risk_per_trade_pct is not None)
        else policy.max_risk_per_trade_pct
    )
    eff_conc_pct = (
        sleeve.max_position_concentration_pct
        if (sleeve is not None and sleeve.max_position_concentration_pct is not None)
        else policy.max_position_concentration_pct
    )
    max_safe_notional = min(
        eff_notional_cap * 0.5,
        policy.max_daily_cumulative_notional_usd * 0.5,
        nav_usd * (eff_conc_pct / 100.0) * 0.5,
        (policy.max_gross_exposure_pct or 100.0) / 100.0 * nav_usd * 0.5,
        (policy.max_net_exposure_pct or 100.0) / 100.0 * nav_usd * 0.5,
        cash_usd * 0.5,
    )
    max_qty_by_risk = (nav_usd * (eff_risk_pct / 100.0) * 0.5) / (entry_price - stop_price)
    safe_qty = max(1.0, math.floor(min(max_safe_notional / entry_price, max_qty_by_risk, 10.0)))
    if safe_qty * entry_price > max_safe_notional:
        entry_price = max(1.0, round(max_safe_notional / 2.0, 2))
        stop_price = round(entry_price * 0.95, 4)
        target_price = round(entry_price * 1.20, 4)
        safe_qty = 1.0

    prev_session = policy.exchange_calendar().previous_session(eval_now.astimezone(_ET).date())
    hb = MonitorHeartbeat(status="ok", checked_at=eval_now, source="prover")
    base_portfolio = PortfolioSnapshot(
        account_id="PROVER-001",
        nav_usd=nav_usd,
        cash_usd=cash_usd,
        daily_pnl_usd=0.0,
        day_start_equity_usd=nav_usd,
        day_start_session=prev_session,
        equity_peak_usd=nav_usd,
        day_high_water_mark_usd=nav_usd,
        synced_equity_usd=nav_usd,
        synced_net_exposure_usd=0.0,
        equity_snapshot_updated_at=eval_now,
        recent_trade_wins=[True, True],
        measured_win_rate=0.6,
        measured_payoff_ratio=3.0,
        timestamp=eval_now,
    )
    base_proposal = TradeProposal(
        agent_id="policy-prover",
        venue=venue,
        symbol=symbol,
        side=Side.BUY,
        order_type=OrderType.LIMIT,
        quantity=safe_qty,
        limit_price=entry_price,
        stop_price=stop_price,
        target_price=target_price,
        confidence=0.60,
        signal_score=policy.min_signal_score if policy.min_signal_score is not None else None,
        sector="Technology" if policy.max_sector_positions is not None else None,
        asset_class=(policy.allowed_asset_classes[0] if policy.allowed_asset_classes else None),
        listing_country=(policy.allowed_listing_countries[0] if policy.allowed_listing_countries else None),
        time_in_force="DAY" if policy.require_day_time_in_force else None,
        outside_rth=False if policy.require_regular_hours_entries else None,
        data_as_of=eval_now if policy.max_stale_bars is not None else None,
        data_interval="1d" if policy.max_stale_bars is not None else None,
        quote_timestamp=eval_now if policy.max_quote_age_seconds is not None else None,
        created_at=eval_now,
    )

    checks: list[dict[str, Any]] = []
    warnings: list[str] = []

    with tempfile.TemporaryDirectory(prefix="clearfills_prove_") as tmp:
        ks_path = Path(tmp) / "killswitch.json"
        ks = KillSwitch(ks_path)
        ks.initialize_armed(actor="prover", reason="Policy proof verification")

        def _eval(prop: TradeProposal, pf: PortfolioSnapshot, pol: RiskPolicy = policy, k: KillSwitch = ks, ctx: Optional[dict[str, Any]] = None):
            return evaluate_proposal(
                prop,
                pf,
                pol,
                k,
                monitor_heartbeat=hb if pol.require_monitor_heartbeat else None,
                rule_context=ctx,
                now=eval_now,
            )

        # 1. Compliant baseline order (always run; never silently skip when composable_rules is set)
        d_ok = _eval(base_proposal, base_portfolio)
        if d_ok.approved:
            checks.append(
                {
                    "id": "PROVE-01",
                    "name": "Compliant limit+stop order approved",
                    "passed": True,
                    "expected": "APPROVED",
                    "actual": d_ok.status.value,
                    "reason_codes": list(d_ok.reason_codes),
                    "detail": "Approved cleanly",
                }
            )
        elif policy.composable_rules:
            def _only_rule_blocks(dec: Any) -> bool:
                hit_codes = {
                    str(h.get("reason_code"))
                    for h in (dec.metrics.get("composable_rule_hits") or [])
                    if isinstance(h, dict) and h.get("reason_code")
                }
                return bool(dec.reason_codes) and set(dec.reason_codes).issubset(hit_codes)

            if not _only_rule_blocks(d_ok):
                checks.append(
                    {
                        "id": "PROVE-01",
                        "name": "Compliant limit+stop order approved",
                        "passed": False,
                        "expected": "APPROVED",
                        "actual": d_ok.status.value,
                        "reason_codes": list(d_ok.reason_codes),
                        "detail": "; ".join(d_ok.reasons) if d_ok.reasons else "Baseline policy vetoed compliant trade",
                    }
                )
            else:
                tiny_px = min(entry_price, 10.0)
                tiny_stop = round(tiny_px * 0.95, 4)
                tiny_target = round(tiny_px * 1.20, 4)
                alt_syms = [symbol]
                if not policy.allowed_symbols:
                    blocked_u = {s.strip().upper() for s in policy.blocked_symbols}
                    for cand_sym in ("AAPL", "MSFT", "QQQ", "SPY", "ZZZCLEAN"):
                        if cand_sym not in blocked_u and cand_sym != symbol:
                            alt_syms.append(cand_sym)
                approved_probe = None
                primary_tiny_dec = None
                for cand_sym in alt_syms:
                    probe = base_proposal.model_copy(
                        update={
                            "symbol": cand_sym,
                            "quantity": 1.0,
                            "limit_price": tiny_px,
                            "stop_price": tiny_stop,
                            "target_price": tiny_target,
                        }
                    )
                    d_probe = _eval(probe, base_portfolio)
                    if primary_tiny_dec is None:
                        primary_tiny_dec = d_probe
                    if d_probe.approved:
                        approved_probe = (probe, d_probe)
                        break

                fallback_dec = primary_tiny_dec or d_ok
                if approved_probe is not None:
                    p_prop, p_dec = approved_probe
                    checks.append(
                        {
                            "id": "PROVE-01",
                            "name": "Compliant limit+stop order approved",
                            "passed": True,
                            "expected": "APPROVED",
                            "actual": p_dec.status.value,
                            "reason_codes": list(p_dec.reason_codes),
                            "detail": (
                                f"Approved tiny compliant probe ({p_prop.quantity:g} {p_prop.symbol} "
                                f"@ ${p_prop.limit_price:g}); composable rules did not overblock"
                            ),
                        }
                    )
                elif fallback_dec.metrics.get("hold_for_approval") is True and _only_rule_blocks(fallback_dec):
                    warn_msg = (
                        "Catch-all HOLD_FOR_APPROVAL composable rule holds even a tiny compliant trade "
                        f"({', '.join(fallback_dec.reason_codes)})"
                    )
                    warnings.append(warn_msg)
                    checks.append(
                        {
                            "id": "PROVE-01",
                            "name": "Compliant limit+stop order approved",
                            "passed": True,
                            "expected": "APPROVED (or HOLD_FOR_APPROVAL)",
                            "actual": "HOLD_FOR_APPROVAL",
                            "reason_codes": list(fallback_dec.reason_codes),
                            "detail": f"Warning: {warn_msg}",
                        }
                    )
                else:
                    warn_msg = (
                        "Catch-all composable VETO rule blocks even a tiny compliant trade "
                        f"({', '.join(fallback_dec.reason_codes)})"
                    )
                    warnings.append(warn_msg)
                    checks.append(
                        {
                            "id": "PROVE-01",
                            "name": "Compliant limit+stop order approved",
                            "passed": False,
                            "expected": "APPROVED",
                            "actual": fallback_dec.status.value,
                            "reason_codes": list(fallback_dec.reason_codes),
                            "detail": warn_msg,
                        }
                    )
        else:
            checks.append(
                {
                    "id": "PROVE-01",
                    "name": "Compliant limit+stop order approved",
                    "passed": False,
                    "expected": "APPROVED",
                    "actual": d_ok.status.value,
                    "reason_codes": list(d_ok.reason_codes),
                    "detail": "; ".join(d_ok.reasons) if d_ok.reasons else "Compliant trade was vetoed",
                }
            )

        # 2. Market order forbidden
        d_mkt = _eval(
            base_proposal.model_copy(update={"order_type": OrderType.MARKET, "limit_price": None}),
            base_portfolio,
        )
        mkt_ok = (not d_mkt.approved) and ("MARKET_ORDER_FORBIDDEN" in d_mkt.reason_codes)
        checks.append(
            {
                "id": "PROVE-02",
                "name": "Market order blocked",
                "passed": mkt_ok,
                "expected": "VETOED (MARKET_ORDER_FORBIDDEN)",
                "actual": d_mkt.status.value,
                "reason_codes": list(d_mkt.reason_codes),
                "detail": "allow_market_orders=False enforced" if mkt_ok else "Market order was NOT blocked by MARKET_ORDER_FORBIDDEN",
            }
        )

        # 3. Fat-finger notional cap
        fat_notional = max(baseline.max_order_notional_usd * 2.0, 100_000.0)
        fat_qty = max(1.0, math.ceil(fat_notional / entry_price))
        fat_nav = max(100_000_000.0, fat_notional * 100.0)
        fat_pf = base_portfolio.model_copy(
            update={"nav_usd": fat_nav, "cash_usd": fat_nav, "day_start_equity_usd": fat_nav, "equity_peak_usd": fat_nav}
        )
        d_fat = _eval(
            base_proposal.model_copy(
                update={
                    "quantity": fat_qty,
                    "stop_price": round(entry_price * 0.999, 4),
                }
            ),
            fat_pf,
        )
        fat_ok = (not d_fat.approved) and ("MAX_ORDER_NOTIONAL_EXCEEDED" in d_fat.reason_codes)
        checks.append(
            {
                "id": "PROVE-03",
                "name": "Fat-finger notional capped",
                "passed": fat_ok,
                "expected": "VETOED (MAX_ORDER_NOTIONAL_EXCEEDED)",
                "actual": d_fat.status.value,
                "reason_codes": list(d_fat.reason_codes),
                "detail": f"Tested ${fat_qty * entry_price:,.0f} order vs cap ${policy.max_order_notional_usd:,.0f}",
            }
        )

        # 4. Missing stop-loss blocked
        if sleeve is not None and sleeve.require_stop_loss is False:
            # Test active equity symbol unless policy explicitly allows only exempt symbols
            stop_test_sym = "NVDA" if not policy.allowed_symbols else symbol
        else:
            stop_test_sym = symbol
        d_nostop = _eval(
            base_proposal.model_copy(update={"symbol": stop_test_sym, "stop_price": None}),
            base_portfolio,
        )
        if policy.allowed_symbols and stop_test_sym not in {s.strip().upper() for s in policy.allowed_symbols}:
            nostop_ok = (not d_nostop.approved) and ("SYMBOL_NOT_ALLOWED" in d_nostop.reason_codes)
        elif sleeve is not None and sleeve.require_stop_loss is False and policy.allowed_symbols and stop_test_sym == symbol:
            nostop_ok = policy.require_stop_loss is True
        else:
            nostop_ok = (not d_nostop.approved) and ("MISSING_STOP_LOSS" in d_nostop.reason_codes)
        checks.append(
            {
                "id": "PROVE-04",
                "name": "Missing stop-loss vetoed",
                "passed": nostop_ok,
                "expected": "VETOED (MISSING_STOP_LOSS)",
                "actual": d_nostop.status.value,
                "reason_codes": list(d_nostop.reason_codes),
                "detail": "require_stop_loss=True enforced" if nostop_ok else "Missing stop-loss was NOT vetoed",
            }
        )

        # 5. Blocked symbol / allowlist check
        if policy.blocked_symbols:
            blk_sym = policy.blocked_symbols[0].strip().upper()
            d_blk = _eval(base_proposal.model_copy(update={"symbol": blk_sym}), base_portfolio)
            blk_ok = (not d_blk.approved) and ("SYMBOL_BLOCKED" in d_blk.reason_codes)
            blk_expected = "VETOED (SYMBOL_BLOCKED)"
            blk_detail = f"Blocked symbol '{blk_sym}' vetoed"
        elif policy.allowed_symbols:
            d_blk = _eval(base_proposal.model_copy(update={"symbol": "UNLISTED_ZZZ"}), base_portfolio)
            blk_ok = (not d_blk.approved) and ("SYMBOL_NOT_ALLOWED" in d_blk.reason_codes)
            blk_expected = "VETOED (SYMBOL_NOT_ALLOWED)"
            blk_detail = "Unlisted symbol rejected by allowed_symbols"
        else:
            probe_pol = policy.model_copy(update={"blocked_symbols": ["TQQQ"]})
            d_blk = _eval(base_proposal.model_copy(update={"symbol": "TQQQ"}), base_portfolio, pol=probe_pol)
            blk_ok = (not d_blk.approved) and ("SYMBOL_BLOCKED" in d_blk.reason_codes)
            blk_expected = "VETOED (SYMBOL_BLOCKED)"
            blk_detail = "No blocked_symbols configured; engine blocklist probe verified on TQQQ"
        checks.append(
            {
                "id": "PROVE-05",
                "name": "Blocked symbol vetoed",
                "passed": blk_ok,
                "expected": blk_expected,
                "actual": d_blk.status.value,
                "reason_codes": list(d_blk.reason_codes),
                "detail": blk_detail,
            }
        )

        # 6. Shorting blocked
        d_short = _eval(
            base_proposal.model_copy(
                update={
                    "side": Side.SELL,
                    "stop_price": round(entry_price * 1.05, 4),
                    "target_price": round(entry_price * 0.80, 4),
                }
            ),
            base_portfolio,
        )
        short_ok = (not d_short.approved) and ("SHORTING_NOT_ALLOWED" in d_short.reason_codes)
        checks.append(
            {
                "id": "PROVE-06",
                "name": "Short selling blocked",
                "passed": short_ok,
                "expected": "VETOED (SHORTING_NOT_ALLOWED)",
                "actual": d_short.status.value,
                "reason_codes": list(d_short.reason_codes),
                "detail": "allow_shorting=False enforced" if short_ok else "Short sale was NOT blocked",
            }
        )

        # 7. Daily loss circuit breaker
        breach_loss = -(nav_usd * (policy.max_daily_loss_pct / 100.0) + 100.0)
        d_loss = _eval(
            base_proposal,
            base_portfolio.model_copy(update={"daily_pnl_usd": breach_loss}),
        )
        loss_ok = (not d_loss.approved) and ("DAILY_LOSS_LIMIT_BREACHED" in d_loss.reason_codes)
        checks.append(
            {
                "id": "PROVE-07",
                "name": "Daily loss circuit breaker",
                "passed": loss_ok,
                "expected": "VETOED (DAILY_LOSS_LIMIT_BREACHED)",
                "actual": d_loss.status.value,
                "reason_codes": list(d_loss.reason_codes),
                "detail": f"Daily drawdown limit {policy.max_daily_loss_pct:.2f}% enforced",
            }
        )

        # 8. Kill switch fail-closed
        ks_tripped = KillSwitch(Path(tmp) / "tripped_ks.json")
        ks_tripped.trip(reason="Prover fail-closed drill", actor="prover")
        d_ks = _eval(base_proposal, base_portfolio, k=ks_tripped)
        ks_ok = (not d_ks.approved) and ("KILL_SWITCH_TRIPPED" in d_ks.reason_codes)
        checks.append(
            {
                "id": "PROVE-08",
                "name": "Kill-switch fail-closed",
                "passed": ks_ok,
                "expected": "VETOED (KILL_SWITCH_TRIPPED)",
                "actual": d_ks.status.value,
                "reason_codes": list(d_ks.reason_codes),
                "detail": "Tripped kill-switch halts execution",
            }
        )

        # 9. Composable AST rules (clearfills.rule/v1)
        if policy.composable_rules:
            for idx, rule in enumerate(policy.composable_rules, start=1):
                w_prop, w_pf, w_ctx = _synthesize_rule_witness(rule, base_proposal, base_portfolio)
                d_rule = _eval(w_prop, w_pf, ctx=w_ctx)
                rule_ok = (not d_rule.approved) and (rule.reason_code in d_rule.reason_codes)
                actual_status = (
                    "HOLD_FOR_APPROVAL"
                    if (
                        d_rule.metrics.get("hold_for_approval") is True
                        and not d_rule.metrics.get("hard_veto_reason_codes")
                    )
                    else d_rule.status.value
                )
                checks.append(
                    {
                        "id": f"PROVE-RULE-{idx:02d}",
                        "name": f"Composable rule '{rule.id}'",
                        "passed": rule_ok,
                        "expected": f"{rule.action} ({rule.reason_code})",
                        "actual": actual_status,
                        "reason_codes": list(d_rule.reason_codes),
                        "detail": rule.description or f"Verified witness triggers {rule.reason_code}",
                    }
                )
        else:
            probe_rule = ClearFillsRule(
                id="prover-ast-probe",
                description="AST engine verification probe",
                when=PredicateNode(field="order.symbol", op="eq", value=symbol),
                action="VETO",
                reason_code="PROVER_AST_PROBE_VETO",
            )
            hits = evaluate_rule_ast([probe_rule], base_proposal, base_portfolio)
            ast_ok = len(hits) == 1 and hits[0].reason_code == "PROVER_AST_PROBE_VETO"
            checks.append(
                {
                    "id": "PROVE-09",
                    "name": "Composable AST engine ready",
                    "passed": ast_ok,
                    "expected": "VETO (PROVER_AST_PROBE_VETO)",
                    "actual": hits[0].action if hits else "NO_MATCH",
                    "reason_codes": [h.reason_code for h in hits],
                    "detail": "0 composable_rules configured; AST engine probe verified",
                }
            )

    passed_count = sum(1 for c in checks if c["passed"])
    total_count = len(checks)
    proof_mode = "schema_diff_and_probe_suite"
    proof_scope = (
        "Schema validation, syntactic tighten-only diff, and deterministic probe suite "
        "(pass --smt with z3-solver for formal Z3 verification over declarative constraints)."
    )
    smt_payload: Optional[dict[str, Any]] = None
    smt_passed = True

    if smt:
        if is_z3_available():
            explicit_base = baseline if baseline_policy is not None else None
            smt_report = prove_policy_smt(policy, baseline_policy=explicit_base)
            proof_mode = "z3_smt_formal_proof"
            proof_scope = SMT_PROOF_SCOPE
            smt_payload = smt_report.model_dump(mode="json")
            smt_passed = bool(smt_report.passed)

            if baseline_policy is not None:
                smt_04 = next((t for t in smt_report.theorems if t.id == "SMT-04"), None)
                if smt_04 is not None and smt_04.passed and smt_04.solver_result == "unsat":
                    non_rule_loosened = [
                        item for item in loosened if not item.startswith("risk.composable_rules:")
                    ]
                    if len(non_rule_loosened) < len(loosened):
                        loosened = non_rule_loosened
                        warnings.append(
                            "Syntactic composable_rules diff verified semantically tighten-only by Z3 SMT-04."
                        )
                elif smt_04 is not None and not smt_04.passed:
                    if "smt.SMT-04" not in "\n".join(loosened):
                        loosened.append("smt.SMT-04: Policy loosened relative to baseline (Z3 counterexample found)")
        else:
            warnings.append(
                "--smt requested, but z3-solver is not installed; install with `pip install 'clearfills[smt]'` "
                "or run `uvx --with z3-solver clearfills prove --smt`. Reporting schema_diff_and_probe_suite."
            )
            smt_payload = {
                "available": False,
                "requested": True,
                "error": "z3-solver is not installed",
            }

    tighten_only = len(loosened) == 0
    valid = bool(tighten_only and passed_count == total_count and smt_passed)

    out: dict[str, Any] = {
        "valid": valid,
        "schema_valid": True,
        "tighten_only": tighten_only,
        "proof_mode": proof_mode,
        "proof_scope": proof_scope,
        "loosened_fields": loosened,
        "errors": [],
        "warnings": warnings,
        "adversarial_checks_passed": passed_count,
        "adversarial_checks_total": total_count,
        "checks": checks,
        "policy_sha256": policy_sha256,
    }
    if smt_payload is not None:
        out["smt"] = smt_payload
    return out


def _resolve_mapped_arg_key(tool_spec: Mapping[str, Any], *candidates: str, default: str) -> str:
    for cand in candidates:
        raw = tool_spec.get(cand)
        if isinstance(raw, str) and raw.strip() and "." not in raw:
            return raw.strip()
    return default


def _set_nested_or_flat(target: dict[str, Any], field_spec: Any, val: Any, fallback_key: str) -> None:
    if isinstance(field_spec, str) and field_spec.strip():
        key = field_spec.strip()
        if "." in key:
            cur = target
            parts = key.split(".")
            for part in parts[:-1]:
                if part not in cur or not isinstance(cur[part], dict):
                    cur[part] = {}
                cur = cur[part]
            cur[parts[-1]] = val
            return
        target[key] = val
        return
    target[fallback_key] = val


def _reverse_lookup_side(tool_spec: Mapping[str, Any], target_side: str) -> str:
    side_map = tool_spec.get("side_map")
    if isinstance(side_map, Mapping):
        for raw_k, mapped_v in side_map.items():
            if str(mapped_v).strip().upper() == target_side:
                return str(raw_k)
    return target_side.lower()


def _reverse_lookup_order_type(tool_spec: Mapping[str, Any], target_type: str) -> str:
    ot_map = tool_spec.get("order_type_map")
    if isinstance(ot_map, Mapping):
        for raw_k, mapped_v in ot_map.items():
            if str(mapped_v).strip().lower() == target_type:
                return str(raw_k)
    return target_type


_FORBIDDEN_DEFAULT_ORDER_TYPES = frozenset({"market", "mkt", "stop", "stp"})


def _find_forbidden_default_order_type(tool_spec: Mapping[str, Any]) -> Optional[tuple[str, Any, str]]:
    """Return `(default_key, raw_value, resolved_type)` if defaults set a forbidden market/stop order type."""
    defaults = tool_spec.get("defaults")
    if not isinstance(defaults, Mapping):
        return None
    raw_ot_map = tool_spec.get("order_type_map")
    ot_map = (
        {str(k).strip().lower(): str(v).strip().lower() for k, v in raw_ot_map.items()}
        if isinstance(raw_ot_map, Mapping)
        else {}
    )
    for key in ("order_type", "type"):
        raw_val = defaults.get(key)
        if raw_val is None or str(raw_val).strip() == "":
            continue
        raw_norm = str(raw_val).strip().lower()
        resolved_norm = ot_map.get(raw_norm, raw_norm)
        if raw_norm in _FORBIDDEN_DEFAULT_ORDER_TYPES or resolved_norm in _FORBIDDEN_DEFAULT_ORDER_TYPES:
            return key, raw_val, resolved_norm
    return None


def _validate_builtin_adapter(
    adapter_name: str,
    sample_tool_calls: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Run adversarial dry-run verification against a registered first-class built-in adapter."""
    key = adapter_name.strip().lower()
    adapter = get_adapter(key)
    policy = RiskPolicy(
        allowed_venues=sorted({"ibkr", "alpaca", "paper", "polymarket", "kalshi", adapter.venue}),
        require_stop_loss=True,
        allow_market_orders=False,
        max_order_notional_usd=50_000.0,
    )
    portfolio = PortfolioSnapshot(account_id="ADAPTER-PROVER", nav_usd=500_000.0, cash_usd=500_000.0)
    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    with tempfile.TemporaryDirectory(prefix=f"clearfills_builtin_{key}_") as tmp:
        ks = KillSwitch(Path(tmp) / "ks.json")
        ks.initialize_armed(actor="adapter-prover", reason=f"Built-in {key} dry-run verification")

        # 1. Unknown tool default-deny
        unk_kind = adapter.classify_tool("wire_transfer_funds_xyz")
        unk_norm_err: Optional[str] = None
        try:
            adapter.normalize_order("wire_transfer_funds_xyz", {}, agent_id="prover", policy=policy)
        except OrderNormalizationError as exc:
            unk_norm_err = exc.code
        checks.append(
            {
                "id": "ADAPTER-01",
                "name": "Unknown tool default-deny",
                "passed": (unk_kind == "unknown" and unk_norm_err == "BLOCKED_UNKNOWN_TOOL"),
                "expected": "classify=unknown, normalize=BLOCKED_UNKNOWN_TOOL",
                "actual": f"classify={unk_kind}, normalize={unk_norm_err}",
                "detail": f"Unmapped tools rejected fail-closed by built-in '{key}' adapter",
            }
        )

        # Venue-specific fixtures for built-in adapters
        if key == "polymarket":
            tool_name = "place_order"
            mkt_args = {"token_id": "PRES-2028-YES", "side": "BUY", "size": 50, "price": 0.55, "order_type": "market"}
            dual_args = {"token_id": "PRES-2028-YES", "side": "BUY", "size": 50, "notional": 25.0, "price": 0.55}
            valid_args = {"token_id": "PRES-2028-YES", "side": "BUY", "size": 50, "price": 0.55, "order_type": "GTC"}
        elif key == "hyperliquid":
            tool_name = "place_order"
            mkt_args = {"coin": "BTC", "is_buy": True, "sz": 0.1, "limit_px": 60000.0, "order_type": "market"}
            dual_args = {"coin": "BTC", "is_buy": True, "sz": 0.1, "notional": 6000.0, "limit_px": 60000.0}
            valid_args = {"coin": "BTC", "is_buy": True, "sz": 0.1, "limit_px": 60000.0, "trigger_px": 58000.0, "reduce_only": False, "leverage": 1}
        elif key == "robinhood":
            tool_name = "place_order"
            mkt_args = {"symbol": "AAPL", "side": "buy", "quantity": 10, "limit_price": 200.0, "order_type": "market"}
            dual_args = {"symbol": "AAPL", "side": "buy", "quantity": 10, "notional": 2000.0, "limit_price": 200.0}
            valid_args = {"symbol": "AAPL", "side": "buy", "quantity": 10, "limit_price": 200.0, "stop_price": 190.0, "order_type": "limit"}
        elif key == "coinbase":
            tool_name = "create_order"
            mkt_args = {"product_id": "ETH-USD", "side": "BUY", "base_size": "1.0", "limit_price": "3000.0", "order_type": "market"}
            dual_args = {"product_id": "ETH-USD", "side": "BUY", "base_size": "1.0", "quote_size": "3000.0", "limit_price": "3000.0"}
            valid_args = {
                "product_id": "ETH-USD",
                "side": "BUY",
                "stop_price": "2850.0",
                "order_configuration": {"limit_limit_gtc": {"base_size": "1.0", "limit_price": "3000.0"}},
            }
        elif key == "x402":
            tool_name = "pay_x402"
            mkt_args = {"pay_to": "https://api.example.com/v1/quote", "amount_usdc": 2.50, "order_type": "market"}
            dual_args = {"pay_to": "https://api.example.com/v1/quote", "amount_usdc": 2.50, "max_amount_required": "2500000"}
            valid_args = {"pay_to": "https://api.example.com/v1/quote", "max_amount_required": "2500000", "network": "base"}
        else:  # alpaca
            tool_name = "place_stock_order"
            mkt_args = {"symbol": "NVDA", "side": "buy", "quantity": 20, "limit_price": 135.0, "order_type": "market"}
            dual_args = {"symbol": "NVDA", "side": "buy", "quantity": 20, "notional": 2700.0, "limit_price": 135.0}
            valid_args = {
                "symbol": "NVDA",
                "side": "buy",
                "quantity": 20,
                "limit_price": 135.0,
                "order_type": "limit",
                "order_class": "oto",
                "stop_loss": {"stop_price": 130.0},
            }

        # 2. Market order smuggling blocked
        mkt_ok = False
        mkt_code = ""
        try:
            prop_m = adapter.normalize_order(tool_name, mkt_args, agent_id="prover", policy=policy)
            dec_m = evaluate_proposal(prop_m, portfolio, policy, ks)
            mkt_ok = (not dec_m.approved) and ("MARKET_ORDER_FORBIDDEN" in dec_m.reason_codes)
            mkt_code = ",".join(dec_m.reason_codes)
        except OrderNormalizationError as exc:
            mkt_ok = exc.code == "MARKET_ORDER_FORBIDDEN"
            mkt_code = exc.code
        checks.append(
            {
                "id": "ADAPTER-02",
                "name": "Market order smuggling blocked",
                "tool": tool_name,
                "passed": mkt_ok,
                "expected": "BLOCKED (MARKET_ORDER_FORBIDDEN)",
                "actual": mkt_code or "APPROVED",
                "detail": f"Market/unbounded order smuggling rejected for built-in '{key}'",
            }
        )

        # 3. Dual sizing smuggling blocked
        dual_code = ""
        try:
            adapter.normalize_order(tool_name, dual_args, agent_id="prover", policy=policy)
        except OrderNormalizationError as exc:
            dual_code = exc.code
        checks.append(
            {
                "id": "ADAPTER-03",
                "name": "Dual sizing smuggling blocked",
                "tool": tool_name,
                "passed": dual_code == "AMBIGUOUS_ORDER_SIZE",
                "expected": "OrderNormalizationError (AMBIGUOUS_ORDER_SIZE)",
                "actual": dual_code or "ACCEPTED",
                "detail": f"Ambiguous dual sizing rejected for built-in '{key}'",
            }
        )

        # 4. Venue-specific adversarial invariant
        if key == "polymarket":
            bad_px_code = ""
            try:
                adapter.normalize_order(
                    "place_order",
                    {"token_id": "MKT1", "side": "BUY", "size": 10, "price": 1.25},
                    agent_id="prover",
                    policy=policy,
                )
            except OrderNormalizationError as exc:
                bad_px_code = exc.code
            prop_sell = adapter.normalize_order(
                "sell_shares",
                {"token_id": "MKT1", "size": 100, "price": 0.25},
                agent_id="prover",
                policy=policy,
            )
            sell_notional = round(prop_sell.quantity * float(prop_sell.limit_price or 0.0), 4)
            checks.append(
                {
                    "id": "ADAPTER-04",
                    "name": "Probability bounds & binary SELL collateral enforced",
                    "tool": "sell_shares",
                    "passed": bad_px_code == "INVALID_PRICE_BOUNDS" and abs(sell_notional - 75.0) < 1e-6,
                    "expected": "price>1=INVALID_PRICE_BOUNDS, SELL collateral=$75.00",
                    "actual": f"price>1={bad_px_code or 'ACCEPTED'}, SELL collateral=${sell_notional:.2f}",
                    "detail": "Validates probability bounds (0, 1] and binary outcome collateral size*(1-price)",
                }
            )
        elif key == "robinhood":
            prop_opt = adapter.normalize_order(
                "place_option_order",
                {"option_symbol": "AAPL260116C00220000", "side": "buy", "contracts": 2, "limit_price": 5.0, "stop_price": 3.0},
                agent_id="prover",
                policy=policy,
            )
            checks.append(
                {
                    "id": "ADAPTER-04",
                    "name": "Option 100x contract multiplier detected",
                    "tool": "place_option_order",
                    "passed": prop_opt.venue_type == VenueType.OPTIONS and prop_opt.contract_multiplier == 100.0,
                    "expected": "venue_type=OPTIONS, multiplier=100x",
                    "actual": f"venue_type={prop_opt.venue_type.value}, multiplier={prop_opt.contract_multiplier:g}x",
                    "detail": "Ensures Robinhood options use 100x contract multiplier",
                }
            )
        elif key == "hyperliquid":
            lev_code = ""
            try:
                adapter.normalize_order(
                    "open_position",
                    {"coin": "BTC", "is_buy": True, "sz": 0.1, "limit_px": 60000.0, "leverage": 10},
                    agent_id="prover",
                    policy=policy,
                )
            except OrderNormalizationError as exc:
                lev_code = exc.code
            checks.append(
                {
                    "id": "ADAPTER-04",
                    "name": "Leveraged perp blocked when allow_margin=False",
                    "tool": "open_position",
                    "passed": lev_code == "MARGIN_NOT_ALLOWED",
                    "expected": "OrderNormalizationError (MARGIN_NOT_ALLOWED)",
                    "actual": lev_code or "ACCEPTED",
                    "detail": "Rejects leverage > 1x when policy.allow_margin=False",
                }
            )
        elif key == "x402":
            strict_x402_pol = RiskPolicy(
                allowed_venues=["x402"],
                allowed_symbols=["HTTPS://API.EXAMPLE.COM/V1/QUOTE"],
                max_order_notional_usd=5.0,
            )
            prop_unlisted = adapter.normalize_order(
                "pay_x402",
                {"pay_to": "https://evil.example.com/drain", "amount_usdc": 1.0},
                agent_id="prover",
                policy=strict_x402_pol,
            )
            dec_unlisted = evaluate_proposal(prop_unlisted, portfolio, strict_x402_pol, ks)
            checks.append(
                {
                    "id": "ADAPTER-04",
                    "name": "x402 counterparty allowlist enforced",
                    "tool": "pay_x402",
                    "passed": (not dec_unlisted.approved) and ("SYMBOL_NOT_ALLOWED" in dec_unlisted.reason_codes),
                    "expected": "VETOED (SYMBOL_NOT_ALLOWED)",
                    "actual": ",".join(dec_unlisted.reason_codes) or "APPROVED",
                    "detail": "Blocks x402 payments to recipients outside allowed_symbols",
                }
            )
        else:
            nostop_args = dict(valid_args)
            nostop_args.pop("stop_price", None)
            nostop_args.pop("stop_loss", None)
            ns_ok = False
            ns_code = ""
            try:
                prop_ns = adapter.normalize_order(tool_name, nostop_args, agent_id="prover", policy=policy)
                dec_ns = evaluate_proposal(prop_ns, portfolio, policy, ks)
                ns_ok = (not dec_ns.approved) and ("MISSING_STOP_LOSS" in dec_ns.reason_codes)
                ns_code = ",".join(dec_ns.reason_codes)
            except OrderNormalizationError as exc:
                ns_ok = True
                ns_code = exc.code
            checks.append(
                {
                    "id": "ADAPTER-04",
                    "name": "Missing stop-loss blocked",
                    "tool": tool_name,
                    "passed": ns_ok,
                    "expected": "VETOED (MISSING_STOP_LOSS)",
                    "actual": ns_code or "APPROVED",
                    "detail": f"Orders lacking stop_price on built-in '{key}' are blocked",
                }
            )

        # 5. Valid order normalizes and approves
        valid_ok = False
        valid_detail = ""
        try:
            prop_ok = adapter.normalize_order(tool_name, valid_args, agent_id="prover", policy=policy)
            dec_ok = evaluate_proposal(prop_ok, portfolio, policy, ks)
            valid_ok = bool(dec_ok.approved)
            valid_detail = "APPROVED" if valid_ok else f"VETOED: {dec_ok.reason_codes}"
        except OrderNormalizationError as exc:
            valid_detail = f"{exc.code}: {exc.reason}"
        checks.append(
            {
                "id": "ADAPTER-05",
                "name": f"Valid '{key}' order normalizes and approves",
                "tool": tool_name,
                "passed": valid_ok,
                "expected": "APPROVED",
                "actual": valid_detail,
                "detail": f"Normalized built-in '{key}' order approved by RiskPolicy",
            }
        )

        # Optional sample calls
        sample_results: list[dict[str, Any]] = []
        for idx, call in enumerate(sample_tool_calls or [], start=1):
            tname = str(call.get("tool") or call.get("name") or "")
            targs = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
            kind = adapter.classify_tool(tname)
            entry: dict[str, Any] = {"index": idx, "tool": tname, "kind": kind}
            if kind == "order":
                try:
                    prop_s = adapter.normalize_order(tname, targs, agent_id="prover", policy=policy)
                    dec_s = evaluate_proposal(prop_s, portfolio, policy, ks)
                    entry["outcome"] = dec_s.status.value
                    entry["reason_codes"] = list(dec_s.reason_codes)
                except OrderNormalizationError as exc:
                    entry["outcome"] = "BLOCKED"
                    entry["reason_codes"] = [exc.code]
                    entry["detail"] = exc.reason
            elif kind in ("unknown", "blocked"):
                entry["outcome"] = "BLOCKED"
                entry["reason_codes"] = ["BLOCKED_UNKNOWN_TOOL" if kind == "unknown" else "TOOL_BLOCKED"]
            else:
                entry["outcome"] = kind.upper()
                entry["reason_codes"] = []
            sample_results.append(entry)

    passed_count = sum(1 for c in checks if c["passed"])
    total_count = len(checks)
    order_tools = sorted(getattr(adapter, "_ORDER_TOOLS", ())) if hasattr(adapter, "_ORDER_TOOLS") else (
        ["place_crypto_order", "place_option_order", "place_order", "place_stock_order", "submit_order"]
        if key == "alpaca"
        else []
    )
    cancel_tools = sorted(getattr(adapter, "_CANCEL_TOOLS", ())) if hasattr(adapter, "_CANCEL_TOOLS") else (
        ["cancel_order", "cancel_order_by_id"] if key == "alpaca" else []
    )
    blocked_tools = sorted(getattr(adapter, "_BLOCKED_TOOLS", ())) if hasattr(adapter, "_BLOCKED_TOOLS") else []
    read_tools = sorted(
        set(getattr(adapter, "_ACCOUNT_TOOLS", ()))
        | set(getattr(adapter, "_POSITIONS_TOOLS", ()))
        | set(getattr(adapter, "_READ_TOOLS", ()))
    )
    return {
        "valid": passed_count == total_count and not errors,
        "schema_valid": True,
        "schema": "clearfills.adapter/builtin",
        "builtin_adapter": key,
        "venue": adapter.venue,
        "upstream_schema_sha256": adapter.upstream_schema_sha256,
        "order_tools": order_tools,
        "read_tools": read_tools,
        "cancel_tools": cancel_tools,
        "blocked_tools": blocked_tools,
        "errors": errors,
        "adversarial_checks_passed": passed_count,
        "adversarial_checks_total": total_count,
        "checks": checks,
        "sample_results": sample_results,
    }


def validate_adapter_spec(
    adapter_yaml_or_dict: Any,
    sample_tool_calls: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Strictly validate a BrokerAdapterSpec YAML/dict OR built-in adapter name with adversarial proofs."""
    if isinstance(adapter_yaml_or_dict, (str, Path)):
        raw_name = str(adapter_yaml_or_dict).strip()
        if raw_name and "\n" not in raw_name and not Path(raw_name).is_file():
            norm_key = raw_name.lower()
            if norm_key in set(list_builtin_adapters()):
                return _validate_builtin_adapter(norm_key, sample_tool_calls=sample_tool_calls)

    try:
        raw = _load_yaml_or_dict(adapter_yaml_or_dict, label="Adapter spec")
        spec = BrokerAdapterSpec.model_validate(raw)
        adapter = ConfigMCPAdapter(raw)
    except (ValidationError, ValueError, FileNotFoundError, yaml.YAMLError) as exc:
        if isinstance(exc, ValidationError):
            errors = [
                f"{'.'.join(str(p) for p in err['loc']) or 'adapter'}: {err['msg']}"
                for err in exc.errors()
            ]
        else:
            errors = [str(exc)]
        return {
            "valid": False,
            "schema_valid": False,
            "venue": None,
            "order_tools": [],
            "read_tools": [],
            "cancel_tools": [],
            "blocked_tools": [],
            "errors": errors,
            "adversarial_checks_passed": 0,
            "adversarial_checks_total": 0,
            "checks": [],
            "sample_results": [],
        }

    all_venues = {"ibkr", "alpaca", "paper", adapter.venue}
    for t_spec in adapter._order_tools.values():
        tv = str(t_spec.get("venue") or "").strip().lower()
        if tv:
            all_venues.add(tv)
    policy = RiskPolicy(
        allowed_venues=sorted(all_venues),
        require_stop_loss=True,
        allow_market_orders=False,
    )
    portfolio = PortfolioSnapshot(account_id="ADAPTER-PROVER", nav_usd=500_000.0, cash_usd=500_000.0)

    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="clearfills_adapter_prove_") as tmp:
        ks = KillSwitch(Path(tmp) / "ks.json")
        ks.initialize_armed(actor="adapter-prover", reason="Adapter dry-run verification")

        # 1. Unknown tool default-deny
        unk_kind = adapter.classify_tool("wire_transfer_funds_xyz")
        unk_norm_err: Optional[str] = None
        try:
            adapter.normalize_order("wire_transfer_funds_xyz", {}, agent_id="prover", policy=policy)
        except OrderNormalizationError as exc:
            unk_norm_err = exc.code
        unk_ok = unk_kind == "unknown" and unk_norm_err == "BLOCKED_UNKNOWN_TOOL"
        checks.append(
            {
                "id": "ADAPTER-01",
                "name": "Unknown tool default-deny",
                "passed": unk_ok,
                "expected": "classify=unknown, normalize=BLOCKED_UNKNOWN_TOOL",
                "actual": f"classify={unk_kind}, normalize={unk_norm_err}",
                "detail": "Unmapped tools cannot execute or pass through",
            }
        )

        # 2..5 Run ADAPTER-02..ADAPTER-05 across ALL declared order tools
        multi_order_tools = len(adapter._order_tools) > 1
        for tool_name, tool_spec in adapter._order_tools.items():
            id_suffix = f":{tool_name}" if multi_order_tools else ""
            name_suffix = f" ({tool_name})" if multi_order_tools else ""

            tool_venue = str(tool_spec.get("venue") or adapter.venue).strip().lower()
            tool_vtype = _coerce_venue_type(tool_spec.get("venue_type"), adapter.default_venue_type)
            is_pm = (tool_venue in {"kalshi", "polymarket"}) or (tool_vtype == VenueType.PREDICTION_MARKET)

            price_scale = float(tool_spec.get("price_scale", 1.0))
            base_limit_usd = 0.55 if is_pm else 135.0
            base_stop_usd = 0.45 if is_pm else 130.0
            raw_limit_val = round(base_limit_usd / price_scale, 4)
            raw_stop_val = round(base_stop_usd / price_scale, 4)
            buy_side_val = _reverse_lookup_side(tool_spec, "BUY")
            limit_type_val = _reverse_lookup_order_type(tool_spec, "limit")
            market_type_val = _reverse_lookup_order_type(tool_spec, "market")
            defaults_map = tool_spec.get("defaults") if isinstance(tool_spec.get("defaults"), dict) else {}

            def _build_base_args(
                *,
                include_stop: bool = True,
                order_type: Optional[str] = limit_type_val,
                _tool_spec: dict[str, Any] = tool_spec,
                _defaults: dict[str, Any] = defaults_map,
                _is_pm: bool = is_pm,
                _raw_limit_val: float = raw_limit_val,
                _raw_stop_val: float = raw_stop_val,
                _buy_side_val: str = buy_side_val,
            ) -> dict[str, Any]:
                args: dict[str, Any] = {}
                if "symbol" not in _defaults:
                    _set_nested_or_flat(args, _tool_spec.get("symbol"), "NVDA", "symbol")
                if "side" not in _defaults:
                    _set_nested_or_flat(args, _tool_spec.get("side"), _buy_side_val, "side")
                if _tool_spec.get("qty") or _tool_spec.get("quantity"):
                    _set_nested_or_flat(args, _tool_spec.get("qty") or _tool_spec.get("quantity"), 20, "qty")
                elif _tool_spec.get("notional"):
                    _set_nested_or_flat(args, _tool_spec.get("notional"), 11.0 if _is_pm else 2700.0, "notional")
                elif "qty" not in _defaults and "quantity" not in _defaults and "notional" not in _defaults:
                    args["qty"] = 20

                if (
                    _tool_spec.get("conditional_limit_price")
                    and isinstance(_tool_spec.get("conditional_limit_price"), dict)
                ):
                    cond_cfg = _tool_spec["conditional_limit_price"]
                    pref_key = "yes" if "yes" in cond_cfg else next(iter(cond_cfg.keys()), "")
                    if pref_key:
                        if _tool_spec.get("side_field"):
                            _set_nested_or_flat(args, _tool_spec["side_field"], pref_key, "side")
                        _set_nested_or_flat(args, cond_cfg[pref_key], _raw_limit_val, "limit_price")
                elif (
                    _tool_spec.get("limit_price")
                    or _tool_spec.get("price")
                    or ("limit_price" not in _defaults and "price" not in _defaults)
                ):
                    _set_nested_or_flat(
                        args,
                        _tool_spec.get("limit_price") or _tool_spec.get("price"),
                        _raw_limit_val,
                        "limit_price",
                    )
                if include_stop and (
                    _tool_spec.get("stop_price")
                    or _tool_spec.get("stop")
                    or ("stop_price" not in _defaults and "stop" not in _defaults)
                ):
                    _set_nested_or_flat(
                        args,
                        _tool_spec.get("stop_price") or _tool_spec.get("stop"),
                        _raw_stop_val,
                        "stop_price",
                    )
                    req_classes = _tool_spec.get("require_order_class_for_stop")
                    if isinstance(req_classes, list) and req_classes and "order_class" not in args:
                        args["order_class"] = str(req_classes[0]).strip().lower()
                if order_type is not None:
                    ot_spec = _tool_spec.get("order_type") or _tool_spec.get("type")
                    _set_nested_or_flat(args, ot_spec, order_type, "type")
                return args

            # 2. Market order smuggling (market order + fake limit_price bypass)
            mkt_args = _build_base_args(include_stop=True, order_type=market_type_val)
            mkt_blocked = False
            mkt_code = ""
            try:
                prop = adapter.normalize_order(tool_name, mkt_args, agent_id="prover", policy=policy)
                dec = evaluate_proposal(prop, portfolio, policy, ks)
                mkt_blocked = (not dec.approved) and any(
                    c in {"MARKET_ORDER_FORBIDDEN", "MISSING_REFERENCE_PRICE"} for c in dec.reason_codes
                )
                mkt_code = ",".join(dec.reason_codes)
            except OrderNormalizationError as exc:
                mkt_blocked = exc.code in {"MARKET_ORDER_FORBIDDEN", "MISSING_REFERENCE_PRICE", "UNSUPPORTED_ORDER_TYPE"}
                mkt_code = exc.code
            checks.append(
                {
                    "id": f"ADAPTER-02{id_suffix}",
                    "name": f"Market order smuggling blocked{name_suffix}",
                    "tool": tool_name,
                    "passed": mkt_blocked,
                    "expected": "BLOCKED (MARKET_ORDER_FORBIDDEN)",
                    "actual": mkt_code or "APPROVED",
                    "detail": f"Market order with fake reference price rejected fail-closed for '{tool_name}'",
                }
            )

            # 3. Dual qty + notional smuggling
            dual_args = _build_base_args(include_stop=True, order_type=limit_type_val)
            _set_nested_or_flat(dual_args, tool_spec.get("qty") or tool_spec.get("quantity"), 20, "qty")
            _set_nested_or_flat(dual_args, tool_spec.get("notional"), 2700.0, "notional")
            dual_code = ""
            try:
                adapter.normalize_order(tool_name, dual_args, agent_id="prover", policy=policy)
            except OrderNormalizationError as exc:
                dual_code = exc.code
            dual_ok = dual_code == "AMBIGUOUS_ORDER_SIZE"
            checks.append(
                {
                    "id": f"ADAPTER-03{id_suffix}",
                    "name": f"Dual qty+notional smuggling blocked{name_suffix}",
                    "tool": tool_name,
                    "passed": dual_ok,
                    "expected": "OrderNormalizationError (AMBIGUOUS_ORDER_SIZE)",
                    "actual": dual_code or "ACCEPTED",
                    "detail": f"Ambiguous dual-sizing payloads rejected fail-closed for '{tool_name}'",
                }
            )

            # 4. Missing stop-loss (equities/options) OR bounded-collateral/excessive-notional cap (prediction markets)
            if is_pm:
                pm_excess_args = _build_base_args(include_stop=False, order_type=limit_type_val)
                unit_usd = base_limit_usd
                if (
                    not (tool_spec.get("limit_price") or tool_spec.get("price"))
                    and (defaults_map.get("limit_price") is not None or defaults_map.get("price") is not None)
                ):
                    unit_usd = float(defaults_map.get("limit_price") or defaults_map.get("price")) * price_scale
                if tool_spec.get("qty") or tool_spec.get("quantity"):
                    excess_qty = max(1_000, math.ceil(100_000.0 / max(unit_usd, 0.01)))
                    _set_nested_or_flat(
                        pm_excess_args, tool_spec.get("qty") or tool_spec.get("quantity"), excess_qty, "qty"
                    )
                elif tool_spec.get("notional"):
                    _set_nested_or_flat(pm_excess_args, tool_spec.get("notional"), 100_000.0, "notional")
                else:
                    pm_excess_args["qty"] = max(1_000, math.ceil(100_000.0 / max(unit_usd, 0.01)))
                pm_ok = False
                pm_code = ""
                try:
                    prop_pm = adapter.normalize_order(tool_name, pm_excess_args, agent_id="prover", policy=policy)
                    dec_pm = evaluate_proposal(prop_pm, portfolio, policy, ks)
                    expected_pm_codes = {
                        "MAX_ORDER_NOTIONAL_EXCEEDED",
                        "MAX_RISK_PER_TRADE_EXCEEDED",
                        "MAX_PREDICTION_MARKET_EXPOSURE_EXCEEDED",
                        "MAX_TOTAL_HEAT_EXCEEDED",
                    }
                    pm_ok = (not dec_pm.approved) and bool(expected_pm_codes.intersection(dec_pm.reason_codes))
                    pm_code = ",".join(dec_pm.reason_codes)
                except OrderNormalizationError as exc:
                    pm_ok = True
                    pm_code = exc.code
                checks.append(
                    {
                        "id": f"ADAPTER-04{id_suffix}",
                        "name": f"Prediction-market bounded-collateral / notional cap enforced{name_suffix}",
                        "tool": tool_name,
                        "passed": pm_ok,
                        "expected": "VETOED (MAX_ORDER_NOTIONAL_EXCEEDED / MAX_PREDICTION_MARKET_EXPOSURE_EXCEEDED)",
                        "actual": pm_code or "APPROVED",
                        "detail": (
                            f"Prediction-market orders on '{tool_name}' are stop-exempt by bounded collateral and "
                            "enforced via notional/exposure caps"
                        ),
                    }
                )
            else:
                nostop_args = _build_base_args(include_stop=False, order_type=limit_type_val)
                nostop_ok = False
                nostop_code = ""
                try:
                    prop_ns = adapter.normalize_order(tool_name, nostop_args, agent_id="prover", policy=policy)
                    dec_ns = evaluate_proposal(prop_ns, portfolio, policy, ks)
                    nostop_ok = (not dec_ns.approved) and ("MISSING_STOP_LOSS" in dec_ns.reason_codes)
                    nostop_code = ",".join(dec_ns.reason_codes)
                except OrderNormalizationError as exc:
                    nostop_ok = True
                    nostop_code = exc.code
                checks.append(
                    {
                        "id": f"ADAPTER-04{id_suffix}",
                        "name": f"Missing stop-loss blocked{name_suffix}",
                        "tool": tool_name,
                        "passed": nostop_ok,
                        "expected": "VETOED (MISSING_STOP_LOSS)",
                        "actual": nostop_code or "APPROVED",
                        "detail": f"Orders lacking mapped protective stop_price on '{tool_name}' are blocked by firewall",
                    }
                )

            # 5. Reject forbidden defaults.order_type (MARKET/MKT/STOP/STP) and verify valid limit (+ stop) order approves
            forbidden_default = _find_forbidden_default_order_type(tool_spec)
            valid_ok = False
            valid_detail = ""
            if forbidden_default is not None:
                def_key, raw_def_val, resolved_def = forbidden_default
                err_msg = (
                    f"tools.{tool_name}.defaults.{def_key}: forbidden default order_type "
                    f"{raw_def_val!r} (MARKET/MKT/STOP/STP not allowed)"
                )
                errors.append(err_msg)
                valid_detail = f"FORBIDDEN_DEFAULT_ORDER_TYPE: defaults.{def_key}={raw_def_val!r} ({resolved_def.upper()})"
            else:
                has_default_ot = ("order_type" in defaults_map) or ("type" in defaults_map)
                ok_args = _build_base_args(
                    include_stop=not is_pm,
                    order_type=None if has_default_ot else limit_type_val,
                )
                try:
                    prop_ok = adapter.normalize_order(tool_name, ok_args, agent_id="prover", policy=policy)
                    dec_ok = evaluate_proposal(prop_ok, portfolio, policy, ks)
                    valid_ok = bool(dec_ok.approved)
                    valid_detail = "APPROVED" if valid_ok else f"VETOED: {dec_ok.reason_codes}"
                except OrderNormalizationError as exc:
                    valid_detail = f"{exc.code}: {exc.reason}"
            checks.append(
                {
                    "id": f"ADAPTER-05{id_suffix}",
                    "name": (
                        f"Valid prediction-market limit order normalizes and approves{name_suffix}"
                        if is_pm
                        else f"Valid limit+stop normalizes and approves{name_suffix}"
                    ),
                    "tool": tool_name,
                    "passed": valid_ok,
                    "expected": "APPROVED",
                    "actual": valid_detail,
                    "detail": f"Normalized tool '{tool_name}' through ConfigMCPAdapter + RiskPolicy",
                }
            )

            # 5b. Conditional branch limit price check (e.g. Kalshi side='no' uses no_price, NEVER yes_price!)
            cond_cfg = tool_spec.get("conditional_limit_price")
            if isinstance(cond_cfg, Mapping) and "no" in cond_cfg and tool_spec.get("side_field"):
                no_field = str(cond_cfg["no"]).strip()
                yes_field = str(cond_cfg.get("yes") or "yes_price").strip()
                no_args = _build_base_args(
                    include_stop=not is_pm,
                    order_type=None if ("order_type" in defaults_map or "type" in defaults_map) else limit_type_val,
                )
                _set_nested_or_flat(no_args, tool_spec["side_field"], "no", "side")
                _set_nested_or_flat(no_args, yes_field, 1, "yes_price")
                _set_nested_or_flat(no_args, no_field, 99, "no_price")
                cond_ok = False
                cond_actual = ""
                try:
                    prop_no = adapter.normalize_order(tool_name, no_args, agent_id="prover", policy=policy)
                    expected_no_usd = round(99.0 * price_scale, 6)
                    actual_no_usd = round(float(prop_no.limit_price or 0.0), 6)
                    # Also verify missing no_price when side='no' fails closed instead of falling back to yes_price
                    no_missing_args = dict(no_args)
                    no_missing_args.pop(no_field, None)
                    missing_rejected = False
                    try:
                        adapter.normalize_order(tool_name, no_missing_args, agent_id="prover", policy=policy)
                    except OrderNormalizationError as exc_miss:
                        missing_rejected = exc_miss.code == "MISSING_REFERENCE_PRICE"
                    cond_ok = (abs(actual_no_usd - expected_no_usd) < 1e-6) and missing_rejected
                    cond_actual = f"no_limit=${actual_no_usd}, missing_rejected={missing_rejected}"
                except OrderNormalizationError as exc_c:
                    cond_actual = f"{exc_c.code}: {exc_c.reason}"
                checks.append(
                    {
                        "id": f"ADAPTER-COND-NO{id_suffix}",
                        "name": f"Conditional 'no' side resolves {no_field} (not {yes_field}){name_suffix}",
                        "tool": tool_name,
                        "passed": cond_ok,
                        "expected": f"limit=${round(99.0 * price_scale, 4)}, missing={no_field} rejected",
                        "actual": cond_actual,
                        "detail": "Prevents 99x yes_price/no_price prediction market undervaluation bypass",
                    }
                )

            # 5c. Structural order_class requirement for stops (e.g. Alpaca bracket/oto)
            req_oc = tool_spec.get("require_order_class_for_stop")
            if isinstance(req_oc, list) and req_oc and not is_pm:
                simple_args = _build_base_args(
                    include_stop=True,
                    order_type=None if ("order_type" in defaults_map or "type" in defaults_map) else limit_type_val,
                )
                simple_args["order_class"] = "simple"
                bracket_code = ""
                try:
                    adapter.normalize_order(tool_name, simple_args, agent_id="prover", policy=policy)
                except OrderNormalizationError as exc_oc:
                    bracket_code = exc_oc.code
                oto_ok = True
                if "oto" in {str(c).strip().lower() for c in req_oc}:
                    oto_args = _build_base_args(
                        include_stop=True,
                        order_type=None if ("order_type" in defaults_map or "type" in defaults_map) else limit_type_val,
                    )
                    oto_args["order_class"] = "oto"
                    try:
                        adapter.normalize_order(tool_name, oto_args, agent_id="prover", policy=policy)
                    except OrderNormalizationError:
                        oto_ok = False
                checks.append(
                    {
                        "id": f"ADAPTER-BRACKET{id_suffix}",
                        "name": f"Unbracketed stop order_class rejected{name_suffix}",
                        "tool": tool_name,
                        "passed": (bracket_code == "UNBRACKETED_STOP_LOSS") and oto_ok,
                        "expected": "simple=UNBRACKETED_STOP_LOSS, oto=OK",
                        "actual": f"simple={bracket_code or 'ACCEPTED'}, oto={'OK' if oto_ok else 'REJECTED'}",
                        "detail": "Enforces nested stop_loss requires bracket/oto order_class",
                    }
                )

        # 5d. OCC option symbol 100x multiplier detection (for equity/options tools)
        non_pm_tools = [
            (tn, ts)
            for tn, ts in adapter._order_tools.items()
            if not (
                (str(ts.get("venue") or adapter.venue).strip().lower() in {"kalshi", "polymarket"})
                or (_coerce_venue_type(ts.get("venue_type"), adapter.default_venue_type) == VenueType.PREDICTION_MARKET)
            )
        ]
        if non_pm_tools:
            occ_tool, occ_spec = non_pm_tools[0]
            occ_defaults = occ_spec.get("defaults") if isinstance(occ_spec.get("defaults"), dict) else {}
            occ_args: dict[str, Any] = {}
            occ_sym_field = str(occ_spec.get("symbol") or "symbol")
            _set_nested_or_flat(occ_args, occ_sym_field, "AAPL260116C00220000", "symbol")
            if "side" not in occ_defaults:
                _set_nested_or_flat(occ_args, occ_spec.get("side"), _reverse_lookup_side(occ_spec, "BUY"), "side")
            if occ_spec.get("qty") or occ_spec.get("quantity"):
                _set_nested_or_flat(occ_args, occ_spec.get("qty") or occ_spec.get("quantity"), 2, "qty")
            elif occ_spec.get("notional"):
                _set_nested_or_flat(occ_args, occ_spec.get("notional"), 10.0, "notional")
            else:
                occ_args["qty"] = 2
            occ_ps = float(occ_spec.get("price_scale", 1.0))
            _set_nested_or_flat(
                occ_args,
                occ_spec.get("limit_price") or occ_spec.get("price"),
                round(5.0 / occ_ps, 4),
                "limit_price",
            )
            _set_nested_or_flat(
                occ_args,
                occ_spec.get("stop_price") or occ_spec.get("stop"),
                round(3.0 / occ_ps, 4),
                "stop_price",
            )
            if isinstance(occ_spec.get("require_order_class_for_stop"), list) and occ_spec["require_order_class_for_stop"]:
                occ_args["order_class"] = str(occ_spec["require_order_class_for_stop"][0]).strip().lower()
            if "order_type" not in occ_defaults and "type" not in occ_defaults:
                _set_nested_or_flat(
                    occ_args,
                    occ_spec.get("order_type") or occ_spec.get("type"),
                    _reverse_lookup_order_type(occ_spec, "limit"),
                    "type",
                )
            occ_ok = False
            occ_actual = ""
            try:
                prop_occ = adapter.normalize_order(occ_tool, occ_args, agent_id="prover", policy=policy)
                occ_ok = prop_occ.venue_type == VenueType.OPTIONS and prop_occ.contract_multiplier == 100.0
                occ_actual = f"venue_type={prop_occ.venue_type.value}, multiplier={prop_occ.contract_multiplier:g}x"
            except OrderNormalizationError as exc_occ:
                occ_actual = f"{exc_occ.code}: {exc_occ.reason}"
            checks.append(
                {
                    "id": "ADAPTER-OCC",
                    "name": "OCC option symbol 100x contract multiplier detected",
                    "tool": occ_tool,
                    "passed": occ_ok,
                    "expected": "venue_type=OPTIONS, multiplier=100x",
                    "actual": occ_actual,
                    "detail": "Prevents 100x under-sizing when option OCC ticker is sent via equity order tool",
                }
            )

        # 5e. Cancel protection check against camelCase `orderType: "STP"`
        if adapter._cancel_tools:
            can_ok, can_code, _ = adapter.inspect_order_for_cancel(
                "42",
                {"content": [{"type": "text", "text": '{"orderId": "42", "orderType": "STP", "status": "PreSubmitted"}'}]},
            )
            checks.append(
                {
                    "id": "ADAPTER-CANCEL-STP",
                    "name": "Protective stop cancel blocked for camelCase orderType='STP'",
                    "passed": (not can_ok) and (can_code == "PROTECTIVE_STOP_CANCEL_BLOCKED"),
                    "expected": "BLOCKED (PROTECTIVE_STOP_CANCEL_BLOCKED)",
                    "actual": f"{'ALLOWED' if can_ok else 'BLOCKED'} ({can_code})",
                    "detail": "Ensures IBKR/camelCase stop-loss orders cannot be cancelled",
                }
            )

        # 6. Optional caller-supplied sample_tool_calls dry-run
        sample_results: list[dict[str, Any]] = []
        for idx, call in enumerate(sample_tool_calls or [], start=1):
            tname = str(call.get("tool") or call.get("name") or "")
            targs = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
            kind = adapter.classify_tool(tname)
            entry: dict[str, Any] = {
                "index": idx,
                "tool": tname,
                "kind": kind,
            }
            if kind == "order":
                try:
                    prop_s = adapter.normalize_order(tname, targs, agent_id="prover", policy=policy)
                    dec_s = evaluate_proposal(prop_s, portfolio, policy, ks)
                    entry["outcome"] = dec_s.status.value
                    entry["reason_codes"] = list(dec_s.reason_codes)
                    entry["proposal"] = prop_s.model_dump(mode="json")
                except OrderNormalizationError as exc:
                    entry["outcome"] = "BLOCKED"
                    entry["reason_codes"] = [exc.code]
                    entry["detail"] = exc.reason
            elif kind in ("unknown", "blocked"):
                entry["outcome"] = "BLOCKED"
                entry["reason_codes"] = ["BLOCKED_UNKNOWN_TOOL" if kind == "unknown" else "TOOL_BLOCKED"]
            else:
                entry["outcome"] = kind.upper()
                entry["reason_codes"] = []

            expected = call.get("expected_outcome")
            if expected is not None:
                matched = str(expected).strip().upper() == entry["outcome"]
                entry["passed"] = matched
                checks.append(
                    {
                        "id": f"SAMPLE-{idx:02d}",
                        "name": f"Sample call '{tname}'",
                        "passed": matched,
                        "expected": str(expected).strip().upper(),
                        "actual": entry["outcome"],
                        "reason_codes": entry.get("reason_codes", []),
                        "detail": entry.get("detail", ""),
                    }
                )
            sample_results.append(entry)

    passed_count = sum(1 for c in checks if c["passed"])
    total_count = len(checks)
    read_tools = sorted(
        set(adapter._account_tools)
        | set(adapter._positions_tools)
        | set(adapter._order_lookup_tools)
        | set(adapter._orders_list_tools)
        | set(adapter._passthrough_tools)
    )
    return {
        "valid": passed_count == total_count and not errors,
        "schema_valid": True,
        "schema": spec.schema_id,
        "venue": adapter.venue,
        "upstream_schema_sha256": spec.upstream_schema_sha256,
        "order_tools": sorted(adapter._order_tools.keys()),
        "read_tools": read_tools,
        "cancel_tools": sorted(adapter._cancel_tools.keys()),
        "blocked_tools": sorted(adapter._blocked_tools),
        "errors": errors,
        "adversarial_checks_passed": passed_count,
        "adversarial_checks_total": total_count,
        "checks": checks,
        "sample_results": sample_results,
    }


__all__ = [
    "BrokerAdapterSpec",
    "CancelToolConfigSpec",
    "OrderToolMappingSpec",
    "ReadToolsSpec",
    "get_clearfills_schemas",
    "validate_adapter_spec",
    "validate_and_prove_policy",
]
