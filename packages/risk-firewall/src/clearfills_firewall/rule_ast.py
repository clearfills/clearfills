"""Zero-eval composable rule AST (`clearfills.rule/v1`) for deterministic risk evaluation."""

from __future__ import annotations

import math
from datetime import timezone
from typing import Any, Literal, Mapping, Optional, Sequence, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from .models import OrderType, PortfolioSnapshot, Side, TradeProposal, resolve_reference_price, VenueType

SCHEMA_ID = "clearfills.rule/v1"
MAX_RULE_DEPTH = 8

RuleField = Literal[
    "order.symbol",
    "order.side",
    "order.venue",
    "order.order_type",
    "order.notional_usd",
    "order.quantity",
    "order.limit_price",
    "order.stop_price",
    "order.asset_class",
    "portfolio.nav_usd",
    "portfolio.cash_usd",
    "portfolio.gross_exposure_pct",
    "portfolio.position_weight_pct",
    "portfolio.day_pnl_pct",
    "instrument.domicile",
    "instrument.currency",
    "instrument.yield_pct",
    "tax.superficial_loss_risk",
]

RuleOp = Literal["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains"]

ALLOWED_RULE_FIELDS: tuple[str, ...] = (
    "order.symbol",
    "order.side",
    "order.venue",
    "order.order_type",
    "order.notional_usd",
    "order.quantity",
    "order.limit_price",
    "order.stop_price",
    "order.asset_class",
    "portfolio.nav_usd",
    "portfolio.cash_usd",
    "portfolio.gross_exposure_pct",
    "portfolio.position_weight_pct",
    "portfolio.day_pnl_pct",
    "instrument.domicile",
    "instrument.currency",
    "instrument.yield_pct",
    "tax.superficial_loss_risk",
)

ALLOWED_RULE_OPS: tuple[str, ...] = (
    "eq",
    "ne",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
)

_OP_ALIASES: dict[str, str] = {
    "==": "eq",
    "!=": "ne",
    ">": "gt",
    ">=": "gte",
    "<": "lt",
    "<=": "lte",
}

_CANADIAN_EXCHANGE_SUFFIXES: tuple[str, ...] = (".TO", ".V", ".CN", ".NE", ".TSX")


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _check_raw_ast_depth(raw: Any, *, max_depth: int = MAX_RULE_DEPTH) -> None:
    """Iterative pre-validation guard preventing unbounded nesting before Pydantic recurses."""
    if not isinstance(raw, Mapping):
        return
    # Each AST level in a raw JSON tree corresponds to one dict node; allow 1 list wrapper per level.
    stack: list[tuple[Any, int]] = [(raw, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, Mapping):
            if depth > max_depth:
                raise ValueError(f"Rule AST exceeds max_depth={max_depth}")
            for key in ("all", "any"):
                children = node.get(key)
                if isinstance(children, (list, tuple)):
                    for child in children:
                        stack.append((child, depth + 1))
            for key in ("not", "not_"):
                if key in node and node[key] is not None:
                    stack.append((node[key], depth + 1))


class PredicateNode(BaseModel):
    """Atomic typed-field comparison predicate (zero dynamic evaluation)."""

    model_config = ConfigDict(extra="forbid")

    field: RuleField
    op: RuleOp
    value: Any

    @field_validator("op", mode="before")
    @classmethod
    def _normalize_op_alias(cls, v: Any) -> Any:
        if isinstance(v, str):
            cleaned = v.strip().lower()
            return _OP_ALIASES.get(cleaned, cleaned)
        return v

    @field_validator("value")
    @classmethod
    def _validate_finite_floats(cls, v: Any) -> Any:
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError("Predicate value must be a finite number")
        if isinstance(v, (list, tuple, set)):
            items = list(v)
            for item in items:
                if isinstance(item, float) and not math.isfinite(item):
                    raise ValueError("Predicate collection contains non-finite float")
            return items
        return v

    @model_validator(mode="after")
    def _validate_op_value_contract(self) -> "PredicateNode":
        if self.op in ("in", "not_in"):
            if not isinstance(self.value, list):
                raise ValueError(f"Operator '{self.op}' requires a list value")
        elif self.op in ("gt", "gte", "lt", "lte"):
            if not _is_finite_number(self.value):
                raise ValueError(f"Operator '{self.op}' requires a finite numeric value")
        elif self.op == "contains":
            if not isinstance(self.value, (str, int, float, bool)):
                raise ValueError("Operator 'contains' requires a scalar string, number, or boolean value")
        elif isinstance(self.value, Mapping):
            raise ValueError("Predicate 'value' cannot be a mapping")
        return self


class CompositeNode(BaseModel):
    """Boolean combinator AST node (`all`, `any`, or `not`) with strict single-operator shape."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    all: Optional[list["RuleNode"]] = None
    any: Optional[list["RuleNode"]] = None
    not_: Optional["RuleNode"] = Field(default=None, alias="not")

    @model_validator(mode="before")
    @classmethod
    def _guard_depth_before(cls, raw: Any) -> Any:
        _check_raw_ast_depth(raw, max_depth=MAX_RULE_DEPTH)
        return raw

    @model_validator(mode="after")
    def _validate_combinator(self) -> "CompositeNode":
        set_branches = [
            name
            for name, val in (("all", self.all), ("any", self.any), ("not", self.not_))
            if val is not None
        ]
        if len(set_branches) != 1:
            raise ValueError("CompositeNode must specify exactly one of 'all', 'any', or 'not'")
        if self.all is not None and len(self.all) == 0:
            raise ValueError("CompositeNode 'all' must contain at least one child node")
        if self.any is not None and len(self.any) == 0:
            raise ValueError("CompositeNode 'any' must contain at least one child node")
        depth = _ast_depth(self)
        if depth > MAX_RULE_DEPTH:
            raise ValueError(f"Rule AST depth {depth} exceeds max_depth={MAX_RULE_DEPTH}")
        return self

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data = handler(self)
        if self.all is not None:
            return {"all": data["all"]}
        if self.any is not None:
            return {"any": data["any"]}
        return {"not": data.get("not", data.get("not_"))}


RuleNode = Union[PredicateNode, CompositeNode]
CompositeNode.model_rebuild()


def _ast_depth(node: RuleNode) -> int:
    """Compute AST depth iteratively (PredicateNode = 1)."""
    max_seen = 1
    stack: list[tuple[RuleNode, int]] = [(node, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_seen:
            max_seen = depth
        if isinstance(cur, CompositeNode):
            if cur.all is not None:
                for child in cur.all:
                    stack.append((child, depth + 1))
            elif cur.any is not None:
                for child in cur.any:
                    stack.append((child, depth + 1))
            elif cur.not_ is not None:
                stack.append((cur.not_, depth + 1))
    return max_seen


class ClearFillsRule(BaseModel):
    """Strict, pure-data composable risk rule (`schema: "clearfills.rule/v1"`)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_id: Literal["clearfills.rule/v1"] = Field(default=SCHEMA_ID, alias="schema")
    id: str = Field(..., min_length=1, max_length=96)
    description: str = Field(default="", max_length=512)
    when: RuleNode
    action: Literal["VETO", "HOLD_FOR_APPROVAL"] = "VETO"
    reason_code: str = Field(..., min_length=1, max_length=96)

    @model_validator(mode="before")
    @classmethod
    def _guard_rule_depth_before(cls, raw: Any) -> Any:
        if isinstance(raw, Mapping) and "when" in raw:
            _check_raw_ast_depth(raw.get("when"), max_depth=MAX_RULE_DEPTH)
        return raw

    @model_validator(mode="after")
    def _validate_depth(self) -> "ClearFillsRule":
        depth = _ast_depth(self.when)
        if depth > MAX_RULE_DEPTH:
            raise ValueError(f"Rule AST depth {depth} exceeds max_depth={MAX_RULE_DEPTH}")
        return self

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data = handler(self)
        schema_val = data.pop("schema_id", None) or data.pop("schema", SCHEMA_ID)
        return {"schema": schema_val, **data}


class RuleMatch(BaseModel):
    """Deterministic match record returned when a ClearFillsRule triggers."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    action: Literal["VETO", "HOLD_FOR_APPROVAL"]
    reason_code: str
    description: str = ""


def _lookup_context(context: Optional[Mapping[str, Any]], dotted_path: str) -> Any:
    if not context:
        return None
    if dotted_path in context:
        return context[dotted_path]
    parts = dotted_path.split(".")
    cur: Any = context
    for part in parts:
        if not isinstance(cur, Mapping) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _build_field_env(
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    context: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Compute the deterministic typed field dictionary once per evaluation."""
    sym = proposal.symbol.strip().upper()
    mult = proposal.contract_multiplier
    ref_px = resolve_reference_price(proposal, portfolio)
    order_notional_usd: Optional[float] = None
    if proposal.order_type == OrderType.MARKET:
        eff_px = (ref_px * 1.01) if (ref_px is not None and ref_px > 0) else proposal.limit_price
        if eff_px is not None and eff_px > 0:
            order_notional_usd = proposal.quantity * eff_px * mult
    elif proposal.limit_price is not None and proposal.limit_price > 0:
        sizing_px = max(proposal.limit_price, ref_px) if (ref_px is not None and ref_px > 0) else proposal.limit_price
        order_notional_usd = proposal.quantity * sizing_px * mult
    else:
        ctx_notional = _lookup_context(context, "order.notional_usd")
        if _is_finite_number(ctx_notional):
            order_notional_usd = float(ctx_notional)

    held_signed_usd = sum(
        pos.quantity * pos.current_price * pos.contract_multiplier
        for pos in portfolio.open_positions
        if pos.symbol == sym and pos.quantity != 0
    )
    delta_usd = (order_notional_usd or 0.0) * (1.0 if proposal.side == Side.BUY else -1.0)
    position_weight_pct = (abs(held_signed_usd + delta_usd) / portfolio.nav_usd) * 100.0

    day_pnl_pct = (portfolio.daily_pnl_usd / portfolio.nav_usd) * 100.0
    if portfolio.day_start_equity_usd is not None and portfolio.day_start_equity_usd > 0:
        day_start_pct = ((portfolio.nav_usd - portfolio.day_start_equity_usd) / portfolio.day_start_equity_usd) * 100.0
        if portfolio.daily_pnl_usd == 0.0:
            day_pnl_pct = day_start_pct
        else:
            day_pnl_pct = min(day_pnl_pct, day_start_pct)

    # Derive tax.superficial_loss_risk from context if provided, else from portfolio.recent_loss_sales.
    ctx_superficial = _lookup_context(context, "tax.superficial_loss_risk")
    if isinstance(ctx_superficial, bool):
        superficial_loss_risk = ctx_superficial
    else:
        superficial_loss_risk = False
        if proposal.side == Side.BUY and portfolio.recent_loss_sales:
            prop_dt = (
                proposal.created_at.replace(tzinfo=timezone.utc)
                if proposal.created_at.tzinfo is None
                else proposal.created_at.astimezone(timezone.utc)
            )
            for sale in portfolio.recent_loss_sales:
                if sale.symbol.strip().upper() != sym:
                    continue
                sold_dt = (
                    sale.sold_at.replace(tzinfo=timezone.utc)
                    if sale.sold_at.tzinfo is None
                    else sale.sold_at.astimezone(timezone.utc)
                )
                if abs((prop_dt.date() - sold_dt.date()).days) <= 30:
                    superficial_loss_risk = True
                    break

    ctx_domicile = _lookup_context(context, "instrument.domicile")
    domicile = ctx_domicile if ctx_domicile is not None else proposal.listing_country

    ctx_currency = _lookup_context(context, "instrument.currency")
    if ctx_currency is not None:
        currency = ctx_currency
    elif sym.endswith(_CANADIAN_EXCHANGE_SUFFIXES):
        currency = "CAD"
    else:
        currency = None

    ctx_yield = _lookup_context(context, "instrument.yield_pct")
    yield_pct = float(ctx_yield) if _is_finite_number(ctx_yield) else None

    ctx_asset_class = _lookup_context(context, "order.asset_class")
    asset_class = proposal.asset_class if proposal.asset_class is not None else ctx_asset_class

    return {
        "order.symbol": sym,
        "order.side": proposal.side.value,
        "order.venue": proposal.venue.strip().lower(),
        "order.order_type": proposal.order_type.value,
        "order.notional_usd": order_notional_usd,
        "order.quantity": float(proposal.quantity),
        "order.limit_price": proposal.limit_price,
        "order.stop_price": proposal.stop_price,
        "order.asset_class": asset_class,
        "portfolio.nav_usd": float(portfolio.nav_usd),
        "portfolio.cash_usd": float(portfolio.cash_usd),
        "portfolio.gross_exposure_pct": float(portfolio.gross_exposure_pct),
        "portfolio.position_weight_pct": float(position_weight_pct),
        "portfolio.day_pnl_pct": float(day_pnl_pct),
        "instrument.domicile": domicile,
        "instrument.currency": currency,
        "instrument.yield_pct": yield_pct,
        "tax.superficial_loss_risk": superficial_loss_risk,
    }


def _values_equal(lhs: Any, rhs: Any) -> bool:
    """Strict equality preventing Python's bool==int (True==1) pitfall and normalizing string case."""
    if lhs is None or rhs is None:
        return lhs is None and rhs is None
    if isinstance(lhs, bool) or isinstance(rhs, bool):
        return isinstance(lhs, bool) and isinstance(rhs, bool) and (lhs is rhs)
    if _is_finite_number(lhs) and _is_finite_number(rhs):
        return float(lhs) == float(rhs)
    if isinstance(lhs, str) and isinstance(rhs, str):
        return lhs.strip().casefold() == rhs.strip().casefold()
    return False


def _eval_predicate(pred: PredicateNode, env: Mapping[str, Any]) -> bool:
    lhs = env.get(pred.field)
    rhs = pred.value
    op = pred.op

    if op == "eq":
        return _values_equal(lhs, rhs)
    if op == "ne":
        return not _values_equal(lhs, rhs)
    if op in ("gt", "gte", "lt", "lte"):
        if not (_is_finite_number(lhs) and _is_finite_number(rhs)):
            return False
        a, b = float(lhs), float(rhs)
        if op == "gt":
            return a > b
        if op == "gte":
            return a >= b
        if op == "lt":
            return a < b
        return a <= b
    if op == "in":
        if not isinstance(rhs, (list, tuple, set)):
            return False
        return any(_values_equal(lhs, item) for item in rhs)
    if op == "not_in":
        if not isinstance(rhs, (list, tuple, set)):
            return False
        return not any(_values_equal(lhs, item) for item in rhs)
    if op == "contains":
        if isinstance(lhs, (list, tuple, set)):
            return any(_values_equal(item, rhs) for item in lhs)
        if isinstance(lhs, str) and isinstance(rhs, str):
            return rhs.strip().casefold() in lhs.strip().casefold()
        return False
    return False


def _eval_node(node: RuleNode, env: Mapping[str, Any], depth: int = 1) -> bool:
    if depth > MAX_RULE_DEPTH:
        raise ValueError(f"Rule AST depth {depth} exceeds max_depth={MAX_RULE_DEPTH}")
    if isinstance(node, PredicateNode):
        return _eval_predicate(node, env)
    if node.all is not None:
        return all(_eval_node(child, env, depth + 1) for child in node.all)
    if node.any is not None:
        return any(_eval_node(child, env, depth + 1) for child in node.any)
    if node.not_ is not None:
        return not _eval_node(node.not_, env, depth + 1)
    raise ValueError("Invalid CompositeNode: missing 'all', 'any', and 'not'")


def evaluate_rule_ast(
    rules: Sequence[ClearFillsRule],
    proposal: TradeProposal,
    portfolio: PortfolioSnapshot,
    context: Optional[Mapping[str, Any]] = None,
) -> list[RuleMatch]:
    """Deterministically evaluate composable ClearFillsRule ASTs with zero eval/exec (<0.1ms)."""
    if not rules:
        return []
    env = _build_field_env(proposal, portfolio, context)
    hits: list[RuleMatch] = []
    for rule in rules:
        if _eval_node(rule.when, env, depth=1):
            hits.append(
                RuleMatch(
                    rule_id=rule.id,
                    action=rule.action,
                    reason_code=rule.reason_code,
                    description=rule.description,
                )
            )
    return hits


__all__ = [
    "ALLOWED_RULE_FIELDS",
    "ALLOWED_RULE_OPS",
    "ClearFillsRule",
    "CompositeNode",
    "MAX_RULE_DEPTH",
    "PredicateNode",
    "RuleField",
    "RuleMatch",
    "RuleNode",
    "RuleOp",
    "SCHEMA_ID",
    "evaluate_rule_ast",
]
