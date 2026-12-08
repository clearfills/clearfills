"""ClearFills Universal Pre-Trade Risk Firewall & MCP Server (clearfills.com)."""

from .adapters import from_ai_hedge_fund_signal, from_tradingagents_decision
from .attestation import AttestationAuthority, AttestationVerifier, canonical_order_hash
from .benchmark import (
    SUITE_TITLE,
    BenchmarkReport,
    BenchmarkScenarioResult,
    run_policy_regression_suite,
    run_safety_benchmark,
)
from .canonical import canonical_json, canonical_json_bytes, canonical_sha256
from .custom_guards import (
    CustomGuardFn,
    DeclarativeGuardRule,
    GuardViolation,
    evaluate_declarative_rule,
)
from .envelopes import (
    EnvelopeEvaluator,
    EnvelopeVerdict,
    RiskProfilePreset,
    StrategyEnvelope,
    compute_envelope_signature_hash,
    list_risk_profiles,
    policy_from_profile,
)
from .heartbeat import (
    HeartbeatUnavailable,
    MonitorHeartbeat,
    heartbeat_block_reason,
    read_heartbeat_file,
    write_heartbeat_file,
)
from .killswitch import KillSwitch, KillSwitchState
from .ledger import AuditLedger, GENESIS_HASH
from .market_calendar import ExchangeCalendar, MarketCalendarUnknownError, get_calendar
from .mcp_server import handle_jsonrpc_request, run_stdio_server
from .models import (
    AuditEntry,
    DecisionStatus,
    ExecutionReceipt,
    LossSaleRecord,
    OrderType,
    PortfolioSnapshot,
    Position,
    RiskDecision,
    Side,
    SignedAttestation,
    TradeProposal,
    VenueType,
)
from .policy import (
    RiskFirewall,
    RiskPolicy,
    SleevePolicy,
    default_allocation_sleeves,
    evaluate_proposal,
)
from .policy_bounds import (
    RISK_POLICY_DIRECTIONS,
    Direction,
    bound_violations,
    loosened_fields,
)
from .policy_compiler import (
    CompiledPolicyResult,
    ExtractedRule,
    SelfTestCheck,
    compile_natural_language_policy,
)
from .providers import (
    PortfolioProvider,
    SimulatedPaperPortfolioProvider,
    StaticTrustedPortfolioProvider,
)
from .rule_ast import (
    ALLOWED_RULE_FIELDS,
    ALLOWED_RULE_OPS,
    MAX_RULE_DEPTH,
    ClearFillsRule,
    CompositeNode,
    PredicateNode,
    RuleMatch,
    RuleNode,
    evaluate_rule_ast,
)
from .server import FirewallService, create_app

__all__ = [
    "ALLOWED_RULE_FIELDS",
    "ALLOWED_RULE_OPS",
    "AttestationAuthority",
    "AttestationVerifier",
    "AuditEntry",
    "AuditLedger",
    "BenchmarkReport",
    "BenchmarkScenarioResult",
    "ClearFillsRule",
    "CompiledPolicyResult",
    "CompositeNode",
    "CustomGuardFn",
    "DecisionStatus",
    "Direction",
    "DeclarativeGuardRule",
    "EnvelopeEvaluator",
    "EnvelopeVerdict",
    "ExchangeCalendar",
    "ExecutionReceipt",
    "ExtractedRule",
    "FirewallService",
    "GENESIS_HASH",
    "GuardViolation",
    "HeartbeatUnavailable",
    "KillSwitch",
    "KillSwitchState",
    "LossSaleRecord",
    "MAX_RULE_DEPTH",
    "MarketCalendarUnknownError",
    "MonitorHeartbeat",
    "OrderType",
    "PortfolioProvider",
    "PredicateNode",
    "RISK_POLICY_DIRECTIONS",
    "PortfolioSnapshot",
    "Position",
    "RiskDecision",
    "RiskFirewall",
    "RiskPolicy",
    "RiskProfilePreset",
    "RuleMatch",
    "RuleNode",
    "SUITE_TITLE",
    "SelfTestCheck",
    "Side",
    "SignedAttestation",
    "SimulatedPaperPortfolioProvider",
    "SleevePolicy",
    "StaticTrustedPortfolioProvider",
    "StrategyEnvelope",
    "TradeProposal",
    "VenueType",
    "bound_violations",
    "canonical_json",
    "canonical_json_bytes",
    "canonical_order_hash",
    "canonical_sha256",
    "compile_natural_language_policy",
    "compute_envelope_signature_hash",
    "create_app",
    "default_allocation_sleeves",
    "evaluate_declarative_rule",
    "evaluate_proposal",
    "evaluate_rule_ast",
    "from_ai_hedge_fund_signal",
    "from_tradingagents_decision",
    "get_calendar",
    "handle_jsonrpc_request",
    "heartbeat_block_reason",
    "list_risk_profiles",
    "loosened_fields",
    "policy_from_profile",
    "read_heartbeat_file",
    "run_policy_regression_suite",
    "run_safety_benchmark",
    "run_stdio_server",
    "write_heartbeat_file",
]
