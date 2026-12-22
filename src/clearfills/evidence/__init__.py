"""Open evidence engines: trial ledger, Deflated Sharpe Ratio, forward-call log, predeclared evaluation, local validation.

Everything here runs offline with no account. See docs/EVIDENCE.md.
"""

from .dsr import DSRResult, compute_return_moments, deflated_sharpe_ratio, expected_max_sharpe
from .forward_log import ForwardCall, ForwardCallLog, ForwardScore, score_calls, verify_chain
from .predeclared import (
    ClaimCheckResult,
    PredeclaredEvaluation,
    PredeclaredSpec,
    SampleMetrics,
    Verdict,
    evaluate_predeclared,
    verify_numeric_claim,
)
from .trial_ledger import LedgerVerificationResult, TrialLedger, TrialRecord
from .validate import EvidenceReport, validate_evidence

__all__ = [
    "ClaimCheckResult",
    "DSRResult",
    "EvidenceReport",
    "ForwardCall",
    "ForwardCallLog",
    "ForwardScore",
    "LedgerVerificationResult",
    "PredeclaredEvaluation",
    "PredeclaredSpec",
    "SampleMetrics",
    "TrialLedger",
    "TrialRecord",
    "Verdict",
    "compute_return_moments",
    "deflated_sharpe_ratio",
    "evaluate_predeclared",
    "expected_max_sharpe",
    "score_calls",
    "validate_evidence",
    "verify_chain",
    "verify_numeric_claim",
]
