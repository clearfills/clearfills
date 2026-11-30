"""Open evidence engines: trial ledger, Deflated Sharpe Ratio, forward-call log, local validation.

Everything here runs offline with no account. See docs/EVIDENCE.md.
"""

from .dsr import DSRResult, compute_return_moments, deflated_sharpe_ratio, expected_max_sharpe
from .forward_log import ForwardCall, ForwardCallLog, ForwardScore, score_calls, verify_chain
from .trial_ledger import LedgerVerificationResult, TrialLedger, TrialRecord
from .validate import EvidenceReport, validate_evidence

__all__ = [
    "DSRResult",
    "EvidenceReport",
    "ForwardCall",
    "ForwardCallLog",
    "ForwardScore",
    "LedgerVerificationResult",
    "TrialLedger",
    "TrialRecord",
    "compute_return_moments",
    "deflated_sharpe_ratio",
    "expected_max_sharpe",
    "score_calls",
    "validate_evidence",
    "verify_chain",
]
