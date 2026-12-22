"""Hygiene, secret-redaction, and account-masking guardrails for user workspaces.

Open-core ClearFills never stores personal credentials or raw broker account IDs.
These helpers enforce masking and secret detection before user-scoped data is written.
"""

from __future__ import annotations

import re
from typing import Any

# Patterns that must never appear in persisted user-scoped research/config files.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_or_stripe_key", re.compile(r"\bsk-(?:live|test|proj|ant-api)[A-Za-z0-9_\-]{16,}\b")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9_\-]{16,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"Authorization:\s*Bearer\s+(?!\$)[A-Za-z0-9_\-\.]{20,}")),
)

# Raw unmasked broker account IDs (e.g. IBKR paper DU1234567 or live U1234567).
# Already-masked forms like DU***731 or ***360 are allowed.
_UNMASKED_IBKR_ACCOUNT = re.compile(r"\b(DU|U)(\d{5,9})\b")

# Known benign placeholder account IDs used in docs/templates.
_PLACEHOLDER_ACCOUNTS = frozenset({"DU1234567", "DU0000000", "U1234567", "U0000000"})


class HygieneError(ValueError):
    """Raised when content fails secret or account-masking hygiene checks."""

    def __init__(self, findings: list[str]) -> None:
        self.findings = list(findings)
        super().__init__("Workspace hygiene check failed: " + "; ".join(self.findings))


def mask_account_id(account_id: str) -> str:
    """Mask a broker account ID preserving prefix (for DU paper) and last 3 digits.

    Examples:
        DU1234731 -> DU***731
        U1234360  -> ***360
        DU***731  -> DU***731 (idempotent)
    """
    raw = str(account_id).strip()
    if not raw or "***" in raw:
        return raw
    m = _UNMASKED_IBKR_ACCOUNT.fullmatch(raw)
    if m:
        prefix, digits = m.group(1), m.group(2)
        tail = digits[-3:]
        return f"{prefix}***{tail}" if prefix == "DU" else f"***{tail}"
    if len(raw) <= 3:
        return "***"
    return f"***{raw[-3:]}"


def scan_for_secrets(text: str, *, allow_placeholders: bool = True) -> list[str]:
    """Return a list of hygiene findings (secret patterns or unmasked account IDs)."""
    findings: list[str] = []
    for name, pat in _SECRET_PATTERNS:
        if pat.search(text):
            findings.append(f"secret_pattern:{name}")
    for m in _UNMASKED_IBKR_ACCOUNT.finditer(text):
        token = m.group(0)
        if allow_placeholders and token in _PLACEHOLDER_ACCOUNTS:
            continue
        findings.append(f"unmasked_account:{mask_account_id(token)}")
    return findings


def sanitize_text(text: str, *, allow_placeholders: bool = True) -> str:
    """Redact detected secrets and mask unmasked broker account IDs in text."""
    out = text
    for name, pat in _SECRET_PATTERNS:
        out = pat.sub(f"[REDACTED:{name}]", out)

    def _mask_match(m: re.Match[str]) -> str:
        token = m.group(0)
        if allow_placeholders and token in _PLACEHOLDER_ACCOUNTS:
            return token
        return mask_account_id(token)

    out = _UNMASKED_IBKR_ACCOUNT.sub(_mask_match, out)
    return out


def sanitize_obj(obj: Any, *, allow_placeholders: bool = True) -> Any:
    """Recursively sanitize strings inside JSON-like Python structures."""
    if isinstance(obj, str):
        return sanitize_text(obj, allow_placeholders=allow_placeholders)
    if isinstance(obj, list):
        return [sanitize_obj(v, allow_placeholders=allow_placeholders) for v in obj]
    if isinstance(obj, dict):
        return {k: sanitize_obj(v, allow_placeholders=allow_placeholders) for k, v in obj.items()}
    return obj


def enforce_hygiene(
    text: str,
    *,
    strict: bool = True,
    redact: bool = False,
    allow_placeholders: bool = True,
) -> str:
    """Check text for secrets/unmasked account IDs.

    If redact=True, returns sanitized text without raising.
    Otherwise if strict=True and findings exist, raises HygieneError.
    """
    if redact:
        return sanitize_text(text, allow_placeholders=allow_placeholders)
    findings = scan_for_secrets(text, allow_placeholders=allow_placeholders)
    if strict and findings:
        raise HygieneError(findings)
    return text
