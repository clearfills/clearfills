"""`clearfills validate --returns ...`: local, offline evidence checks for a strategy's track record."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from pydantic import BaseModel, Field

from .dsr import DSRResult, compute_return_moments, deflated_sharpe_ratio
from .forward_log import ForwardScore, score_calls, verify_chain
from .forward_log import ForwardCall, ForwardCallLog
from .trial_ledger import TrialLedger

_RETURN_COLUMNS = ("return", "returns", "ret", "daily_return", "pnl_pct")


class Check(BaseModel):
    name: str
    ok: bool
    detail: str = ""
    warning: bool = False


class EvidenceReport(BaseModel):
    ok: bool
    checks: list[Check] = Field(default_factory=list)
    dsr: Optional[DSRResult] = None
    n_trials: Optional[int] = None
    forward: list[ForwardScore] = Field(default_factory=list)


def read_returns(path: str | Path) -> list[float]:
    """Read per-period returns (fractions, e.g. 0.004) from a CSV with a return column, or one number per line."""
    text = Path(path).read_text(encoding="utf-8")
    rows = list(csv.reader(io.StringIO(text)))
    rows = [r for r in rows if r and any(c.strip() for c in r)]
    if not rows:
        raise ValueError(f"{path}: no returns found")
    header = [c.strip().lower() for c in rows[0]]
    col = next((header.index(c) for c in _RETURN_COLUMNS if c in header), None)
    body = rows[1:] if col is not None or not _is_number(rows[0][-1]) else rows
    idx = col if col is not None else -1
    out: list[float] = []
    for lineno, r in enumerate(body, start=2 if body is not rows else 1):
        cell = r[idx].strip()
        if not cell:
            continue
        if not _is_number(cell):
            raise ValueError(f"{path}: line {lineno}: not a number: {cell[:20]!r}")
        out.append(float(cell))
    return out


def _is_number(s: str) -> bool:
    try:
        float(s)
        return True
    except ValueError:
        return False


def validate_evidence(
    *,
    returns_path: Optional[str | Path] = None,
    trials: Optional[int] = None,
    trial_ledger: Optional[str | Path] = None,
    forward_logs: Sequence[str | Path] = (),
    outcomes_path: Optional[str | Path] = None,
    min_dsr: Optional[float] = None,
    sr_variance: Optional[float] = None,
) -> EvidenceReport:
    checks: list[Check] = []
    n_trials: Optional[int] = None

    if trial_ledger is not None and not Path(trial_ledger).is_file():
        # A typo'd path must fail the gate, not verify as an empty ledger (and N=1).
        checks.append(Check(name="trial_ledger", ok=False, detail=f"{trial_ledger}: file not found"))
    elif trial_ledger is not None:
        res = TrialLedger(trial_ledger).verify_integrity()
        checks.append(Check(
            name="trial_ledger",
            ok=res.valid,
            detail=f"{res.total_trials} trials, head {res.head_hash[:12]}" if res.valid
            else f"broken at line {res.corrupted_line}: {res.error}",
        ))
        if res.valid:
            n_trials = res.total_trials
    if trials is not None:
        if trials < 1:
            checks.append(Check(name="trials", ok=False, detail="--trials must be >= 1"))
        else:
            n_trials = max(trials, n_trials or 0)

    dsr: Optional[DSRResult] = None
    if returns_path is not None:
        try:
            rets = read_returns(returns_path)
            sr, skew, kurt, t = compute_return_moments(rets)
        except (OSError, ValueError) as exc:
            checks.append(Check(name="returns", ok=False, detail=str(exc)))
        else:
            if not n_trials:
                checks.append(Check(
                    name="n_trials", ok=True, warning=True,
                    detail="trial count unknown: assuming N=1 (no deflation for the variants you tried); "
                    "pass --trials or --trial-ledger",
                ))
            dsr = deflated_sharpe_ratio(
                observed_sr=sr, n_trials=n_trials or 1, sample_length=t, skewness=skew, kurtosis=kurt,
                sr_variance=sr_variance,
            )
            checks.append(Check(
                name="returns", ok=True,
                detail=f"T={t}, per-period SR={sr:.4f}, skew={skew:.3f}, kurtosis={kurt:.3f}",
            ))
            if min_dsr is not None:
                checks.append(Check(
                    name="min_dsr", ok=dsr.dsr >= min_dsr,
                    detail=f"DSR {dsr.dsr:.4f} {'>=' if dsr.dsr >= min_dsr else '<'} {min_dsr}",
                ))

    outcomes: Mapping[str, Mapping[str, bool]] = {}
    if outcomes_path is not None:
        try:
            outcomes = json.loads(Path(outcomes_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            checks.append(Check(name="outcomes", ok=False, detail=str(exc)))
    scores: list[ForwardScore] = []
    for fpath in forward_logs:
        if not Path(fpath).is_file():
            checks.append(Check(name=f"forward_log:{Path(fpath).name}", ok=False, detail=f"{fpath}: file not found"))
            continue
        chk = verify_chain(fpath)
        checks.append(Check(
            name=f"forward_log:{Path(fpath).name}",
            ok=chk.valid,
            detail=f"{chk.records} calls, head {chk.head_hash[:12]}" if chk.valid
            else f"{chk.error}" + (f" (line {chk.bad_line})" if chk.bad_line else "")
            + (f" late seq {chk.late_records}" if chk.late_records else ""),
        ))
        if chk.valid and outcomes:
            calls = [ForwardCall.model_validate_json(l) for l in Path(fpath).read_text(encoding="utf-8").splitlines() if l.strip()]
            source = calls[0].source_id if calls else Path(fpath).stem
            # Misses live next to the chains (ForwardCallLog layout: <root>/misses.jsonl).
            misses = len(ForwardCallLog(Path(fpath).parent).load_misses(source))
            scores.append(score_calls(calls, outcomes, misses=misses, source_id=source))

    if not checks:
        checks.append(Check(name="inputs", ok=False, detail="nothing to validate"))
    return EvidenceReport(ok=all(c.ok for c in checks), checks=checks, dsr=dsr, n_trials=n_trials, forward=scores)


def render_text(report: EvidenceReport) -> str:
    lines = []
    for c in report.checks:
        mark = "WARN" if c.warning else ("ok" if c.ok else "FAIL")
        lines.append(f"[{mark:>4}] {c.name}: {c.detail}")
    if report.dsr is not None:
        d = report.dsr
        lines.append(
            f"Deflated Sharpe: {d.dsr:.4f} (N={d.n_trials}, T={d.sample_length}, SR={d.observed_sr:.4f}, "
            f"SR*={d.expected_max_sr:.4f}, z={d.z_score:.3f})"
        )
    for s in report.forward:
        hr = "n/a" if s.hit_rate is None else f"{s.hit_rate:.3f}"
        br = "n/a" if s.brier is None else f"{s.brier:.4f}"
        lines.append(f"Forward {s.source_id}: {s.calls} calls, {s.scored} scored, hit rate {hr}, Brier {br}, misses {s.misses}")
    lines.append("Result: " + ("PASS" if report.ok else "FAIL"))
    lines.append("Not financial advice: these statistics describe past data and do not predict future returns.")
    return "\n".join(lines)


__all__ = ["Check", "EvidenceReport", "read_returns", "render_text", "validate_evidence"]
