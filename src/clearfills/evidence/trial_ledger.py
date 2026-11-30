"""Trial ledger (`clearfills.trial-ledger/v1`): append-only, SHA-256 hash-chained JSONL of predeclared trials.

Every strategy variant you test is recorded *before* you look at its result. The cumulative trial count N
feeds the Deflated Sharpe Ratio, so selection bias from trying many variants is priced in.

Format (one JSON object per line): see docs/EVIDENCE.md. `entry_hash` is SHA-256 over the record without
`entry_hash`, serialized with `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`; the
first record's `prev_hash` is 64 zeros. Byte-compatible with ClearFills pro-kit `TrialLedger` files.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, BaseModel, Field

from clearfills_firewall._locks import file_lock

from .dsr import deflated_sharpe_ratio

SCHEMA_ID = "clearfills.trial-ledger/v1"
GENESIS_HASH: str = "0" * 64


def _canonical_hash(payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class TrialRecord(BaseModel):
    """Single immutable entry in the predeclared DSR TrialLedger."""

    # Unknown fields would sit outside the hash, so they are refused rather than silently carried.
    model_config = ConfigDict(extra="forbid")

    trial_number: int = Field(..., ge=1)
    trial_id: str
    strategy_name: str
    hypothesis: str
    predeclared_at: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    observed_sr: float | None = None
    sample_length: int | None = None
    skewness: float = 0.0
    kurtosis: float = 3.0
    dsr: float | None = None
    verdict: str | None = None
    prev_hash: str
    entry_hash: str

    def compute_hash(self) -> str:
        payload = self.model_dump(exclude={"entry_hash"})
        return _canonical_hash(payload)


class LedgerVerificationResult(BaseModel):
    """Integrity verification outcome for TrialLedger."""

    valid: bool
    total_trials: int
    head_hash: str
    error: str | None = None
    corrupted_line: int | None = None


class TrialLedger:
    """Append-only SHA-256 hash-chained JSONL ledger for predeclared strategy trials.

    Every predeclared test increments the cumulative trial counter N, ensuring that
    subsequent Deflated Sharpe Ratio calculations account for all prior research trials.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def cumulative_trials(self) -> int:
        return len(self.load_entries())

    def load_entries(self) -> list[TrialRecord]:
        if not self.path.exists():
            return []
        entries: list[TrialRecord] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                entries.append(TrialRecord.model_validate_json(stripped))
        return entries

    def record_trial(
        self,
        strategy_name: str,
        hypothesis: str,
        parameters: dict[str, Any] | None = None,
        observed_sr: float | None = None,
        sample_length: int | None = None,
        skewness: float = 0.0,
        kurtosis: float = 3.0,
        sr_variance: float | None = None,
        benchmark_sr: float = 0.0,
        verdict: str | None = None,
        trial_id: str | None = None,
        predeclared_at: str | None = None,
    ) -> TrialRecord:
        """Append a new predeclared trial, increment N, and compute DSR if metrics are provided."""
        with file_lock(self.path):
            return self._record_trial_locked(
                strategy_name, hypothesis, parameters, observed_sr, sample_length, skewness, kurtosis,
                sr_variance, benchmark_sr, verdict, trial_id, predeclared_at,
            )

    def _record_trial_locked(
        self,
        strategy_name: str,
        hypothesis: str,
        parameters: dict[str, Any] | None,
        observed_sr: float | None,
        sample_length: int | None,
        skewness: float,
        kurtosis: float,
        sr_variance: float | None,
        benchmark_sr: float,
        verdict: str | None,
        trial_id: str | None,
        predeclared_at: str | None,
    ) -> TrialRecord:
        verification = self.verify_integrity()
        if not verification.valid:
            raise RuntimeError(
                f"Refusing to append to corrupted TrialLedger at line {verification.corrupted_line}: "
                f"{verification.error}"
            )

        next_n = verification.total_trials + 1
        prev_hash = verification.head_hash

        dsr_value: float | None = None
        if observed_sr is not None and sample_length is not None:
            dsr_res = deflated_sharpe_ratio(
                observed_sr=observed_sr,
                n_trials=next_n,
                sample_length=sample_length,
                skewness=skewness,
                kurtosis=kurtosis,
                sr_variance=sr_variance,
                benchmark_sr=benchmark_sr,
            )
            dsr_value = dsr_res.dsr

        base_payload: dict[str, Any] = {
            "trial_number": next_n,
            "trial_id": trial_id or f"trial-{next_n:04d}-{uuid.uuid4().hex[:8]}",
            "strategy_name": strategy_name,
            "hypothesis": hypothesis,
            "predeclared_at": predeclared_at or datetime.now(timezone.utc).isoformat(),
            "parameters": parameters or {},
            "observed_sr": observed_sr,
            "sample_length": sample_length,
            "skewness": skewness,
            "kurtosis": kurtosis,
            "dsr": dsr_value,
            "verdict": verdict,
            "prev_hash": prev_hash,
        }
        # Hash the validated record (what verify_integrity re-hashes), not the raw arguments: an int such as
        # kurtosis=3 becomes 3.0 on validation, and hashing the raw value made the entry fail verification.
        record = TrialRecord(**base_payload, entry_hash=GENESIS_HASH)
        record = record.model_copy(update={"entry_hash": record.compute_hash()})

        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(record.model_dump_json() + "\n")
            fh.flush()

        return record

    def verify_integrity(self) -> LedgerVerificationResult:
        """Verify sequential numbering, hash linkage, and entry hashes across the entire ledger."""
        if not self.path.exists():
            return LedgerVerificationResult(
                valid=True,
                total_trials=0,
                head_hash=GENESIS_HASH,
            )

        expected_prev = GENESIS_HASH
        count = 0

        with self.path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    record = TrialRecord.model_validate_json(stripped)
                except Exception as exc:
                    return LedgerVerificationResult(
                        valid=False,
                        total_trials=count,
                        head_hash=expected_prev,
                        error=f"Invalid JSON or schema: {exc}",
                        corrupted_line=line_num,
                    )

                expected_n = count + 1
                if record.trial_number != expected_n:
                    return LedgerVerificationResult(
                        valid=False,
                        total_trials=count,
                        head_hash=expected_prev,
                        error=f"Expected trial_number {expected_n}, found {record.trial_number}",
                        corrupted_line=line_num,
                    )

                if record.prev_hash != expected_prev:
                    return LedgerVerificationResult(
                        valid=False,
                        total_trials=count,
                        head_hash=expected_prev,
                        error="prev_hash chain broken",
                        corrupted_line=line_num,
                    )

                recomputed = record.compute_hash()
                if record.entry_hash != recomputed:
                    return LedgerVerificationResult(
                        valid=False,
                        total_trials=count,
                        head_hash=expected_prev,
                        error="entry_hash mismatch (record tampered)",
                        corrupted_line=line_num,
                    )

                expected_prev = record.entry_hash
                count += 1

        return LedgerVerificationResult(
            valid=True,
            total_trials=count,
            head_hash=expected_prev,
        )


__all__ = ["GENESIS_HASH", "LedgerVerificationResult", "SCHEMA_ID", "TrialLedger", "TrialRecord"]
