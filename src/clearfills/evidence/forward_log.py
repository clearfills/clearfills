"""Forward-call log (`clearfills.forward-call/v1`): prospective predictions, hash-chained, scored later.

A forward call is a prediction recorded *before* the session it is about opens, so it can't be fit to the
outcome. Each source (a model, an agent, a strategy) gets an append-only JSONL chain. Missed sessions are
recorded explicitly instead of silently dropped, so a track record can't be cherry-picked.

Record hash: SHA-256 of the RFC 8785 (JCS) canonical JSON of the record without `record_hash`.
Generic port of the per-member log in ClearFills pro-kit's forecast council (no council/consensus logic).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, time, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Optional, Sequence
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, model_validator

from clearfills_firewall._locks import file_lock
from clearfills_firewall.canonical import canonical_json_bytes

SCHEMA_ID = "clearfills.forward-call/v1"
MISS_SCHEMA_ID = "clearfills.forward-miss/v1"
GENESIS_HASH = "0" * 64
ET = ZoneInfo("America/New_York")
SESSION_OPEN_ET = time(9, 30)

_SECRET_PATTERNS = [
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bxai-[A-Za-z0-9]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\bcf_(?:sk|agk|oat|sess)_[A-Za-z0-9]{6,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
]
_SOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def redact_secrets(text: str) -> str:
    out = str(text)
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def _sha256(data: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(data)).hexdigest()


def session_open_utc(session: date) -> datetime:
    return datetime.combine(session, SESSION_OPEN_ET, tzinfo=ET).astimezone(timezone.utc)


class Prediction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    p_up: float = Field(..., ge=0.0, le=1.0, description="Probability the symbol closes above its prior close.")
    direction: Literal["up", "down"] = "up"

    @model_validator(mode="after")
    def _direction_matches(self) -> "Prediction":
        expected = "up" if self.p_up >= 0.5 else "down"
        if self.direction != expected:
            object.__setattr__(self, "direction", expected)
        return self


class ForwardCall(BaseModel):
    schema_id: Literal["clearfills.forward-call/v1"] = Field(default=SCHEMA_ID, alias="schema")
    seq: int = Field(..., ge=1)
    source_id: str
    target_session: date
    created_at_utc: datetime
    inputs_sha256: str = ""
    predictions: dict[str, Prediction]
    rationale: str = ""
    prev_hash: str = GENESIS_HASH
    record_hash: str = ""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _aware_timestamp(self) -> "ForwardCall":
        # A naive time would be read in the host's local zone, which moves the 09:30 ET cutoff.
        if self.created_at_utc.tzinfo is None:
            raise ValueError("created_at_utc must include a timezone")
        return self

    def payload(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True, exclude={"record_hash"})

    def compute_hash(self) -> str:
        return _sha256(self.payload())


class ForwardMiss(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    schema_id: Literal["clearfills.forward-miss/v1"] = Field(default=MISS_SCHEMA_ID, alias="schema")
    source_id: str
    target_session: date
    recorded_at_utc: datetime
    reason: str


class ChainCheck(BaseModel):
    valid: bool
    records: int
    head_hash: str
    late_records: list[int] = Field(default_factory=list)
    error: Optional[str] = None
    bad_line: Optional[int] = None


class ForwardScore(BaseModel):
    source_id: str
    calls: int
    scored: int
    hits: int
    hit_rate: Optional[float]
    brier: Optional[float]
    misses: int
    sessions: list[str]


class ForwardCallLog:
    """Append-only forward-call chains under ``root/<source_id>.jsonl`` plus ``root/misses.jsonl``."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def path(self, source_id: str) -> Path:
        if not _SOURCE_ID.match(source_id):
            raise ValueError(f"invalid source_id {source_id!r}")
        return self.root / f"{source_id}.jsonl"

    @property
    def misses_path(self) -> Path:
        return self.root / "misses.jsonl"

    def load(self, source_id: str) -> list[ForwardCall]:
        p = self.path(source_id)
        if not p.exists():
            return []
        return [ForwardCall.model_validate_json(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    def load_misses(self, source_id: Optional[str] = None) -> list[ForwardMiss]:
        if not self.misses_path.exists():
            return []
        out = [ForwardMiss.model_validate_json(l) for l in self.misses_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        return [m for m in out if source_id is None or m.source_id == source_id]

    def record(
        self,
        source_id: str,
        target_session: date,
        predictions: Mapping[str, float | Mapping[str, Any]],
        *,
        rationale: str = "",
        inputs: Any = None,
        now: Optional[datetime] = None,
    ) -> ForwardCall:
        """Append one call. Refuses calls at/after the session open and a second call for the same session."""
        if now is not None and now.tzinfo is None:
            raise ValueError("now must include a timezone (a naive time would be read in the host's local zone)")
        created = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if created >= session_open_utc(target_session):
            raise ValueError(
                f"forward call for {target_session} must be recorded before 09:30 ET on that session"
            )
        if not predictions:
            raise ValueError("predictions must not be empty")
        preds = {
            str(sym).upper(): Prediction(p_up=float(v)) if isinstance(v, (int, float)) else Prediction.model_validate(v)
            for sym, v in predictions.items()
        }
        p = self.path(source_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(p):
            check = self.verify(source_id)
            if not check.valid:
                raise RuntimeError(f"refusing to append to a broken chain ({check.error}, line {check.bad_line})")
            existing = self.load(source_id)
            if any(c.target_session == target_session for c in existing):
                raise ValueError(f"{source_id} already has a forward call for {target_session}")
            call = ForwardCall(
                seq=check.records + 1,
                source_id=source_id,
                target_session=target_session,
                created_at_utc=created,
                inputs_sha256=_sha256(inputs) if inputs is not None else "",
                predictions=preds,
                rationale=redact_secrets(rationale),
                prev_hash=check.head_hash,
            )
            call.record_hash = call.compute_hash()
            with p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(call.model_dump(mode="json", by_alias=True), sort_keys=True) + "\n")
        return call

    def record_miss(self, source_id: str, target_session: date, reason: str, *, now: Optional[datetime] = None) -> ForwardMiss:
        self.path(source_id)  # validates id
        miss = ForwardMiss(
            source_id=source_id,
            target_session=target_session,
            recorded_at_utc=(now or datetime.now(timezone.utc)).astimezone(timezone.utc),
            reason=redact_secrets(reason)[:500],
        )
        self.root.mkdir(parents=True, exist_ok=True)
        with file_lock(self.misses_path):
            with self.misses_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(miss.model_dump(mode="json", by_alias=True), sort_keys=True) + "\n")
        return miss

    def verify(self, source_id: str) -> ChainCheck:
        return verify_chain(self.path(source_id))

    def score(self, source_id: str, outcomes: Mapping[str, Mapping[str, bool]]) -> ForwardScore:
        return score_calls(self.load(source_id), outcomes, misses=len(self.load_misses(source_id)), source_id=source_id)


def verify_chain(path: str | Path) -> ChainCheck:
    """Check seq numbering, prev_hash links, record hashes, one call per session, and that every call predates
    its session open.

    Limits (inherent to a file the forecaster keeps): dropping records from the end leaves a valid shorter
    chain, and `created_at_utc` is the writer's own clock. Anchor the head hash and record count somewhere the
    writer can't edit (for example a notary or a public post) to make those checkable.
    """
    p = Path(path)
    head, n, late = GENESIS_HASH, 0, []
    seen_sessions: set[date] = set()
    if not p.exists():
        return ChainCheck(valid=True, records=0, head_hash=head)
    for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            call = ForwardCall.model_validate_json(line)
        except Exception as exc:
            return ChainCheck(valid=False, records=n, head_hash=head, error=f"invalid record: {exc}", bad_line=lineno)
        if call.seq != n + 1:
            return ChainCheck(valid=False, records=n, head_hash=head, error=f"expected seq {n + 1}, found {call.seq}", bad_line=lineno)
        if call.prev_hash != head:
            return ChainCheck(valid=False, records=n, head_hash=head, error="prev_hash chain broken", bad_line=lineno)
        if call.record_hash != call.compute_hash():
            return ChainCheck(valid=False, records=n, head_hash=head, error="record_hash mismatch (tampered)", bad_line=lineno)
        if call.target_session in seen_sessions:
            return ChainCheck(valid=False, records=n, head_hash=head,
                              error=f"second call for session {call.target_session}", bad_line=lineno)
        seen_sessions.add(call.target_session)
        if call.created_at_utc.astimezone(timezone.utc) >= session_open_utc(call.target_session):
            late.append(call.seq)
        head, n = call.record_hash, n + 1
    if late:
        return ChainCheck(valid=False, records=n, head_hash=head, late_records=late, error="calls recorded at/after session open")
    return ChainCheck(valid=True, records=n, head_hash=head)


def score_calls(
    calls: Sequence[ForwardCall],
    outcomes: Mapping[str, Mapping[str, bool]],
    *,
    misses: int = 0,
    source_id: str = "",
) -> ForwardScore:
    """Score calls against realized outcomes ``{"YYYY-MM-DD": {"SYM": closed_up_bool}}`` (hit rate, Brier)."""
    hits = scored = 0
    brier_sum = 0.0
    sessions: list[str] = []
    for c in calls:
        day = outcomes.get(c.target_session.isoformat())
        if not day:
            continue
        sessions.append(c.target_session.isoformat())
        for sym, pred in c.predictions.items():
            if sym not in day:
                continue
            up = bool(day[sym])
            scored += 1
            hits += int((pred.p_up >= 0.5) == up)
            brier_sum += (pred.p_up - (1.0 if up else 0.0)) ** 2
    return ForwardScore(
        source_id=source_id or (calls[0].source_id if calls else ""),
        calls=len(calls),
        scored=scored,
        hits=hits,
        hit_rate=(hits / scored) if scored else None,
        brier=(brier_sum / scored) if scored else None,
        misses=misses,
        sessions=sessions,
    )


__all__ = [
    "ChainCheck",
    "ForwardCall",
    "ForwardCallLog",
    "ForwardMiss",
    "ForwardScore",
    "Prediction",
    "SCHEMA_ID",
    "redact_secrets",
    "score_calls",
    "session_open_utc",
    "verify_chain",
]
