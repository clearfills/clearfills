"""First-class per-user content store for ClearFills (UserWorkspace, UserContentStore).

Each user data tree is isolated under <root>/users/<user_id>/:
  - config/                 -- desk rules, ladder config, radar weights
  - receipts/               -- research receipts, predeclared specs, daily strategy scans, claims
  - evidence/               -- append-only trial_ledger.jsonl and forward_calls.jsonl
  - trial_ledger.json       -- structured JSON trial ledger (optional compatibility format)
  - forward_calls.md        -- human-readable forward-tracked calls scorecard
  - radar/                  -- radar_latest.json, radar_latest.md, weights.json, daily/
  - sleeves/<sleeve_id>/    -- paper sleeve ledger.json, portfolio_latest.json, scorecard.md

All writes pass through hygiene checks (secret detection + account-ID masking) and atomic temp-file
replacement, with strict path-traversal rejection on user IDs, sleeve IDs, and artifact names.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from clearfills.evidence.forward_log import ForwardCallLog
from clearfills.evidence.trial_ledger import TrialLedger

from .hygiene import enforce_hygiene, sanitize_obj, scan_for_secrets

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_REL_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_user_id(user_id: str) -> str:
    """Validate and return a safe user_id slug (rejects path traversal and unsafe characters)."""
    uid = str(user_id).strip()
    if not uid or ".." in uid or "/" in uid or "\\" in uid or not _SAFE_ID_RE.fullmatch(uid):
        raise ValueError(f"Invalid user_id {user_id!r}: must match {_SAFE_ID_RE.pattern}")
    return uid


def _validate_rel_path(name: str, *, allow_subdirs: bool = False) -> Path:
    raw = str(name).strip()
    if not raw or raw.startswith("/") or raw.startswith("\\"):
        raise ValueError(f"Invalid artifact path {name!r}")
    parts = Path(raw).parts
    if not parts or (not allow_subdirs and len(parts) != 1):
        raise ValueError(f"Invalid artifact name {name!r}")
    for part in parts:
        if part in (".", "..") or not _SAFE_REL_PART_RE.fullmatch(part):
            raise ValueError(f"Unsafe path segment {part!r} in {name!r}")
    return Path(*parts)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class UserWorkspace:
    """Isolated per-user ClearFills workspace for configs, research, radar, and paper sleeves."""

    def __init__(
        self,
        user_id: str,
        root: Path,
        *,
        strict_hygiene: bool = True,
        auto_redact: bool = False,
    ) -> None:
        self.user_id = validate_user_id(user_id)
        self.root = Path(root).resolve()
        self.strict_hygiene = strict_hygiene
        self.auto_redact = auto_redact

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def receipts_dir(self) -> Path:
        return self.root / "receipts"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def radar_dir(self) -> Path:
        return self.root / "radar"

    @property
    def radar_daily_dir(self) -> Path:
        return self.radar_dir / "daily"

    @property
    def sleeves_dir(self) -> Path:
        return self.root / "sleeves"

    @property
    def trial_ledger_json_path(self) -> Path:
        return self.root / "trial_ledger.json"

    @property
    def forward_calls_md_path(self) -> Path:
        return self.root / "forward_calls.md"

    def ensure_layout(self) -> "UserWorkspace":
        """Create the standard directory skeleton for this user."""
        for d in (
            self.config_dir,
            self.receipts_dir,
            self.evidence_dir,
            self.radar_dir,
            self.radar_daily_dir,
            self.sleeves_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        return self

    def _prepare_text(self, text: str, *, redact: bool | None = None) -> str:
        use_redact = self.auto_redact if redact is None else redact
        return enforce_hygiene(text, strict=self.strict_hygiene, redact=use_redact)

    # ---- Config & Limits ----

    def list_configs(self) -> list[str]:
        if not self.config_dir.exists():
            return []
        return sorted(p.name for p in self.config_dir.iterdir() if p.is_file())

    def get_config_text(self, name: str) -> str | None:
        rel = _validate_rel_path(name)
        p = self.config_dir / rel
        return p.read_text(encoding="utf-8") if p.exists() else None

    def get_config(self, name: str) -> Any:
        text = self.get_config_text(name)
        if text is None:
            return None
        if name.endswith(".json"):
            return json.loads(text)
        if name.endswith((".yaml", ".yml")):
            return yaml.safe_load(text)
        return text

    def put_config(self, name: str, content: Any, *, redact: bool | None = None) -> Path:
        rel = _validate_rel_path(name)
        if isinstance(content, str):
            raw = content
        elif name.endswith(".json"):
            raw = json.dumps(content, indent=2, sort_keys=False) + "\n"
        elif name.endswith((".yaml", ".yml")):
            raw = yaml.safe_dump(content, sort_keys=False)
        else:
            raw = str(content)
        clean = self._prepare_text(raw, redact=redact)
        dst = self.config_dir / rel
        _atomic_write_text(dst, clean)
        return dst

    # ---- Research Receipts & Predeclared Specs ----

    def list_receipts(self) -> list[str]:
        if not self.receipts_dir.exists():
            return []
        out: list[str] = []
        for p in sorted(self.receipts_dir.rglob("*")):
            if p.is_file():
                out.append(str(p.relative_to(self.receipts_dir)))
        return out

    def get_receipt(self, name: str) -> str | None:
        rel = _validate_rel_path(name, allow_subdirs=True)
        p = self.receipts_dir / rel
        return p.read_text(encoding="utf-8") if p.exists() else None

    def put_receipt(self, name: str, content: str | dict[str, Any], *, redact: bool | None = None) -> Path:
        rel = _validate_rel_path(name, allow_subdirs=True)
        raw = json.dumps(content, indent=2) + "\n" if isinstance(content, dict) else str(content)
        clean = self._prepare_text(raw, redact=redact)
        dst = self.receipts_dir / rel
        _atomic_write_text(dst, clean)
        return dst

    # ---- Evidence: Trial Ledger & Forward Calls ----

    def evidence_trial_ledger(self) -> TrialLedger:
        """Return the append-only hash-chained JSONL TrialLedger for this user."""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        return TrialLedger(self.evidence_dir / "trial_ledger.jsonl")

    def forward_call_log(self) -> ForwardCallLog:
        """Return the append-only hash-chained JSONL ForwardCallLog for this user."""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        return ForwardCallLog(self.evidence_dir / "forward_calls.jsonl")

    def get_trial_ledger(self) -> dict[str, Any] | None:
        if not self.trial_ledger_json_path.exists():
            return None
        return json.loads(self.trial_ledger_json_path.read_text(encoding="utf-8"))

    def put_trial_ledger(self, data: dict[str, Any], *, redact: bool | None = None) -> Path:
        use_redact = self.auto_redact if redact is None else redact
        payload = sanitize_obj(data) if use_redact else data
        raw = json.dumps(payload, indent=2) + "\n"
        clean = self._prepare_text(raw, redact=use_redact)
        _atomic_write_text(self.trial_ledger_json_path, clean)
        return self.trial_ledger_json_path

    def get_forward_calls_md(self) -> str | None:
        if not self.forward_calls_md_path.exists():
            return None
        return self.forward_calls_md_path.read_text(encoding="utf-8")

    def put_forward_calls_md(self, content: str, *, redact: bool | None = None) -> Path:
        clean = self._prepare_text(content, redact=redact)
        _atomic_write_text(self.forward_calls_md_path, clean)
        return self.forward_calls_md_path

    # ---- Opportunity Radar ----

    @property
    def radar_weights_path(self) -> Path:
        return self.radar_dir / "weights.json"

    @property
    def radar_latest_json_path(self) -> Path:
        return self.radar_dir / "radar_latest.json"

    @property
    def radar_latest_md_path(self) -> Path:
        return self.radar_dir / "radar_latest.md"

    def get_radar_weights(self) -> dict[str, Any] | None:
        if self.radar_weights_path.exists():
            return json.loads(self.radar_weights_path.read_text(encoding="utf-8"))
        cfg = self.get_config("radar_weights.json")
        return cfg if isinstance(cfg, dict) else None

    def put_radar_weights(self, weights_payload: dict[str, Any], *, redact: bool | None = None) -> Path:
        raw = json.dumps(weights_payload, indent=2) + "\n"
        clean = self._prepare_text(raw, redact=redact)
        _atomic_write_text(self.radar_weights_path, clean)
        return self.radar_weights_path

    def get_radar_latest(self) -> dict[str, Any] | None:
        if not self.radar_latest_json_path.exists():
            return None
        return json.loads(self.radar_latest_json_path.read_text(encoding="utf-8"))

    def put_radar_latest(
        self,
        report_payload: dict[str, Any],
        markdown: str | None = None,
        *,
        stamp: str | None = None,
        redact: bool | None = None,
    ) -> tuple[Path, Path | None]:
        raw_json = json.dumps(report_payload, indent=2) + "\n"
        clean_json = self._prepare_text(raw_json, redact=redact)
        _atomic_write_text(self.radar_latest_json_path, clean_json)

        md_dst: Path | None = None
        clean_md: str | None = None
        if markdown is not None:
            clean_md = self._prepare_text(markdown, redact=redact)
            _atomic_write_text(self.radar_latest_md_path, clean_md)
            md_dst = self.radar_latest_md_path

        if stamp:
            safe_stamp = _validate_rel_path(stamp).name
            _atomic_write_text(self.radar_daily_dir / f"{safe_stamp}.json", clean_json)
            if clean_md is not None:
                _atomic_write_text(self.radar_daily_dir / f"{safe_stamp}.md", clean_md)

        return self.radar_latest_json_path, md_dst

    # ---- Paper Sleeves ----

    def sleeve_dir(self, sleeve_id: str) -> Path:
        sid = validate_user_id(sleeve_id)
        return self.sleeves_dir / sid

    def list_sleeves(self) -> list[str]:
        if not self.sleeves_dir.exists():
            return []
        return sorted(p.name for p in self.sleeves_dir.iterdir() if p.is_dir())

    def get_sleeve_ledger(self, sleeve_id: str) -> dict[str, Any] | None:
        p = self.sleeve_dir(sleeve_id) / "ledger.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def put_sleeve_ledger(
        self,
        sleeve_id: str,
        ledger: dict[str, Any],
        *,
        redact: bool | None = None,
    ) -> Path:
        raw = json.dumps(ledger, indent=2) + "\n"
        clean = self._prepare_text(raw, redact=redact)
        dst = self.sleeve_dir(sleeve_id) / "ledger.json"
        _atomic_write_text(dst, clean)
        return dst

    def get_sleeve_artifact(self, sleeve_id: str, name: str) -> str | None:
        rel = _validate_rel_path(name)
        p = self.sleeve_dir(sleeve_id) / rel
        return p.read_text(encoding="utf-8") if p.exists() else None

    def put_sleeve_artifact(
        self,
        sleeve_id: str,
        name: str,
        content: str | dict[str, Any],
        *,
        redact: bool | None = None,
    ) -> Path:
        rel = _validate_rel_path(name)
        raw = json.dumps(content, indent=2) + "\n" if isinstance(content, dict) else str(content)
        clean = self._prepare_text(raw, redact=redact)
        dst = self.sleeve_dir(sleeve_id) / rel
        _atomic_write_text(dst, clean)
        return dst

    # ---- Audit & Summary ----

    def check_hygiene(self) -> dict[str, list[str]]:
        """Scan all text/JSON/YAML/Markdown files in this workspace for hygiene issues."""
        issues: dict[str, list[str]] = {}
        if not self.root.exists():
            return issues
        for p in sorted(self.root.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() not in {".json", ".jsonl", ".md", ".yaml", ".yml", ".txt", ".csv"}:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            findings = scan_for_secrets(text)
            if findings:
                issues[str(p.relative_to(self.root))] = findings
        return issues

    def summary(self) -> dict[str, Any]:
        """Return a compact, safe metadata summary of this user workspace."""
        tl_json = self.get_trial_ledger()
        tl_n = None
        if isinstance(tl_json, dict):
            trials = tl_json.get("trials")
            adj = sum(int(a.get("count", 0)) for a in tl_json.get("adjustments", []) if isinstance(a, dict))
            if isinstance(trials, list):
                tl_n = len(trials) + adj
        radar = self.get_radar_latest()
        return {
            "user_id": self.user_id,
            "root": str(self.root),
            "configs": self.list_configs(),
            "receipt_count": len(self.list_receipts()),
            "has_forward_calls_md": self.forward_calls_md_path.exists(),
            "trial_ledger_json_n": tl_n,
            "evidence_trial_ledger_n": self.evidence_trial_ledger().effective_n()
            if (self.evidence_dir / "trial_ledger.jsonl").exists()
            else 0,
            "radar_as_of": radar.get("as_of") if isinstance(radar, dict) else None,
            "radar_candidates": len(radar.get("candidates", [])) if isinstance(radar, dict) else 0,
            "sleeves": self.list_sleeves(),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }


class UserContentStore:
    """Multi-user directory manager providing strictly isolated UserWorkspace instances."""

    def __init__(
        self,
        base_dir: Path | str,
        *,
        strict_hygiene: bool = True,
        auto_redact: bool = False,
    ) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.users_dir = self.base_dir / "users"
        self.strict_hygiene = strict_hygiene
        self.auto_redact = auto_redact

    def for_user(self, user_id: str, *, ensure: bool = False) -> UserWorkspace:
        uid = validate_user_id(user_id)
        ws = UserWorkspace(
            uid,
            self.users_dir / uid,
            strict_hygiene=self.strict_hygiene,
            auto_redact=self.auto_redact,
        )
        if ensure:
            ws.ensure_layout()
        return ws

    def list_users(self) -> list[str]:
        if not self.users_dir.exists():
            return []
        return sorted(p.name for p in self.users_dir.iterdir() if p.is_dir() and _SAFE_ID_RE.fullmatch(p.name))
