"""Forward-call log and `clearfills validate` evidence mode."""

from __future__ import annotations

import json
import random
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from clearfills.cli import main as cli_main
from clearfills.evidence import ForwardCallLog, TrialLedger, validate_evidence, verify_chain
from clearfills.evidence.forward_log import redact_secrets, session_open_utc
from clearfills.evidence.validate import read_returns

SESSION = date(2026, 11, 30)
BEFORE = datetime(2026, 11, 30, 13, 0, tzinfo=timezone.utc)  # 08:00 ET
AFTER = datetime(2026, 11, 30, 14, 30, tzinfo=timezone.utc)  # 09:30 ET


def test_session_open_is_0930_et() -> None:
    assert session_open_utc(SESSION) == AFTER
    assert session_open_utc(date(2026, 7, 1)) == datetime(2026, 7, 1, 13, 30, tzinfo=timezone.utc)


def test_forward_calls_chain_and_refuse_late_or_duplicate(tmp_path: Path) -> None:
    log = ForwardCallLog(tmp_path)
    c1 = log.record("agent-a", SESSION, {"spy": 0.6, "QQQ": {"p_up": 0.3}}, inputs={"headlines": ["x"]}, now=BEFORE)
    assert c1.seq == 1 and c1.predictions["SPY"].direction == "up" and c1.predictions["QQQ"].direction == "down"
    assert c1.inputs_sha256 and len(c1.record_hash) == 64
    with pytest.raises(ValueError, match="before 09:30 ET"):
        log.record("agent-a", date(2026, 12, 1), {"SPY": 0.5}, now=datetime(2026, 12, 1, 14, 30, tzinfo=timezone.utc))
    with pytest.raises(ValueError, match="already has"):
        log.record("agent-a", SESSION, {"SPY": 0.4}, now=BEFORE)
    c2 = log.record("agent-a", date(2026, 12, 1), {"SPY": 0.55}, now=AFTER)
    assert c2.prev_hash == c1.record_hash
    chk = log.verify("agent-a")
    assert chk.valid and chk.records == 2 and chk.head_hash == c2.record_hash
    with pytest.raises(ValueError):
        log.path("../escape")


def test_tampering_and_backdating_are_detected(tmp_path: Path) -> None:
    log = ForwardCallLog(tmp_path)
    log.record("a", SESSION, {"SPY": 0.6}, now=BEFORE)
    log.record("a", date(2026, 12, 1), {"SPY": 0.6}, now=BEFORE)
    p = log.path("a")
    lines = p.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["predictions"]["SPY"]["p_up"] = 0.9
    p.write_text(json.dumps(rec) + "\n" + lines[1] + "\n")
    chk = verify_chain(p)
    assert not chk.valid and "tampered" in (chk.error or "") and chk.bad_line == 1
    with pytest.raises(RuntimeError, match="broken chain"):
        log.record("a", date(2026, 12, 2), {"SPY": 0.5}, now=BEFORE)


def test_misses_are_recorded_and_scoring(tmp_path: Path) -> None:
    log = ForwardCallLog(tmp_path)
    log.record("a", SESSION, {"SPY": 0.7, "QQQ": 0.4}, now=BEFORE)
    log.record_miss("a", date(2026, 12, 1), "provider timeout; key sk-ant-abcdefghijklmnopqrstu")
    assert "[REDACTED]" in log.load_misses("a")[0].reason
    s = log.score("a", {"2026-11-30": {"SPY": True, "QQQ": True}})
    assert s.scored == 2 and s.hits == 1 and s.hit_rate == 0.5 and s.misses == 1
    assert s.brier == pytest.approx(((0.7 - 1) ** 2 + (0.4 - 1) ** 2) / 2)
    assert redact_secrets("cf_sk_abcdef123") == "[REDACTED]"


def _returns(tmp_path: Path, mean: float = 0.002, n: int = 252, header: bool = True) -> Path:
    rng = random.Random(3)
    rows = [f"{rng.gauss(mean, 0.01):.6f}" for _ in range(n)]
    p = tmp_path / "returns.csv"
    p.write_text(("date,return\n" + "\n".join(f"2026-01-01,{r}" for r in rows)) if header else "\n".join(rows))
    return p


def test_read_returns_formats(tmp_path: Path) -> None:
    assert len(read_returns(_returns(tmp_path))) == 252
    assert len(read_returns(_returns(tmp_path, header=False))) == 252
    bad = tmp_path / "bad.csv"
    bad.write_text("return\n0.1\nabc\n")
    with pytest.raises(ValueError, match="not a number"):
        read_returns(bad)


def test_more_trials_deflate_more(tmp_path: Path) -> None:
    r = _returns(tmp_path)
    one = validate_evidence(returns_path=r, trials=1)
    many = validate_evidence(returns_path=r, trials=200)
    assert one.dsr is not None and many.dsr is not None and many.dsr.dsr < one.dsr.dsr
    assert any(c.warning for c in validate_evidence(returns_path=r).checks)


def test_ledger_count_is_used_and_broken_ledger_fails(tmp_path: Path) -> None:
    led = tmp_path / "trials.jsonl"
    tl = TrialLedger(led)
    for i in range(7):
        tl.record_trial("example", f"variant {i}")
    rep = validate_evidence(returns_path=_returns(tmp_path), trial_ledger=led, trials=3)
    assert rep.ok and rep.n_trials == 7 and rep.dsr is not None and rep.dsr.n_trials == 7
    led.write_text(led.read_text().replace("variant 3", "variant X"))
    assert not validate_evidence(trial_ledger=led).ok


def test_cli_validate_evidence(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    r = _returns(tmp_path)
    assert cli_main(["validate", "--returns", str(r), "--trials", "5"]) == 0
    out = capsys.readouterr().out
    assert "Deflated Sharpe" in out and "Not financial advice" in out and "PASS" in out
    assert cli_main(["validate", "--returns", str(r), "--trials", "5", "--min-dsr", "0.9999999"]) == 1
    capsys.readouterr()
    log = ForwardCallLog(tmp_path / "fw")
    log.record("a", SESSION, {"SPY": 0.6}, now=BEFORE)
    outcomes = tmp_path / "o.json"
    outcomes.write_text(json.dumps({"2026-11-30": {"SPY": True}}))
    assert cli_main(["validate", "--forward-log", str(log.path("a")), "--outcomes", str(outcomes), "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["ok"] and rep["forward"][0]["hits"] == 1


def test_cli_validate_config_mode_unchanged(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli_main(["validate"]) == 2  # no config, no evidence flags -> original behavior
    assert "No config file found" in capsys.readouterr().err


# --- review fixes (0.9.3) ---------------------------------------------------------------------------------


def test_trial_ledger_accepts_int_moments_and_rejects_unknown_fields(tmp_path: Path) -> None:
    led = TrialLedger(tmp_path / "t.jsonl")
    led.record_trial("s", "h", observed_sr=1, sample_length=252, skewness=0, kurtosis=3)
    assert led.verify_integrity().valid
    led.record_trial("s2", "h2")  # appending still works after an int-valued record
    assert led.verify_integrity().total_trials == 2
    p = tmp_path / "t.jsonl"
    rec = json.loads(p.read_text().splitlines()[0])
    rec["note"] = "outside the hash"
    p.write_text(json.dumps(rec) + "\n" + p.read_text().splitlines()[1] + "\n")
    assert not led.verify_integrity().valid


def test_missing_evidence_files_fail_the_gate(tmp_path: Path) -> None:
    rep = validate_evidence(trial_ledger=tmp_path / "missing" / "t.jsonl", min_dsr=0.5)
    assert not rep.ok and "file not found" in rep.checks[0].detail
    assert not (tmp_path / "missing").exists()  # no directory created as a side effect
    rep = validate_evidence(forward_logs=[tmp_path / "nope.jsonl"])
    assert not rep.ok and "file not found" in rep.checks[0].detail


def test_forward_log_rejects_naive_times_and_two_calls_per_session(tmp_path: Path) -> None:
    log = ForwardCallLog(tmp_path)
    with pytest.raises(ValueError, match="timezone"):
        log.record("a", SESSION, {"SPY": 0.6}, now=datetime(2026, 11, 30, 8, 0))
    log.record("a", SESSION, {"SPY": 0.6}, now=BEFORE)
    p = log.path("a")
    first = json.loads(p.read_text().splitlines()[0])
    from clearfills.evidence.forward_log import ForwardCall

    dup = ForwardCall.model_validate({**first, "seq": 2, "prev_hash": first["record_hash"], "record_hash": ""})
    dup.record_hash = dup.compute_hash()
    p.write_text(p.read_text() + json.dumps(dup.model_dump(mode="json", by_alias=True), sort_keys=True) + "\n")
    chk = verify_chain(p)
    assert not chk.valid and "second call" in (chk.error or "")


def test_validate_reports_recorded_misses(tmp_path: Path) -> None:
    log = ForwardCallLog(tmp_path)
    log.record("a", SESSION, {"SPY": 0.6}, now=BEFORE)
    log.record_miss("a", date(2026, 12, 1), "provider down")
    outcomes = tmp_path / "o.json"
    outcomes.write_text(json.dumps({"2026-11-30": {"SPY": True}}))
    rep = validate_evidence(forward_logs=[log.path("a")], outcomes_path=outcomes)
    assert rep.forward[0].misses == 1


def test_cli_validate_zero_values_and_explicit_config(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    r = _returns(tmp_path)
    # --trials 0 is an evidence flag (and invalid), not "no flags" -> config mode.
    assert cli_main(["validate", "--trials", "0"]) == 1
    assert "--trials must be >= 1" in capsys.readouterr().out
    # An explicit --config is still checked alongside evidence.
    assert cli_main(["validate", "--returns", str(r), "--config", str(tmp_path / "nope.yaml")]) != 0
    capsys.readouterr()
    assert cli_main(["validate", "--json"]) == 2
