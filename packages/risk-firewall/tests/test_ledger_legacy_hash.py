"""Ledgers written before the RFC 8785 JCS switch (2026-11-25) must still verify."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from clearfills_firewall.ledger import (
    GENESIS_HASH,
    AuditLedger,
    _compute_entry_hash,
    _compute_legacy_entry_hash,
)

PAYLOAD = {"symbol": "NVDA", "side": "BUY", "quantity": 25.0, "limit_price": 135.0, "approved": True}


def _write_legacy(path: Path, count: int, *, start_prev: str = GENESIS_HASH) -> str:
    """Write `count` unsigned entries hashed with the pre-JCS scheme. Returns the tip hash."""
    prev = start_prev
    with path.open("a", encoding="utf-8") as fh:
        for seq in range(1, count + 1):
            ts = datetime(2026, 11, 23, 15, 5, seq, tzinfo=timezone.utc)
            fields = dict(seq=seq, timestamp=ts, event_type="PROPOSAL_APPROVED", actor="console-probe",
                          payload=PAYLOAD, prev_hash=prev)
            entry_hash = _compute_legacy_entry_hash(**fields)
            fh.write(json.dumps({**fields, "timestamp": ts.isoformat(), "entry_hash": entry_hash,
                                 "entry_signature": None, "signer_key_id": None}) + "\n")
            prev = entry_hash
    return prev


def test_float_payload_hashes_differ_between_schemes() -> None:
    fields = dict(seq=1, timestamp=datetime(2026, 11, 23, tzinfo=timezone.utc), event_type="E",
                  actor="a", payload=PAYLOAD, prev_hash=GENESIS_HASH)
    assert _compute_entry_hash(**fields) != _compute_legacy_entry_hash(**fields)


def test_production_legacy_entry_verifies(tmp_path: Path) -> None:
    # Seq 1 of a real cloud ledger written 2026-11-23, before the JCS switch.
    line = {
        "seq": 1, "timestamp": "2026-11-23T15:05:01.766075Z", "event_type": "PROPOSAL_APPROVED",
        "actor": "console-probe",
        "payload": {"decision_id": "dec_9049c3512110433e", "proposal_id": "prop_aca2626d2f6545a6",
                    "venue": "ibkr", "symbol": "NVDA", "side": "BUY", "quantity": 25.0,
                    "limit_price": 135.0, "stop_price": 129.0, "target_price": 152.0, "approved": True,
                    "reason_codes": [], "attestation_id": "att_7221bc90b9aa9dc9",
                    "order_hash": "360df8116affae8c627bfd9c5dcf8decf5593744a310eb7da2c82b36a0df2476"},
        "prev_hash": GENESIS_HASH,
        "entry_hash": "56faf008a338e36a64c2c50fbc3d97194eadf14287aac0a99db1459ec7057f1f",
        "entry_signature": None, "signer_key_id": None,
    }
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")
    assert AuditLedger(path).verify_chain() == (True, None, 1)


def test_legacy_prefix_then_new_signed_entries_verify(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_legacy(path, 3)
    ledger = AuditLedger(path, private_key=Ed25519PrivateKey.generate())
    ledger.append("PROPOSAL_VETOED", "claude-code-demo", {"quantity": 500.0, "limit_price": 200.0})
    ledger.append("PROPOSAL_VETOED", "grok-build-demo", {"quantity": 500.0, "limit_price": 200.0})
    assert ledger.verify_chain() == (True, None, 5)


def test_float_free_legacy_entry_does_not_close_legacy_window(tmp_path: Path) -> None:
    # A float-free payload hashes the same under both schemes; it must not make the
    # following float-bearing legacy entry look tampered.
    path = tmp_path / "audit.jsonl"
    prev = GENESIS_HASH
    with path.open("w", encoding="utf-8") as fh:
        for seq, payload in ((1, {"symbol": "TSLA", "quantity": 50000}), (2, PAYLOAD)):
            ts = datetime(2026, 11, 23, 15, 5, seq, tzinfo=timezone.utc)
            fields = dict(seq=seq, timestamp=ts, event_type="E", actor="console-probe",
                          payload=payload, prev_hash=prev)
            if seq == 1:
                assert _compute_entry_hash(**fields) == _compute_legacy_entry_hash(**fields)
            prev = _compute_legacy_entry_hash(**fields)
            fh.write(json.dumps({**fields, "timestamp": ts.isoformat(), "entry_hash": prev,
                                 "entry_signature": None, "signer_key_id": None}) + "\n")
    assert AuditLedger(path).verify_chain() == (True, None, 2)


def test_tampered_legacy_entry_still_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_legacy(path, 2)
    lines = path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["payload"]["quantity"] = 2500.0
    lines[0] = json.dumps(first)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    valid, err, count = AuditLedger(path).verify_chain()
    assert not valid and "tamper detected at seq 1" in err and count == 0


def test_legacy_hash_rejected_after_a_jcs_entry(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    tip = ledger.append("PROPOSAL_VETOED", "agent", {"quantity": 1.0}).entry_hash
    ts = datetime(2026, 11, 30, tzinfo=timezone.utc)
    fields = dict(seq=2, timestamp=ts, event_type="PROPOSAL_APPROVED", actor="agent",
                  payload=PAYLOAD, prev_hash=tip)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({**fields, "timestamp": ts.isoformat(),
                             "entry_hash": _compute_legacy_entry_hash(**fields),
                             "entry_signature": None, "signer_key_id": None}) + "\n")
    valid, err, count = ledger.verify_chain()
    assert not valid and "tamper detected at seq 2" in err and count == 1


def test_signed_entry_with_legacy_hash_rejected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    key = Ed25519PrivateKey.generate()
    ts = datetime(2026, 11, 23, tzinfo=timezone.utc)
    fields = dict(seq=1, timestamp=ts, event_type="PROPOSAL_APPROVED", actor="agent",
                  payload=PAYLOAD, prev_hash=GENESIS_HASH)
    legacy_hash = _compute_legacy_entry_hash(**fields)
    import base64
    sig = base64.b64encode(key.sign(legacy_hash.encode("ascii"))).decode("ascii")
    path.write_text(json.dumps({**fields, "timestamp": ts.isoformat(), "entry_hash": legacy_hash,
                                "entry_signature": sig, "signer_key_id": "k"}) + "\n", encoding="utf-8")
    valid, err, _ = AuditLedger(path, private_key=key).verify_chain()
    assert not valid and "tamper detected at seq 1" in err


def test_strict_signature_mode_still_rejects_unsigned_legacy(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_legacy(path, 1)
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    valid, err, _ = AuditLedger(path).verify_chain(public_key_pem=pem)
    assert not valid and "Missing Ed25519 entry_signature at seq 1" in err
