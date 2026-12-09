"""Convert ClearFills `audit_ledger.jsonl` into Veritas Acta signed decision receipts.

Aligned with `draft-farley-acta-signed-receipts` (rev -04):
- Dual-field envelope: `{"payload": ..., "signature": {"algorithm": "ed25519", "value": ...}}`
- RFC 8785 (JCS) canonical JSON serialization (`clearfills_firewall.canonical.canonical_json_bytes`)
- Ed25519 detached signature over `canonical_json_bytes(payload)`
- `predecessor_hash` (`sha256:<hex>`) over the preceding full signed receipt (omitted on genesis)

Verifies the source ClearFills SHA-256 + Ed25519 audit ledger fail-closed before exporting.

Run offline self-test & demo:
    python examples/integrations/veritas_acta_interop/export_acta_receipts.py --demo

Convert an existing ledger:
    python examples/integrations/veritas_acta_interop/export_acta_receipts.py \
      --ledger /var/lib/clearfills/state/audit_ledger.jsonl \
      --authority-pem /var/lib/clearfills/state/authority_ed25519.pem \
      --output acta_receipts.jsonl \
      --verify
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from clearfills_firewall import (
    AuditLedger,
    FirewallService,
    OrderType,
    PortfolioSnapshot,
    RiskPolicy,
    Side,
    TradeProposal,
)
from clearfills_firewall.canonical import canonical_json_bytes
from clearfills_firewall.models import AuditEntry
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_ACCEPTED_EVENTS = frozenset(
    {
        "PROPOSAL_APPROVED",
        "DISPATCH_ALLOWED",
        "UPSTREAM_ORDER_DISPATCHED",
        "OBSERVE_WOULD_ALLOW",
        "HELD_ORDER_CONFIRMED",
        "ORDER_CANCELLED",
        "KILL_SWITCH_RESET",
    }
)
_DENIED_EVENTS = frozenset(
    {
        "PROPOSAL_VETOED",
        "DISPATCH_REJECTED",
        "OBSERVE_WOULD_VETO",
        "UPSTREAM_SCHEMA_DRIFT",
        "UPSTREAM_ORDER_ERROR",
        "HELD_ORDER_REJECTED",
        "CLOUD_APPROVAL_REJECTED",
        "CLOUD_APPROVAL_TIMEOUT",
        "CANCEL_BLOCKED",
    }
)
_REVOKED_EVENTS = frozenset(
    {
        "KILL_SWITCH_TRIPPED",
        "ORPHAN_STOP_DETECTED",
    }
)


def _key_id(pub_key: Ed25519PublicKey) -> str:
    raw = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return f"ed25519_{hashlib.sha256(raw).hexdigest()[:16]}"


def _load_private_key(pem_path: Path) -> Ed25519PrivateKey:
    loaded = serialization.load_pem_private_key(pem_path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519 private key in {pem_path}, got {type(loaded).__name__}")
    return loaded


def _load_public_key(pem_path: Path) -> Ed25519PublicKey:
    loaded = serialization.load_pem_public_key(pem_path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise TypeError(f"Expected Ed25519 public key in {pem_path}, got {type(loaded).__name__}")
    return loaded


def _map_decision(entry: AuditEntry) -> str:
    et = entry.event_type.strip().upper()
    if et in _REVOKED_EVENTS:
        return "revoked"
    if et in _DENIED_EVENTS:
        return "denied"
    if et in _ACCEPTED_EVENTS:
        return "accepted"
    payload = entry.payload or {}
    if payload.get("approved") is False or payload.get("allowed") is False:
        return "denied"
    return "accepted"


def _map_reason(entry: AuditEntry) -> str:
    payload = entry.payload or {}
    codes = payload.get("reason_codes")
    if isinstance(codes, list) and codes:
        return str(codes[0]).strip().lower()
    if isinstance(payload.get("reason"), str) and payload["reason"].strip():
        return payload["reason"].strip().lower()
    if entry.event_type == "PROPOSAL_APPROVED":
        return "policy_allow"
    if entry.event_type == "DISPATCH_ALLOWED":
        return "attestation_consumed"
    return entry.event_type.strip().lower()


def entry_to_acta_receipt(
    entry: AuditEntry,
    *,
    signing_key: Ed25519PrivateKey,
    predecessor_hash: Optional[str],
) -> dict[str, Any]:
    """Convert one ClearFills `AuditEntry` into a signed Acta decision receipt."""
    pub_key = signing_key.public_key()
    issuer_key_id = _key_id(pub_key)
    raw_payload = dict(entry.payload or {})

    subject: dict[str, Any] = {
        "entity_id": entry.actor,
        "action": str(raw_payload.get("tool_name") or entry.event_type.lower()),
    }
    if raw_payload.get("venue"):
        subject["venue"] = raw_payload["venue"]
    if raw_payload.get("symbol"):
        subject["symbol"] = raw_payload["symbol"]
    if raw_payload.get("principal"):
        subject["principal"] = raw_payload["principal"]

    clearfills_ext: dict[str, Any] = {
        "seq": entry.seq,
        "event_type": entry.event_type,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "entry_signature": entry.entry_signature,
        "signer_key_id": entry.signer_key_id,
    }
    for key in (
        "decision_id",
        "proposal_id",
        "attestation_id",
        "order_hash",
        "reason_codes",
        "estimated_exposure_usd",
    ):
        if key in raw_payload and raw_payload[key] is not None:
            clearfills_ext[key] = raw_payload[key]

    acta_payload: dict[str, Any] = {
        "version": "1.0",
        "draft": "draft-farley-acta-signed-receipts-04",
        "issuer_key_id": issuer_key_id,
        "issued_at": entry.timestamp.isoformat().replace("+00:00", "Z"),
        "subject": subject,
        "decision": _map_decision(entry),
        "reason": _map_reason(entry),
        "clearfills": clearfills_ext,
    }
    if predecessor_hash is not None:
        acta_payload["predecessor_hash"] = predecessor_hash

    canonical_payload = canonical_json_bytes(acta_payload)
    sig_b64 = base64.b64encode(signing_key.sign(canonical_payload)).decode("ascii")
    return {
        "payload": acta_payload,
        "signature": {
            "algorithm": "ed25519",
            "value": sig_b64,
        },
    }


def export_ledger_to_acta(
    *,
    ledger_path: Path,
    signing_key: Ed25519PrivateKey,
    source_public_key_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Verify source ClearFills `audit_ledger.jsonl` and emit chained Acta receipts."""
    source_pub_pem: Optional[str] = None
    if source_public_key_path is not None and source_public_key_path.exists():
        source_pub_pem = source_public_key_path.read_text(encoding="utf-8")
    else:
        sibling_pub = ledger_path.parent / "authority_ed25519.pub"
        if sibling_pub.exists():
            source_pub_pem = sibling_pub.read_text(encoding="utf-8")

    ledger = AuditLedger(ledger_path)
    valid, err, count = ledger.verify_chain(public_key_pem=source_pub_pem)
    if not valid:
        raise ValueError(f"Source ClearFills audit ledger failed verification: {err}")
    if count == 0:
        return []

    receipts: list[dict[str, Any]] = []
    predecessor_hash: Optional[str] = None
    for entry in ledger.read_entries():
        receipt = entry_to_acta_receipt(
            entry,
            signing_key=signing_key,
            predecessor_hash=predecessor_hash,
        )
        receipts.append(receipt)
        digest = hashlib.sha256(canonical_json_bytes(receipt)).hexdigest()
        predecessor_hash = f"sha256:{digest}"
    return receipts


def verify_acta_receipts(
    receipts: list[dict[str, Any]],
    *,
    public_key: Ed25519PublicKey,
) -> tuple[bool, Optional[str]]:
    """Verify Ed25519 RFC 8785 JCS signatures and `predecessor_hash` continuity."""
    expected_key_id = _key_id(public_key)
    expected_pred: Optional[str] = None

    for idx, receipt in enumerate(receipts, start=1):
        if not isinstance(receipt, dict):
            return False, f"Receipt #{idx} is not a JSON object"
        payload = receipt.get("payload")
        sig_obj = receipt.get("signature")
        if not isinstance(payload, dict) or not isinstance(sig_obj, dict):
            return False, f"Receipt #{idx} missing payload or signature object"
        if sig_obj.get("algorithm") != "ed25519":
            return False, f"Receipt #{idx} unsupported signature algorithm: {sig_obj.get('algorithm')!r}"
        if payload.get("issuer_key_id") != expected_key_id:
            return False, f"Receipt #{idx} issuer_key_id mismatch"

        actual_pred = payload.get("predecessor_hash")
        if idx == 1:
            if actual_pred is not None:
                return False, "Genesis receipt must omit predecessor_hash"
        elif actual_pred != expected_pred:
            return False, f"Receipt #{idx} predecessor_hash mismatch"

        try:
            sig_bytes = base64.b64decode(str(sig_obj.get("value") or ""), validate=True)
            public_key.verify(sig_bytes, canonical_json_bytes(payload))
        except (ValueError, InvalidSignature) as exc:
            return False, f"Receipt #{idx} invalid Ed25519 signature: {exc}"

        expected_pred = f"sha256:{hashlib.sha256(canonical_json_bytes(receipt)).hexdigest()}"
    return True, None


def run_demo() -> int:
    """Generate a real ClearFills ledger, export Acta receipts, and verify every signature + chain link."""
    with tempfile.TemporaryDirectory(prefix="clearfills_acta_") as tmp_dir:
        tmp = Path(tmp_dir)
        policy = RiskPolicy(
            max_order_notional_usd=25_000.0,
            require_stop_loss=True,
            allow_market_orders=False,
        )
        portfolio = PortfolioSnapshot(
            account_id="DU1234567",
            nav_usd=100_000.0,
            cash_usd=50_000.0,
        )
        service = FirewallService.from_data_dir(
            data_dir=tmp,
            policy=policy,
            initialize_armed=True,
            ttl_seconds=120,
        )

        # 1. Vetoed market order
        bad_prop = TradeProposal(
            agent_id="demo-agent",
            venue="alpaca",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.MARKET,
            quantity=10,
        )
        bad_dec = service.propose(bad_prop, portfolio)
        assert not bad_dec.approved

        # 2. Approved limit+stop order + single-use dispatch + replay block
        good_prop = TradeProposal(
            agent_id="demo-agent",
            venue="alpaca",
            symbol="NVDA",
            side=Side.BUY,
            order_type=OrderType.LIMIT,
            quantity=25,
            limit_price=135.0,
            stop_price=128.0,
            target_price=155.0,
        )
        good_dec = service.propose(good_prop, portfolio)
        assert good_dec.approved and good_dec.attestation is not None
        d1 = service.dispatch_check(good_dec.attestation, good_prop)
        assert d1.allowed
        d2 = service.dispatch_check(good_dec.attestation, good_prop)
        assert not d2.allowed and d2.reason in {"ATTESTATION_REPLAY_DETECTED", "NONCE_ALREADY_SPENT"}

        receipts = export_ledger_to_acta(
            ledger_path=tmp / "audit_ledger.jsonl",
            signing_key=service.authority.signing_key,
            source_public_key_path=tmp / "authority_ed25519.pub",
        )
        ok, err = verify_acta_receipts(receipts, public_key=service.authority.signing_key.public_key())
        assert ok, f"Acta receipt verification failed: {err}"

        print("ClearFills -> Veritas Acta Receipt Exporter Demo")
        print("-" * 72)
        print(f"Exported {len(receipts)} signed Acta receipts (verified={ok}):")
        for r in receipts:
            p = r["payload"]
            cf = p["clearfills"]
            pred = p.get("predecessor_hash", "<genesis>")
            print(
                f"  seq={cf['seq']} event={cf['event_type']:<20s} "
                f"decision={p['decision']:<8s} reason={p['reason']:<24s} pred={pred[:22]}"
            )
        print("\nSample genesis receipt JSON:")
        print(json.dumps(receipts[0], indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export ClearFills audit_ledger.jsonl entries as Veritas Acta signed decision receipts."
    )
    parser.add_argument("--demo", action="store_true", help="Run an offline end-to-end demo and verify receipts.")
    parser.add_argument("--ledger", type=Path, default=None, help="Path to ClearFills audit_ledger.jsonl.")
    parser.add_argument("--authority-pem", type=Path, default=None, help="Ed25519 private key PEM used to sign receipts.")
    parser.add_argument("--public-key-pem", type=Path, default=None, help="Ed25519 public key PEM for --verify.")
    parser.add_argument("--output", type=Path, default=None, help="Output JSONL file path (prints to stdout if omitted).")
    parser.add_argument("--verify", action="store_true", help="Verify exported or existing Acta JSONL receipts.")
    args = parser.parse_args()

    if args.demo:
        return run_demo()

    if args.verify and args.ledger is None:
        if args.output is None or args.public_key_pem is None:
            print("Error: --verify without --ledger requires --output <receipts.jsonl> and --public-key-pem <pub.pem>.", file=sys.stderr)
            return 2
        loaded = [
            json.loads(line)
            for line in args.output.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        ok, err = verify_acta_receipts(loaded, public_key=_load_public_key(args.public_key_pem))
        print(json.dumps({"valid": ok, "count": len(loaded), "error": err}, indent=2))
        return 0 if ok else 1

    if args.ledger is None or args.authority_pem is None:
        print("Error: pass --demo, or supply --ledger <audit_ledger.jsonl> and --authority-pem <key.pem>.", file=sys.stderr)
        return 2

    signing_key = _load_private_key(args.authority_pem)
    receipts = export_ledger_to_acta(
        ledger_path=args.ledger,
        signing_key=signing_key,
        source_public_key_path=args.public_key_pem,
    )
    if args.verify:
        pub = _load_public_key(args.public_key_pem) if args.public_key_pem else signing_key.public_key()
        ok, err = verify_acta_receipts(receipts, public_key=pub)
        if not ok:
            print(f"Verification failed: {err}", file=sys.stderr)
            return 1

    jsonl = "\n".join(json.dumps(r, separators=(",", ":")) for r in receipts) + ("\n" if receipts else "")
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(jsonl, encoding="utf-8")
        print(f"Wrote {len(receipts)} verified Acta receipts to {args.output}")
    else:
        sys.stdout.write(jsonl)
    return 0


if __name__ == "__main__":
    sys.exit(main())
