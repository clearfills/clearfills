# ClearFills -> Veritas Acta (`draft-farley-acta-signed-receipts` v04) Receipt Exporter

Converts ClearFills `audit_ledger.jsonl` records into portable signed decision receipts aligned with `draft-farley-acta-signed-receipts` (rev `-04`), using RFC 8785 (JCS) canonical JSON serialization, detached Ed25519 signatures, and `sha256:` `predecessor_hash` receipt chaining.

## How It Maps ClearFills Entries

1. Verifies the source ClearFills SHA-256 hash chain and Ed25519 signatures (`AuditLedger.verify_chain`) fail-closed before exporting.
2. Maps ClearFills events (`PROPOSAL_APPROVED`, `PROPOSAL_VETOED`, `DISPATCH_ALLOWED`, `DISPATCH_REJECTED`, `OBSERVE_WOULD_VETO`, `KILL_SWITCH_TRIPPED`, etc.) into Acta `decision` values (`accepted`, `denied`, `revoked`).
3. Serializes `payload` with `clearfills_firewall.canonical.canonical_json_bytes` (RFC 8785 JCS) and signs with Ed25519.
4. Chains every receipt after the genesis receipt via `predecessor_hash: "sha256:<hex>"` computed over the preceding signed receipt envelope.

## Usage

```bash
# Zero-dependency demo (runs real ClearFills firewall transactions, exports, and verifies):
python examples/integrations/veritas_acta_interop/export_acta_receipts.py --demo

# Export and verify an existing ledger:
python examples/integrations/veritas_acta_interop/export_acta_receipts.py \
  --ledger /var/lib/clearfills/state/audit_ledger.jsonl \
  --authority-pem /var/lib/clearfills/state/authority_ed25519.pem \
  --output acta_receipts.jsonl \
  --verify
```
