"""ClearFills Desk OS — 6-Agent AI Trading Desk powered by clearfills-firewall."""

from .enclave_client import EnclaveClientError, RemoteEnclaveFirewallClient
from .ibkr import (
    LIVE_ENV_FLAG,
    LIVE_PORTS,
    PAPER_PORTS,
    PAPER_TAILNET_PORTS,
    ExecutionReceipt,
    IBKRExecutionAdapter,
    LiveExecutionSafetyError,
    mask_account_id,
    validate_ibkr_connection,
    verify_connected_accounts,
)
from .mcp_server import BROKER_TOOL_DEFINITIONS, BrokerMCPServer, run_broker_stdio_server
from .runtime import (
    DESK_ROLES,
    DeskConfig,
    DeskRuntime,
    IBKRConnectionConfig,
    SplitKeyTicketVerifier,
)
from .spec import (
    SCHEMA_ID as DESK_SPEC_SCHEMA,
    CompiledDesk,
    DeskSpec,
    DeskSpecError,
    load_desk_spec,
)
from .telemetry import publish_arena_heartbeat, sanitize_text
from .watchdog import (
    DEFAULT_STOP_EXEMPT_SYMBOLS,
    OrphanPositionAlert,
    OrphanStopWatchdog,
    WatchdogReconcileResult,
    build_protective_stop_order,
    run_watchdog_demo,
)
from .webauthn_verifier import (
    DEFAULT_WEBAUTHN_ORIGIN,
    DEFAULT_WEBAUTHN_RP_ID,
    WebAuthnVerificationResult,
    canonical_order_digest,
    compute_approval_hash,
    spki_public_key_to_cose,
    verify_webauthn_assertion,
)
from .worker import (
    ApprovalWorker,
    CloudHTTPError,
    verify_local_webauthn_cosign,
    verify_operator_passkey_cosignature,
    verify_webauthn_cosignature,
)

__all__ = [
    "DESK_SPEC_SCHEMA",
    "CompiledDesk",
    "DeskSpec",
    "DeskSpecError",
    "load_desk_spec",
    "ApprovalWorker",
    "BROKER_TOOL_DEFINITIONS",
    "BrokerMCPServer",
    "CloudHTTPError",
    "DEFAULT_STOP_EXEMPT_SYMBOLS",
    "DEFAULT_WEBAUTHN_ORIGIN",
    "DEFAULT_WEBAUTHN_RP_ID",
    "DESK_ROLES",
    "DeskConfig",
    "DeskRuntime",
    "EnclaveClientError",
    "ExecutionReceipt",
    "IBKRConnectionConfig",
    "IBKRExecutionAdapter",
    "LIVE_ENV_FLAG",
    "LIVE_PORTS",
    "LiveExecutionSafetyError",
    "OrphanPositionAlert",
    "OrphanStopWatchdog",
    "PAPER_PORTS",
    "PAPER_TAILNET_PORTS",
    "RemoteEnclaveFirewallClient",
    "SplitKeyTicketVerifier",
    "WatchdogReconcileResult",
    "WebAuthnVerificationResult",
    "build_protective_stop_order",
    "canonical_order_digest",
    "compute_approval_hash",
    "mask_account_id",
    "publish_arena_heartbeat",
    "run_broker_stdio_server",
    "run_watchdog_demo",
    "sanitize_text",
    "spki_public_key_to_cose",
    "validate_ibkr_connection",
    "verify_connected_accounts",
    "verify_local_webauthn_cosign",
    "verify_operator_passkey_cosignature",
    "verify_webauthn_assertion",
    "verify_webauthn_cosignature",
]
