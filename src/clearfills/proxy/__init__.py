"""Modular MCP policy proxy for wrapping upstream broker MCP servers."""

from .adapters import (
    OrderNormalizationError,
    ToolKind,
    UpstreamMCPAdapter,
    extract_mcp_payload,
    get_adapter,
    register_adapter,
)
from .alpaca import AlpacaMCPAdapter
from .engine import (
    DEFAULT_CLOUD_API_URL,
    CloudBridgeHTTPError,
    MCPProxyEngine,
    ProxyPolicyConfig,
    SubprocessMCPClient,
    UpstreamTransport,
    build_proxy_report,
    format_proxy_report,
    load_proxy_policy,
    run_stdio_proxy,
)
from .store import (
    HeldOrder,
    HeldOrderStore,
    PassivePortfolioProvider,
    compute_arguments_hash,
    verify_held_order_integrity,
)

__all__ = [
    "AlpacaMCPAdapter",
    "CloudBridgeHTTPError",
    "DEFAULT_CLOUD_API_URL",
    "HeldOrder",
    "HeldOrderStore",
    "MCPProxyEngine",
    "OrderNormalizationError",
    "PassivePortfolioProvider",
    "ProxyPolicyConfig",
    "SubprocessMCPClient",
    "ToolKind",
    "UpstreamMCPAdapter",
    "UpstreamTransport",
    "build_proxy_report",
    "compute_arguments_hash",
    "extract_mcp_payload",
    "format_proxy_report",
    "get_adapter",
    "load_proxy_policy",
    "register_adapter",
    "run_stdio_proxy",
    "verify_held_order_integrity",
]
