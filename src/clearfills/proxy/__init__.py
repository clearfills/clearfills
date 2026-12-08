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
from .config_adapter import (
    ConfigMCPAdapter,
    generate_starter_adapter_yaml,
    inspect_upstream_mcp,
)
from .demo import (
    DemoBrokerUpstream,
    format_demo_output,
    run_proxy_demo,
)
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
    "ConfigMCPAdapter",
    "DEFAULT_CLOUD_API_URL",
    "DemoBrokerUpstream",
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
    "format_demo_output",
    "format_proxy_report",
    "generate_starter_adapter_yaml",
    "get_adapter",
    "inspect_upstream_mcp",
    "load_proxy_policy",
    "register_adapter",
    "run_proxy_demo",
    "run_stdio_proxy",
    "verify_held_order_integrity",
]
