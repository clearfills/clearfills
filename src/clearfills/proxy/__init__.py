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
    MCPProxyEngine,
    ProxyPolicyConfig,
    SubprocessMCPClient,
    UpstreamTransport,
    load_proxy_policy,
    run_stdio_proxy,
)
from .store import HeldOrder, HeldOrderStore, PassivePortfolioProvider

__all__ = [
    "AlpacaMCPAdapter",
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
    "extract_mcp_payload",
    "get_adapter",
    "load_proxy_policy",
    "register_adapter",
    "run_stdio_proxy",
]
