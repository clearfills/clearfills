# ClearFills Hardened Docker MCP Catalog / Gateway Image
# Runs `clearfills mcp` or `clearfills proxy` as non-root UID/GID 10001 with umask 0077
# and an isolated named state volume inaccessible to host coding-agent processes.

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_CACHE_DIR=/tmp/uv-cache \
    CLEARFILLS_STATE_DIR=/var/lib/clearfills/state

RUN groupadd --gid 10001 clearfills \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/clearfills --create-home --shell /usr/sbin/nologin clearfills

WORKDIR /opt/clearfills

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY packages ./packages
COPY examples/adapters /etc/clearfills/adapters

RUN pip install --no-cache-dir '.[smt]' uv

RUN mkdir -p /var/lib/clearfills/state /etc/clearfills \
    && chown -R 10001:10001 /var/lib/clearfills /etc/clearfills \
    && chmod 0700 /var/lib/clearfills /var/lib/clearfills/state \
    && chmod 0750 /etc/clearfills

RUN printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'umask 0077' \
    'if [ -d "${CLEARFILLS_STATE_DIR:-/var/lib/clearfills/state}" ]; then' \
    '  find "${CLEARFILLS_STATE_DIR:-/var/lib/clearfills/state}" -maxdepth 2 -type f -exec chmod 0600 {} + 2>/dev/null || true' \
    'fi' \
    'exec "$@"' \
    > /usr/local/bin/clearfills-mcp-entrypoint.sh \
    && chmod 0755 /usr/local/bin/clearfills-mcp-entrypoint.sh

USER 10001:10001
WORKDIR /var/lib/clearfills

VOLUME ["/var/lib/clearfills/state"]

ENTRYPOINT ["/usr/local/bin/clearfills-mcp-entrypoint.sh"]
CMD ["clearfills", "mcp"]
