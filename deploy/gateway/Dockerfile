# ClearFills firewall + desk tools from this checkout (build context: repo root).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE* ./
COPY src ./src
COPY packages/risk-firewall/src ./packages/risk-firewall/src
COPY packages/clearfills-desk/src ./packages/clearfills-desk/src
RUN pip install ".[server,ibkr]" && useradd --system --uid 10001 --no-create-home clearfills \
    && mkdir -p /data && chown clearfills /data
USER clearfills
WORKDIR /data
