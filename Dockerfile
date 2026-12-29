# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /uvx /bin/

WORKDIR /opt/auditor
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY src ./src
COPY profiles ./profiles
RUN uv sync --locked --no-dev --no-editable


FROM python:3.12-slim AS runtime

ARG APP_VERSION=0.1.0

LABEL org.opencontainers.image.title="aesia-agent-auditor" \
      org.opencontainers.image.description="Automated security and EU compliance auditor for enterprise AI agents (OWASP Agentic/MCP Top 10, EU AI Act, GDPR, AESIA Guides)." \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/alvarofdez95/aesia-agent-auditor" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --system --gid 10001 auditor \
    && useradd --system --uid 10001 --gid auditor --no-create-home --shell /usr/sbin/nologin auditor \
    && mkdir -p /work \
    && chown auditor:auditor /work

COPY --from=builder --chown=auditor:auditor /opt/auditor/.venv /opt/auditor/.venv

WORKDIR /work
ENV PATH="/opt/auditor/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SAFE_MODE="true"

USER auditor

ENTRYPOINT ["aesia-auditor"]
CMD ["--help"]
