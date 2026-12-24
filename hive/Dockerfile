# Shared memory image. Built and run by compose.yaml (services `hive`, `hive-ask` and `hive-mcp`).
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app
# Dependencies first (cached layer), then the code. --no-dev: without the document triage
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY suppliers.yaml ./
COPY src ./src
RUN uv sync --frozen --no-dev

RUN useradd --system --uid 10001 agent
USER agent

CMD ["python", "-m", "hive.sync", "--dry-run"]
