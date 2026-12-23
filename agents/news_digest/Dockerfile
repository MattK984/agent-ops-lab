# News digest image. Built and run by compose.yaml (service `news-digest`). No embedding model.
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app
# Dependencies first (cached layer), then the code
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY sources.yaml ./sources.yaml
RUN uv sync --frozen --no-dev

RUN useradd --system --uid 10001 agent
USER agent

CMD ["python", "-m", "news_digest.weekly", "--dry-run"]
