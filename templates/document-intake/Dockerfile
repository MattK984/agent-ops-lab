# One image for the worker and the review page. Built and run by ./intake.sh (compose.yaml).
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
COPY packs ./packs
# Readable for the user below, also if the files were checked out with a strict umask
RUN uv sync --frozen --no-dev && chmod -R a+rX src packs

RUN useradd --system --uid 10001 intake
USER intake

CMD ["python", "-m", "intake.worker"]
