FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    PORT=8000

RUN useradd --create-home --uid 10001 gateway \
    && mkdir -p /app \
    && chown gateway:gateway /app

WORKDIR /app

COPY --chown=gateway:gateway pyproject.toml uv.lock README.md ./
COPY --chown=gateway:gateway agent_auth_gateway ./agent_auth_gateway

USER gateway

RUN uv sync --frozen --no-dev

EXPOSE 8000

CMD ["sh", "-c", "uv run --no-dev uvicorn agent_auth_gateway.main:app --host 0.0.0.0 --port ${PORT}"]
