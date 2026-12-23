FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY . .
EXPOSE 8000
# Migrate, seed the demo user, then serve. The seed skips a user that already exists.
CMD ["sh", "-c", "uv run --no-dev alembic upgrade head && uv run --no-dev python -m app.seed && uv run --no-dev uvicorn main:app --host 0.0.0.0 --port 8000"]
