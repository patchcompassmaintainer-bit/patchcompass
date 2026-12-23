FROM ghcr.io/astral-sh/uv:0.14 AS uv

FROM python:3.15-slim AS base
# uv installs into the system Python, exactly the versions and hashes in uv.lock. It is only mounted, never copied into the image
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_PROJECT_ENVIRONMENT=/usr/local UV_LINK_MODE=copy UV_NO_CACHE=1
WORKDIR /srv
COPY pyproject.toml uv.lock ./
RUN --mount=from=uv,source=/uv,target=/bin/uv uv sync --locked --no-dev

FROM base AS test
RUN --mount=from=uv,source=/uv,target=/bin/uv uv sync --locked
COPY . .
CMD ["sh", "-c", "ruff check . && pytest -q"]

FROM base AS runtime
COPY app ./app
COPY migrations ./migrations
COPY catalog ./catalog
# pip isn't used at runtime. Remove it so its bundled libraries' vulnerabilities aren't shipped
RUN chmod -R a+rX /srv && python -m pip uninstall -y --root-user-action=ignore pip
RUN useradd --uid 10001 --no-create-home app
USER app
EXPOSE 8000
# Cloud Run etc. inject PORT
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
