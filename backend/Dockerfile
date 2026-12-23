FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

FROM base AS test
COPY requirements-dev.lock pyproject.toml ./
RUN pip install --no-cache-dir --require-hashes -r requirements-dev.lock
COPY . .
CMD ["sh", "-c", "ruff check . && pytest -q"]

FROM base AS runtime
COPY app ./app
COPY migrations ./migrations
COPY catalog ./catalog
# pip は実行時に使わない。同梱ライブラリの脆弱性を持ち込まないよう取り除く
RUN chmod -R a+rX /srv && python -m pip uninstall -y --root-user-action=ignore pip
RUN useradd --uid 10001 --no-create-home app
USER app
EXPOSE 8000
# Cloud Run 等は PORT を注入する
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
