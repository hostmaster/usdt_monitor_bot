# Interpreter patch is .python-version, passed in as PYTHON_VERSION.
# alpine3.24 is the base OS for that image line. It has to be a published
# pair for the pinned patch (python:<patch>-alpine3.24).
ARG PYTHON_VERSION=3.14.10
FROM python:${PYTHON_VERSION}-alpine3.24

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Install uv (pinned to minor version; Renovate will bump the digest)
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv

WORKDIR /app

# Copy lockfile + manifest so the install is fully reproducible
COPY pyproject.toml uv.lock ./
COPY usdt_monitor_bot/ usdt_monitor_bot/
# Install exact versions from uv.lock (--frozen aborts if lock is stale)
# Using BuildKit cache mount to persist uv's cache between builds
# This cache persists across builds in CI/CD, significantly speeding up dependency installation
RUN --mount=type=cache,target=/root/.cache/uv \
    uv export --frozen --no-dev -o /tmp/requirements.txt && \
    uv pip install --system --no-cache -r /tmp/requirements.txt && \
    uv pip install --system --no-cache --no-deps .

WORKDIR /app

RUN addgroup --system --gid 10001 appgroup && \
    adduser --system --uid 10001 --ingroup appgroup appuser && \
    mkdir -p /app/data && \
    chown 10001:10001 /app /app/data && \
    chmod 755 /app /app/data
# Numeric UID satisfies hadolint DL3066 (name may not resolve on host)
USER 10001

# Explicitly set stop signal (SIGTERM is default, but being explicit is good practice)
STOPSIGNAL SIGTERM

CMD ["python", "-m", "usdt_monitor_bot.main"]
