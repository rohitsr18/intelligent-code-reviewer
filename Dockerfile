# Pin base image digest in release builds (e.g. python:3.11-slim@sha256:...)
FROM python:3.11-slim AS builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM python:3.11-slim

LABEL org.opencontainers.image.title="Code Sarathi" \
      org.opencontainers.image.description="Automated Code Review Platform on GCP" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ARG APP_MODULE=app.main:app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    APP_MODULE=${APP_MODULE} \
    PATH="/opt/pydeps/bin:$PATH" \
    PYTHONPATH="/opt/pydeps/lib/python3.11/site-packages"

# Run strictly as non-root user with read-only application code and dependencies
RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -m -s /usr/sbin/nologin appuser

COPY --from=builder --chown=root:root /root/.local /opt/pydeps
COPY --chown=root:root app/ /app/app/
COPY --chown=root:root services/ /app/services/
COPY --chown=root:root pyproject.toml LICENSE THIRD_PARTY_NOTICES.md /app/
RUN chmod -R a+rX /opt/pydeps /app

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health/live', timeout=4)" || exit 1

# Single worker per container avoids split-brain in-memory cache/rate limiter; scale horizontally via Cloud Run.
# Override APP_MODULE (e.g. services.gateway.main:app) to run any of the 9 isolated microservices.
CMD ["sh", "-c", "exec uvicorn \"${APP_MODULE:-app.main:app}\" --host 0.0.0.0 --port \"${PORT:-8080}\" --workers 1 --no-server-header --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
