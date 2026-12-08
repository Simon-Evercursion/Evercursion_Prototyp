# Hardened Multi-Stage Production Dockerfile for Google Cloud Run
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY conf/ ./conf/

RUN pip install --no-cache-dir --upgrade pip && \
    pip wheel --no-cache-dir --wheel-dir /wheels ".[cloud]"

FROM python:3.12-slim AS runtime

# Create unprivileged non-root system user
RUN groupadd --gid 10001 evercursion && \
    useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin evercursion

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels

COPY --chown=root:root src/ ./src/
COPY --chown=root:root conf/ ./conf/
COPY --chown=root:root README.md AGENTS.md ./

# Ensure Ring-0 source and configuration files are read-only for the runtime user
RUN chmod -R a-w /app/src /app/conf && \
    mkdir -p /tmp/evercursion_prod_vaults /tmp/evercursion_prod_quarantine /tmp/evercursion_prod_audit && \
    chown -R evercursion:evercursion /tmp/evercursion_prod_vaults /tmp/evercursion_prod_quarantine /tmp/evercursion_prod_audit

USER 10001:10001
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app/src \
    EVERCURSION_ENV=prod \
    PORT=8080

EXPOSE 8080
CMD ["python3", "-m", "evercursion.cli"]
