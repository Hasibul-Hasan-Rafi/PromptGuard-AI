# Multi-Stage Hardened Production Dockerfile for PromptGuard-AI
# Base: Official Python 3.11 slim
FROM python:3.11-slim as builder

WORKDIR /app

# Install minimal build essentials
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies in isolated wheels/prefix
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

# Final minimal runtime container
FROM python:3.11-slim as runner

WORKDIR /app

# Security: Create non-root promptguard service user
RUN groupadd -g 10001 promptguard && \
    useradd -u 10001 -g promptguard -m -s /bin/bash promptguard

# Copy installed python site-packages from builder
COPY --from=builder /root/.local /home/promptguard/.local
ENV PATH=/home/promptguard/.local/bin:$PATH
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PROMPTGUARD_ENV=production

# Copy application source code
COPY --chown=promptguard:promptguard . /app

# Prepare writable data directory for SQLite platform & telemetry DBs
RUN mkdir -p /app/data && chown -R promptguard:promptguard /app/data

# Switch to non-root user
USER promptguard

# Expose HTTP port
EXPOSE 8000

# Container readiness healthcheck against /health/ready
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health/ready', timeout=4).getcode() == 200 else 1)"

# Production multi-worker execution
CMD ["uvicorn", "backend.fastapi_app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4", "--proxy-headers", "--forwarded-allow-ips", "*"]
