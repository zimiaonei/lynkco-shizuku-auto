FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVER_DATA_DIR=/app/data \
    CLOUDCHECK_DEPLOY_MODE=docker

WORKDIR /app

RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

ARG PIP_INDEX_URL=https://pypi.org/simple

COPY requirements-server.txt ./
RUN pip install --no-cache-dir --default-timeout=120 -i "${PIP_INDEX_URL}" -r requirements-server.txt

COPY src/__init__.py ./src/__init__.py
COPY src/lynkco/ ./src/lynkco/
COPY server/ ./server/

RUN rm -rf /app/server/tests \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8100

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8100/api/health', timeout=5); sys.exit(0 if r.status == 200 else 1)"]

CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8100", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips=127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16", "--no-server-header"]
