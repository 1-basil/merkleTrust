# The MerkleTrust API. The web app in frontend/ is built and hosted separately.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini .
COPY migrations migrations
COPY api api
COPY core core
COPY db db
COPY scripts scripts

# The database, uploads, reports and audit ledger. Mount a persistent volume here.
ENV MERKLETRUST_ENV=production MERKLETRUST_DATA_DIR=/data MERKLETRUST_DYNAMIC_ENABLED=false

# One process: the job queue, rate limits and audit-append lock live in memory.
# Client addresses are taken from X-Forwarded-For only when the peer is a private
# or carrier-grade NAT address, i.e. the platform's own proxy.
CMD ["sh", "-c", "exec uvicorn api.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips '10.0.0.0/8,100.64.0.0/10,172.16.0.0/12,192.168.0.0/16'"]
