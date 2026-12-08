FROM python:3.11-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/Skonph/thai-ai-gateway" \
      org.opencontainers.image.description="Thai Enterprise AI Security, Compliance (PDPA, CCA B.E. 2560, Sec. 112), Frontier Threat Packs, Resilient Ensembling & Observability Gateway" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src:/app \
    GATEWAY_HOST=0.0.0.0 \
    GATEWAY_PORT=8000 \
    GATEWAY_DB_PATH=/app/data/gateway.db

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir fastapi>=0.115.0 uvicorn[standard]>=0.30.0 pydantic>=2.8.0 httpx>=0.27.0 boto3>=1.35.0

COPY config ./config
COPY scripts ./scripts
COPY src ./src
COPY evals ./evals

RUN useradd --create-home --uid 10001 gateway && \
    mkdir -p /app/data && \
    chown -R gateway:gateway /app

USER gateway
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "thai_ai_gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
