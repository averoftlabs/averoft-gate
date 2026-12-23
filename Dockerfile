FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GATE_HOST=0.0.0.0 \
    GATE_PORT=8080 \
    GATE_AUTH_REQUIRED=true \
    GATE_DEMO_MODE=false \
    GATE_DB_PATH=/data/averoft_gate.db \
    GATE_POLICY_PATH=/app/policies/enterprise_erp.yaml

# Dedicated non-root application user
RUN groupadd --gid 10001 averoft && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin averoft

COPY pyproject.toml requirements.txt README.md LICENSE ./
COPY src ./src
COPY policies ./policies

RUN pip install --no-cache-dir . && mkdir -p /data && chown -R averoft:averoft /data /app

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["averoft-gate", "serve"]
