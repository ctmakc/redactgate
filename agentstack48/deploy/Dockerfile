# Live demo of the RedactGate MCP server (Agent Stack 48). Build context: see build-context.sh.
FROM python:3.12-slim
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
COPY pyproject.toml README.md LICENSE ./
COPY app ./app
RUN pip install -e ".[mcp]"
COPY agentstack48 ./agentstack48
RUN useradd -m demo && mkdir -p /tmp/outbox && chown demo /tmp/outbox
USER demo
ENV DEMO_OUTBOX=/tmp/outbox PORT=3000
EXPOSE 3000
CMD ["sh", "-c", "exec uvicorn agentstack48.web.app:app --host 0.0.0.0 --port ${PORT:-3000} --proxy-headers --forwarded-allow-ips='*' --timeout-graceful-shutdown 5"]
