FROM python:3.13-slim
ARG RIR_UID=10001
RUN useradd --uid ${RIR_UID} --no-create-home rir
WORKDIR /app
COPY mcp/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY mcp/server.py mcp/policy.py mcp/board.py mcp/casememory.py mcp/records.py mcp/ownquery.py mcp/artifacts.py mcp/cloudwork.py mcp/autosigns.py mcp/persistence.py mcp/persistence.json mcp/cloudkinds.py mcp/ai_marks.json ingest/mapping.json ./
USER rir
CMD ["python", "-m", "uvicorn", "server:app", "--factory", "--host", "0.0.0.0", "--port", "8443", "--ssl-certfile", "/run/rir/tls/mcp.crt", "--ssl-keyfile", "/run/rir/tls/mcp.key", "--no-server-header"]
