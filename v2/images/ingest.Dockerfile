FROM python:3.13-slim
ARG RIR_UID=10001
RUN useradd --uid ${RIR_UID} --no-create-home rir
WORKDIR /app
COPY ingest/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ingest/hostmap.py ingest/ingest.py ingest/groups.py ingest/clock.py ingest/formats.py ingest/loader.py ingest/existing.py ingest/cloudtrail.py ingest/clouds.py ingest/exports.py ingest/memory.py ingest/mapping.json images/ingest-case.sh images/opensearch_accounts.py images/check.py mcp/ownquery.py mcp/cloudwork.py mcp/autosigns.py mcp/cloudkinds.py mcp/ai_marks.json ./
USER rir
ENTRYPOINT ["sh", "/app/ingest-case.sh"]
