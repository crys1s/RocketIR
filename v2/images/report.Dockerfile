FROM python:3.13-slim
ARG RIR_UID=10001
RUN useradd --uid ${RIR_UID} --no-create-home rir
WORKDIR /app
RUN pip install --no-cache-dir "openpyxl>=3.1,<4" "python-docx>=1.1,<2"
COPY report/report.py mcp/records.py ./
USER rir
ENTRYPOINT ["python", "/app/report.py"]
