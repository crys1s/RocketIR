FROM python:3.13-slim
ARG RIR_UID=10001
RUN useradd --uid ${RIR_UID} --create-home rir
RUN pip install --no-cache-dir volatility3==2.28.2 pefile pycryptodome
USER rir
ENTRYPOINT ["vol"]
