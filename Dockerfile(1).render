# DKFL V17 - Render temporary online testing
FROM python:3.12-slim
WORKDIR /app
COPY dkfl-runtime.zip /tmp/dkfl-runtime.zip
RUN python -m zipfile -e /tmp/dkfl-runtime.zip /app \
    && rm /tmp/dkfl-runtime.zip \
    && pip install --no-cache-dir -r requirements.txt \
    && useradd -r -u 10001 dkfl \
    && mkdir -p /data \
    && chown dkfl:dkfl /data
COPY server.py /app/server.py
ENV HOST=0.0.0.0 PORT=10000 DKFL_DB=/data/farm.db DKFL_SECURE_COOKIE=1
USER dkfl
EXPOSE 10000
CMD ["sh", "-c", "export DKFL_ORIGIN=\"${DKFL_ORIGIN:-${RENDER_EXTERNAL_URL}}\"; exec python server.py"]
