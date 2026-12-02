FROM python:3.13-slim

LABEL org.opencontainers.image.title="NXwatch" \
      org.opencontainers.image.description="Watch domain name spaces for names that become free or get registered" \
      org.opencontainers.image.source="https://github.com/schadom/nxwatch"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NXWATCH_DATA_DIR=/data \
    NXWATCH_PORT=8080 \
    TZ=UTC

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY nxwatch ./nxwatch

RUN useradd --system --uid 10001 --home-dir /app nxwatch \
    && mkdir -p /data \
    && chown nxwatch /data

USER nxwatch
VOLUME /data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"NXWATCH_PORT\", \"8080\")}/healthz', timeout=3)" || exit 1

CMD ["python", "-m", "nxwatch"]
