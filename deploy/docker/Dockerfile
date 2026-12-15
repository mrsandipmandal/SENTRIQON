# Sentriqon API image (lab slice).
FROM python:3.12-slim

WORKDIR /app
RUN apt-get update \
 && apt-get install -y --no-install-recommends bubblewrap systemd-run \
 && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir uv \
 && uv sync --no-dev --frozen

COPY apps/api apps/api
COPY migrations migrations
COPY scripts scripts

RUN useradd --create-home --uid 10001 sentriqon \
 && mkdir -p /var/lib/sentriqon/artifacts \
 && chown -R sentriqon:sentriqon /app /var/lib/sentriqon
USER sentriqon

ENV PYTHONPATH=/app/apps/api
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)" || exit 1
CMD ["uv", "run", "uvicorn", "--app-dir", "apps/api", "sentriqon_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
