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

ENV PYTHONPATH=/app/apps/api
EXPOSE 8000
CMD ["uv", "run", "uvicorn", "--app-dir", "apps/api", "sentriqon_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
