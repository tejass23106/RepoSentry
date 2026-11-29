# API image: no scanners.
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 reposentry \
 && mkdir -p /data/artifacts && chown -R reposentry /data
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY . .
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER reposentry
