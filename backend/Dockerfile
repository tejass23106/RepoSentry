# API image: no scanners.
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 reposentry \
 && mkdir -p /data/artifacts && chown -R reposentry /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER reposentry
