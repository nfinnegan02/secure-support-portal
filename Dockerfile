FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORTAL_DB_PATH=/data/portal.db

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system portal \
    && useradd --system --gid portal --home-dir /app portal \
    && mkdir -p /data \
    && chown -R portal:portal /app /data

COPY --chown=portal:portal . .
USER portal
EXPOSE 5000
CMD ["python", "app.py"]
