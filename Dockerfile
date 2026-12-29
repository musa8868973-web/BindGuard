FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=lab \
    SECURITY_HEADERS_ENABLED=1 \
    CSRF_ENABLED=1 \
    SHOW_SQL_ERRORS=0 \
    ALLOW_DB_RESET=0

WORKDIR /app

# Create non-root runtime user
RUN groupadd --system appuser && useradd --system --gid appuser --create-home appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py security.py ./
COPY templates ./templates
COPY scripts ./scripts

RUN mkdir -p /app/logs && chown -R appuser:appuser /app

USER appuser

EXPOSE 5000

# Intentionally loopback-only educational container; docker-compose binds 127.0.0.1:5000:5000.
CMD ["python", "-c", "from app import app; app.run(host='0.0.0.0', port=5000, debug=False)"]
