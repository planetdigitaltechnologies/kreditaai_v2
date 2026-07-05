FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libpq-dev curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY deploy/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /app/uploads /app/logs /app/database
RUN useradd -m -u 1000 kreditaai && chown -R kreditaai:kreditaai /app
USER kreditaai
RUN python3 -c "from database.db import init_db, seed_demo_data; init_db(); seed_demo_data()"
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=10s CMD curl -f http://localhost:8000/api/v3/health || exit 1
CMD ["gunicorn","--workers=4","--bind=0.0.0.0:8000","--timeout=120","--access-logfile=/app/logs/access.log","main:app"]
