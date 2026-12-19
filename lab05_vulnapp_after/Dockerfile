FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 appuser

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app
RUN mkdir -p /app/data /app/uploads && chown -R appuser:appuser /app

USER appuser

CMD ["sh", "-c", "python seed.py && gunicorn --preload --bind 0.0.0.0:5000 --workers 2 app:app"]
