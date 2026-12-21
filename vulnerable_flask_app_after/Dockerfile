FROM python:3.11-slim

WORKDIR /apps

RUN useradd -m -u 10001 appuser

COPY app/requirements.txt /apps/requirements.txt
RUN pip install --no-cache-dir -r /apps/requirements.txt

COPY app/ /apps/
RUN mkdir -p /apps/data /apps/Files && chown -R appuser:appuser /apps

USER appuser

EXPOSE 5050
# --preload ensures all gunicorn workers share one ephemeral key if env vars are unset.
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5050", "--workers", "2", "app:app"]
