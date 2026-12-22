FROM python:3.12-slim
RUN useradd --uid 10001 --create-home guard && mkdir -p /data && chown guard /data && chmod 700 /data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pfsense_guard ./pfsense_guard
USER guard
ENV PYTHONUNBUFFERED=1 GUARD_DATA_DIR=/data
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=4)"
CMD ["python", "-m", "pfsense_guard", "serve"]
