FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py .
ENV SENTINEL_TRUSTED_PROXIES="127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16"
ENV SENTINEL_ENABLE_DOCS="false"
EXPOSE 8488
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8488/api/v1/sentinel/health', timeout=3)" || exit 1
CMD ["sh", "-c", "exec uvicorn server:app --host 0.0.0.0 --port 8488 --no-server-header --timeout-keep-alive 15 --limit-concurrency 200 --proxy-headers --forwarded-allow-ips \"${SENTINEL_TRUSTED_PROXIES:-127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16}\""]
