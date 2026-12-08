FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py .
ENV SENTINEL_TRUSTED_PROXIES="127.0.0.1,::1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16"
EXPOSE 8488
CMD ["sh", "-c", "exec uvicorn server:app --host 0.0.0.0 --port 8488 --proxy-headers --forwarded-allow-ips \"${SENTINEL_TRUSTED_PROXIES:-127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16}\""]
