FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /data /var/log
EXPOSE 5000
# TLS terminates at the lab's proxy, whose address is not known at build time but is
# always private. Trusting only private ranges makes uvicorn take the client IP from the
# rightmost public X-Forwarded-For entry ("*" would take the spoofable leftmost one).
# A client that is itself on a private address can still spoof it (local tests only).
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "5000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"]
