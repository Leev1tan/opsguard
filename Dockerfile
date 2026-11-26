FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY opsguard ./opsguard
COPY config.example.yaml ./config.example.yaml

RUN useradd -r -u 10001 -m opsguard && mkdir -p /data && chown opsguard:opsguard /data
USER opsguard

EXPOSE 8090
ENTRYPOINT ["python3", "-m", "opsguard"]
CMD ["serve", "-c", "/config/config.yaml"]
