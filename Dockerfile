FROM python:3.12-slim

RUN useradd --create-home --uid 10001 switchboard
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir -p /data && chown switchboard /data

USER switchboard
ENV SWITCHBOARD_HOME=/data \
    SWITCHBOARD_BIND=0.0.0.0 \
    SWITCHBOARD_MASTER_KEY_FILE=/run/secrets/master_key \
    PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8765 8766
# Binding 0.0.0.0 needs SWITCHBOARD_TLS_CERT/KEY, or SWITCHBOARD_ALLOW_PLAINTEXT_IN_CONTAINER=1 with the
# ports published on 127.0.0.1 only (see docker-compose.yml).
ENTRYPOINT ["switchboard"]
CMD ["serve"]
