# syntax=docker/dockerfile:1.7
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 arsenal \
    && useradd --uid 10001 --gid 10001 --home-dir /home/arsenal --create-home --shell /usr/sbin/nologin arsenal
WORKDIR /opt/arsenal-bridge
COPY pyproject.toml README.md LICENSE ./
COPY gateway ./gateway
RUN python -m pip install --no-cache-dir . \
    && mkdir -p /var/lib/arsenal/workspaces \
    && chown -R 10001:10001 /opt/arsenal-bridge /var/lib/arsenal /home/arsenal
USER 10001:10001

EXPOSE 8000 8081 8090
CMD ["python", "-m", "gateway.server"]
