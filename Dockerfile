FROM node:26-alpine AS web
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM mongo:8 AS mongo

# Debian because MongoDB does not run on Alpine
FROM python:3.14-slim-trixie
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
COPY --from=mongo /usr/bin/mongod /usr/local/bin/mongod
COPY --from=mongo /usr/share/doc/mongodb-org-server/copyright /usr/share/doc/mongodb-org-server/copyright
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client libcurl4t64 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home atalaya \
    && install -d -m 700 -o atalaya -g atalaya /data /data/db /data/ssh
WORKDIR /app
COPY apps/api/pyproject.toml apps/api/uv.lock ./
RUN uv sync --locked --no-dev --no-cache
COPY apps/api/app app
COPY --from=web /web/dist/web/browser web
COPY scripts/start.sh /usr/local/bin/start-atalaya
ENV PATH="/app/.venv/bin:$PATH" WEB_DIR=/app/web SSH_DIR=/data/ssh \
    RUN_WORKER=true PYTHONUNBUFFERED=1
USER atalaya
VOLUME /data
EXPOSE 8000
ENTRYPOINT ["start-atalaya"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
