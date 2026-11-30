FROM node:26-alpine AS web
WORKDIR /web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci
COPY apps/web ./
RUN npm run build

FROM python:3.14-alpine
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
RUN apk add --no-cache openssh-client && adduser -D atalaya \
    && install -d -m 700 -o atalaya -g atalaya /data/ssh
WORKDIR /app
COPY apps/api/pyproject.toml apps/api/uv.lock ./
RUN uv sync --locked --no-dev --no-cache
COPY apps/api/app app
COPY --from=web /web/dist/web/browser web
ENV PATH="/app/.venv/bin:$PATH" WEB_DIR=/app/web SSH_DIR=/data/ssh PYTHONUNBUFFERED=1
USER atalaya
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
