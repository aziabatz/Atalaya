.PHONY: install check up dev dev-down

install:
	cd apps/api && uv sync
	cd apps/web && npm ci

check:
	cd apps/api && uv run ruff check . && uv run ruff format --check . && uv run pytest
	cd apps/web && npm run build

up:
	docker compose up --build

dev:
	DEV_UID=$$(id -u) DEV_GID=$$(id -g) docker compose -f compose.yml -f compose.dev.yml up --build

dev-down:
	docker compose -f compose.yml -f compose.dev.yml --profile worker down
