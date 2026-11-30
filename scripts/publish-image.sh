#!/bin/sh
# Usage: publish-image.sh <image> <main or version tag>
# Used by GitHub Actions and GitLab CI, after logging in to their registry.
set -eu

image="$1"
git_ref="$2"

case "$git_ref" in
  main) tags="edge" ;;
  v*) tags="${git_ref#v} latest" ;;
  *) echo "Only main and version tags are published" >&2; exit 1 ;;
esac

docker run --rm --volume "$PWD/apps/api:/api:ro" --workdir /api \
  --env UV_PROJECT_ENVIRONMENT=/tmp/venv --env PYTHONDONTWRITEBYTECODE=1 \
  ghcr.io/astral-sh/uv:python3.14-trixie-slim sh -ec '
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends openssh-client
    uv sync --locked
    uv run --frozen ruff check --no-cache .
    uv run --frozen ruff format --check --no-cache .
    uv run --frozen pytest -p no:cacheprovider
  '
docker build --tag atalaya:release .

for tag in $tags; do
  docker tag atalaya:release "$image:$tag"
  docker push "$image:$tag"
done
