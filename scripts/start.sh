#!/bin/bash
# Starts MongoDB, then the worker and the API (the container's command).
# If one of them stops, everything stops. MongoDB always stops last.

apps=()

stop_everything() {
  trap '' TERM INT
  kill "${apps[@]}" 2>/dev/null
  for app in "${apps[@]}"; do wait "$app"; done
  kill "$mongo" 2>/dev/null
  wait "$mongo"
  exit "$1"
}

# Kills the app if it is still running 5 seconds after being told to stop,
# because Docker only gives the whole container 10 seconds.
start_app() {
  timeout --kill-after=5 0 "$@" &
  apps+=("$!")
}

mkdir -p /data/db || exit 1
# The official MongoDB image also sets this, so its memory allocator works well
GLIBC_TUNABLES=glibc.pthread.rseq=0 mongod --dbpath /data/db --bind_ip 127.0.0.1 --nounixsocket \
  > >(grep --line-buffered --invert-match '"s":"I"') &
mongo=$!
trap 'stop_everything 0' TERM INT

until (: < /dev/tcp/127.0.0.1/27017) 2>/dev/null; do
  kill -0 "$mongo" 2>/dev/null || { echo "MongoDB did not start" >&2; exit 1; }
  sleep 0.5
done

# Before the apps start, so they do not both create the key
python -c "from app.ssh import ensure_key; ensure_key()" || stop_everything 1

if [ "$RUN_WORKER" = true ]; then
  start_app python -m app.worker
fi
start_app "$@"

wait -n "$mongo" "${apps[@]}"
echo "A process stopped, so Atalaya is stopping" >&2
stop_everything 1
