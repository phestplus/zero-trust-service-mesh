#!/usr/bin/env bash
# End-to-end proof that identity, not network position, decides access.
#
# Brings up the real mesh (identity service plus an mTLS workload) and
# runs cmd/probe against it over the network. The probe asserts on the
# rejections as well as the successes, because a demo that only shows a
# successful call proves nothing that plain HTTP would not also show.
set -euo pipefail

cd "$(dirname "$0")/.."

COMPOSE="${COMPOSE:-docker compose}"
export IDENTITY_URL="${IDENTITY_URL:-http://127.0.0.1:8090}"
export ECHO_URL="${ECHO_URL:-https://127.0.0.1:8443}"

if [ "${SKIP_COMPOSE:-0}" != "1" ]; then
  echo "Starting the mesh (identity-service + echo-service)..."
  $COMPOSE up -d --build

  cleanup() {
    echo ""
    echo "Mesh is still running. Inspect it with '$COMPOSE logs -f',"
    echo "or tear it down with '$COMPOSE down -v'."
  }
  trap cleanup EXIT
fi

echo "Waiting for the identity service..."
for _ in $(seq 1 60); do
  if curl -sf --max-time 3 "$IDENTITY_URL/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

go run ./cmd/probe "$@"
