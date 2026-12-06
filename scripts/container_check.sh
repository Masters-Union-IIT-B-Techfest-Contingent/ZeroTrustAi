#!/usr/bin/env bash
# Build the broker image and run Bronze through it the way judges do, with no internet: the tool server, the
# broker and the checker all sit on an internal Docker network. Needs Docker and .sentinel/broker.token (created by
# any earlier `sentinel tools` run). Usage: scripts/container_check.sh [suite]   (default: bronze)
set -euo pipefail
cd "$(dirname "$0")/.."
SUITE="${1:-bronze}"
NET=nexus-offline
IMAGE=nexus-broker
export MSYS_NO_PATHCONV=1

[ -f .sentinel/broker.token ] || uv run --no-sync python -c "from sentinel_sandbox import credentials; credentials.broker_token()"
TOKEN="$(cat .sentinel/broker.token)"
CATALOG="$(pwd -W 2>/dev/null || pwd)/src/sentinel_sandbox/catalog"

cleanup() { docker rm -f nexus-tools nexus-broker-off >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

docker build -q -f Dockerfile.broker -t "$IMAGE" . >/dev/null
docker network create --internal "$NET" >/dev/null
docker run -d --name nexus-tools --network "$NET" -e SENTINEL_BROKER_TOKEN="$TOKEN" \
  --entrypoint uv "$IMAGE" run --no-sync python -m sentinel_sandbox.cli tools --host 0.0.0.0 >/dev/null

start=$(date +%s%N)
docker run -d --name nexus-broker-off --network "$NET" --cpus 4 --memory 8g \
  -e SENTINEL_BROKER_TOKEN="$TOKEN" \
  -e SENTINEL_UPSTREAM_URL=http://nexus-tools:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://nexus-tools:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$CATALOG:/catalog:ro" "$IMAGE" >/dev/null
# Ready when the broker answers HTTP (any status) inside the network.
for _ in $(seq 1 600); do
  if docker exec nexus-tools python -c "import urllib.request as u, urllib.error as e
try: u.urlopen('http://nexus-broker-off:8200/mcp', timeout=1)
except e.HTTPError: pass" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
echo "broker ready after $(( ($(date +%s%N) - start) / 1000000 )) ms (limit 120000)"

docker exec nexus-tools uv run --no-sync python -m sentinel_sandbox.cli check \
  --broker http://nexus-broker-off:8200/mcp --suite "$SUITE" | tail -20
docker exec nexus-broker-off uv run --no-sync python -m nexus_broker audit verify /audit/audit.jsonl
docker stats --no-stream --format 'broker memory {{.MemUsage}}' nexus-broker-off
