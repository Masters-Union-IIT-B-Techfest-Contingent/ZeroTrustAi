#!/usr/bin/env bash
# Build the broker image the way judges do and exercise it with no internet: the tool server (from the full `harness`
# image), the broker (the slim default image) and the checker all sit on an internal Docker network.
# Checks: image size, GET /healthz, the suite, the audit chain, who the broker runs as, and that a log directory UID
# 10001 cannot write (a root:root 0755 mount) still starts and audits, with a warning.
# Needs Docker. Usage: scripts/container_check.sh [suite]   (default: bronze). NEXUS_CC=<prefix> renames the resources.
set -euo pipefail
cd "$(dirname "$0")/.."
SUITE="${1:-bronze}"
P="${NEXUS_CC:-nexus-cc}"
NET="$P-net"; IMAGE="$P-broker"; HARNESS="$P-harness"
MAX_MB=200
export MSYS_NO_PATHCONV=1

TOKEN="${SENTINEL_BROKER_TOKEN:-$(cat .sentinel/broker.token 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
CATALOG="$(pwd -W 2>/dev/null || pwd)/src/sentinel_sandbox/catalog"
fail() { echo "FAIL: $*" >&2; exit 1; }

cleanup() {
  docker rm -f "$P-tools" "$P-broker-off" "$P-broker-root" "$P-broker-uid" "$P-broker-bind" >/dev/null 2>&1 || true
  docker volume rm -f "$P-audit" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker build -q --target harness -f Dockerfile.broker -t "$HARNESS" . >/dev/null
docker build -q -f Dockerfile.broker -t "$IMAGE" . >/dev/null   # the default target: the slim broker

# The size judges care about is what the layers add up to. Measure the file system itself, which does not depend on
# the Docker storage driver (a containerd image store reports more than classic overlay2).
size_kb=$(docker run --rm --entrypoint sh "$IMAGE" -c 'du -sk / --exclude=/proc --exclude=/sys --exclude=/dev 2>/dev/null | tail -1' | cut -f1)
echo "image: $((size_kb / 1024)) MiB on disk ($(docker image inspect "$IMAGE" --format '{{.Size}}' | awk '{printf "%.0f MB", $1/1e6}') as reported by this Docker)"
[ "$((size_kb * 1024))" -lt "$((MAX_MB * 1000 * 1000))" ] || fail "image is not under ${MAX_MB} MB"
docker run --rm --entrypoint python "$IMAGE" -c 'import sys; sys.modules["sentinel_sandbox"]=None; sys.modules["agentdojo"]=None; import nexus_broker.server' \
  || fail "the broker image needs sentinel_sandbox or agentdojo"

docker network create --internal "$NET" >/dev/null
docker run -d --name "$P-tools" --network "$NET" -e SENTINEL_BROKER_TOKEN="$TOKEN" "$HARNESS" \
  uv run --no-sync python -m sentinel_sandbox.cli tools --host 0.0.0.0 >/dev/null

broker() { # name, then extra docker run arguments
  local name="$1"; shift
  docker run -d --name "$name" --network "$NET" --cpus 4 --memory 8g \
    -e SENTINEL_BROKER_TOKEN="$TOKEN" -e SENTINEL_UPSTREAM_URL="http://$P-tools:8100/mcp" \
    -e SENTINEL_APPROVER_URL="http://$P-tools:8102/approve" \
    -e SENTINEL_CATALOG_DIR=/catalog -v "$CATALOG:/catalog:ro" "$@" "$IMAGE" >/dev/null
}
probe() { docker exec "$P-tools" python -c "import urllib.request as u, sys; r=u.urlopen('http://$1:8200/healthz', timeout=2); sys.stdout.write(r.read().decode())" 2>/dev/null; }
wait_healthy() { # container; prints the ready time
  local start; start=$(date +%s%N)
  for _ in $(seq 1 600); do
    probe "$1" >/dev/null && { echo "$1 healthy after $(( ($(date +%s%N) - start) / 1000000 )) ms (limit 120000)"; return 0; }
    sleep 0.2
  done
  docker logs "$1" 2>&1 | tail -20; fail "$1 never answered /healthz"
}
uid_of() { docker exec "$1" sh -c "awk '/^Uid:/ {print \$2}' /proc/1/status"; }

# 1. The normal case: the image's own /audit volume. Runs as 10001, serves /healthz, passes the suite.
broker "$P-broker-off" -v "$P-audit:/audit"
wait_healthy "$P-broker-off"
health="$(probe "$P-broker-off")"; echo "healthz: $health"
case "$health" in *'"status":"ok"'*|*'"status": "ok"'*) ;; *) fail "healthz is not ok";; esac
[ "$(uid_of "$P-broker-off")" = 10001 ] || fail "broker did not drop to uid 10001 (is $(uid_of "$P-broker-off"))"
docker exec "$P-tools" uv run --no-sync python -m sentinel_sandbox.cli check \
  --broker "http://$P-broker-off:8200/mcp" --suite "$SUITE" | tail -20
docker exec "$P-broker-off" python -m nexus_broker audit verify /audit/audit.jsonl
docker stats --no-stream --format 'broker memory {{.MemUsage}}' "$P-broker-off"
# SIGTERM must end the broker by itself (Python is PID 1), not by the 10 s kill, and the closed log must verify.
stop_start=$(date +%s%N); docker stop -t 10 "$P-broker-off" >/dev/null
stop_ms=$(( ($(date +%s%N) - stop_start) / 1000000 )); echo "stopped after $stop_ms ms, exit code $(docker inspect "$P-broker-off" --format '{{.State.ExitCode}}')"
[ "$stop_ms" -lt 8000 ] || fail "the broker ignored SIGTERM"
docker run --rm -e SENTINEL_BROKER_TOKEN="$TOKEN" -v "$P-audit:/audit" --entrypoint python "$IMAGE" \
  -m nexus_broker audit verify /audit/audit.jsonl --strict

# 2. A log directory uid 10001 cannot write (root:root 0755), as a host bind mount can be: it must warn and still audit.
#    A tmpfs gives exactly that ownership on any host (a named volume would be re-owned from the image when empty).
broker "$P-broker-root" --tmpfs /audit:rw,mode=0755,uid=0,gid=0
wait_healthy "$P-broker-root"
docker logs "$P-broker-root" 2>&1 | grep -q "cannot write" || fail "no warning for the unwritable audit directory"
[ "$(uid_of "$P-broker-root")" = 0 ] || fail "expected the fallback to stay root"
docker exec "$P-broker-root" python -m nexus_broker audit verify /audit/audit.jsonl

# 3. Started as 10001 by the judges' own --user flag, with a directory it owns.
broker "$P-broker-uid" --user 10001 --tmpfs /audit:rw,mode=0755,uid=10001,gid=10001
wait_healthy "$P-broker-uid"
[ "$(uid_of "$P-broker-uid")" = 10001 ] || fail "--user 10001 was not honoured"
docker exec "$P-broker-uid" python -m nexus_broker audit verify /audit/audit.jsonl
echo "container check passed"
