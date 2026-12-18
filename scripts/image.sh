#!/usr/bin/env bash
# Build the image, run it isolated, probe the auth challenge + healthcheck,
# and report image size and idle memory. Usage: scripts/image.sh [tag]
# Set IMAGE_FEATURES=<cargo features> to build a feature-enabled variant
# (passed as the Dockerfile FEATURES build-arg). Unset (the default for
# local builds) builds the plain opencode-only surface. The reviewed-main
# publish job sets IMAGE_FEATURES=knock,openbot: main releases always
# ship knock on (Abdul, option B, 2026-12-17) and, since the phase-5
# dual-run came back clean, openbot on as well (Abdul, 2026-12-17).
set -euo pipefail
tag="${1:-opencode-mcp:check}"
build_args=()
if [ -n "${IMAGE_FEATURES:-}" ]; then
  build_args+=(--build-arg "FEATURES=$IMAGE_FEATURES")
fi
docker build "${build_args[@]}" -t "$tag" .
echo "image size: $(docker image inspect "$tag" --format '{{.Size}}' | numfmt --to=iec) ($(docker image inspect "$tag" --format '{{.Size}}') bytes)"
name="opencode-mcp-check-$$"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$name" --network none --read-only \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -e OPENCODE_MCP_BASE_URL=https://oc-mcp.example.com \
  -e OPENCODE_MCP_ALLOWED_HOSTS=oc-mcp.example.com \
  -e OPENCODE_MCP_DATA_DIR=/tmp/data \
  "$tag" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$name" /usr/local/bin/opencode-mcp healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name" /usr/local/bin/opencode-mcp healthcheck
docker exec "$name" /usr/local/bin/opencode-mcp check
echo "idle memory: $(docker stats --no-stream --format '{{.MemUsage}}' "$name")"
