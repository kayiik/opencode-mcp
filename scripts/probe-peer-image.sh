#!/usr/bin/env bash
# Probe that the shipped image can actually start the OpenBot peer
# sidecar: the vendored bundle must exist at the path the openbot module
# is configured with (OPENCODE_MCP_OPENBOT_PEER_BINARY) and must answer
# its offline self-test handshake (the same `self-test` -> {"ready":true}
# check the facade's build and image run) using only the image's own
# Node runtime and native dependencies. Fails the publish if the peer
# cannot start. Usage: scripts/probe-peer-image.sh <image-tag>
set -euo pipefail
tag="${1:?usage: probe-peer-image.sh <image-tag>}"

out="$(printf 'self-test' | docker run --rm -i --network none \
  --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /usr/local/bin/node \
  "$tag" /opt/openbot-peer/openbot-peer.mjs)"
printf '%s\n' "$out"
case "$out" in
  *'"ready":true'*) echo "peer probe OK: bundle present, self-test ready" ;;
  *) echo "peer probe FAILED: unexpected peer output" >&2; exit 1 ;;
esac
