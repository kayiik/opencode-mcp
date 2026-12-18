#!/usr/bin/env bash
# Probe an openbot-enabled image: run it isolated with a disposable static
# key and a one-host policy (inspect grant only, no peer, no session), then
# assert the openbot catalog is present, operations visibility is policy
# gated (inspect op visible, write op and ungranted send tools hidden),
# and events/list exposes openbot.channel_changed for the pinned host.
# Usage: scripts/probe-openbot-image.sh <image-tag>
set -euo pipefail
tag="${1:?usage: probe-openbot-image.sh <image-tag>}"
work="$(mktemp -d)"
name="opencode-mcp-openbot-probe-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

key="probe-key-0123456789abcdef"
hash="$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)"
mkdir -p "$work/secrets"
printf '[{"name":"probe","key_sha256":"%s","scopes":["openbot","opencode.use","knock.send"]}]\n' \
  "$hash" >"$work/secrets/static-keys.json"
# One pinned host, inspect-only operations grant. Policy files must be
# owner-only (the loader refuses anything else), like the facade's.
printf '{"hosts":{"probehost":{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","required":true,"operations":{"inspect":true}}}}' \
  >"$work/secrets/policy.json"
chmod 600 "$work/secrets/policy.json"

# Run as the invoking user: the policy loader refuses files not owned
# by the server process (the facade's private-file discipline), and the
# probe secrets are owned by whoever created them.
docker run -d --name "$name" --read-only \
  --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:18766:18765 \
  -v "$work/secrets:/secrets:ro" \
  -e OPENCODE_MCP_BASE_URL=http://127.0.0.1:18766 \
  -e OPENCODE_MCP_ALLOWED_HOSTS=127.0.0.1 \
  -e OPENCODE_MCP_DATA_DIR=/tmp/data \
  -e OPENCODE_MCP_SECRETS_DIR=/secrets \
  -e OPENCODE_MCP_OPENBOT_POLICY_PATH=/secrets/policy.json \
  "$tag" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$name" /usr/local/bin/opencode-mcp healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name" /usr/local/bin/opencode-mcp healthcheck

rpc() {
  curl -fsS -X POST http://127.0.0.1:18766/mcp \
    -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' \
    -H "authorization: Bearer $key" \
    -d "$1"
}

rpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  >"$work/initialize.json"
rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  >"$work/tools.json"
rpc '{"jsonrpc":"2.0","id":4,"method":"events/list","params":{"cursor":null}}' \
  >"$work/events.json"

python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
tools = json.load(open(f"{work}/tools.json"))
names = [t["name"] for t in tools["result"]["tools"]]
# Core openbot catalog present.
for expected in ("openbot.list_hosts", "openbot.list_agents", "openbot.list_channels",
                 "openbot.read_channel_events"):
    assert expected in names, (expected, names)
# Policy-gated visibility: the probe host grants inspect only, so an
# inspect operation is listed, a write operation is not, and the send
# tools (registered only when a host grants them, as in the facade)
# are absent.
assert "openbot.get_usage" in names, names
assert "openbot.start_thread" not in names, names
assert "openbot.broadcast_channel_message" not in names, names
assert "openbot.send_message" not in names, names
assert "openbot.send_channel_message" not in names, names
events = json.load(open(f"{work}/events.json"))
ev = {e["name"]: e for e in events["result"]["events"]}
assert "openbot.channel_changed" in ev, events
hosts_enum = ev["openbot.channel_changed"]["inputSchema"]["properties"]["hostId"]["enum"]
assert hosts_enum == ["probehost"], events
print("openbot probe OK: catalog, policy-gated visibility, channel_changed event")
PY
