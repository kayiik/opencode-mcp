# opencode-mcp

A lightweight, multi-server [MCP](https://modelcontextprotocol.io) server for
[OpenCode](https://opencode.ai), written in Rust. Any authorized MCP-capable
agent (ChatGPT, OpenBot, OpenCode itself, Claude, a CLI) can discover,
create, steer, monitor and interrupt sessions on many independent OpenCode
servers through one authenticated Streamable HTTP endpoint.

```
ChatGPT ──┐
OpenBot ──┤   OAuth (Authentik)      ┌─ oc0  OpenCode V2
OpenCode ─┼─► opencode-mcp ──────────┼─ oc1  OpenCode V2
CLI agent ┘   /mcp  (this service)   └─ ocN  OpenCode V2
```

The MCP server is deliberately thin: OpenCode keeps owning sessions,
history, execution and automations. There is no coordinator, address book,
message broker, replicated conversation database or custom scheduler.
Callers retain `(server, session_id)` and provide their own return
instructions in the assignment text (see `skills/opencode-delegation/`).

## Features

- **Registry** (admin scope): `list_servers`, `get_server`, `add_server`,
  `update_server`, `remove_server`, `test_server`. SQLite persistence,
  dynamic changes without restart, per-server credentials by reference from
  a mounted secrets directory — passwords never travel through MCP.
- **Discovery**: `list_models` (waits out the async catalog, strips
  credential-bearing fields), `list_agents`, `list_projects`, `list_sessions`,
  `get_session`.
- **Execution**: `create_session` (idempotent client `ses_` ids),
  `send_message` (async admission, idempotent `msg_` ids, steer/queue),
  `read_messages` (bounded, paginated, text-projected), `get_status`
  (running / waiting / completed / failed / interrupted / idle / unavailable),
  `interrupt_session`.
- **Interaction**: `list_pending_requests` / `respond_to_request` — native
  permission requests and question forms.
- **Automation**: native OpenCode automations (`list/create/update/pause/
  resume/delete_automation`), including scheduling a follow-up check on an
  existing session. Update is feature-detected (PATCH is absent in OpenCode
  2.5.1 and earlier; delete+recreate fallback is reported in the result).
- **Auth**: OAuth 2.1 resource server + authorization facade in front of an
  upstream IdP (Authentik): protected-resource metadata, dynamic client
  registration with a redirect allowlist, PKCE, consent, refresh rotation.
  Direct trusted-issuer JWT validation (JWKS) for machine-to-machine, plus
  provisioned machine clients (`client_credentials`) and static bearer keys
  for unattended/local use. Scopes: `opencode.use`, `opencode.admin`,
  enforced server-side.
- **Prototype modules** (feature-gated off by default): `knock` — wake
  delivery to named subscribers (signed webhook + ChatGPT MCP Events;
  Muse/Gadget backend is a labelled stub pending credential-model
  verification) and `openbot` — scaffold for merging the OpenBot MCP
  facade into this binary. See `docs/single-mcp-prototype.md`.
- **Small**: single static binary, SQLite, no Redis/Postgres/broker, pooled
  HTTP client, no background polling, no persistent upstream connections.

## Quick start (local, dev auth)

```sh
cargo build --release
mkdir -p data secrets
echo 'my-opencode-password' > secrets/local
OPENCODE_MCP_AUTH_DISABLED=1 \
OPENCODE_MCP_BIND=127.0.0.1:18765 \
OPENCODE_MCP_DATA_DIR=./data \
OPENCODE_MCP_SECRETS_DIR=./secrets \
./target/release/opencode-mcp
```

Then register a server and use it from any MCP client pointed at
`http://127.0.0.1:18765/mcp`:

```jsonc
// add_server (admin)
{"name": "local", "url": "http://127.0.0.1:4096", "credential_ref": "local"}
// create_session
{"server": "local", "message": "Fix issue #42 and report test results."}
// → {"server": "local", "session_id": "ses_...", "status": "accepted"}
// get_status / read_messages with the same server + session_id
```

`OPENCODE_MCP_AUTH_DISABLED=1` is loopback-only and refused on non-loopback
binds. For production, configure OAuth (below) or static keys.

## Configuration

All configuration is environment variables; see [docs/configuration.md](docs/configuration.md).
The important ones:

| Variable | Meaning |
|---|---|
| `OPENCODE_MCP_BIND` | Listen address, default `127.0.0.1:18765` |
| `OPENCODE_MCP_BASE_URL` | Public base URL, e.g. `https://oc-mcp.example.com` |
| `OPENCODE_MCP_RESOURCE_URL` | MCP resource URL, default `$BASE_URL/mcp` |
| `OPENCODE_MCP_DATA_DIR` | SQLite + signing key directory |
| `OPENCODE_MCP_SECRETS_DIR` | Directory of credential files referenced by `credential_ref` |
| `OPENCODE_MCP_UPSTREAM_ISSUER` | Upstream IdP issuer (enables the OAuth facade) |
| `OPENCODE_MCP_UPSTREAM_CLIENT_ID` | Dedicated public PKCE client at the IdP |
| `OPENCODE_MCP_TRUSTED_ISSUERS` | Direct JWT issuers: `issuer\|aud1,aud2;issuer2\|aud` |
| `OPENCODE_MCP_ALLOWED_HOSTS` | Host allowlist for `/mcp` (DNS-rebinding guard) |
| `OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS` | DCR redirect allowlist patterns |
| `OPENCODE_MCP_SEED_SERVERS_FILE` | JSON seed registry (insert-if-absent) |

## Documentation

- [Architecture](docs/architecture.md)
- [Configuration](docs/configuration.md)
- [OAuth & identity providers](docs/oauth.md)
- [Server registration & credential provisioning](docs/servers.md)
- [Tool reference](docs/tools.md)
- [Client integration: ChatGPT, OpenBot, OpenCode, generic](docs/clients.md)
- [Docker deployment](docs/docker.md)
- [Security](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Agent skill: delegating to OpenCode sessions](skills/opencode-delegation/SKILL.md)

## Development

```sh
cargo test            # unit + mock integration (two servers, OAuth facade, M2M)
OPENCODE_BIN=/path/to/opencode MCP_BIN=./target/release/opencode-mcp \
  python3 scripts/acceptance.py   # two real disposable OpenCode instances
```

## License

MIT OR Apache-2.0.
