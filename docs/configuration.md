# Configuration

Environment variables only. Defaults are safe for loopback development;
production sets the public URLs and an identity provider.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCODE_MCP_BIND` | `127.0.0.1:18765` | Listen address. Behind a reverse proxy, bind loopback (or `0.0.0.0` inside a container with a loopback-only published port). |
| `OPENCODE_MCP_BASE_URL` | `http://$BIND` | Public base URL. OAuth issuer + callback derivation. |
| `OPENCODE_MCP_RESOURCE_URL` | `$BASE_URL/mcp` | Protected resource identifier (PRM + token audience). |
| `OPENCODE_MCP_DATA_DIR` | `./data` | SQLite DB + downstream signing key. Created `0700`, files `0600`. |
| `OPENCODE_MCP_SECRETS_DIR` | — | Credential files for `credential_ref`, plus optional `static-keys.json` / `machine-clients.json`. |
| `OPENCODE_MCP_AUTH_DISABLED` | `false` | Dev only; refused on non-loopback binds. |
| `OPENCODE_MCP_UPSTREAM_ISSUER` | — | Upstream IdP issuer; enables the OAuth facade. |
| `OPENCODE_MCP_UPSTREAM_CLIENT_ID` | — | Dedicated public PKCE client at the IdP. |
| `OPENCODE_MCP_UPSTREAM_AUTHORIZE_URL` / `_TOKEN_URL` / `_JWKS_URI` | discovered | Override discovery endpoints. |
| `OPENCODE_MCP_UPSTREAM_SCOPES` | `openid opencode.use opencode.admin offline_access` | Scopes requested upstream. |
| `OPENCODE_MCP_TRUSTED_ISSUERS` | — | `issuer\|aud1,aud2;issuer2\|aud` for direct JWT validation (M2M / generic IdPs). JWKS discovered from the issuer. |
| `OPENCODE_MCP_ALLOWED_HOSTS` | base-url host + loopback | Host allowlist for `/mcp`. Must include the public hostname in production. |
| `OPENCODE_MCP_DENY_ORIGIN` | `true` | Reject browser `Origin` on `/mcp`. Disable only for web-based MCP inspectors in dev. |
| `OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS` | ChatGPT + loopback patterns | Comma-separated exact URIs or `prefix/*` / `http://localhost:*/*` patterns for DCR. |
| `OPENCODE_MCP_STATIC_KEYS_FILE` | `$SECRETS_DIR/static-keys.json` if present | `[{name, key_sha256, scopes}]`. |
| `OPENCODE_MCP_MACHINE_CLIENTS_FILE` | `$SECRETS_DIR/machine-clients.json` if present | `[{client_id, secret_sha256, scopes}]` for `client_credentials`. |
| `OPENCODE_MCP_SEED_SERVERS_FILE` | — | JSON `[{name,url,credential_ref,enabled}]`, inserted only if absent (admin edits are never overwritten). |
| `OPENCODE_MCP_ACCESS_TOKEN_TTL_SECS` | `300` | Downstream access-token lifetime. |
| `OPENCODE_MCP_REFRESH_TOKEN_TTL_SECS` | `2592000` | Refresh-token lifetime (rotated on use). |
| `OPENCODE_MCP_LEGACY_SESSION_MODE` | `false` | `false` = stateless JSON responses (proven with ChatGPT via OpenBot MCP). `true` = legacy `Mcp-Session-Id` sessions for older clients. |
| `OPENCODE_MCP_MAX_BODY_BYTES` | `4194304` | Max MCP request body. |
| `OPENCODE_MCP_REQUEST_TIMEOUT_SECS` | `30` | Per-request upstream timeout. |
| `OPENCODE_MCP_CONNECT_TIMEOUT_SECS` | `10` | Upstream connect timeout. |
| `OPENCODE_MCP_SIGNING_KEY_FILE` | `$DATA_DIR/oauth-signing` | Downstream JWT signing key (auto-generated `0600` if absent). |

Logging: `RUST_LOG` (tracing EnvFilter), default `info`, to stderr.
Tokens, passwords and Authorization headers are never logged.
