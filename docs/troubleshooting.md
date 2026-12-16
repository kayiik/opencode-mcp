# Troubleshooting

**401 on every request.** Check the `WWW-Authenticate` challenge: fetch the
`resource_metadata` URL, confirm `authorization_servers` and `resource`
match the URL the client connected to (exact string, no trailing slash).
For facade tokens, confirm `OPENCODE_MCP_BASE_URL` is the public URL the
client used. For trusted-issuer tokens, check issuer string (trailing
slash), audience allowlist, and that the provider has an RSA signing key
(empty JWKS = no key selected).

**403 insufficient_scope on add_server.** Working as intended: registry
mutations need `opencode.admin`. With Authentik, the user/service account
must be in the admin group so the `opencode_admin` claim is true; the scope
string alone does not grant it. Re-authorize after group changes.

**403 with no challenge / Invalid host.** `OPENCODE_MCP_ALLOWED_HOSTS` must
contain the public hostname, and the proxy must pass `Host` through. A
browser `Origin` header is denied by default (dev inspectors:
`OPENCODE_MCP_DENY_ORIGIN=0` locally only).

**add_server validation failed.** The error names the cause: credential
file missing from the secrets directory, upstream 401 (wrong password /
username — OpenCode's username is fixed `opencode`), connection refused /
timeout (server down or unreachable from this host), or non-JSON response
(URL points at the web UI root of something that is not OpenCode V2, or a
proxy is intercepting). `validate=false` saves anyway for later
`test_server`, but prefer fixing the cause.

**list_models returns empty.** The catalog loads asynchronously per
location; the tool already polls ~15s. Persistent emptiness usually means
the server has no provider configured for that directory, or the directory
does not exist on that server.

**Session stuck in waiting.** `list_pending_requests` shows the permission
or question form blocking it; answer with `respond_to_request`. Note the
mock/real distinction: a session can be both running and waiting.

**Automation create returns 403.** Automations are disabled in that
server's OpenCode config (`automations: false`), or the directory's config
disables them. That is an upstream setting, not an MCP scope problem.

**update_automation changed the id.** Expected on OpenCode <= 2.5.1 (no
PATCH endpoint): delete+recreate, reported as
`method: "delete_recreate"` with `previous_automation_id`.

**ChatGPT cannot register.** Its redirect URI must match
`OPENCODE_MCP_ALLOWED_CLIENT_REDIRECTS`. Both the stable
`connector_platform_oauth_redirect` and per-connection
`connector/oauth/<id>` forms are in the defaults; if you overrode the
variable, include both.
